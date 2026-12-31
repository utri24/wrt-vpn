"""Load and validate a router spec, resolve secret files, derive services."""
import json
import os
import re
import stat

from . import BundleError
from .schema import validate

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_PATH = os.path.join(os.path.dirname(HERE), "spec.schema.json")

# Service dependency table (docs/plans/bundle.md): service -> services it needs.
DEPENDS = {
    "tailscale": ["xray", "xray-ts"],
    "xray-ts": ["xray"],
    "wrt-capture": ["xray"],
    "wrt-priority2": ["xray"],
    "wrt-dns-vpn-endpoint": ["xray"],
    "wrt-ts-exit": ["tailscale"],
}
REQUIRED = ["reverse_ssh"]
# service -> spec section it cannot run without
NEEDS_SECTION = {
    "xray": "hub", "wrt-priority2": "hub", "wrt-dns-vpn-endpoint": "hub", "wrt-capture": "capture",
    "tailscale": "tailscale", "xray-ts": "tailscale", "wrt-ts-exit": "tailscale",
    "utri-socks": "relay.socks", "wrt-dns": "dns",
    "mwan3": "mwan3", "qmi-bearer-reset": "modem", "qmi-lte-watchdog": "modem",
}
# start order used for the enabled-services file (not significant to the router)
ORDER = ["reverse_ssh", "qmi-bearer-reset", "wrt-dns", "xray-ts", "tailscale", "wrt-ts-exit", "mwan3",
         "qmi-lte-watchdog", "utri-socks", "xray", "wrt-priority2", "wrt-capture", "wrt-dns-vpn-endpoint"]


def load_schema():
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        return json.load(f)


def load_spec(path):
    try:
        with open(path, encoding="utf-8") as f:
            spec = json.load(f)
    except OSError:
        raise BundleError("spec: cannot read the spec file")
    except ValueError:
        raise BundleError("spec: not valid JSON")
    errs = validate(spec, load_schema())
    if errs:
        raise BundleError("spec is invalid:\n" + "\n".join("  %s: %s" % e for e in errs))
    check_semantics(spec)
    return spec


def has_section(spec, name):
    cur = spec
    for part in name.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    return True


# The one table: spec section -> services it needs enabled. enabled-services is always
# derived from it; there is no way to list services by hand.
SECTION_SERVICES = [
    ("relay", ["reverse_ssh"]),
    ("hub", ["xray", "wrt-priority2", "wrt-dns-vpn-endpoint"]),
    ("tailscale", ["tailscale", "xray-ts"]),
    ("tailscale.exit_node", ["wrt-ts-exit"]),
    ("capture", ["wrt-capture"]),
    ("dns", ["wrt-dns"]),
    ("mwan3", ["mwan3"]),
]


def services(spec):
    """The ordered enabled-services list derived from the sections present.

    SOCKS owner: with wrt-priority2 (a hub) the controller starts ssh -D on demand and
    utri-socks stays disabled; without a hub, relay.socks implies the utri-socks service.
    A QMI modem implies the LTE services (the netdev rename hotplug is a file of the image, not
    a service). The result is verified against the dependency table (a derivation bug raises)."""
    want = set()
    for section, names in SECTION_SERVICES:
        if has_section(spec, section):
            want |= set(names)
    if has_section(spec, "relay.socks") and "wrt-priority2" not in want:
        want.add("utri-socks")
    if modem_proto(spec) == "qmi":
        want |= {"qmi-bearer-reset", "qmi-lte-watchdog"}
    verify(want, spec)
    return [s for s in ORDER if s in want]


def verify(want, spec):
    for r in REQUIRED:
        if r not in want:
            raise BundleError("internal: %s is always required (management path)" % r)
    for svc in sorted(want):
        for dep in DEPENDS.get(svc, []):
            if dep not in want:
                raise BundleError("internal: %s needs %s" % (svc, dep))
        sect = NEEDS_SECTION.get(svc)
        if sect and not has_section(spec, sect):
            raise BundleError("internal: %s needs the spec section %s" % (svc, sect))
    if "utri-socks" in want and "wrt-priority2" in want:
        raise BundleError("internal: utri-socks conflicts with wrt-priority2")


# interface names a STA must not take: ours, plus the stock OpenWrt ones
RESERVED_IFACES = {"lan", "wan", "wan6", "loopback", "modem", "tailscale", "globals"}
# the modem interface may be named `modem` (default) or anything else but these
MODEM_RESERVED = RESERVED_IFACES - {"modem"}
# routing tables that belong to the system (default, main, local)
SYSTEM_TABLES = (253, 254, 255)


def modem_proto(spec):
    return spec.get("modem", {}).get("proto")


def modem_iface(spec):
    """The UCI interface name of the modem (None without a modem)."""
    if "modem" not in spec:
        return None
    return spec["modem"].get("interface", "modem")


def sta_entries(spec):
    """[(band, index, sta dict)] in band then list order; only bands that have a radio."""
    out = []
    for band in ("2g", "5g"):
        for i, sta in enumerate(spec.get("wifi", {}).get(band, {}).get("sta", [])):
            out.append((band, i, sta))
    return out


def sta_network(sta):
    return sta.get("network", "wwan")


def wifi_errors(spec):
    errs = []
    for band in ("2g", "5g"):
        w = spec.get("wifi", {}).get(band)
        if not w:
            continue
        base = "wifi.%s" % band
        if "ssid" not in w and "key_file" in w:
            errs.append("%s.ssid: required with key_file" % base)
        if "ssid" in w and "key_file" not in w and w.get("encryption", "psk2") != "none":
            errs.append("%s.key_file: required unless encryption is none" % base)
        for i, sta in enumerate(w.get("sta", [])):
            if "key_file" not in sta and sta.get("encryption", "psk2") != "none":
                errs.append("%s.sta[%d].key_file: required unless encryption is none" % (base, i))
    seen = set()
    for band, i, sta in sta_entries(spec):
        net = sta_network(sta)
        field = "wifi.%s.sta[%d].network" % (band, i)
        if net in RESERVED_IFACES or net == modem_iface(spec):
            errs.append("%s: name is reserved" % field)
        elif net in seen:
            errs.append("%s: duplicate interface name" % field)
        seen.add(net)
    return errs


def network_interfaces(spec, lan=True):
    """Names of the network interfaces the spec creates (lan optional): wan, modem, STA networks."""
    names = {"wan"}
    if lan:
        names.add("lan")
    if "modem" in spec:
        names.add(modem_iface(spec))
    for _band, _i, sta in sta_entries(spec):
        names.add(sta_network(sta))
    return names


def modem_errors(spec):
    m = spec.get("modem")
    if not m:
        return []
    errs = []
    if m["proto"] != "qmi":
        for k in ("pin_file", "username_file", "password_file", "auth"):
            if k in m:
                errs.append("modem.%s: only for qmi" % k)
    if m.get("interface") in MODEM_RESERVED:
        errs.append("modem.interface: name is reserved")
    has_user, has_pass = "username_file" in m, "password_file" in m
    if has_user != has_pass:
        have, need = ("username_file", "password_file") if has_user else ("password_file", "username_file")
        errs.append("modem.%s: needs %s as well" % (have, need))
    if has_user and m.get("auth") == "none":
        errs.append("modem.auth: none contradicts username_file")
    if not has_user and m.get("auth", "none") != "none":
        errs.append("modem.auth: %s needs username_file and password_file" % m["auth"])
    return errs


def route_errors(spec):
    errs = []
    nets = network_interfaces(spec)
    for i, r in enumerate(spec.get("lan", {}).get("routes", [])):
        base = "lan.routes[%d]" % i
        if r.get("interface", "lan") not in nets:
            errs.append("%s.interface: not a network interface of this spec (lan, wan, the modem or a Wi-Fi client network)" % base)
        if r.get("table") in SYSTEM_TABLES:
            errs.append("%s.table: 253-255 are system tables" % base)
    return errs


def ip_rule_errors(spec):
    errs = []
    for i, r in enumerate(spec.get("ip_rules", [])):
        base = "ip_rules[%d]" % i
        if not any(k in r for k in ("src", "dest", "mark")):
            errs.append("%s: needs at least one of src, dest, mark" % base)
        if r["lookup"] in SYSTEM_TABLES:
            errs.append("%s.lookup: 253-255 are system tables" % base)
    return errs


# Tailscale's stock `lookup 52` catch-all rule sits at 5270; the unmarked-traffic skip rule
# must come before it or unmarked router traffic would use the exit node.
TAILSCALE_CATCHALL_PRIORITY = 5270
# default metric of the modem interface when the spec gives none (always behind wan)
MODEM_DEFAULT_METRIC = 500
STA_DEFAULT_METRIC = 300


def ts_exit_values(ts_exit):
    """Effective values: the wrt-ts-exit defaults overridden by the given keys."""
    v = dict(p_tailnet=5255, p_marked=5260, p_unreach=5261, p_skip=5265, skip_target=32766)
    v.update(ts_exit)
    return v


def ts_exit_errors(spec):
    ts = spec.get("tailscale", {})
    if "ts_exit" not in ts:
        return []
    errs = []
    if "exit_node" not in ts:
        errs.append("tailscale.ts_exit: needs tailscale.exit_node (the ts-exit path)")
    v = ts_exit_values(ts["ts_exit"])
    # wrt-ts-exit.init installs, in this order: tailnet destinations -> table 52, marked -> table 52,
    # marked -> unreachable (fail closed, must come after the marked lookup), unmarked -> goto
    # skip_target (a forward jump, above all four).
    order = ["p_tailnet", "p_marked", "p_unreach", "p_skip", "skip_target"]
    for lo, hi in zip(order, order[1:]):
        if v[lo] >= v[hi]:
            errs.append("tailscale.ts_exit: %s must be below %s (order p_tailnet < p_marked < p_unreach < p_skip < skip_target; "
                        "effective values include the defaults)" % (lo, hi))
    if v["p_skip"] >= TAILSCALE_CATCHALL_PRIORITY:
        errs.append("tailscale.ts_exit.p_skip: must be below %d (Tailscale's stock table-52 catch-all rule)" % TAILSCALE_CATCHALL_PRIORITY)
    return errs


def network_namespace_errors(spec):
    """/etc/config/network has one section namespace: devices, interfaces, routes and rules."""
    errs = []
    seen = {"loopback": "the loopback interface", "globals": "the globals section", "br_lan": "the LAN bridge device",
            "lan": "the lan interface", "wan": "the wan interface"}

    def claim(name, field):
        if name in seen:
            errs.append("%s: section name collides with %s (one namespace per network file)" % (field, seen[name]))
        else:
            seen[name] = field
    if "macaddr" in spec.get("wan", {}):
        claim("wan_dev", "wan.macaddr (device section wan_dev)")
    if "modem" in spec:
        claim(modem_iface(spec), "modem.interface")
    for band, i, sta in sta_entries(spec):
        claim(sta_network(sta), "wifi.%s.sta[%d].network" % (band, i))
    for i in range(len(spec.get("lan", {}).get("routes", []))):
        claim("lan_route%d" % i, "lan.routes[%d]" % i)
    for i in range(len(spec.get("ip_rules", []))):
        claim("ip_rule%d" % i, "ip_rules[%d]" % i)
    return errs


def metric_errors(spec):
    """Main-table default routes: wan (netifd default metric 0 when unset) must win over the
    modem. A STA that carries a default route is behind wan, unless the spec gives both
    metrics and the STA's is lower: the client network is preferred, the cable is backup."""
    errs = []
    wan_metric = spec.get("wan", {}).get("metric", 0)
    m = spec.get("modem")
    if m and m.get("metric", MODEM_DEFAULT_METRIC) <= wan_metric:
        errs.append("modem.metric: must be above wan.metric (%s) so that wan is preferred in the main table"
                    % ("given" if "metric" in spec.get("wan", {}) else "default 0"))
    for band, i, sta in sta_entries(spec):
        metric = sta.get("metric", STA_DEFAULT_METRIC)
        preferred = "metric" in sta and "metric" in spec.get("wan", {}) and metric < wan_metric
        if sta.get("defaultroute", True) and metric <= wan_metric and not preferred:
            errs.append("wifi.%s.sta[%d].metric: must be above wan.metric, below it with both metrics given, "
                        "or set defaultroute false" % (band, i))
    return errs


def mwan3_members(spec):
    """Members with their section names: `name`, or <interface>_m<metric>_w<weight>."""
    out = []
    for m in spec["mwan3"]["members"]:
        metric, weight = m.get("metric", 1), m.get("weight", 1)
        out.append({"name": m.get("name", "%s_m%d_w%d" % (m["interface"], metric, weight)),
                    "interface": m["interface"], "metric": metric, "weight": weight})
    return out


def mwan3_errors(spec):
    mw = spec.get("mwan3")
    if not mw:
        return []
    errs = []
    nets = network_interfaces(spec, lan=False)
    names = set()
    for i, it in enumerate(mw["interfaces"]):
        base = "mwan3.interfaces[%d]" % i
        if it["name"] in names:
            errs.append("%s.name: duplicate" % base)
        names.add(it["name"])
        if it["name"] not in nets:
            errs.append("%s.name: not a network interface of this spec (wan, the modem or a Wi-Fi client network)" % base)
        if it.get("reliability", 1) > len(it["trackers"]):
            errs.append("%s.reliability: above the number of trackers" % base)
        if len(set(it["trackers"])) != len(it["trackers"]):
            errs.append("%s.trackers: duplicate address" % base)
    members = mwan3_members(spec)
    # one UCI section namespace per file: every section name must be unique
    sections = {"globals": "mwan3.globals"}
    def claim(name, field):
        if name in sections:
            errs.append("%s: section name collides with %s (one namespace per mwan3 file)" % (field, sections[name]))
        else:
            sections[name] = field
    for i, it in enumerate(mw["interfaces"]):
        claim(it["name"], "mwan3.interfaces[%d].name" % i)
    for i, m in enumerate(members):
        claim(m["name"], "mwan3.members[%d].name" % i)
    for i, p in enumerate(mw["policies"]):
        claim(p["name"], "mwan3.policies[%d].name" % i)
    for i in range(len(mw["rules"])):
        claim("rule%d" % i, "mwan3.rules[%d]" % i)
    seen = set()
    for i, m in enumerate(mw["members"]):
        base = "mwan3.members[%d]" % i
        if m["interface"] not in names:
            errs.append("%s.interface: not listed in mwan3.interfaces" % base)
        if members[i]["name"] in seen:
            errs.append("%s.name: duplicate member name" % base)
        seen.add(members[i]["name"])
    pols = set()
    for i, p in enumerate(mw["policies"]):
        base = "mwan3.policies[%d]" % i
        if p["name"] in pols:
            errs.append("%s.name: duplicate" % base)
        pols.add(p["name"])
        for j, mem in enumerate(p["members"]):
            if mem not in seen:
                errs.append("%s.members[%d]: not a member name (see mwan3.members)" % (base, j))
        if len(set(p["members"])) != len(p["members"]):
            errs.append("%s.members: a member is listed twice" % base)
    for i, r in enumerate(mw["rules"]):
        if r["policy"] not in pols:
            errs.append("mwan3.rules[%d].policy: not a policy name (see mwan3.policies)" % i)
    return errs


def firewall_rule_errors(spec):
    errs = []
    seen = set()
    for i, r in enumerate(spec.get("firewall_rules", [])):
        base = "firewall_rules[%d]" % i
        if r["name"] in seen:
            errs.append("%s.name: duplicate" % base)
        seen.add(r["name"])
        if r["src"] == "tailscale" and "tailscale" not in spec:
            errs.append("%s.src: tailscale zone exists only with the tailscale section" % base)
        if "dest_port" in r:
            if r["proto"] == "icmp":
                errs.append("%s.dest_port: not valid with icmp" % base)
            ports = [int(x) for x in r["dest_port"].split("-")]
            if any(not 1 <= x <= 65535 for x in ports) or ports != sorted(ports):
                errs.append("%s.dest_port: ports must be 1-65535 and a range ascending" % base)
    return errs


# firewall mark of the tunnel traffic (internal/wgtun Mark); also its mask
WG_MARK = 134217728  # 0x8000000
# the tunnel owns its routing table: the numbers below are left to mwan3 (one per
# uplink), Tailscale, wrt-capture and the system
WG_FIRST_TABLE = 1000
# ip rule priority of wrt-capture
CAPTURE_PRIORITY = 100
# first ip rule priority mwan3 uses
MWAN3_FIRST_PRIORITY = 1001


def wg_errors(spec):
    wg = spec.get("wg")
    if not wg:
        return []
    errs = []
    if "hub" not in spec:
        errs.append("wg: needs the hub section")
    if wg.get("table", 7870) < WG_FIRST_TABLE:
        errs.append("wg.table: must be %d or higher" % WG_FIRST_TABLE)
    if "carrier_port" in wg and wg["endpoint_port"] == 443:
        errs.append("wg.endpoint_port: must not be 443 with wg.carrier_port (proxy-welcome may refuse UDP to it)")
    # two rules, pref and pref + 1, ahead of the mwan3, Tailscale and ts-exit rules
    limit = MWAN3_FIRST_PRIORITY
    ts = spec.get("tailscale", {})
    if "exit_node" in ts:
        limit = min(limit, ts_exit_values(ts.get("ts_exit", {}))["p_skip"])
    if wg.get("pref", 900) + 1 >= limit:
        errs.append("wg.pref: pref and pref + 1 must be below %d" % limit)
    # the controller refuses a priority that holds another rule, and it owns its table
    for i, r in enumerate(spec.get("ip_rules", [])):
        if "priority" not in r:  # the kernel would pick one that depends on the boot order
            errs.append("ip_rules[%d].priority: required next to the wg section" % i)
    prefs = {r["priority"] for r in spec.get("ip_rules", []) if "priority" in r}
    if "exit_node" in ts:
        v = ts_exit_values(ts.get("ts_exit", {}))
        prefs |= {v[k] for k in ("p_tailnet", "p_marked", "p_unreach", "p_skip")}
    if "capture" in spec:
        prefs.add(CAPTURE_PRIORITY)
    pref = wg.get("pref", 900)
    if prefs & {pref, pref + 1}:
        errs.append("wg.pref: pref or pref + 1 is already used by another rule of this spec")
    tables = {r["lookup"] for r in spec.get("ip_rules", [])} | {r.get("table") for r in spec.get("lan", {}).get("routes", [])}
    if wg.get("table", 7870) in tables:
        errs.append("wg.table: already used by lan.routes or ip_rules")
    if int(spec.get("mwan3", {}).get("mmx_mask", "0"), 0) & WG_MARK:
        errs.append("mwan3.mmx_mask: overlaps the mark of the wg path (0x%x)" % WG_MARK)
    return errs


def check_semantics(spec):
    """Cross-field rules the schema cannot express. Messages name fields only."""
    errs = []
    if spec.get("identity", "keep") == "fresh" and "tailscale" in spec and "auth_key_file" not in spec["tailscale"]:
        errs.append("tailscale.auth_key_file: required when identity is fresh")
    if spec.get("identity", "keep") == "keep" and "auth_key_file" in spec.get("tailscale", {}):
        errs.append("tailscale.auth_key_file: only used with identity fresh")
    if "hub" in spec and ("short_id" in spec["hub"]) == ("short_id_file" in spec["hub"]):
        errs.append("hub: specify exactly one of short_id and short_id_file")
    allow_empty = spec.get("allow_empty_root_password", False)
    if "root_password_file" in spec and allow_empty:
        errs.append("allow_empty_root_password: not together with root_password_file")
    if "root_password_file" not in spec and not allow_empty:
        errs.append("root_password_file: required (a clean flash has no root password); "
                    "set allow_empty_root_password true to build without it")
    ts = spec.get("tailscale", {})
    if ts.get("port") == 41641:
        errs.append("tailscale.port: 41641 is the shared default; give another port or omit it")
    if ts.get("force_derp") and "port" not in ts:
        errs.append("tailscale.port: required with force_derp (the nft snippet names it)")
    if "tailscale" in spec and "hub" not in spec:
        errs.append("tailscale: needs the hub section (xray-ts forwards to the main Xray)")
    if "tailscale" in spec and "hub" in spec and "ts_nano_uuid_file" not in spec["hub"]:
        errs.append("hub.ts_nano_uuid_file: required when tailscale is configured (ts-nano path)")
    if "capture" in spec and "hub" not in spec:
        errs.append("capture: needs the hub section (wrt-capture sends traffic to Xray)")
    if "paths" in spec and "hub" not in spec:
        errs.append("paths: needs the hub section")
    wan = spec.get("wan", {"proto": "dhcp"})
    if wan["proto"] == "pppoe":
        for k in ("pppoe_username_file", "pppoe_password_file"):
            if k not in wan:
                errs.append("wan.%s: required for pppoe" % k)
    elif "pppoe_username_file" in wan or "pppoe_password_file" in wan:
        errs.append("wan: pppoe files given for a dhcp WAN")
    modem = spec.get("modem")
    if modem:
        if modem["proto"] == "qmi" and not modem["device"].startswith("/dev/"):
            errs.append("modem.device: qmi needs a /dev/cdc-wdmN device")
        if modem["proto"] == "dhcp" and modem["device"].startswith("/dev/"):
            errs.append("modem.device: dhcp (HiLink) needs a network device name")
        if modem["proto"] == "dhcp" and "apn_file" in modem:
            errs.append("modem.apn_file: only for qmi")
    lan = spec.get("lan")
    if lan and "dhcp" in lan:
        d = lan["dhcp"]
        if d.get("start", 100) + d.get("limit", 100) > 255:
            errs.append("lan.dhcp: start + limit must not exceed 255")
    if lan:
        seen = set()
        for i, lease in enumerate(lan.get("static_leases", [])):
            for k in ("name", "mac", "ip"):
                if lease[k] in seen:
                    errs.append("lan.static_leases[%d].%s: duplicate" % (i, k))
                seen.add(lease[k])
    if "socks" in spec["relay"]:
        user = spec["relay"]["socks"]["remote_user"]
        if not user.endswith("-socks"):
            errs.append("relay.socks.remote_user: must end with -socks")
    for i, item in enumerate(spec.get("extra_nft", [])):
        if item["name"] == "camera-wan-only" and "ip" not in item:
            errs.append("extra_nft[%d].ip: required for camera-wan-only" % i)
        if item["name"] != "camera-wan-only" and "ip" in item:
            errs.append("extra_nft[%d].ip: not used by %s" % (i, item["name"]))
        if item["name"] == "modem-ttl" and "device" not in item:
            errs.append("extra_nft[%d].device: required for modem-ttl" % i)
        if item["name"] != "modem-ttl":
            for k in ("device", "ttl"):
                if k in item:
                    errs.append("extra_nft[%d].%s: not used by %s" % (i, k, item["name"]))
    errs += wifi_errors(spec)
    errs += modem_errors(spec)
    errs += route_errors(spec)
    errs += ip_rule_errors(spec)
    errs += ts_exit_errors(spec)
    errs += wg_errors(spec)
    errs += mwan3_errors(spec)
    errs += network_namespace_errors(spec)
    errs += metric_errors(spec)
    errs += firewall_rule_errors(spec)
    names = [i["name"] for i in spec.get("extra_nft", [])]
    if len(names) != len(set(names)):
        errs.append("extra_nft: a snippet is listed twice")
    ts = spec.get("tailscale", {})
    if ts.get("force_derp") and "hub" not in spec:
        errs.append("tailscale.force_derp: needs the hub section")
    if "xhttp" in spec.get("hub", {}):
        x = spec["hub"]["xhttp"]
        if x["enabled"] and "path" not in x:
            errs.append("hub.xhttp.path: required when enabled")
    if errs:
        raise BundleError("spec is invalid:\n" + "\n".join("  " + e for e in errs))
    services(spec)  # derived list against the dependency table (B6)
    if "carrier_port" in spec.get("wg", {}):
        # a path below the selected one gets no data probes
        order = path_order(spec)
        if "proxy-welcome" not in order or order.index("proxy-welcome") < order.index("wg"):
            raise BundleError("spec is invalid:\n  wg.carrier_port: needs proxy-welcome in paths.order, ranked below wg "
                              "(see wg.position)")
    if "hub" in spec:
        # raises when paths.order names a path the sections cannot provide
        if "ts-nano" in path_order(spec) and "ts_nano_encryption_file" not in spec["hub"]:
            # Xray 26.11 refuses a VLESS outbound without TLS or encryption toward 100.64.0.0/10
            raise BundleError("spec is invalid:\n  hub.ts_nano_encryption_file: required when the ts-nano path is used "
                              "(Xray refuses an unencrypted VLESS outbound to a tailnet address)")


def available_tags(spec):
    tags = []
    if "exit_node" in spec.get("tailscale", {}):
        tags.append("ts-exit")
    if "hub" in spec:
        tags.append("proxy-welcome")
        if "tailscale" in spec:
            tags.append("ts-nano")
    if "socks" in spec["relay"]:
        tags.append("utri-ssh")
    return tags


def path_order(spec):
    avail = available_tags(spec)
    order = spec.get("paths", {}).get("order")
    if order is None:
        order = [t for t in ["ts-exit", "proxy-welcome", "ts-nano", "utri-ssh"] if t in avail]
    for t in order:
        if t not in avail:
            raise BundleError("paths.order: %s is not available (its section is not configured)" % t)
    if len(set(order)) != len(order):
        raise BundleError("paths.order: duplicate tag")
    if not order:
        raise BundleError("paths.order: no path available (configure hub or relay.socks)")
    if "wg" in spec:
        position = spec["wg"].get("position", 1)
        if position > len(order) + 1:
            raise BundleError("wg.position: beyond the end of the path order")
        order = order[:position - 1] + ["wg"] + order[position - 1:]
    return order


# ------------------------------------------------------------------- secrets

_VALID = {
    "short_id": re.compile(load_schema()["definitions"]["short_id"]["pattern"]),
    "uuid": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    "wifikey": re.compile(r"[ -&(-~]{8,63}"),
    "tskey": re.compile(r"tsk" + r"ey-[A-Za-z0-9_-]{8,200}"),
    "hash": re.compile(r"\$[0-9a-z]+\$[A-Za-z0-9./$,=+-]{8,200}"),
    "authorized_keys": re.compile(r"((ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]+( [A-Za-z0-9@._ -]*)?\n?)+"),
    "known_hosts": re.compile(r"([A-Za-z0-9.\[\]:,*-]+ ssh-ed25519 [A-Za-z0-9+/=]+\n?)+"),
    "ssh_private": re.compile(r"-----BEGIN [A-Z ]+-----\n[A-Za-z0-9+/=\n]+-----END [A-Z ]+-----\n?"),
    "pin": re.compile(r"[0-9]{4,8}"),
    "word": re.compile(r"[A-Za-z0-9._@%+=-]{1,128}"),
    "encryption": re.compile(r"[A-Za-z0-9._+/=-]{1,2048}"),
    "wgkey": re.compile(load_schema()["definitions"]["wg_key"]["pattern"]),
}


class Secrets:
    """Reads secret files below one directory. Errors name the spec field only."""

    def __init__(self, root):
        self.root = os.path.realpath(root)
        if not os.path.isdir(self.root):
            raise BundleError("--secrets-dir: not a directory")

    def read(self, field, rel, kind):
        if rel.startswith("/") or ".." in rel.split("/"):
            raise BundleError("%s: path must stay inside the secrets directory" % field)
        full = os.path.join(self.root, rel)
        try:
            st = os.lstat(full)
        except OSError:
            raise BundleError("%s: secret file is missing" % field)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise BundleError("%s: secret file must be a regular file (no symlinks)" % field)
        if not os.path.realpath(full).startswith(self.root + os.sep):
            raise BundleError("%s: path must stay inside the secrets directory" % field)
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise BundleError("%s: secret file must have mode 600" % field)
        if st.st_size > 16384:
            raise BundleError("%s: secret file is larger than 16 KiB" % field)
        with open(full, "rb") as f:
            raw = f.read()
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            raise BundleError("%s: secret file must be ASCII text" % field)
        single = kind in ("short_id", "uuid", "wifikey", "tskey", "hash", "word", "encryption", "pin", "wgkey")
        value = text.rstrip("\n") if single else text
        if single and ("\n" in value or "\r" in value):
            raise BundleError("%s: must be a single line" % field)
        if "\r" in value:
            raise BundleError("%s: must not contain carriage returns" % field)
        if not _VALID[kind].fullmatch(value):
            raise BundleError("%s: content is not a valid %s" % (field, kind.replace("_", " ")))
        if not single and not value.endswith("\n"):
            value += "\n"
        return value
