"""Render the files of a bundle from a validated spec and secret files.

Text templates use @NAME@ placeholders (filled from validated values; an unresolved
placeholder fails the build, B8). JSON files are built with the json module. UCI
sections that repeat are composed by small helpers that refuse any value containing
a quote or a control character: spec values are already regex-validated, this is the
second line of defence.
"""
import copy
import json
import os
import re

from . import BundleError, paths
from .spec import (MODEM_DEFAULT_METRIC, WG_MARK, Secrets, modem_iface, modem_proto, mwan3_members, path_order, services,
                   sta_entries, sta_network)

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATES = os.path.join(os.path.dirname(HERE), "templates")
# the fleet templates of this repository that the bundle reuses as profiles
REPO_TEMPLATES = os.path.join(os.path.dirname(os.path.dirname(HERE)), "templates")

PLACEHOLDER = re.compile(r"@[A-Z][A-Z0-9_]*@")
# the one placeholder that is meant to survive: the hub endpoint refresh renders it
ALLOWED_LEFTOVER = {"etc/wrt-endpoint/template.json": {"@WELCOME_IPV4@"}}

UDP_PROBE_PORT = {"proxy-welcome": 19250, "ts-nano": 19251, "ts-exit": 19252, "wg": 19254}
TS_EXIT_MARK = 67108864  # 0x4000000
WG_KEY_FILE = "etc/wrt-wg/key"


def _read(*parts):
    with open(os.path.join(TEMPLATES, *parts), encoding="utf-8") as f:
        return f.read()


def _json(*parts, base=TEMPLATES):
    with open(os.path.join(base, *parts), encoding="utf-8") as f:
        return json.load(f)


def subst(text, values, where="template"):
    """Single-pass substitution of the template's own @NAME@ tokens. Tokens are looked
    up in the template text only: a value (a secret) containing @NAME@ is inserted as
    is and never examined. Unresolved tokens fail the build (B8); the message names the
    template, never text."""
    tokens = set(PLACEHOLDER.findall(text))
    if any(t[1:-1] not in values for t in tokens):
        raise BundleError("unresolved placeholder in %s" % where)
    return PLACEHOLDER.sub(lambda m: str(values[m.group(0)[1:-1]]), text)


def tpl(parts, values):
    return subst(_read(*parts), values, "/".join(parts))


def tidy(text):
    """One blank line between UCI sections, none at the end."""
    return re.sub(r"\n{3,}", "\n\n", text).strip("\n") + "\n"


def find_placeholders(text):
    return sorted(set(PLACEHOLDER.findall(text)))


def _q(value):
    value = str(value)
    if re.search(r"['\"\\\x00-\x1f\x7f]", value):
        raise BundleError("internal: value with a quote or control character refused")
    return value


def opt(name, value):
    return "\toption %s '%s'\n" % (name, _q(value))


def lst(name, value):
    return "\tlist %s '%s'\n" % (name, _q(value))


def section(kind, name, body):
    head = "config %s" % kind
    if name:
        head += " '%s'" % _q(name)
    return head + "\n" + body + "\n"


def dump_json(obj):
    return (json.dumps(obj, indent=2, sort_keys=False) + "\n").encode()


class Out:
    """Collects members: name -> (bytes, mode)."""

    def __init__(self):
        self.files = {}

    def add(self, name, data, mode=0o644):
        if isinstance(data, str):
            data = data.encode()
        if name in self.files:
            raise BundleError("internal: duplicate member " + name)
        problem = paths.path_problem(name)
        if problem:
            raise BundleError("internal: member %s: %s" % (name, problem))
        self.files[name] = (data, mode)


# ---------------------------------------------------------------------- UCI

def dns_lines(servers):
    return "".join(lst("dns", d) for d in servers)


def render_network(spec, sec):
    lan = spec["lan"]
    wan = spec.get("wan", {"proto": "dhcp"})
    wdev = wan_device(spec)
    ports = "".join(lst("ports", p) for p in lan.get("ports", ["lan1", "lan2"]))
    blocks = ""
    if "macaddr" in wan:
        blocks += section("device", "wan_dev", opt("name", wdev) + opt("macaddr", wan["macaddr"]))
    body = opt("device", wdev) + opt("proto", wan["proto"])
    if wan["proto"] == "pppoe":
        body += opt("username", sec.read("wan.pppoe_username_file", wan["pppoe_username_file"], "word"))
        body += opt("password", sec.read("wan.pppoe_password_file", wan["pppoe_password_file"], "word"))
        body += opt("ipv6", "0")
    if "metric" in wan:
        body += opt("metric", wan["metric"])
    if "peerdns" in wan:
        body += opt("peerdns", "1" if wan["peerdns"] else "0")
    body += dns_lines(wan.get("dns", []))
    wan_block = section("interface", "wan", body)
    modem_block = ""
    modem = spec.get("modem")
    if modem:
        body = opt("device", modem["device"]) + opt("proto", modem["proto"])
        if modem["proto"] == "qmi":
            if "apn_file" in modem:
                body += opt("apn", sec.read("modem.apn_file", modem["apn_file"], "word"))
            if "username_file" in modem:
                body += opt("auth", modem.get("auth", "both"))
                body += opt("username", sec.read("modem.username_file", modem["username_file"], "word"))
                body += opt("password", sec.read("modem.password_file", modem["password_file"], "word"))
            else:
                body += opt("auth", "none")
            body += opt("pdptype", "ipv4")
            if "pin_file" in modem:
                body += opt("pincode", sec.read("modem.pin_file", modem["pin_file"], "pin"))
        body += opt("metric", modem.get("metric", MODEM_DEFAULT_METRIC))
        if "peerdns" in modem:
            body += opt("peerdns", "1" if modem["peerdns"] else "0")
        if "delegate" in modem:
            body += opt("delegate", "1" if modem["delegate"] else "0")
        body += dns_lines(modem.get("dns", []))
        modem_block = section("interface", modem_iface(spec), body)
    for _band, _i, sta in sta_entries(spec):
        body = opt("proto", "dhcp") + opt("metric", sta.get("metric", 300))
        if not sta.get("defaultroute", True):
            body += opt("defaultroute", "0")
        if "peerdns" in sta:
            body += opt("peerdns", "1" if sta["peerdns"] else "0")
        modem_block += section("interface", sta_network(sta), body)
    routes = ""
    for i, r in enumerate(lan.get("routes", [])):
        body = (opt("interface", r.get("interface", "lan")) + opt("target", r["target"]) +
                opt("netmask", r["netmask"]) + opt("gateway", r["gateway"]))
        for k in ("metric", "table"):
            if k in r:
                body += opt(k, r[k])
        routes += section("route", "lan_route%d" % i, body)
    for i, r in enumerate(spec.get("ip_rules", [])):
        body = ""
        for k in ("src", "dest", "mark"):
            if k in r:
                body += opt(k, r[k])
        body += opt("lookup", r["lookup"])
        if "priority" in r:
            body += opt("priority", r["priority"])
        routes += section("rule", "ip_rule%d" % i, body)
    text = tpl(("uci", "network"), {
        "LAN_PORTS": ports, "LAN_IPADDR": lan["ipaddr"], "LAN_NETMASK": lan["netmask"],
        "WAN_BLOCK": "\n" + blocks + wan_block + "\n", "MODEM_BLOCK": modem_block + ("\n" if modem_block else ""),
        "ROUTES_BLOCK": routes})
    has_secret = wan["proto"] == "pppoe" or any(
        k in (spec.get("modem") or {}) for k in ("apn_file", "pin_file", "username_file", "password_file"))
    return tidy(text), (0o600 if has_secret else 0o644)


def render_dhcp(spec):
    lan = spec["lan"]
    d = lan.get("dhcp", {})
    dns = ""
    if "dns" in spec:
        dns = "".join(opt(k, v) for k, v in [
            ("noresolv", "1"), ("localuse", "1"), ("serversfile", "/tmp/encrypted-dns.servers"),
            ("nonegcache", "1"), ("cachesize", "1000")])
    hosts = "".join(section("host", "lease%d" % i,
                            opt("name", h["name"]) + opt("mac", h["mac"]) + opt("ip", h["ip"]))
                    for i, h in enumerate(lan.get("static_leases", [])))
    return tidy(tpl(("uci", "dhcp"), {
        "DNS_OPTIONS": dns, "DHCP_START": d.get("start", 100), "DHCP_LIMIT": d.get("limit", 100),
        "DHCP_LEASETIME": d.get("leasetime", "12h"), "HOSTS_BLOCK": hosts}))


def wifi_iface(name, dev, network, mode, w, field, sec):
    enc = w.get("encryption", "psk2")
    body = (opt("device", dev) + opt("network", network) + opt("mode", mode) + opt("ssid", w["ssid"]) +
            opt("encryption", enc))
    if enc != "none":
        body += opt("key", sec.read(field + ".key_file", w["key_file"], "wifikey"))
    if w.get("disabled"):
        body += opt("disabled", "1")
    return section("wifi-iface", name, body)


def render_wireless(spec, sec):
    out = ""
    defaults = {"2g": ("radio0", "HT20", "1"), "5g": ("radio1", "VHT80", "36")}
    for band in ("2g", "5g"):
        if band not in spec["wifi"]:
            continue
        w = spec["wifi"][band]
        if "ssid" not in w and not w.get("sta"):
            continue  # neither an access point nor a client: the band is omitted
        dev, htmode, chan = defaults[band]
        dev = w.get("device", dev)
        body = (opt("type", "mac80211") + opt("path", w["path"]) + opt("band", band) +
                opt("channel", w.get("channel", chan)) + opt("htmode", w.get("htmode", htmode)) +
                opt("country", w.get("country", "RU")))
        out += section("wifi-device", dev, body)
        if "ssid" in w:
            out += wifi_iface("wifi_" + band, dev, "lan", "ap", w, "wifi.%s" % band, sec)
        for i, sta in enumerate(w.get("sta", [])):
            out += wifi_iface("wifi_%s_sta%d" % (band, i), dev, sta_network(sta), "sta", sta,
                              "wifi.%s.sta[%d]" % (band, i), sec)
    return tidy(tpl(("uci", "wireless"), {"WIFI_BLOCKS": out}))


def wan_device(spec):
    """The WAN network device written to /etc/config/network (the physical port)."""
    return spec.get("wan", {}).get("device", "wan")


def wan_egress(spec):
    """The interface WAN traffic leaves through, as nft `oifname` sees it.

    DHCP: the WAN device itself. PPPoE: netifd creates `pppoe-<interface>` on top of
    the device, and our WAN interface is `wan`, so traffic leaves via `pppoe-wan`.
    """
    if spec.get("wan", {}).get("proto") == "pppoe":
        return "pppoe-wan"
    return wan_device(spec)


def render_firewall(spec, svc):
    nets = lst("network", "wan")
    if "modem" in spec:
        nets += lst("network", modem_iface(spec))
    for _band, _i, sta in sta_entries(spec):
        nets += lst("network", sta_network(sta))
    extra = ""
    ts = spec.get("tailscale")
    if ts:
        extra += section("zone", "tailscale", opt("name", "tailscale") + lst("device", "tailscale0") +
                         opt("input", "ACCEPT") + opt("output", "ACCEPT") + opt("forward", "ACCEPT") +
                         opt("masq", "1") + opt("mtu_fix", "1"))
        extra += section("forwarding", None, opt("src", "lan") + opt("dest", "tailscale"))
        if ts.get("advertise_exit_node"):
            extra += section("forwarding", None, opt("src", "tailscale") + opt("dest", "wan"))
        if ts.get("advertise_routes"):
            extra += section("forwarding", None, opt("src", "tailscale") + opt("dest", "lan"))
        if ts.get("force_derp"):
            extra += section("include", "wrt_endpoint_nft", opt("type", "script") +
                             opt("path", "/usr/local/sbin/wrt-endpoint-nft-sync") + opt("fw4_compatible", "1"))
    for r in spec.get("firewall_rules", []):
        body = opt("name", r["name"]) + opt("src", r["src"])
        if isinstance(r.get("src_ip"), list):
            body += "".join(lst("src_ip", ip) for ip in r["src_ip"])
        elif "src_ip" in r:
            body += opt("src_ip", r["src_ip"])
        if "dest_ip" in r:
            body += opt("dest_ip", r["dest_ip"])
        body += opt("proto", r["proto"])
        if "dest_port" in r:
            body += opt("dest_port", r["dest_port"])
        body += opt("target", r["target"]) + opt("family", r.get("family", "ipv4"))
        extra += section("rule", None, body)
    return tidy(tpl(("uci", "firewall"), {"WAN_NETWORKS": nets, "EXTRA_BLOCK": "\n" + extra if extra else ""}))


def render_mwan3(spec):
    mw = spec["mwan3"]
    blocks = ""
    for it in mw["interfaces"]:
        body = opt("enabled", "1") + opt("family", "ipv4")
        for k in ("reliability", "count", "timeout", "interval", "down", "up"):
            if k in it:
                body += opt(k, it[k])
        body += "".join(lst("track_ip", ip) for ip in it["trackers"])
        blocks += section("interface", it["name"], body)
    for m in mwan3_members(spec):
        blocks += section("member", m["name"], opt("interface", m["interface"]) + opt("metric", m["metric"]) +
                          opt("weight", m["weight"]))
    for p in mw["policies"]:
        body = "".join(lst("use_member", m) for m in p["members"])
        if "last_resort" in p:
            body += opt("last_resort", p["last_resort"])
        blocks += section("policy", p["name"], body)
    for i, r in enumerate(mw["rules"]):
        blocks += section("rule", "rule%d" % i, opt("dest_ip", r["dest_ip"]) + opt("use_policy", r["policy"]) +
                          opt("family", "ipv4"))
    mask = opt("mmx_mask", mw["mmx_mask"]) if "mmx_mask" in mw else ""
    return tidy(tpl(("uci", "mwan3"), {"MMX_MASK": mask, "MWAN3_BLOCKS": "\n" + blocks}))


def render_mwan3_user(spec):
    """The mwan3.user hook: reconnect tailscaled after an uplink event of an mwan3 interface.
    The modem interface reacts to `disconnected` only (as the fleet's tested hook did: the
    wired uplink's own event covers the switch back) and, for QMI, asks the LTE recovery."""
    modem = modem_iface(spec)
    events = ""
    for it in spec["mwan3"]["interfaces"]:
        n = it["name"]
        if n == modem:
            events += '\t%s:disconnected)\n' % n
            if modem_proto(spec) == "qmi":
                events += ('\t\t# reachability is only a hint: the helper itself requires a missing bearer or address\n'
                           '\t\t( /usr/local/sbin/qmi-lte-recover check --reason mwan3-disconnected ) >/dev/null 2>&1 &\n')
        else:
            events += '\t%s:connected|%s:disconnected)\n' % (n, n)
        events += '\t\t/usr/local/sbin/wrt-ts-reconnect "$INTERFACE:$ACTION" >/dev/null 2>&1\n\t\t;;\n'
    wg = ""
    if "wg" in spec:
        # every tracker event of an uplink, the modem's `connected` included
        uplinks = "|".join(it["name"] for it in spec["mwan3"]["interfaces"])
        wg = ('# WireGuard path: ask the controller to reopen the tunnel (bounded, detached, best effort).\n'
              'case "${INTERFACE:-}" in\n%s)\n'
              '\t( timeout 10 /usr/bin/wrt-priority2 wg-reopen ) >/dev/null 2>&1 &\n'
              '\t;;\nesac\n\n' % uplinks)
    return tpl(("conf", "mwan3.user"), {"EVENTS": events.rstrip("\n"), "WG_REOPEN": wg})


def render_ts_exit_conf(ts_exit):
    names = ("p_tailnet", "p_marked", "p_unreach", "p_skip", "skip_target")
    values = "\n".join("%s=%d" % (k.upper(), ts_exit[k]) for k in names if k in ts_exit)
    return tpl(("conf", "wrt-ts-exit.conf"), {"VALUES": values})


def render_tailscale(spec):
    ts = spec["tailscale"]
    prefs = ""
    prefs += opt("hostname", ts.get("hostname", spec["router"]["hostname"]))
    if "exit_node" in ts:
        prefs += opt("exit_node", ts["exit_node"])
    prefs += opt("accept_routes", "1" if ts.get("accept_routes") else "0")
    prefs += opt("advertise_exit_node", "1" if ts.get("advertise_exit_node") else "0")
    prefs += "".join(lst("advertise_routes", r) for r in ts.get("advertise_routes", []))
    port = opt("port", ts["port"]) if "port" in ts else ""  # omitted: the image picks one
    return tidy(tpl(("uci", "tailscale"), {"TS_PORT": port, "PREFS": prefs}))


# --------------------------------------------------------------------- Xray

def port_numbers(obj):
    """Every port named in a spec or a rendered JSON config: `port` and `*_port` keys (a
    dest_port may be a range) and `listen: "host:port"`."""
    used = set()
    if isinstance(obj, list):
        for v in obj:
            used |= port_numbers(v)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k == "dest_port":
                ends = [int(x) for x in v.split("-")]
                used |= set(range(ends[0], ends[-1] + 1))
            elif k == "port" or k.endswith("_port"):
                used.add(v)
            elif k == "listen" and ":" in v:
                used.add(int(v.rsplit(":", 1)[1]))
            else:
                used |= port_numbers(v)
    return used


def add_wg_carrier(cfg, spec, welcome_address):
    """The loopback UDP inbound that reaches the hub's WireGuard port through proxy-welcome."""
    wg = spec["wg"]
    port = wg["carrier_port"]
    configs = [cfg, {k: v for k, v in spec.items() if k != "wg"}, {"endpoint_port": wg["endpoint_port"]}]
    if "tailscale" in spec:
        configs.append(xray_ts_config())
    if "dns" in spec:
        configs.append(dns_config(spec))
    if "socks" in spec["relay"]:
        configs.append({"local_port": spec["relay"]["socks"].get("local_port", 1088)})
    if port in port_numbers(configs):
        raise BundleError("wg.carrier_port: the port is already used by this bundle or spec")
    cfg["inbounds"].append({"tag": "wg-carrier-in", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
                            "settings": {"address": welcome_address, "port": wg["endpoint_port"], "network": "udp"}})
    cfg["routing"]["rules"].insert(0, {"type": "field", "inboundTag": ["wg-carrier-in"], "outboundTag": "proxy-welcome"})


def xray_config(spec, sec, welcome_address):
    hub = spec["hub"]
    cfg = _json("xray-client.json")
    order = path_order(spec)
    vision_id = sec.read("hub.vision_uuid_file", hub["vision_uuid_file"], "uuid")
    reality = {"serverName": hub["sni"], "fingerprint": "chrome", "publicKey": hub["public_key"],
               "shortId": (hub["short_id"] if "short_id" in hub else
                           sec.read("hub.short_id_file", hub["short_id_file"], "short_id"))}
    outbounds = {
        "proxy-welcome": {"tag": "proxy-welcome", "protocol": "vless",
                          "settings": {"address": welcome_address, "port": hub.get("vision_port", 443), "id": vision_id,
                                       "flow": "xtls-rprx-vision", "encryption": "none"},
                          "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": copy.deepcopy(reality)}},
        "ts-exit": {"tag": "ts-exit", "protocol": "freedom", "streamSettings": {"sockopt": {"mark": TS_EXIT_MARK}}},
    }
    if "wg" in order:
        # like ts-exit: freedom with a mark, the kernel routes it into the tunnel
        outbounds["wg"] = {"tag": "wg", "protocol": "freedom", "streamSettings": {"sockopt": {"mark": WG_MARK}}}
    if "ts-nano" in order:
        nano_enc = "none"
        if "ts_nano_encryption_file" in hub:
            nano_enc = sec.read("hub.ts_nano_encryption_file", hub["ts_nano_encryption_file"], "encryption")
        outbounds["ts-nano"] = {
            "tag": "ts-nano", "protocol": "vless",
            "settings": {"address": hub["tailnet_ipv4"], "port": hub.get("ts_nano_port", 15443),
                         "id": sec.read("hub.ts_nano_uuid_file", hub["ts_nano_uuid_file"], "uuid"), "encryption": nano_enc}}
    if "socks" in spec["relay"]:
        outbounds["utri-ssh"] = {"tag": "utri-ssh", "protocol": "socks",
                                 "settings": {"address": "127.0.0.1", "port": spec["relay"]["socks"].get("local_port", 1088)}}
    xh = hub.get("xhttp", {"enabled": False})
    if xh["enabled"]:
        outbounds["proxy-welcome-xhttp"] = {
            "tag": "proxy-welcome-xhttp", "protocol": "vless",
            "settings": {"address": welcome_address, "port": xh.get("port", 8443), "id": vision_id, "encryption": "none"},
            "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": xh["path"], "mode": "auto"},
                               "security": "reality", "realitySettings": copy.deepcopy(reality)}}
    for tag in order:
        cfg["outbounds"].append(outbounds[tag])
    if "proxy-welcome-xhttp" in outbounds:
        cfg["outbounds"].append(outbounds["proxy-welcome-xhttp"])
    # probes: one authenticated inbound (a user per path) and a UDP inbound per path
    rules = []
    accounts = []
    for tag in order:
        accounts.append({"user": "probe-" + tag, "pass": "probe"})
        rules.append({"type": "field", "inboundTag": ["probe-in"], "user": ["probe-" + tag], "outboundTag": tag})
    cfg["inbounds"].append({"tag": "probe-in", "listen": "127.0.0.1", "port": 19150, "protocol": "http",
                            "settings": {"accounts": accounts}})
    rules.append({"type": "field", "inboundTag": ["probe-in"], "outboundTag": "blocked"})
    for tag in order:
        if tag in UDP_PROBE_PORT:
            name = "probe-udp2-" + tag
            cfg["inbounds"].append({"tag": name, "listen": "127.0.0.1", "port": UDP_PROBE_PORT[tag],
                                    "protocol": "dokodemo-door",
                                    "settings": {"address": "1.1.1.1", "port": 53, "network": "udp"}})
            rules.append({"type": "field", "inboundTag": [name], "outboundTag": tag})
    cfg["routing"]["rules"] = rules + cfg["routing"]["rules"]
    # the selectors start on the first path besides wg: traffic works without the controller
    default = [t for t in order if t != "wg"]
    udp = [t for t in default if t in UDP_PROBE_PORT]
    ctl = [t for t in ("proxy-welcome", "utri-ssh") if t in order]
    if not udp:
        raise BundleError("paths.order: at least one path with UDP is required")
    if "wg" in order and udp == ["ts-exit"]:
        raise BundleError("wg: needs another path with UDP besides ts-exit")
    if not ctl:
        raise BundleError("paths.order: proxy-welcome or utri-ssh is required for the control balancer")
    cfg["routing"]["balancers"] = [
        {"tag": "priority-tcp", "selector": [default[0]], "strategy": {"type": "random"}},
        {"tag": "priority-udp", "selector": [udp[0]], "strategy": {"type": "random"}},
        {"tag": "priority-ctl", "selector": ctl, "strategy": {"type": "random"}},
    ]
    if "carrier_port" in spec.get("wg", {}):
        add_wg_carrier(cfg, spec, welcome_address)
    return cfg


def priority_config(spec):
    hub = spec["hub"]
    cfg = _json("wrt-priority.json")
    order = path_order(spec)
    meta = {"ts-exit": {"gate": "tailscale", "local_dns": True},
            "ts-nano": {"gate": "tailscale"},
            "proxy-welcome": {"backoff": True},
            "wg": {"gate": "wg", "local_dns": True}}
    socks_port = spec["relay"].get("socks", {}).get("local_port", 1088)
    out = []
    for tag in order:
        p = {"tag": tag}
        if tag == "utri-ssh":
            p["gate"] = "utri-socks:127.0.0.1:%d" % socks_port
        else:
            p.update(meta[tag])
            p["udp_probe_port"] = UDP_PROBE_PORT[tag]
        out.append(p)
    cfg["paths"] = out
    cfg["tailnet_peer"] = hub["tailnet_ipv4"]
    cfg["last_resort"] = [t for t in ["utri-ssh"] if t in order]
    cfg["ctl_rotation"] = [t for t in ("proxy-welcome", "utri-ssh") if t in order]
    socks = spec["relay"].get("socks")
    if socks:
        cfg["utri"].update({"socks_addr": "127.0.0.1:%d" % socks_port, "host": spec["relay"]["host"],
                            "user": socks["remote_user"], "port": spec["relay"].get("port", 22)})
    else:
        del cfg["utri"]
    if "wg" in spec:
        wg = spec["wg"]
        cfg["wg"] = {k: wg[k] for k in ("address", "peer_public_key", "endpoint_port", "carrier_port",
                                  "mtu", "table", "pref") if k in wg}
        cfg["wg"].update({"private_key_file": "/" + WG_KEY_FILE, "endpoint_file": "/etc/wrt-endpoint/address"})
    return cfg


def xray_ts_config():
    cfg = _json("tailscale-control-proxy", "xray-ts.json", base=REPO_TEMPLATES)
    for o in cfg["outbounds"]:
        if o["tag"] == "to-main":
            o["settings"]["port"] = 1085  # ctl-in: coordination follows priority-ctl
    return cfg


def dns_config(spec):
    cfg = _json("wrt-dns", "wrt-dns.json", base=REPO_TEMPLATES)
    ov = spec["dns"].get("overrides", {})
    if "rescue_allowed" in ov:
        cfg["rescue_allowed"] = ov["rescue_allowed"]
    if "rescue" in ov:
        cfg["rescue"] = ov["rescue"]
    return cfg


# -------------------------------------------------------------------- build

def build_members(spec, secrets_dir, carry_over=None):
    """Returns Out with every generated member. carry_over: {name: bytes} identity files."""
    sec = Secrets(secrets_dir)
    out = Out()
    svc = services(spec)
    rel = spec["relay"]
    ident = spec.get("identity", "keep")
    if "tailscale" in spec and ident == "keep" and "etc/tailscale/tailscaled.state" not in (carry_over or {}):
        raise BundleError("tailscale: identity keep needs --carry-over with etc/tailscale/tailscaled.state "
                          "(or identity fresh with tailscale.auth_key_file)")
    if carry_over and ident != "keep":
        raise BundleError("--carry-over: only valid with identity keep")

    # UCI
    net, net_mode = render_network(spec, sec)
    out.add("etc/config/network", net, net_mode)
    out.add("etc/config/dhcp", render_dhcp(spec))
    # The pinned Mi Router 3G image uses the MT7621 DSA layout. Replacing
    # config/system without its compatibility marker makes sysupgrade assume
    # swconfig (1.0). Never assert DSA compatibility for custom port layouts.
    ports = spec["lan"].get("ports", ["lan1", "lan2"])
    dsa = sorted(ports) == ["lan1", "lan2"] and wan_device(spec) == "wan"
    out.add("etc/config/system", tpl(("uci", "system"), {
        "HOSTNAME": spec["router"]["hostname"],
        "COMPAT": "\toption compat_version '1.1'\n" if dsa else "",
    }))
    out.add("etc/config/dropbear", _read("uci", "dropbear"))
    out.add("etc/config/firewall", render_firewall(spec, svc))
    out.add("etc/config/reverse_ssh", tpl(("uci", "reverse_ssh"), {
        "ROUTE": rel.get("route", "wan"), "RELAY_HOST": rel["host"], "RELAY_PORT": rel.get("port", 22),
        "RELAY_USER": rel["remote_user"], "RELAY_REMOTE_PORT": rel["remote_port"]}))
    if "wifi" in spec:
        out.add("etc/config/wireless", render_wireless(spec, sec), 0o600)
    if modem_proto(spec) == "qmi":
        out.add("etc/config/wrt_lte", tpl(("uci", "wrt_lte"), {"INTERFACE": modem_iface(spec), "DEVICE": spec["modem"]["device"]}))
    if "mwan3" in spec:
        out.add("etc/config/mwan3", render_mwan3(spec))
        out.add("etc/mwan3.user", render_mwan3_user(spec))
    if "tailscale" in spec:
        out.add("etc/config/tailscale", render_tailscale(spec))

    # operator access and relay credentials
    out.add("etc/dropbear/authorized_keys", sec.read("authorized_keys_file", spec["authorized_keys_file"], "authorized_keys"), 0o600)
    out.add("etc/ssh/utri-control/id_ed25519", sec.read("relay.key_file", rel["key_file"], "ssh_private"), 0o600)
    out.add("etc/ssh/utri-control/known_hosts", sec.read("relay.known_hosts_file", rel["known_hosts_file"], "known_hosts"))
    if "root_password_file" in spec:
        out.add("etc/wrt-vpn/root-password-hash", sec.read("root_password_file", spec["root_password_file"], "hash") + "\n", 0o600)

    socks = rel.get("socks")
    if socks:
        # key files serve both owners of the SOCKS session (wrt-priority2 or utri-socks)
        out.add("etc/ssh/wrt-utri-socks/id_ed25519", sec.read("relay.socks.key_file", socks["key_file"], "ssh_private"), 0o600)
        out.add("etc/ssh/wrt-utri-socks/known_hosts", sec.read("relay.socks.known_hosts_file", socks["known_hosts_file"], "known_hosts"))
    if socks and "utri-socks" in svc:
        out.add("etc/utri-socks.conf", tpl(("conf", "utri-socks.conf"), {
            "UTRI_ROUTER_ID": socks["remote_user"][:-len("-socks")], "UTRI_PORT": rel.get("port", 22),
            "UTRI_HOST": rel["host"], "SOCKS_PORT": socks.get("local_port", 1088)}))

    if "hub" in spec:
        hub = spec["hub"]
        out.add("etc/xray/config.json", dump_json(xray_config(spec, sec, hub["ipv4"])), 0o600)
        out.add("etc/wrt-endpoint/template.json", dump_json(xray_config(spec, sec, "@WELCOME_IPV4@")), 0o600)
        out.add("etc/wrt-endpoint/target", _read("conf", "wrt-endpoint-target"))
        out.add("etc/wrt-endpoint/address", hub["ipv4"] + "\n")
        out.add("etc/wrt-priority.json", dump_json(priority_config(spec)))
    if "wg" in spec:
        out.add(WG_KEY_FILE, sec.read("wg.private_key_file", spec["wg"]["private_key_file"], "wgkey") + "\n", 0o600)
    if "capture" in spec:
        cap = spec["capture"]
        excl = list(cap.get("src_exclude_v4", []))
        # a camera pinned to the WAN must never be captured either
        for item in spec.get("extra_nft", []):
            if item["name"] == "camera-wan-only" and item["ip"] not in excl:
                excl.append(item["ip"])
        out.add("etc/wrt-capture.conf", tpl(("conf", "wrt-capture.conf"), {
            "INTERVAL": 120, "SRC_EXCLUDE_V4": " ".join(excl), "HEALTH_MODE": cap.get("health_mode", "local")}))
    if "tailscale" in spec:
        out.add("etc/xray-ts/config.json", dump_json(xray_ts_config()))
        ts = spec["tailscale"]
        if "auth_key_file" in ts and ident == "fresh":
            out.add("etc/tailscale/authkey", sec.read("tailscale.auth_key_file", ts["auth_key_file"], "tskey") + "\n", 0o600)
        if ts.get("force_derp"):
            out.add("etc/nftables.d/10-tailscale-force-derp.nft", tpl(("nft", "force-derp.nft"), {"PORT": ts["port"], "WAN_DEV": wan_egress(spec)}))
        if "exit_node" in ts:
            out.add("etc/crontabs/root", _read("conf", "crontab-ts-exit"), 0o600)
        if "ts_exit" in ts:
            out.add("etc/wrt-ts-exit.conf", render_ts_exit_conf(ts["ts_exit"]))
    if "dns" in spec:
        out.add("etc/wrt-dns.json", dump_json(dns_config(spec)))
    for item in spec.get("extra_nft", []):
        if item["name"] == "tailscale-mss":
            out.add("etc/nftables.d/12-tailscale-mss.nft", _read("nft", "tailscale-mss.nft"))
        elif item["name"] == "modem-ttl":
            out.add("etc/nftables.d/13-modem-ttl.nft", tpl(("nft", "modem-ttl.nft"), {"DEVICE": item["device"], "TTL": item.get("ttl", 65)}))
        else:
            out.add("etc/nftables.d/11-camera-wan-only.nft", tpl(("nft", "camera-wan-only.nft"), {"IP": item["ip"], "WAN_DEV": wan_egress(spec)}))

    if carry_over:
        for name, data in sorted(carry_over.items()):
            out.add(name, data, 0o600)
    out.add(paths.SERVICES, "\n".join(svc) + "\n")
    # JSON members are built from dicts; none of their values can carry @NAME@ unless a
    # template left one. Secret-bearing text files were covered by subst() above.
    for name, (data, _mode) in out.files.items():
        if name.endswith(".json"):
            left = set(find_placeholders(data.decode("ascii", "replace"))) - ALLOWED_LEFTOVER.get(name, set())
            if left:
                raise BundleError("unresolved placeholder in %s" % name)
    return out
