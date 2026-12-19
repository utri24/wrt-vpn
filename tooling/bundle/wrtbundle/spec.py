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
}
# start order used for the enabled-services file (not significant to the router)
ORDER = ["reverse_ssh", "wrt-dns", "xray-ts", "tailscale", "wrt-ts-exit", "utri-socks", "xray",
         "wrt-priority2", "wrt-capture", "wrt-dns-vpn-endpoint"]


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
]


def services(spec):
    """The ordered enabled-services list derived from the sections present.

    SOCKS owner: with wrt-priority2 (a hub) the controller starts ssh -D on demand and
    utri-socks stays disabled; without a hub, relay.socks implies the utri-socks service.
    The result is verified against the dependency table (a derivation bug raises)."""
    want = set()
    for section, names in SECTION_SERVICES:
        if has_section(spec, section):
            want |= set(names)
    if has_section(spec, "relay.socks") and "wrt-priority2" not in want:
        want.add("utri-socks")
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
        if net in RESERVED_IFACES:
            errs.append("%s: name is reserved" % field)
        elif net in seen:
            errs.append("%s: duplicate interface name" % field)
        seen.add(net)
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


def check_semantics(spec):
    """Cross-field rules the schema cannot express. Messages name fields only."""
    errs = []
    if spec.get("identity", "keep") == "fresh" and "tailscale" in spec and "auth_key_file" not in spec["tailscale"]:
        errs.append("tailscale.auth_key_file: required when identity is fresh")
    if spec.get("identity", "keep") == "keep" and "auth_key_file" in spec.get("tailscale", {}):
        errs.append("tailscale.auth_key_file: only used with identity fresh")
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
    return order


# ------------------------------------------------------------------- secrets

_VALID = {
    "uuid": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    "wifikey": re.compile(r"[ -&(-~]{8,63}"),
    "tskey": re.compile(r"tsk" + r"ey-[A-Za-z0-9_-]{8,200}"),
    "hash": re.compile(r"\$[0-9a-z]+\$[A-Za-z0-9./$,=+-]{8,200}"),
    "authorized_keys": re.compile(r"((ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]+( [A-Za-z0-9@._ -]*)?\n?)+"),
    "known_hosts": re.compile(r"([A-Za-z0-9.\[\]:,*-]+ ssh-ed25519 [A-Za-z0-9+/=]+\n?)+"),
    "ssh_private": re.compile(r"-----BEGIN [A-Z ]+-----\n[A-Za-z0-9+/=\n]+-----END [A-Z ]+-----\n?"),
    "word": re.compile(r"[A-Za-z0-9._@%+=-]{1,128}"),
    "encryption": re.compile(r"[A-Za-z0-9._+/=-]{1,2048}"),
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
        single = kind in ("uuid", "wifikey", "tskey", "hash", "word", "encryption")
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
