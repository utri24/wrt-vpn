"""The optional wg section: schema, rendering, the key file, the position, the mwan3 hook."""
import support
from support import DELETE, mutated
import json
import os
import subprocess
import unittest

from wrtbundle import BundleError
from wrtbundle.schema import validate
from wrtbundle.spec import check_semantics, load_schema
from test_render import UPDATE, listing

GOLDEN_WG = os.path.join(support.TESTDATA, "golden-wg")
# the members that show the section; members.txt pins the hashes of all the others
GOLDEN_FILES = ("etc/wrt-priority.json", "etc/mwan3.user")


def base():
    return support.wg_spec()


def sem_errs(spec):
    try:
        check_semantics(spec)
    except BundleError as e:
        return str(e)
    return ""


class Rendering(support.Workdir):
    def files(self, spec=None):
        return {k: v[0].decode() for k, v in self.build(spec if spec is not None else base()).files.items()}

    def test_golden(self):
        self.assertEqual(validate(base(), load_schema()), [])
        files = self.build(base()).files
        if UPDATE:
            os.makedirs(os.path.join(GOLDEN_WG, "files", "etc"), exist_ok=True)
            with open(os.path.join(GOLDEN_WG, "members.txt"), "w") as f:
                f.write(listing(files))
            for n in GOLDEN_FILES:
                with open(os.path.join(GOLDEN_WG, "files", n), "wb") as f:
                    f.write(files[n][0])
        with open(os.path.join(GOLDEN_WG, "members.txt")) as f:
            self.assertEqual(f.read(), listing(files))
        for n in GOLDEN_FILES:
            with open(os.path.join(GOLDEN_WG, "files", n), "rb") as f:
                self.assertEqual(f.read(), files[n][0], n)

    def test_only_these_members_change(self):
        with_wg, without = self.build(base()).files, self.build(mutated(base(), ("wg", DELETE))).files
        self.assertEqual(set(with_wg) - set(without), {"etc/wrt-wg/key"})
        changed = {n for n in without if without[n] != with_wg[n]}
        self.assertEqual(changed, {"etc/xray/config.json", "etc/wrt-endpoint/template.json", "etc/wrt-priority.json",
                                   "etc/mwan3.user"})

    def test_needs_another_udp_path(self):
        spec = mutated(base(), ("paths", {"order": ["ts-exit", "utri-ssh"]}))
        with self.assertRaisesRegex(BundleError, "another path with UDP besides ts-exit"):
            self.build(spec)

    def test_controller_config(self):
        cfg = json.loads(self.files()["etc/wrt-priority.json"])
        self.assertEqual(cfg["paths"][0], {"tag": "wg", "gate": "wg", "local_dns": True, "udp_probe_port": 19254})
        self.assertEqual(cfg["wg"], {"address": "192.0.2.2/32", "peer_public_key": base()["wg"]["peer_public_key"],
                                     "endpoint_port": 51820, "private_key_file": "/etc/wrt-wg/key",
                                     "endpoint_file": "/etc/wrt-endpoint/address"})
        self.assertNotIn("wg", cfg["ctl_rotation"])
        self.assertNotIn("wg", cfg["last_resort"])
        s = mutated(base(), ("wg.mtu", 1380), ("wg.table", 7000), ("wg.pref", 800))
        wg = json.loads(self.files(s)["etc/wrt-priority.json"])["wg"]
        self.assertEqual((wg["mtu"], wg["table"], wg["pref"]), (1380, 7000, 800))

    def test_xray(self):
        files = self.files()
        for member in ("etc/xray/config.json", "etc/wrt-endpoint/template.json"):
            cfg = json.loads(files[member].replace("@WELCOME_IPV4@", "198.51.100.7"))
            self.assertIn({"tag": "wg", "protocol": "freedom", "streamSettings": {"sockopt": {"mark": 134217728}}},
                          cfg["outbounds"])
            rules = cfg["routing"]["rules"]
            self.assertIn({"type": "field", "inboundTag": ["probe-in"], "user": ["probe-wg"], "outboundTag": "wg"}, rules)
            self.assertIn({"type": "field", "inboundTag": ["probe-udp2-wg"], "outboundTag": "wg"}, rules)
            self.assertEqual([i["port"] for i in cfg["inbounds"] if i["tag"] == "probe-udp2-wg"], [19254])
            # the balancers are those of the same spec without wg
            plain = json.loads(self.files(mutated(base(), ("wg", DELETE)))["etc/xray/config.json"])
            self.assertEqual(cfg["routing"]["balancers"], plain["routing"]["balancers"])

    def test_position(self):
        def tags(spec):
            return [p["tag"] for p in json.loads(self.files(spec)["etc/wrt-priority.json"])["paths"]]
        rest = tags(mutated(base(), ("wg", DELETE)))
        self.assertEqual(tags(base()), ["wg"] + rest)
        self.assertEqual(tags(mutated(base(), ("wg.position", 2))), rest[:1] + ["wg"] + rest[1:])
        self.assertEqual(tags(mutated(base(), ("wg.position", len(rest) + 1))), rest + ["wg"])
        with self.assertRaises(BundleError):
            check_semantics(mutated(base(), ("wg.position", len(rest) + 2)))

    def test_key_file(self):
        files = self.build(base()).files
        data, mode = files["etc/wrt-wg/key"]
        self.assertEqual((data, mode), (support.make_secrets.FAKE["wg-key"].encode() + b"\n", 0o600))
        self.assertEqual([n for n, (d, _m) in files.items() if data.strip() in d], ["etc/wrt-wg/key"])

    def test_cli_and_bad_key_never_print_it(self):
        rc, out, err = self.cli_build(base())
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.cli("check", os.path.join(self.tmp, "out.tgz"))[0], 0)
        self.assertNotIn(support.make_secrets.FAKE["wg-key"], out + err)
        path = os.path.join(self.secrets, "wg-key")
        with open(path, "w") as f:
            f.write("NOT-A-KEY-but-private\n")
        rc, out, err = self.cli_build(base(), out="bad.tgz")
        self.assertNotEqual(rc, 0)
        self.assertIn("wg.private_key_file", err)
        self.assertNotIn("NOT-A-KEY", out + err)
        os.remove(path)
        rc, _out, err = self.cli_build(base(), out="bad.tgz")
        self.assertNotEqual(rc, 0)
        self.assertIn("wg.private_key_file: secret file is missing", err)

    def test_mwan3_hook(self):
        hook = self.files()["etc/mwan3.user"]
        self.assertIn("\nwan|lte)\n\t( timeout 10 /usr/bin/wrt-priority2 wg-reopen ) >/dev/null 2>&1 &\n", hook)
        self.assertNotIn("wg-reopen", self.files(mutated(base(), ("wg", DELETE)))["etc/mwan3.user"])
        # run it with a stub for timeout: only tracker events of an uplink call, and it exits 0
        log = os.path.join(self.tmp, "calls")
        # the hook sets its own PATH, so the stub is a shell function in front of it
        script = 'timeout() { echo "$@" >> "%s"; return 1; }\n' % log
        script += hook.replace("/usr/local/sbin/wrt-ts-reconnect", "true").replace("/usr/local/sbin/qmi-lte-recover", "true")
        path = os.path.join(self.tmp, "mwan3.user")
        with open(path, "w") as f:
            f.write(script + "\n")
        for action, iface, calls in (("connected", "wan", 1), ("disconnected", "wan", 1), ("connected", "lte", 1),
                                     ("disconnected", "lte", 1), ("ifup", "wan", 0), ("connected", "lan", 0)):
            if os.path.exists(log):
                os.remove(log)
            # the hook ends in `exit`: wait for the detached call from a trap
            p = subprocess.run(["sh", "-c", 'trap wait EXIT; . "$0"', path], timeout=30,
                               env={"ACTION": action, "INTERFACE": iface, "PATH": os.environ["PATH"]})
            self.assertEqual(p.returncode, 0, (action, iface))
            got = []
            if os.path.exists(log):
                with open(log) as f:
                    got = f.read().splitlines()
            self.assertEqual(got, ["10 /usr/bin/wrt-priority2 wg-reopen"] * calls, (action, iface))


CARRIER = 18443


def carried(*edits):
    return mutated(base(), ("wg.carrier_port", CARRIER), *edits)


class Carrier(support.Workdir):
    def files(self, spec):
        return {k: v[0].decode() for k, v in self.build(spec).files.items()}

    def test_only_these_members_change(self):
        with_key, without = self.build(carried()).files, self.build(base()).files
        self.assertEqual(set(with_key), set(without))
        changed = {n for n in without if without[n] != with_key[n]}
        self.assertEqual(changed, {"etc/xray/config.json", "etc/wrt-endpoint/template.json", "etc/wrt-priority.json"})

    def test_controller_config(self):
        cfg = json.loads(self.files(carried())["etc/wrt-priority.json"])
        self.assertEqual(cfg["wg"]["carrier_port"], CARRIER)
        self.assertNotIn("carrier_port", json.loads(self.files(base())["etc/wrt-priority.json"])["wg"])

    def test_xray_and_template_after_push(self):
        files = self.files(carried())
        for text, address in ((files["etc/xray/config.json"], base()["hub"]["ipv4"]),
                              (files["etc/wrt-endpoint/template.json"].replace("@WELCOME_IPV4@", "203.0.113.99"),
                               "203.0.113.99")):
            cfg = json.loads(text)
            self.assertEqual([i for i in cfg["inbounds"] if i["tag"] == "wg-carrier-in"], [
                {"tag": "wg-carrier-in", "listen": "127.0.0.1", "port": CARRIER, "protocol": "dokodemo-door",
                 "settings": {"address": address, "port": 51820, "network": "udp"}}])
            # first rule: nothing earlier can catch the traffic
            self.assertEqual(cfg["routing"]["rules"][0],
                             {"type": "field", "inboundTag": ["wg-carrier-in"], "outboundTag": "proxy-welcome"})
        self.assertIn('"address": "@WELCOME_IPV4@",\n        "port": 51820', files["etc/wrt-endpoint/template.json"])

    def test_path_order(self):
        rest = [p["tag"] for p in json.loads(self.files(mutated(base(), ("wg", DELETE)))["etc/wrt-priority.json"])["paths"]]
        above = rest.index("proxy-welcome") + 1  # the last position still above proxy-welcome
        check_semantics(carried(("wg.position", above)))
        with self.assertRaisesRegex(BundleError, "wg.carrier_port: needs proxy-welcome"):
            check_semantics(carried(("wg.position", above + 1)))
        with self.assertRaisesRegex(BundleError, "wg.carrier_port: needs proxy-welcome"):
            check_semantics(carried(("paths", {"order": ["ts-exit", "ts-nano", "utri-ssh"]})))
        # without the key both stay valid
        check_semantics(mutated(base(), ("wg.position", above + 1)))
        check_semantics(mutated(base(), ("paths", {"order": ["ts-exit", "ts-nano", "utri-ssh"]})))

    def test_hub_port_443(self):
        self.assertIn("wg.endpoint_port: must not be 443", sem_errs(carried(("wg.endpoint_port", 443))))
        self.assertEqual(sem_errs(mutated(base(), ("wg.endpoint_port", 443))), "")

    def test_port_collision(self):
        # inbounds, API, xray-ts, wrt-dns, SOCKS, outbounds
        for port in (1081, 1083, 1085, 1088, 5053, 5055, 5056, 5353, 12345, 15443, 19090, 19150, 19254):
            with self.assertRaisesRegex(BundleError, "wg.carrier_port: the port is already used", msg=port):
                self.build(carried(("wg.carrier_port", port)))
        rule = {"name": "r", "src": "lan", "proto": "udp", "dest_port": "3000-3005", "target": "ACCEPT"}
        for edit in (("wg.endpoint_port", CARRIER), ("relay.remote_port", CARRIER), ("tailscale.port", CARRIER),
                     ("relay.socks.local_port", CARRIER), ("firewall_rules", [dict(rule, dest_port=str(CARRIER))])):
            with self.assertRaisesRegex(BundleError, "already used", msg=edit[0]):
                self.build(carried(edit))
        with self.assertRaisesRegex(BundleError, "already used"):
            self.build(carried(("wg.carrier_port", 3003), ("firewall_rules", [rule])))


class Validation(unittest.TestCase):
    def test_schema(self):
        for path, value, want in (
                ("wg.address", "192.0.2.2", "$.wg.address"), ("wg.address", "2001:db8::2/128", "$.wg.address"),
                ("wg.peer_public_key", "short", "$.wg.peer_public_key"), ("wg.endpoint_port", 0, "$.wg.endpoint_port"),
                ("wg.private_key_file", "../key", "$.wg.private_key_file"), ("wg.mtu", 1500, "$.wg.mtu"),
                ("wg.table", 0, "$.wg.table"), ("wg.pref", 0, "$.wg.pref"), ("wg.position", 0, "$.wg.position"),
                ("wg.private_key", "x", "$.wg.private_key"),
                ("wg.carrier_port", 0, "$.wg.carrier_port"), ("wg.carrier_port", 1023, "$.wg.carrier_port"),
                ("wg.carrier_port", 20000, "$.wg.carrier_port"), ("wg.carrier_port", "18443", "$.wg.carrier_port")):
            self.assertIn(want, [p for p, _ in validate(mutated(base(), (path, value)), load_schema())], path)
        for k in ("address", "peer_public_key", "endpoint_port", "private_key_file"):
            self.assertIn("$.wg." + k, [p for p, _ in validate(mutated(base(), ("wg." + k, DELETE)), load_schema())])
        # a key pasted where a file name belongs is refused without being echoed
        key = support.make_secrets.FAKE["wg-key"]
        errs = validate(mutated(base(), ("wg.private_key_file", key)), load_schema())
        self.assertTrue(errs)
        self.assertNotIn(key, str(errs))

    def test_semantics(self):
        self.assertEqual(sem_errs(base()), "")
        for t in (2, 52, 100, 254, 999):
            self.assertIn("wg.table", sem_errs(mutated(base(), ("wg.table", t))))
        self.assertIn("wg.pref", sem_errs(mutated(base(), ("wg.pref", 1000))))
        self.assertEqual(sem_errs(mutated(base(), ("wg.pref", 998))), "")
        # the fixture's ip_rules[0] has priority 1000
        for spec in (mutated(base(), ("wg.pref", 999)),
                     mutated(base(), ("ip_rules.0.priority", 900)), mutated(base(), ("ip_rules.0.priority", 901))):
            self.assertIn("already used by another rule", sem_errs(spec))
        self.assertIn("ip_rules[0].priority: required", sem_errs(mutated(base(), ("ip_rules.0.priority", DELETE))))
        self.assertIn("wg.table: already used", sem_errs(mutated(base(), ("ip_rules.0.lookup", 7870))))
        routes = [{"target": "192.0.2.0/24", "gateway": "192.168.1.2", "table": 7870}]
        self.assertIn("wg.table: already used", sem_errs(mutated(base(), ("lan.routes", routes))))
        self.assertIn("mwan3.mmx_mask", sem_errs(mutated(base(), ("mwan3.mmx_mask", "0xff000000"))))
        self.assertIn("wg: needs the hub section", sem_errs(mutated(base(), ("hub", DELETE))))


if __name__ == "__main__":
    unittest.main()
