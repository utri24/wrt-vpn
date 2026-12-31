import support
from support import DELETE, mutated
import json
import os
import unittest

from wrtbundle import BundleError
from wrtbundle.schema import validate
from wrtbundle.spec import check_semantics, load_schema, services
from test_render import GOLDEN as _G, UPDATE, listing  # noqa: F401

GOLDEN_LTE = os.path.join(support.TESTDATA, "golden-lte")


def schema_errs(spec):
    return validate(spec, load_schema())


def paths_of(spec):
    return [p for p, _ in schema_errs(spec)]


def sem_errs(spec):
    try:
        check_semantics(spec)
    except BundleError as e:
        return str(e)
    return ""


def base():
    return support.lte_spec()


class Golden(support.Workdir):
    def test_lab2_like_spec_is_valid_and_matches_golden(self):
        self.assertEqual(schema_errs(base()), [])
        self.assertEqual(sem_errs(base()), "")
        files = self.build(base()).files
        want = listing(files)
        public = {n: d for n, (d, m) in files.items() if m == 0o644}
        if UPDATE:
            os.makedirs(os.path.join(GOLDEN_LTE, "files"), exist_ok=True)
            with open(os.path.join(GOLDEN_LTE, "members.txt"), "w") as f:
                f.write(want)
            for n, d in public.items():
                p = os.path.join(GOLDEN_LTE, "files", n)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(d)
        with open(os.path.join(GOLDEN_LTE, "members.txt")) as f:
            self.assertEqual(f.read(), want, "members changed; rerun with WRT_BUNDLE_UPDATE_GOLDEN=1 and review the diff")
        for n, d in public.items():
            with open(os.path.join(GOLDEN_LTE, "files", n), "rb") as f:
                self.assertEqual(f.read(), d, n)

    def test_cli_build_and_check_never_print_secrets(self):
        rc, out, err = self.cli_build(base())
        self.assertEqual(rc, 0, err)
        rc2, out2, err2 = self.cli("check", os.path.join(self.tmp, "out.tgz"))
        self.assertEqual(rc2, 0, err2)
        for v in support.secret_values():
            for text in (out, err, out2, err2):
                self.assertNotIn(v, text)

    def test_new_secrets_only_in_network_which_is_mode_600(self):
        files = self.build(base()).files
        for marker in (b"apn-FAKE.example.com", b"73190462", b"lte-user-FAKE", b"lte-pass-FAKE0000"):
            holders = [n for n, (d, _m) in files.items() if marker in d]
            self.assertEqual(holders, ["etc/config/network"], marker)
        self.assertEqual(files["etc/config/network"][1], 0o600)


class Rendering(support.Workdir):
    def files(self, spec=None):
        return {k: v[0].decode() for k, v in self.build(spec if spec is not None else base()).files.items()}

    def test_modem_interface_block(self):
        net = self.files()["etc/config/network"]
        self.assertIn("config interface 'lte'\n\toption device '/dev/cdc-wdm0'\n\toption proto 'qmi'\n\toption apn 'apn-FAKE.example.com'\n"
                      "\toption auth 'chap'\n\toption username 'lte-user-FAKE'\n\toption password 'lte-pass-FAKE0000'\n"
                      "\toption pdptype 'ipv4'\n\toption pincode '73190462'\n\toption metric '500'\n\toption peerdns '0'\n"
                      "\toption delegate '0'\n\tlist dns '1.1.1.1'\n\tlist dns '8.8.8.8'\n", net)
        self.assertNotIn("config interface 'modem'", net)

    def test_modem_defaults_name_and_auth_none(self):
        s = mutated(base(), ("modem.interface", DELETE), ("modem.pin_file", DELETE), ("modem.username_file", DELETE),
                    ("modem.password_file", DELETE), ("modem.auth", DELETE), ("modem.dns", DELETE), ("modem.peerdns", DELETE),
                    ("modem.delegate", DELETE), ("mwan3.interfaces.1.name", "modem"), ("mwan3.members.1.interface", "modem"))
        f = self.files(s)
        self.assertIn("config interface 'modem'\n\toption device '/dev/cdc-wdm0'\n\toption proto 'qmi'\n\toption apn "
                      "'apn-FAKE.example.com'\n\toption auth 'none'\n\toption pdptype 'ipv4'\n\toption metric '500'\n", f["etc/config/network"])
        self.assertIn("\tlist network 'modem'\n", f["etc/config/firewall"])
        self.assertIn("option interface 'modem'", f["etc/config/wrt_lte"])
        self.assertIn("\tmodem:disconnected)", f["etc/mwan3.user"])
        self.assertNotIn("lte", f["etc/config/mwan3"].replace("lte_backup", ""))

    def test_auth_defaults_to_both_with_credentials(self):
        f = self.files(mutated(base(), ("modem.auth", DELETE)))
        self.assertIn("option auth 'both'\n\toption username", f["etc/config/network"])

    def test_hilink_modem_takes_generic_options_only(self):
        s = {k: v for k, v in support.golden_spec().items()}
        s = mutated(s, ("modem.dns", ["1.1.1.1"]), ("modem.peerdns", False), ("modem.delegate", False), ("modem.interface", "hilink"))
        f = self.files(s)
        self.assertIn("config interface 'hilink'\n\toption device 'usb0'\n\toption proto 'dhcp'\n\toption metric '200'\n"
                      "\toption peerdns '0'\n\toption delegate '0'\n\tlist dns '1.1.1.1'\n", f["etc/config/network"])
        self.assertNotIn("etc/config/wrt_lte", f)
        self.assertIn("\tlist network 'hilink'\n", f["etc/config/firewall"])
        self.assertNotIn("qmi", f["etc/wrt-vpn/enabled-services"])

    def test_wan_peerdns_and_dns(self):
        net = self.files()["etc/config/network"]
        self.assertIn("option device 'wan'\n\toption proto 'dhcp'\n\toption metric '100'\n\toption peerdns '0'\n\tlist dns '1.1.1.1'\n"
                      "\tlist dns '9.9.9.9'\n", net)
        net = self.files(mutated(base(), ("wan.peerdns", True), ("wan.dns", DELETE)))["etc/config/network"]
        self.assertIn("option metric '100'\n\toption peerdns '1'\n", net)

    def test_sta_defaultroute_and_peerdns(self):
        net = self.files()["etc/config/network"]
        self.assertIn("config interface 'uplink'\n\toption proto 'dhcp'\n\toption metric '25'\n\toption defaultroute '0'\n\toption peerdns '0'\n", net)
        net = self.files(mutated(base(), ("wifi.2g.sta.0.defaultroute", True), ("wifi.2g.sta.0.peerdns", DELETE), ("wifi.2g.sta.0.metric", 300)))["etc/config/network"]
        self.assertIn("config interface 'uplink'\n\toption proto 'dhcp'\n\toption metric '300'\n\n", net)
        self.assertNotIn("defaultroute", net)

    def test_routes_and_rules(self):
        net = self.files()["etc/config/network"]
        self.assertIn("config route 'lan_route0'\n\toption interface 'lan'\n\toption target '192.168.10.0'\n\toption netmask '255.255.255.0'\n"
                      "\toption gateway '172.31.4.164'\n\n", net)
        self.assertIn("config route 'lan_route1'\n\toption interface 'wan'\n\toption target '172.31.1.1'\n\toption netmask '255.255.255.255'\n"
                      "\toption gateway '172.31.1.1'\n\toption metric '7'\n\n", net)
        self.assertIn("\toption metric '7'\n\toption table '1'\n", net)
        self.assertIn("config rule 'ip_rule0'\n\toption dest '100.64.0.0/10'\n\toption lookup '52'\n\toption priority '1000'\n", net)
        self.assertIn("config rule 'ip_rule1'\n\toption src '172.31.4.0/24'\n\toption mark '0x10000/0x10000'\n\toption lookup '100'\n"
                      "\toption priority '1500'\n", net)

    def test_firewall_src_ip_list_and_string(self):
        fw = self.files()["etc/config/firewall"]
        self.assertIn("\toption src 'wan'\n\tlist src_ip '10.0.0.0/8'\n\tlist src_ip '172.16.0.0/12'\n\tlist src_ip '192.168.0.0/16'\n"
                      "\tlist src_ip '100.64.0.0/10'\n\toption proto 'tcp'\n", fw)
        fw = self.files(mutated(base(), ("firewall_rules.0.src_ip", "10.0.0.0/8")))["etc/config/firewall"]
        self.assertIn("\toption src_ip '10.0.0.0/8'\n", fw)

    def test_mwan3_config(self):
        m = self.files()["etc/config/mwan3"]
        self.assertTrue(m.startswith("config globals 'globals'\n\toption mmx_mask '0x3F00'\n\nconfig interface 'wan'\n"))
        self.assertIn("config interface 'lte'\n\toption enabled '1'\n\toption family 'ipv4'\n\toption reliability '1'\n\toption count '1'\n"
                      "\toption timeout '5'\n\toption interval '15'\n\toption down '3'\n\toption up '5'\n\tlist track_ip '1.1.1.1'\n"
                      "\tlist track_ip '9.9.9.9'\n", m)
        self.assertIn("config member 'wan_m1_w3'\n\toption interface 'wan'\n\toption metric '1'\n\toption weight '3'\n", m)
        self.assertIn("config member 'lte_backup'\n\toption interface 'lte'\n\toption metric '2'\n\toption weight '2'\n", m)
        self.assertIn("config policy 'wan_failover'\n\tlist use_member 'wan_m1_w3'\n\tlist use_member 'lte_backup'\n"
                      "\toption last_resort 'unreachable'\n", m)
        self.assertIn("config rule 'rule0'\n\toption dest_ip '0.0.0.0/0'\n\toption use_policy 'wan_failover'\n\toption family 'ipv4'\n", m)

    def test_mwan3_minimal_options_only_when_given(self):
        s = mutated(base(), ("mwan3.mmx_mask", DELETE), ("mwan3.policies.0.last_resort", DELETE),
                    ("mwan3.interfaces.0", {"name": "wan", "trackers": ["1.1.1.1"]}))
        m = self.files(s)["etc/config/mwan3"]
        self.assertTrue(m.startswith("config globals 'globals'\n\nconfig interface 'wan'\n\toption enabled '1'\n\toption family 'ipv4'\n"
                                     "\tlist track_ip '1.1.1.1'\n\nconfig interface 'lte'"))
        self.assertNotIn("last_resort", m)

    def test_mwan3_user_hook(self):
        h = self.files()["etc/mwan3.user"]
        self.assertTrue(h.startswith("#!/bin/sh\n"))
        self.assertIn("\twan:connected|wan:disconnected)\n\t\t/usr/local/sbin/wrt-ts-reconnect", h)
        self.assertIn("\tlte:disconnected)\n", h)
        self.assertIn("qmi-lte-recover check --reason mwan3-disconnected", h)
        self.assertNotIn("lte:connected", h)
        # a HiLink modem has no recovery helper
        s = mutated(support.golden_spec(), ("mwan3", {
            "interfaces": [{"name": "wan", "trackers": ["1.1.1.1"]}, {"name": "modem", "trackers": ["1.1.1.1"]}],
            "members": [{"interface": "wan"}, {"interface": "modem", "metric": 2}],
            "policies": [{"name": "failover", "members": ["wan_m1_w1", "modem_m2_w1"]}],
            "rules": [{"dest_ip": "0.0.0.0/0", "policy": "failover"}]}))
        h = self.files(s)["etc/mwan3.user"]
        self.assertIn("\tmodem:disconnected)\n\t\t/usr/local/sbin/wrt-ts-reconnect", h)
        self.assertNotIn("qmi-lte-recover", h)

    def test_ts_exit_conf_only_when_given_and_partial(self):
        f = self.files()
        self.assertIn("P_TAILNET=1355\nP_MARKED=1360\nP_UNREACH=1361\nP_SKIP=1365\nSKIP_TARGET=2001\n", f["etc/wrt-ts-exit.conf"])
        self.assertNotIn("etc/wrt-ts-exit.conf", self.files(mutated(base(), ("tailscale.ts_exit", DELETE))))
        self.assertNotIn("etc/wrt-ts-exit.conf", self.files(support.golden_spec()))
        f = self.files(mutated(base(), ("tailscale.ts_exit", {"p_tailnet": 100, "p_marked": 200})))
        self.assertTrue(f["etc/wrt-ts-exit.conf"].endswith("P_TAILNET=100\nP_MARKED=200\n"))
        self.assertNotIn("SKIP", f["etc/wrt-ts-exit.conf"].split("\n", 3)[3])

    def test_modem_metric_defaults_to_500(self):
        net = self.files(mutated(base(), ("modem.metric", DELETE)))["etc/config/network"]
        self.assertIn("option pdptype 'ipv4'\n\toption pincode '73190462'\n\toption metric '500'\n", net)

    def test_wrt_lte_config(self):
        f = self.files()
        self.assertIn("config lte 'main'\n\toption interface 'lte'\n\toption device '/dev/cdc-wdm0'\n", f["etc/config/wrt_lte"])

    def test_services_derived(self):
        svc = services(base())
        for s in ("qmi-bearer-reset", "qmi-lte-watchdog", "mwan3"):
            self.assertIn(s, svc)
        self.assertEqual(self.files()["etc/wrt-vpn/enabled-services"].split(), svc)
        plain = services(support.golden_spec())
        for s in ("qmi-bearer-reset", "qmi-lte-watchdog", "mwan3"):
            self.assertNotIn(s, plain)
        no_mwan3 = services(mutated(base(), ("mwan3", DELETE)))
        self.assertNotIn("mwan3", no_mwan3)
        self.assertIn("qmi-lte-watchdog", no_mwan3)
        self.assertEqual(services(mutated(base(), ("modem", DELETE), ("mwan3", DELETE), ("extra_nft", []))).count("qmi-lte-watchdog"), 0)

    def test_no_new_sections_no_new_members(self):
        names = set(self.build(support.golden_spec()).files)
        for n in ("etc/config/mwan3", "etc/mwan3.user", "etc/config/wrt_lte", "etc/wrt-ts-exit.conf"):
            self.assertNotIn(n, names)

    def test_deterministic(self):
        self.assertEqual(listing(self.build(base()).files), listing(self.build(base()).files))


class SchemaValidation(unittest.TestCase):
    def test_every_new_field_has_a_field_path(self):
        cases = [
            ("wan.peerdns", "yes", "$.wan.peerdns"),
            ("wan.dns", ["not-an-ip"], "$.wan.dns[0]"),
            ("wan.dns", [], "$.wan.dns"),
            ("wan.dns", ["1.1.1.1"] * 5, "$.wan.dns"),
            ("modem.interface", "Bad-Name", "$.modem.interface"),
            ("modem.interface", "a" * 13, "$.modem.interface"),
            ("modem.dns", ["1.1.1"], "$.modem.dns[0]"),
            ("modem.peerdns", 1, "$.modem.peerdns"),
            ("modem.delegate", "no", "$.modem.delegate"),
            ("modem.pin_file", "../x", "$.modem.pin_file"),
            ("modem.username_file", "a b", "$.modem.username_file"),
            ("modem.password_file", 5, "$.modem.password_file"),
            ("modem.auth", "eap", "$.modem.auth"),
            ("wifi.2g.sta.0.defaultroute", "0", "$.wifi.2g.sta[0].defaultroute"),
            ("wifi.2g.sta.0.peerdns", 0, "$.wifi.2g.sta[0].peerdns"),
            ("lan.routes.1.interface", "Wan", "$.lan.routes[1].interface"),
            ("lan.routes.1.table", 0, "$.lan.routes[1].table"),
            ("lan.routes.1.table", 70000, "$.lan.routes[1].table"),
            ("lan.routes.1.metric", 0, "$.lan.routes[1].metric"),
            ("ip_rules.0.src", "172.31.4.0/33", "$.ip_rules[0].src"),
            ("ip_rules.0.dest", "x", "$.ip_rules[0].dest"),
            ("ip_rules.0.lookup", "main", "$.ip_rules[0].lookup"),
            ("ip_rules.0.priority", 0, "$.ip_rules[0].priority"),
            ("ip_rules.0.priority", 32766, "$.ip_rules[0].priority"),
            ("ip_rules.1.mark", "65536", "$.ip_rules[1].mark"),
            ("ip_rules.0.rogue", 1, "$.ip_rules[0].rogue"),
            ("firewall_rules.0.src_ip", [], "$.firewall_rules[0].src_ip"),
            ("firewall_rules.0.src_ip", ["10.0.0.0/8", "bad"], "$.firewall_rules[0].src_ip[1]"),
            ("firewall_rules.0.src_ip", 5, "$.firewall_rules[0].src_ip"),
            ("tailscale.ts_exit.p_tailnet", 0, "$.tailscale.ts_exit.p_tailnet"),
            ("tailscale.ts_exit.p_marked", 32767, "$.tailscale.ts_exit.p_marked"),
            ("tailscale.ts_exit.p_unreach", "1", "$.tailscale.ts_exit.p_unreach"),
            ("tailscale.ts_exit.p_skip", True, "$.tailscale.ts_exit.p_skip"),
            ("tailscale.ts_exit.rogue", 1, "$.tailscale.ts_exit.rogue"),
            ("mwan3.mmx_mask", "3F00", "$.mwan3.mmx_mask"),
            ("mwan3.interfaces", [], "$.mwan3.interfaces"),
            ("mwan3.interfaces.0.name", "Wan", "$.mwan3.interfaces[0].name"),
            ("mwan3.interfaces.0.trackers", [], "$.mwan3.interfaces[0].trackers"),
            ("mwan3.interfaces.0.trackers", ["example.com"], "$.mwan3.interfaces[0].trackers[0]"),
            ("mwan3.interfaces.0.count", 0, "$.mwan3.interfaces[0].count"),
            ("mwan3.interfaces.0.timeout", 61, "$.mwan3.interfaces[0].timeout"),
            ("mwan3.interfaces.0.interval", 0, "$.mwan3.interfaces[0].interval"),
            ("mwan3.interfaces.0.down", 21, "$.mwan3.interfaces[0].down"),
            ("mwan3.interfaces.0.up", "5", "$.mwan3.interfaces[0].up"),
            ("mwan3.interfaces.0.reliability", 9, "$.mwan3.interfaces[0].reliability"),
            ("mwan3.interfaces.0.rogue", 1, "$.mwan3.interfaces[0].rogue"),
            ("mwan3.members.0.interface", "a-b", "$.mwan3.members[0].interface"),
            ("mwan3.members.0.metric", 0, "$.mwan3.members[0].metric"),
            ("mwan3.members.0.weight", 1001, "$.mwan3.members[0].weight"),
            ("mwan3.members.1.name", "a-b", "$.mwan3.members[1].name"),
            ("mwan3.policies.0.name", "x" * 16, "$.mwan3.policies[0].name"),
            ("mwan3.policies.0.name", "a-b", "$.mwan3.policies[0].name"),
            ("mwan3.policies.0.members", [], "$.mwan3.policies[0].members"),
            ("mwan3.policies.0.last_resort", "drop", "$.mwan3.policies[0].last_resort"),
            ("mwan3.rules.0.dest_ip", "0.0.0.0/33", "$.mwan3.rules[0].dest_ip"),
            ("mwan3.rules.0.policy", "a b", "$.mwan3.rules[0].policy"),
            ("mwan3.rules", [], "$.mwan3.rules"),
        ]
        for path, value, want in cases:
            self.assertIn(want, paths_of(mutated(base(), (path, value))), "%s=%r" % (path, value))

    def test_required_keys(self):
        for path, want in (("ip_rules.0.lookup", "$.ip_rules[0].lookup"), ("mwan3.interfaces", "$.mwan3.interfaces"),
                           ("mwan3.members", "$.mwan3.members"), ("mwan3.policies", "$.mwan3.policies"),
                           ("mwan3.rules", "$.mwan3.rules"), ("mwan3.interfaces.0.name", "$.mwan3.interfaces[0].name"),
                           ("mwan3.interfaces.0.trackers", "$.mwan3.interfaces[0].trackers"),
                           ("mwan3.members.0.interface", "$.mwan3.members[0].interface"),
                           ("mwan3.policies.0.members", "$.mwan3.policies[0].members"),
                           ("mwan3.rules.0.policy", "$.mwan3.rules[0].policy")):
            self.assertIn(want, paths_of(mutated(base(), (path, DELETE))), path)

    def test_accepts_boundaries(self):
        s = mutated(base(), ("mwan3.mmx_mask", "0xff00"), ("modem.interface", "a" + "b" * 11), ("lan.routes.1.table", 65535),
                    ("ip_rules.0.priority", 32765), ("ip_rules.1.mark", "0x1"), ("firewall_rules.0.src_ip", "10.0.0.1"))
        self.assertEqual(schema_errs(s), [])

    def test_error_text_never_carries_the_value(self):
        for bad in ("SECRET-VALUE-lte", "x'y"):
            for path in ("modem.interface", "mwan3.policies.0.name", "ip_rules.0.mark", "modem.pin_file"):
                for _p, msg in schema_errs(mutated(base(), (path, bad))):
                    self.assertNotIn(bad, msg)


class Semantics(unittest.TestCase):
    def assertErr(self, spec, text):
        self.assertIn(text, sem_errs(spec))

    def test_modem_fields(self):
        self.assertErr(mutated(base(), ("modem.interface", "wan")), "modem.interface: name is reserved")
        self.assertErr(mutated(base(), ("modem.interface", "tailscale")), "modem.interface: name is reserved")
        self.assertEqual(sem_errs(mutated(base(), ("modem.interface", "modem"), ("mwan3.interfaces.1.name", "modem"),
                                          ("mwan3.members.1.interface", "modem"))), "")
        for k in ("pin_file", "username_file", "password_file", "auth"):
            s = mutated(support.golden_spec(), ("modem." + k, "lte-pin" if k.endswith("file") else "pap"))
            self.assertErr(s, "modem.%s: only for qmi" % k)
        self.assertErr(mutated(base(), ("modem.password_file", DELETE)), "modem.username_file: needs password_file as well")
        self.assertErr(mutated(base(), ("modem.username_file", DELETE)), "modem.password_file: needs username_file as well")
        self.assertErr(mutated(base(), ("modem.auth", "none")), "modem.auth: none contradicts username_file")
        s = mutated(base(), ("modem.username_file", DELETE), ("modem.password_file", DELETE))
        self.assertErr(s, "modem.auth: chap needs username_file and password_file")

    def test_sta_cannot_take_the_modem_interface_name(self):
        self.assertErr(mutated(base(), ("wifi.2g.sta.0.network", "lte")), "wifi.2g.sta[0].network: name is reserved")

    def test_routes(self):
        self.assertErr(mutated(base(), ("lan.routes.1.interface", "nosuch")), "lan.routes[1].interface: not a network interface")
        self.assertEqual(sem_errs(mutated(base(), ("lan.routes.1.interface", "lte"))), "")
        self.assertEqual(sem_errs(mutated(base(), ("lan.routes.1.interface", "uplink"))), "")
        self.assertErr(mutated(base(), ("lan.routes.1.interface", "modem")), "lan.routes[1].interface: not a network interface")
        for t in (253, 254, 255):
            self.assertErr(mutated(base(), ("lan.routes.2.table", t)), "lan.routes[2].table: 253-255 are system tables")

    def test_ip_rules(self):
        self.assertErr(mutated(base(), ("ip_rules.0", {"lookup": 52})), "ip_rules[0]: needs at least one of src, dest, mark")
        self.assertErr(mutated(base(), ("ip_rules.1.lookup", 254)), "ip_rules[1].lookup: 253-255 are system tables")
        self.assertEqual(sem_errs(mutated(base(), ("ip_rules.0", {"mark": "0x1", "lookup": 52}))), "")

    def test_ts_exit(self):
        self.assertErr(mutated(base(), ("tailscale.exit_node", DELETE)), "tailscale.ts_exit: needs tailscale.exit_node")
        # rejected orders (equal or descending), including ones that only fail through the defaults
        for edit, text in (
                (("tailscale.ts_exit.p_marked", 1355), "p_tailnet must be below p_marked"),
                (("tailscale.ts_exit.p_marked", 1370), "p_marked must be below p_unreach"),
                (("tailscale.ts_exit.p_unreach", 1360), "p_marked must be below p_unreach"),
                (("tailscale.ts_exit.p_skip", 1361), "p_unreach must be below p_skip"),
                (("tailscale.ts_exit.skip_target", 1365), "p_skip must be below skip_target"),
                (("tailscale.ts_exit", {"skip_target": 100}), "p_skip must be below skip_target"),
                (("tailscale.ts_exit", {"p_tailnet": 5260}), "p_tailnet must be below p_marked")):
            self.assertErr(mutated(base(), edit), text)
        self.assertEqual(sem_errs(base()), "")
        self.assertEqual(sem_errs(mutated(base(), ("tailscale.ts_exit", {"p_tailnet": 100}))), "")
        self.assertEqual(sem_errs(mutated(base(), ("tailscale.ts_exit", {"p_tailnet": 5254, "p_marked": 5259, "p_unreach": 5262, "p_skip": 5266, "skip_target": 5267}))), "")

    def test_ts_exit_skip_must_precede_the_tailscale_catchall(self):
        ok = {"p_tailnet": 5255, "p_marked": 5260, "p_unreach": 5261, "p_skip": 5269, "skip_target": 5300}
        self.assertEqual(sem_errs(mutated(base(), ("tailscale.ts_exit", ok))), "")
        for v in (5270, 5271):
            e = sem_errs(mutated(base(), ("tailscale.ts_exit", dict(ok, p_skip=v, skip_target=6000))))
            self.assertIn("tailscale.ts_exit.p_skip: must be below 5270", e)

    def test_network_section_names_are_one_namespace(self):
        for name, text in (("br_lan", "the LAN bridge device"), ("wan_dev", "wan.macaddr"), ("lan_route0", "lan.routes[0]"),
                           ("ip_rule1", "ip_rules[1]"), ("loopback", "loopback")):
            s = mutated(base(), ("wifi.2g.sta.0.network", name))
            e = sem_errs(s)
            self.assertIn("section name collides", e, name)
            self.assertIn("wifi.2g.sta[0].network", e, name)
            self.assertIn(text, e, name)
        s = mutated(base(), ("modem.interface", "lan_route1"), ("mwan3.interfaces.1.name", "lan_route1"), ("mwan3.members.1.interface", "lan_route1"))
        e = sem_errs(s)
        self.assertIn("section name collides", e)
        self.assertIn("modem.interface", e)
        self.assertIn("lan.routes[1]", e)
        s = mutated(base(), ("wan.macaddr", DELETE), ("wifi.2g.sta.0.network", "wan_dev"))
        self.assertEqual(sem_errs(s), "")

    def test_main_table_metrics(self):
        self.assertIn("modem.metric: must be above wan.metric", sem_errs(mutated(base(), ("modem.metric", 100))))
        self.assertIn("modem.metric: must be above wan.metric", sem_errs(mutated(base(), ("modem.metric", 50))))
        self.assertEqual(sem_errs(mutated(base(), ("modem.metric", 101))), "")
        # no explicit metrics: the modem defaults to 500 and wan to netifd's 0
        s = mutated(base(), ("modem.metric", DELETE), ("wan.metric", DELETE))
        self.assertEqual(sem_errs(s), "")
        # a wan metric above the modem default is refused when the modem metric is omitted
        self.assertIn("modem.metric: must be above wan.metric", sem_errs(mutated(base(), ("modem.metric", DELETE), ("wan.metric", 600))))
        # STA with a default route (wan.metric is 100 here)
        def sta(*changes):
            return sem_errs(mutated(base(), ("wifi.2g.sta.0.defaultroute", True), *changes))
        msg = "wifi.2g.sta[0].metric: must be above wan.metric"
        self.assertEqual(sta(("wifi.2g.sta.0.metric", 150)), "")
        # both metrics given: the client network may be preferred, the cable is the backup
        self.assertEqual(sta(), "")
        self.assertEqual(sta(("wifi.2g.sta.0.metric", 99)), "")
        self.assertIn(msg, sta(("wifi.2g.sta.0.metric", 100)))  # a tie
        # wan.metric only a default (netifd's 0)
        self.assertEqual(sta(("wan.metric", DELETE)), "")
        # the STA metric only a default (300), below or equal to an explicit wan metric
        for wan in (300, 400):
            self.assertIn(msg, sta(("wan.metric", wan), ("wifi.2g.sta.0.metric", DELETE), ("modem.metric", 500)), wan)
        # the modem stays behind wan whatever the STA does
        self.assertIn("modem.metric: must be above wan.metric", sta(("modem.metric", 50)))

    def test_mwan3_section_names_are_one_namespace(self):
        # a policy named like an interface, a member named like a policy, a policy named like a generated rule
        s = mutated(base(), ("mwan3.policies.0.name", "wan"), ("mwan3.rules.0.policy", "wan"))
        self.assertErr(s, "mwan3.policies[0].name: section name collides with mwan3.interfaces[0].name")
        s = mutated(base(), ("mwan3.members.1.name", "wan_failover"))
        self.assertErr(s, "mwan3.policies[0].name: section name collides with mwan3.members[1].name")
        s = mutated(base(), ("mwan3.policies.0.name", "rule0"), ("mwan3.rules.0.policy", "rule0"))
        self.assertErr(s, "mwan3.rules[0]: section name collides with mwan3.policies[0].name")
        s = mutated(base(), ("mwan3.members.0.name", "globals"), ("mwan3.policies.0.members", ["globals", "lte_backup"]))
        self.assertErr(s, "mwan3.members[0].name: section name collides with mwan3.globals")
        # a default member name equal to an explicit one
        s = mutated(base(), ("mwan3.members.1.name", "wan_m1_w3"))
        self.assertErr(s, "section name collides")

    def test_mwan3_cross_references(self):
        self.assertErr(mutated(base(), ("mwan3.interfaces.1.name", "nosuch"), ("mwan3.members.1.interface", "nosuch")),
                       "mwan3.interfaces[1].name: not a network interface")
        self.assertErr(mutated(base(), ("mwan3.interfaces.1.name", "lan"), ("mwan3.members.1.interface", "lan")),
                       "mwan3.interfaces[1].name: not a network interface")
        self.assertErr(mutated(base(), ("mwan3.interfaces.1.name", "wan")), "mwan3.interfaces[1].name: duplicate")
        self.assertErr(mutated(base(), ("mwan3.members.1.interface", "uplink")), "mwan3.members[1].interface: not listed in mwan3.interfaces")
        self.assertErr(mutated(base(), ("mwan3.members.1.name", "wan_m1_w3")), "mwan3.members[1].name: duplicate member name")
        self.assertErr(mutated(base(), ("mwan3.policies.0.members", ["wan_m1_w3", "ghost"])), "mwan3.policies[0].members[1]: not a member name")
        self.assertErr(mutated(base(), ("mwan3.policies.0.members", ["wan_m1_w3", "wan_m1_w3"])), "mwan3.policies[0].members: a member is listed twice")
        self.assertErr(mutated(base(), ("mwan3.rules.0.policy", "ghost")), "mwan3.rules[0].policy: not a policy name")
        self.assertErr(mutated(base(), ("mwan3.policies", base()["mwan3"]["policies"] + [{"name": "wan_failover", "members": ["wan_m1_w3"]}])), "mwan3.policies[1].name: duplicate")
        self.assertErr(mutated(base(), ("mwan3.interfaces.0.reliability", 3)), "mwan3.interfaces[0].reliability: above the number of trackers")
        self.assertErr(mutated(base(), ("mwan3.interfaces.0.trackers", ["1.1.1.1", "1.1.1.1"])), "mwan3.interfaces[0].trackers: duplicate address")

    def test_mwan3_accepts_sta_network_and_default_modem_name(self):
        s = mutated(base(), ("mwan3.interfaces.1.name", "uplink"), ("mwan3.members.1.interface", "uplink"))
        self.assertEqual(sem_errs(s), "")

    def test_mwan3_without_modem_needs_only_wan(self):
        s = mutated(support.minimal_spec(), ("mwan3", {
            "interfaces": [{"name": "wan", "trackers": ["1.1.1.1"]}],
            "members": [{"interface": "wan"}],
            "policies": [{"name": "p", "members": ["wan_m1_w1"]}],
            "rules": [{"dest_ip": "0.0.0.0/0", "policy": "p"}]}))
        self.assertEqual(schema_errs(s), [])
        self.assertEqual(sem_errs(s), "")

    def test_errors_never_print_secret_file_names_or_values(self):
        e = sem_errs(mutated(base(), ("modem.auth", "none")))
        self.assertNotIn("lte-user", e)


class SecretFiles(support.Workdir):
    def test_pin_shape_and_missing_files(self):
        def fail(name, content, mode=0o600):
            path = os.path.join(self.secrets, name)
            with open(path, "w") as f:
                f.write(content)
            os.chmod(path, mode)
        fail("lte-pin", "12ab\n")
        with self.assertRaises(BundleError) as c:
            self.build(base())
        self.assertEqual(str(c.exception), "modem.pin_file: content is not a valid pin")
        fail("lte-pin", "1234567890\n")
        with self.assertRaises(BundleError):
            self.build(base())
        os.remove(os.path.join(self.secrets, "lte-user"))
        fail("lte-pin", "7319\n")
        with self.assertRaises(BundleError) as c:
            self.build(base())
        self.assertEqual(str(c.exception), "modem.username_file: secret file is missing")

    def test_credentials_with_shell_or_uci_metacharacters_refused(self):
        path = os.path.join(self.secrets, "lte-pass")
        with open(path, "w") as f:
            f.write("pa'ss\n")
        with self.assertRaises(BundleError) as c:
            self.build(base())
        self.assertEqual(str(c.exception), "modem.password_file: content is not a valid word")


if __name__ == "__main__":
    unittest.main()
