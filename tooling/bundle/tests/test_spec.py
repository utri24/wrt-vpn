import support
from support import DELETE, mutated
import unittest

from wrtbundle import BundleError
from wrtbundle.schema import validate
from wrtbundle.spec import (Secrets, check_semantics, derive_services, load_schema, path_order, services)


class SpecValidation(unittest.TestCase):
    def errs(self, spec):
        return validate(spec, load_schema())

    def test_golden_specs_are_valid(self):
        self.assertEqual(self.errs(support.golden_spec()), [])
        self.assertEqual(self.errs(support.minimal_spec()), [])
        check_semantics(support.golden_spec())
        check_semantics(support.minimal_spec())

    def test_unknown_top_level_and_nested_keys(self):
        e = self.errs(mutated(support.golden_spec(), ("surprise", 1), ("hub.extra", True), ("lan.dhcp.x", 1)))
        paths = sorted(p for p, _ in e)
        self.assertEqual(paths, ["$.hub.extra", "$.lan.dhcp.x", "$.surprise"])

    def test_missing_required_keys(self):
        for k in ("router", "serial", "image", "authorized_keys_file", "relay"):
            e = self.errs(mutated(support.golden_spec(), (k, DELETE)))
            self.assertIn(("$." + k, "missing required key"), e)
        e = self.errs(mutated(support.golden_spec(), ("hub.public_key", DELETE)))
        self.assertIn(("$.hub.public_key", "missing required key"), e)

    def test_bad_values_by_regex(self):
        bad = [
            ("router.id", "Lab 1"), ("router.hostname", "a_b"), ("serial", "2026-13-01.1"), ("serial", "2026-12-19"),
            ("image", "latest"), ("wan.macaddr", "02:00:00:00:00:0G"), ("wan.macaddr", "02-00-00-00-00-01"),
            ("lan.ipaddr", "192.168.77.256"), ("lan.ipaddr", "192.168.77.1; reboot"), ("relay.host", "relay.example.com"),
            ("relay.port", 0), ("relay.port", 99999), ("hub.short_id", "abc"), ("hub.public_key", "short"),
            ("hub.sni", "WWW.EXAMPLE.COM"), ("wifi.2g.ssid", "a'b"), ("wifi.2g.ssid", "a\nb"),
            ("wifi.2g.key_file", "../x"), ("wifi.2g.key_file", "/etc/passwd"), ("tailscale.port", "41651"),
            ("lan.static_leases.0.name", "bad name"), ("extra_nft.0.name", "evil"), ("services", ["nope"]),
        ]
        for path, value in bad:
            with self.subTest(path=path):
                self.assertTrue(self.errs(mutated(support.golden_spec(), (path, value))), path)

    def test_error_messages_do_not_contain_values(self):
        e = self.errs(mutated(support.golden_spec(), ("lan.ipaddr", "SENTINEL-VALUE-1")))
        self.assertNotIn("SENTINEL", repr(e))


class Semantics(unittest.TestCase):
    def fails(self, spec, needle):
        with self.assertRaises(BundleError) as cm:
            check_semantics(spec)
        self.assertIn(needle, str(cm.exception))

    def test_fresh_needs_auth_key_and_keep_rejects_it(self):
        self.fails(mutated(support.golden_spec(), ("tailscale.auth_key_file", DELETE)), "tailscale.auth_key_file")
        self.fails(mutated(support.golden_spec(), ("identity", "keep")), "only used with identity fresh")

    def test_tailscale_needs_hub(self):
        s = mutated(support.golden_spec(), ("hub", DELETE), ("capture", DELETE), ("services", ["reverse_ssh"]))
        self.fails(s, "tailscale: needs the hub")

    def test_pppoe_needs_credential_files(self):
        self.fails(mutated(support.golden_spec(), ("wan.proto", "pppoe")), "pppoe_username_file")
        self.fails(mutated(support.golden_spec(), ("wan.pppoe_username_file", "u")), "pppoe files given")

    def test_camera_needs_ip(self):
        self.fails(mutated(support.golden_spec(), ("extra_nft.1.ip", DELETE)), "extra_nft[1].ip")
        self.fails(mutated(support.golden_spec(), ("extra_nft.0.ip", "192.168.77.5")), "not used by")

    def test_socks_user_suffix(self):
        self.fails(mutated(support.golden_spec(), ("relay.socks.remote_user", "lab1-proxy")), "must end with -socks")

    def test_modem_rules(self):
        self.fails(mutated(support.golden_spec(), ("modem", {"proto": "qmi", "device": "usb0"})), "cdc-wdm")
        self.fails(mutated(support.golden_spec(), ("modem", {"proto": "dhcp", "device": "/dev/cdc-wdm0"})), "network device name")


class DependencyTable(unittest.TestCase):
    def test_default_services(self):
        self.assertEqual(derive_services(support.minimal_spec()), {"reverse_ssh"})
        full = services(support.golden_spec())
        self.assertEqual(full[0], "reverse_ssh")
        self.assertEqual(sorted(full), sorted(["reverse_ssh", "wrt-dns", "xray-ts", "tailscale", "wrt-ts-exit", "xray",
                                               "wrt-priority2", "wrt-capture", "wrt-dns-vpn-endpoint"]))

    def test_reverse_ssh_is_required(self):
        s = mutated(support.golden_spec(), ("services", ["xray"]))
        with self.assertRaises(BundleError) as cm:
            services(s)
        self.assertIn("reverse_ssh is always required", str(cm.exception))

    def test_dependencies(self):
        base = support.golden_spec()
        cases = {
            "tailscale needs xray": ["reverse_ssh", "tailscale", "xray-ts"],
            "tailscale needs xray-ts": ["reverse_ssh", "tailscale", "xray"],
            "xray-ts needs xray": ["reverse_ssh", "xray-ts"],
            "wrt-capture needs xray": ["reverse_ssh", "wrt-capture"],
            "wrt-priority2 needs xray": ["reverse_ssh", "wrt-priority2"],
            "wrt-dns-vpn-endpoint needs xray": ["reverse_ssh", "wrt-dns-vpn-endpoint"],
            "wrt-ts-exit needs tailscale": ["reverse_ssh", "wrt-ts-exit"],
        }
        for needle, lst in cases.items():
            with self.subTest(needle):
                with self.assertRaises(BundleError) as cm:
                    services(mutated(base, ("services", lst)))
                self.assertIn(needle, str(cm.exception))

    def test_service_needs_its_section(self):
        s = mutated(support.minimal_spec(), ("services", ["reverse_ssh", "wrt-dns"]))
        with self.assertRaises(BundleError) as cm:
            services(s)
        self.assertIn("needs the spec section dns", str(cm.exception))
        s = mutated(support.minimal_spec(), ("services", ["reverse_ssh", "utri-socks"]))
        with self.assertRaises(BundleError):
            services(s)

    def test_duplicate_service(self):
        with self.assertRaises(BundleError):
            services(mutated(support.golden_spec(), ("services", ["reverse_ssh", "reverse_ssh"])))


class PathOrder(unittest.TestCase):
    def test_default_and_explicit(self):
        self.assertEqual(path_order(support.golden_spec()), ["ts-exit", "proxy-welcome", "ts-nano", "utri-ssh"])
        s = mutated(support.golden_spec(), ("paths", {"order": ["proxy-welcome", "ts-exit"]}))
        self.assertEqual(path_order(s), ["proxy-welcome", "ts-exit"])

    def test_unavailable_or_duplicate(self):
        for order in (["ts-exit", "ts-exit"], ):
            with self.assertRaises(BundleError):
                path_order(mutated(support.golden_spec(), ("paths", {"order": order})))
        with self.assertRaises(BundleError):
            path_order(mutated(support.golden_spec(), ("tailscale.exit_node", DELETE), ("services", ["reverse_ssh", "xray", "xray-ts", "tailscale", "wrt-priority2", "wrt-capture", "wrt-dns-vpn-endpoint", "wrt-dns"]), ("paths", {"order": ["ts-exit"]})))


class SecretFiles(support.Workdir):
    def test_missing_wrong_mode_symlink_traversal(self):
        sec = Secrets(self.secrets)
        with self.assertRaises(BundleError) as cm:
            sec.read("hub.vision_uuid_file", "nonexistent", "uuid")
        self.assertEqual(str(cm.exception), "hub.vision_uuid_file: secret file is missing")
        import os
        os.chmod(os.path.join(self.secrets, "wifi-key"), 0o644)
        with self.assertRaises(BundleError) as cm:
            sec.read("wifi.2g.key_file", "wifi-key", "wifikey")
        self.assertIn("mode 600", str(cm.exception))
        os.symlink(os.path.join(self.secrets, "nano-uuid"), os.path.join(self.secrets, "link"))
        with self.assertRaises(BundleError) as cm:
            sec.read("x", "link", "uuid")
        self.assertIn("no symlinks", str(cm.exception))
        for rel in ("../x", "/etc/passwd", "a/../../x"):
            with self.assertRaises(BundleError):
                sec.read("x", rel, "word")

    def test_content_validation_never_echoes_the_content(self):
        import os
        p = os.path.join(self.secrets, "bad")
        with open(p, "w") as f:
            f.write("NOT-A-UUID-SENTINEL\n")
        os.chmod(p, 0o600)
        with self.assertRaises(BundleError) as cm:
            Secrets(self.secrets).read("hub.vision_uuid_file", "bad", "uuid")
        self.assertNotIn("SENTINEL", str(cm.exception))
        with open(p, "w") as f:
            f.write("line one\nline two\n")
        with self.assertRaises(BundleError) as cm:
            Secrets(self.secrets).read("f", "bad", "wifikey")
        self.assertIn("single line", str(cm.exception))

    def test_secrets_dir_must_exist(self):
        with self.assertRaises(BundleError):
            Secrets("/nonexistent-dir-for-test")


if __name__ == "__main__":
    unittest.main()
