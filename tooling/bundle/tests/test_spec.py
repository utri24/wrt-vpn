import support
from support import DELETE, mutated
import unittest

from wrtbundle import BundleError
from wrtbundle.schema import validate
from wrtbundle.spec import (DEPENDS, NEEDS_SECTION, Secrets, check_semantics, load_schema, path_order, services)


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

    def test_lan_is_required_and_fails_with_a_field_path(self):
        spec = mutated(support.golden_spec(), ("lan", DELETE))
        self.assertIn(("$.lan", "missing required key"), self.errs(spec))
        import os, tempfile, json
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.json")
            with open(path, "w") as f:
                json.dump(spec, f)
            from wrtbundle.spec import load_spec
            with self.assertRaises(BundleError) as cm:
                load_spec(path)
            self.assertIn("$.lan: missing required key", str(cm.exception))

    def test_deleting_any_required_key_is_a_validation_error_never_an_exception(self):
        import copy
        schema = load_schema()

        def resolve(sc):
            while "$ref" in sc:
                sc = schema["definitions"][sc["$ref"].rsplit("/", 1)[1]]
            return sc

        found = []

        def walk(value, sc, path):
            sc = resolve(sc)
            if sc.get("type") == "object" and isinstance(value, dict):
                for k in sc.get("required", []):
                    found.append((path, k))
                for k, v in value.items():
                    if k in sc.get("properties", {}):
                        walk(v, sc["properties"][k], path + [k])
            elif sc.get("type") == "array" and isinstance(value, list):
                for i, v in enumerate(value):
                    walk(v, sc["items"], path + [i])

        for spec in (support.golden_spec(), support.minimal_spec()):
            walk(spec, schema, [])
        self.assertGreater(len(found), 30)
        for path, key in found:
            bad = copy.deepcopy(support.golden_spec() if key not in ("remote_user",) or True else None)
            # use whichever golden spec holds the path
            for base in (support.golden_spec(), support.minimal_spec()):
                cur, ok = base, True
                for part in path:
                    try:
                        cur = cur[part]
                    except (KeyError, IndexError, TypeError):
                        ok = False
                        break
                if ok and isinstance(cur, dict) and key in cur:
                    bad = copy.deepcopy(base)
                    tgt = bad
                    for part in path:
                        tgt = tgt[part]
                    del tgt[key]
                    break
            errs = self.errs(bad)
            self.assertTrue(any(e[1] == "missing required key" and e[0].endswith("." + key) for e in errs), (path, key))
            import json, os, tempfile
            from wrtbundle.spec import load_spec
            with tempfile.TemporaryDirectory() as d:
                sp = os.path.join(d, "s.json")
                with open(sp, "w") as f:
                    json.dump(bad, f)
                with self.assertRaises(BundleError) as cm:  # never a KeyError
                    load_spec(sp)
                self.assertIn("missing required key", str(cm.exception))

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
        s = mutated(support.golden_spec(), ("hub", DELETE), ("capture", DELETE))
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


class DerivedServices(unittest.TestCase):
    def test_services_key_is_gone(self):
        e = validate(mutated(support.golden_spec(), ("services", ["reverse_ssh"])), load_schema())
        self.assertEqual(e, [("$.services", "unknown key")])

    def test_expected_lists(self):
        self.assertEqual(services(support.minimal_spec()), ["reverse_ssh"])
        self.assertEqual(services(support.golden_spec()), ["reverse_ssh", "wrt-dns", "xray-ts", "tailscale", "wrt-ts-exit",
                                                           "xray", "wrt-priority2", "wrt-capture", "wrt-dns-vpn-endpoint"])

    def test_every_valid_section_combination_satisfies_the_dependency_table(self):
        import itertools
        base = support.minimal_spec()
        gold = support.golden_spec()
        pieces = {
            "hub": [("hub", gold["hub"])],
            "tailscale": [("tailscale", {"port": 41651, "auth_key_file": "tailscale-authkey"}), ("identity", "fresh")],
            "exit": [("tailscale.exit_node", "100.64.0.1")],
            "capture": [("capture", {})],
            "dns": [("dns", {"profile": "standard"})],
            "socks": [("relay.socks", gold["relay"]["socks"])],
        }
        n = 0
        for r in range(len(pieces) + 1):
            for combo in itertools.combinations(pieces, r):
                edits = [e for name in combo for e in pieces[name]]
                spec = mutated(base, *edits) if not ("exit" in combo and "tailscale" not in combo) else None
                if spec is None:
                    continue
                try:
                    check_semantics(spec)
                except BundleError:
                    # only combinations the validator rejects by a named rule may fail
                    self.assertTrue("hub" not in combo and ("tailscale" in combo or "capture" in combo), combo)
                    continue
                n += 1
                want = set(services(spec))
                self.assertIn("reverse_ssh", want, combo)
                for svc in want:
                    for dep in DEPENDS.get(svc, []):
                        self.assertIn(dep, want, (combo, svc))
                    self.assertTrue(NEEDS_SECTION.get(svc) is None or NEEDS_SECTION[svc] in combo or svc == "utri-socks", (combo, svc))
                self.assertEqual("utri-socks" in want, "socks" in combo and "hub" not in combo, combo)
                self.assertEqual("wrt-priority2" in want, "hub" in combo, combo)
        self.assertGreater(n, 15)


class PathOrder(unittest.TestCase):
    def test_default_and_explicit(self):
        self.assertEqual(path_order(support.golden_spec()), ["ts-exit", "proxy-welcome", "ts-nano", "utri-ssh"])
        s = mutated(support.golden_spec(), ("paths", {"order": ["proxy-welcome", "ts-exit"]}))
        self.assertEqual(path_order(s), ["proxy-welcome", "ts-exit"])

    def test_unavailable_or_duplicate(self):
        with self.assertRaises(BundleError):
            path_order(mutated(support.golden_spec(), ("paths", {"order": ["ts-exit", "ts-exit"]})))
        s = mutated(support.golden_spec(), ("tailscale.exit_node", DELETE), ("paths", {"order": ["ts-exit"]}))
        with self.assertRaises(BundleError) as cm:
            path_order(s)
        self.assertIn("paths.order: ts-exit is not available", str(cm.exception))

    def test_ts_paths_need_the_tailscale_section(self):
        s = mutated(support.golden_spec(), ("tailscale", DELETE), ("firewall_rules", DELETE), ("identity", "keep"), ("paths", {"order": ["proxy-welcome", "ts-nano"]}))
        with self.assertRaises(BundleError) as cm:
            check_semantics(s)
        self.assertIn("paths.order: ts-nano is not available", str(cm.exception))
        no_ts = mutated(support.golden_spec(), ("tailscale", DELETE), ("firewall_rules", DELETE), ("identity", "keep"))
        self.assertEqual(path_order(no_ts), ["proxy-welcome", "utri-ssh"])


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
