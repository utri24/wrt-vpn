import support
from support import DELETE, mutated
import unittest

from wrtbundle import BundleError
from wrtbundle.schema import validate
from wrtbundle.spec import check_semantics, load_schema


def schema_errs(spec):
    return validate(spec, load_schema())


def sem_errs(spec):
    try:
        check_semantics(spec)
    except BundleError as e:
        return str(e)
    return ""


class Encryption(support.Workdir):
    def test_new_values_accepted_everywhere(self):
        for enc in ("psk2", "psk2+ccmp", "psk-mixed", "sae", "sae-mixed", "none"):
            s = mutated(support.golden_spec(), ("wifi.2g.encryption", enc), ("wifi.2g.sta.0.encryption", enc))
            self.assertEqual(schema_errs(s), [], enc)

    def test_tkip_ccmp_is_for_stations_only(self):
        enc = "psk-mixed+tkip+ccmp"
        s = mutated(support.golden_spec(), ("wifi.2g.sta.0.encryption", enc))
        self.assertEqual(schema_errs(s), [])
        wl = self.build(s).files["etc/config/wireless"][0].decode()
        self.assertIn("\toption mode 'sta'\n\toption ssid 'upstream-2g'\n\toption encryption '%s'\n"
                      "\toption key 'FAKE-WIFI-KEY-not-real'\n" % enc, wl)
        self.assertEqual(wl.count(enc), 1)
        for band in ("2g", "5g"):
            e = schema_errs(mutated(support.golden_spec(), ("wifi.%s.encryption" % band, enc)))
            self.assertEqual([p for p, _ in e], ["$.wifi.%s.encryption" % band])

    def test_unknown_value_has_field_path(self):
        e = schema_errs(mutated(support.golden_spec(), ("wifi.5g.sta.0.encryption", "wpa3")))
        self.assertEqual([p for p, _ in e], ["$.wifi.5g.sta[0].encryption"])

    def test_default_stays_psk2(self):
        s = mutated(support.golden_spec(), ("wifi.2g.sta", DELETE))
        self.assertIn("option encryption 'psk2'", self.build(s).files["etc/config/wireless"][0].decode())


class StaValidation(unittest.TestCase):
    def test_unknown_field_and_bad_values(self):
        s = mutated(support.golden_spec(), ("wifi.2g.sta.0.rogue", 1), ("wifi.2g.sta.0.network", "Bad-Name"),
                    ("wifi.2g.sta.0.metric", 0), ("wifi.2g.sta.0.disabled", "yes"), ("wifi.2g.sta.0.ssid", "a'b"))
        paths = sorted(p for p, _ in schema_errs(s))
        self.assertEqual(paths, ["$.wifi.2g.sta[0].disabled", "$.wifi.2g.sta[0].metric", "$.wifi.2g.sta[0].network",
                                 "$.wifi.2g.sta[0].rogue", "$.wifi.2g.sta[0].ssid"])

    def test_network_name_regex(self):
        for bad in ("1abc", "a-b", "x" * 16, "", "Up"):
            self.assertTrue(schema_errs(mutated(support.golden_spec(), ("wifi.2g.sta.0.network", bad))), bad)
        self.assertEqual(schema_errs(mutated(support.golden_spec(), ("wifi.2g.sta.0.network", "a" + "b" * 14))), [])

    def test_reserved_and_duplicate_names(self):
        for name in ("lan", "wan", "loopback", "modem", "tailscale", "wan6"):
            e = sem_errs(mutated(support.golden_spec(), ("wifi.2g.sta.0.network", name)))
            self.assertIn("wifi.2g.sta[0].network: name is reserved", e, name)
        e = sem_errs(mutated(support.golden_spec(), ("wifi.5g.sta.0.network", "wwan")))
        self.assertIn("wifi.5g.sta[0].network: duplicate interface name", e)

    def test_default_names_collide_across_bands(self):
        e = sem_errs(mutated(support.golden_spec(), ("wifi.5g.sta.0.network", DELETE)))
        self.assertIn("wifi.5g.sta[0].network: duplicate", e)

    def test_key_file_rules(self):
        e = sem_errs(mutated(support.golden_spec(), ("wifi.2g.sta.0.key_file", DELETE)))
        self.assertIn("wifi.2g.sta[0].key_file: required unless encryption is none", e)
        s = mutated(support.golden_spec(), ("wifi.2g.sta.0.key_file", DELETE), ("wifi.2g.sta.0.encryption", "none"))
        self.assertEqual(sem_errs(s), "")

    def test_ap_fields_go_together(self):
        self.assertIn("wifi.2g.ssid: required with key_file",
                      sem_errs(mutated(support.golden_spec(), ("wifi.2g.ssid", DELETE))))
        self.assertIn("wifi.2g.key_file: required unless encryption is none",
                      sem_errs(mutated(support.golden_spec(), ("wifi.2g.key_file", DELETE))))


class StaRendering(support.Workdir):
    def files(self, spec=None):
        return {k: v[0].decode() for k, v in self.build(spec).files.items()}

    def test_wifi_iface_network_and_firewall(self):
        f = self.files()
        wl = f["etc/config/wireless"]
        self.assertIn("config wifi-iface 'wifi_2g_sta0'\n\toption device 'radio0'\n\toption network 'wwan'\n\toption mode 'sta'\n"
                      "\toption ssid 'upstream-2g'\n\toption encryption 'psk-mixed'\n\toption key 'FAKE-WIFI-KEY-not-real'\n", wl)
        self.assertIn("config wifi-iface 'wifi_5g_sta0'\n\toption device 'radio1'\n\toption network 'wwan5'\n\toption mode 'sta'", wl)
        self.assertIn("option encryption 'sae-mixed'\n\toption key 'FAKE-WIFI-KEY-not-real'\n\toption disabled '1'", wl)
        self.assertEqual(wl.count("option disabled"), 1)  # only the disabled STA
        self.assertIn("config interface 'wwan'\n\toption proto 'dhcp'\n\toption metric '300'\n", f["etc/config/network"])
        self.assertIn("config interface 'wwan5'\n\toption proto 'dhcp'\n\toption metric '400'\n", f["etc/config/network"])
        wan_zone = f["etc/config/firewall"].split("config zone\n\toption name 'wan'\n")[1].split("config forwarding")[0]
        for net in ("wan", "modem", "wwan", "wwan5"):
            self.assertIn("\tlist network '%s'\n" % net, wan_zone)

    def test_sta_only_band_has_no_ap(self):
        s = mutated(support.golden_spec(), ("wifi.2g.ssid", DELETE), ("wifi.2g.key_file", DELETE))
        wl = self.files(s)["etc/config/wireless"]
        self.assertNotIn("config wifi-iface 'wifi_2g'", wl)
        self.assertIn("wifi_2g_sta0", wl)
        self.assertIn("config wifi-device 'radio0'", wl)

    def test_band_with_neither_is_omitted(self):
        s = mutated(support.golden_spec(), ("wifi.2g.ssid", DELETE), ("wifi.2g.key_file", DELETE), ("wifi.2g.sta", DELETE))
        wl = self.files(s)["etc/config/wireless"]
        self.assertNotIn("radio0", wl)
        self.assertIn("radio1", wl)

    def test_no_sta_no_extra_interfaces(self):
        f = self.files(mutated(support.golden_spec(), ("wifi.2g.sta", DELETE), ("wifi.5g.sta", DELETE)))
        self.assertNotIn("wwan", f["etc/config/network"] + f["etc/config/firewall"])

    def test_wifi_key_never_in_non_secret_members(self):
        for name, (data, mode) in self.build().files.items():
            if b"FAKE-WIFI-KEY-not-real" in data:
                self.assertEqual((name, mode), ("etc/config/wireless", 0o600))


class ModemTtl(support.Workdir):
    def test_defaults_and_validation(self):
        s = mutated(support.golden_spec(), ("extra_nft.2.ttl", 300))
        self.assertEqual([p for p, _ in schema_errs(s)], ["$.extra_nft[2].ttl"])
        self.assertEqual([p for p, _ in schema_errs(mutated(support.golden_spec(), ("extra_nft.2.ttl", 0)))], ["$.extra_nft[2].ttl"])
        self.assertEqual([p for p, _ in schema_errs(mutated(support.golden_spec(), ("extra_nft.2.device", "usb 0")))], ["$.extra_nft[2].device"])
        self.assertIn("extra_nft[2].device: required for modem-ttl",
                      sem_errs(mutated(support.golden_spec(), ("extra_nft.2.device", DELETE))))
        self.assertIn("extra_nft[0].device: not used by tailscale-mss",
                      sem_errs(mutated(support.golden_spec(), ("extra_nft.0.device", "usb0"))))
        self.assertIn("extra_nft[0].ttl: not used by", sem_errs(mutated(support.golden_spec(), ("extra_nft.0.ttl", 64))))

    def test_rendered_snippet(self):
        text = self.build().files["etc/nftables.d/13-modem-ttl.nft"][0].decode()
        self.assertIn('oifname "usb0" ip ttl set 65 counter', text)
        self.assertIn("hook postrouting priority mangle", text)
        self.assertTrue(text.startswith("# Included in inet fw4."))
        self.assertNotIn("table ", text.replace("Included in inet fw4", ""))  # fw4's table, not our own
        s = mutated(support.golden_spec(), ("extra_nft.2", {"name": "modem-ttl", "device": "wwan0", "ttl": 128}))
        self.assertIn('oifname "wwan0" ip ttl set 128 counter', self.build(s).files["etc/nftables.d/13-modem-ttl.nft"][0].decode())

    def test_duplicate_snippet_refused(self):
        s = mutated(support.golden_spec(), ("extra_nft", [{"name": "modem-ttl", "device": "usb0"}, {"name": "modem-ttl", "device": "usb1"}]))
        self.assertIn("a snippet is listed twice", sem_errs(s))


class FirewallRules(support.Workdir):
    RULE = {"name": "r1", "src": "wan", "proto": "tcp", "target": "REJECT"}

    def rules(self, *rules):
        return mutated(support.golden_spec(), ("firewall_rules", list(rules)))

    def test_unknown_field_and_bad_values_have_paths(self):
        bad = dict(self.RULE, rogue=1, dest_port="80x", src_ip="10.0.0.0/33", dest_ip="999.1.1.1", proto="sctp", target="ALLOW",
                   family="ipv6", src="dmz")
        paths = sorted(p for p, _ in schema_errs(self.rules(bad)))
        self.assertEqual(paths, ["$.firewall_rules[0].dest_ip", "$.firewall_rules[0].dest_port", "$.firewall_rules[0].family",
                                 "$.firewall_rules[0].proto", "$.firewall_rules[0].rogue", "$.firewall_rules[0].src",
                                 "$.firewall_rules[0].src_ip", "$.firewall_rules[0].target"])

    def test_required_fields(self):
        e = schema_errs(self.rules({"name": "x"}))
        self.assertEqual(sorted(p for p, _ in e), ["$.firewall_rules[0].proto", "$.firewall_rules[0].src", "$.firewall_rules[0].target"])

    def test_semantics(self):
        self.assertIn("firewall_rules[1].name: duplicate", sem_errs(self.rules(self.RULE, self.RULE)))
        self.assertIn("firewall_rules[0].dest_port: not valid with icmp", sem_errs(self.rules(dict(self.RULE, proto="icmp", dest_port="1"))))
        self.assertIn("firewall_rules[0].dest_port: ports must be", sem_errs(self.rules(dict(self.RULE, dest_port="70000"))))
        self.assertIn("firewall_rules[0].dest_port: ports must be", sem_errs(self.rules(dict(self.RULE, dest_port="90-80"))))
        no_ts = mutated(self.rules(dict(self.RULE, src="tailscale")), ("tailscale", DELETE), ("hub", DELETE), ("capture", DELETE),
                        ("identity", "keep"))
        self.assertIn("firewall_rules[0].src: tailscale zone", sem_errs(no_ts))
        self.assertEqual(sem_errs(self.rules(dict(self.RULE, dest_port="8000-8010", src_ip="192.0.2.0/24"))), "")

    def test_rendered_after_standard_rules(self):
        fw = self.build().files["etc/config/firewall"][0].decode()
        self.assertIn("config rule\n\toption name 'block-cam-dns'\n\toption src 'lan'\n\toption src_ip '192.168.77.181'\n"
                      "\toption dest_ip '9.9.9.9'\n\toption proto 'tcp udp'\n\toption dest_port '53'\n\toption target 'DROP'\n"
                      "\toption family 'ipv4'\n", fw)
        self.assertGreater(fw.index("mgmt-web-from-tailnet"), fw.index("'Allow-ISAKMP'"))
        self.assertLess(fw.index("mgmt-web-from-tailnet"), fw.index("block-cam-dns"))

    def test_no_rules_nothing_added(self):
        fw = self.build(mutated(support.golden_spec(), ("firewall_rules", DELETE))).files["etc/config/firewall"][0].decode()
        self.assertNotIn("mgmt-web", fw)


class TailscaleZone(support.Workdir):
    def zone(self, spec):
        fw = self.build(spec).files["etc/config/firewall"][0].decode()
        return fw, [b for b in fw.split("\n\n") if b.startswith("config zone 'tailscale'")]

    def test_zone_accepts_input_from_tailscale0(self):
        fw, z = self.zone(support.golden_spec())
        self.assertEqual(len(z), 1)
        self.assertIn("\toption name 'tailscale'\n\tlist device 'tailscale0'\n\toption input 'ACCEPT'\n", z[0])
        self.assertIn("config forwarding\n\toption src 'lan'\n\toption dest 'tailscale'\n", fw)

    def test_no_zone_without_tailscale_section(self):
        s = mutated(support.golden_spec(), ("tailscale", DELETE), ("firewall_rules", DELETE), ("identity", "keep"),
                    ("extra_nft", [{"name": "tailscale-mss"}]))
        fw, z = self.zone(s)
        self.assertEqual(z, [])
        self.assertNotIn("tailscale0", fw)


if __name__ == "__main__":
    unittest.main()
