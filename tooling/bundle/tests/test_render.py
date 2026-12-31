import support
from support import DELETE, mutated
import hashlib
import json
import os
import unittest

from wrtbundle import BundleError, render
from wrtbundle.render import find_placeholders, subst

GOLDEN = os.path.join(support.TESTDATA, "golden")
UPDATE = os.environ.get("WRT_BUNDLE_UPDATE_GOLDEN") == "1"


def listing(files):
    return "".join("%04o %s %s\n" % (files[n][1], hashlib.sha256(files[n][0]).hexdigest(), n) for n in sorted(files))


class Golden(support.Workdir):
    def test_member_list_and_rendered_files(self):
        files = self.build(support.golden_spec()).files
        want_list = listing(files)
        public = {n: d for n, (d, m) in files.items() if m == 0o644}
        if UPDATE:
            os.makedirs(os.path.join(GOLDEN, "files"), exist_ok=True)
            with open(os.path.join(GOLDEN, "members.txt"), "w") as f:
                f.write(want_list)
            for n, d in public.items():
                p = os.path.join(GOLDEN, "files", n)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(d)
        with open(os.path.join(GOLDEN, "members.txt")) as f:
            self.assertEqual(f.read(), want_list, "members changed; rerun with WRT_BUNDLE_UPDATE_GOLDEN=1 and review the diff")
        for n, d in public.items():
            with open(os.path.join(GOLDEN, "files", n), "rb") as f:
                self.assertEqual(f.read(), d, n)

    def test_secret_bearing_members_are_mode_600(self):
        files = self.build(support.golden_spec()).files
        for n in ("etc/xray/config.json", "etc/wrt-endpoint/template.json", "etc/config/wireless", "etc/dropbear/authorized_keys",
                  "etc/ssh/utri-control/id_ed25519", "etc/ssh/wrt-utri-socks/id_ed25519", "etc/tailscale/authkey",
                  "etc/wrt-vpn/root-password-hash", "etc/crontabs/root"):
            self.assertEqual(files[n][1], 0o600, n)
        for n, (_d, m) in files.items():
            self.assertIn(m, (0o600, 0o644), n)


class ShortID(support.Workdir):
    def test_file_matches_inline(self):
        for value in ("", "ab", "0123456789abcdef"):
            spec = mutated(support.golden_spec(), ("hub.short_id", value))
            via_file = mutated(spec, ("hub.short_id", DELETE), ("hub.short_id_file", "short-id"))
            path = os.path.join(self.secrets, "short-id")
            with open(path, "w") as f:
                f.write(value + "\n")
            os.chmod(path, 0o600)
            self.assertEqual(self.cli_build(via_file, out="out-" + value + ".tgz")[0], 0)
            self.assertEqual(self.build(spec).files, self.build(via_file).files)

    def test_exactly_one(self):
        for key, value in (("hub.short_id", DELETE), ("hub.short_id_file", "short-id")):
            rc, _, err = self.cli_build(mutated(support.golden_spec(), (key, value)))
            self.assertNotEqual(rc, 0)
            self.assertIn("exactly one", err)

    def test_bad_secret_never_disclosed(self):
        spec = mutated(support.golden_spec(), ("hub.short_id", DELETE), ("hub.short_id_file", "short-id"))
        path = os.path.join(self.secrets, "short-id")
        for value, mode in ((None, 0), ("01234567", 0o644), ("abc", 0o600), ("ab\ncd", 0o600),
                            ("0123456789abcdef00", 0o600), ("SECRET!", 0o600)):
            if value is not None:
                with open(path, "w") as f:
                    f.write(value)
                os.chmod(path, mode)
            rc, out, err = self.cli_build(spec)
            self.assertNotEqual(rc, 0)
            self.assertIn("hub.short_id_file", err)
            if value:
                self.assertNotIn(value, out + err)


class XrayConfig(support.Workdir):
    def cfg(self, spec=None, name="etc/xray/config.json"):
        files = self.build(spec or support.golden_spec()).files
        return json.loads(files[name][0])

    def test_structure(self):
        c = self.cfg()
        out = {o["tag"]: o for o in c["outbounds"]}
        self.assertEqual(sorted(out), sorted(["direct", "dns-out", "blocked", "ts-exit", "proxy-welcome", "ts-nano", "utri-ssh", "proxy-welcome-xhttp"]))
        self.assertEqual(out["ts-exit"]["streamSettings"]["sockopt"]["mark"], 0x4000000)
        self.assertEqual(out["ts-exit"]["protocol"], "freedom")
        self.assertEqual(out["proxy-welcome"]["settings"]["flow"], "xtls-rprx-vision")
        self.assertEqual(out["proxy-welcome"]["settings"]["address"], "198.51.100.7")
        self.assertEqual(out["proxy-welcome-xhttp"]["streamSettings"]["network"], "xhttp")
        self.assertEqual(out["ts-nano"]["settings"]["address"], "100.64.0.1")
        self.assertEqual(out["utri-ssh"]["settings"]["port"], 1088)
        bal = {b["tag"]: b for b in c["routing"]["balancers"]}
        self.assertEqual(sorted(bal), ["priority-ctl", "priority-tcp", "priority-udp"])
        self.assertEqual(bal["priority-tcp"]["selector"], ["ts-exit"])
        self.assertEqual(bal["priority-ctl"]["selector"], ["proxy-welcome", "utri-ssh"])
        self.assertEqual(c["api"]["listen"], "127.0.0.1:19090")
        ib = {i["tag"]: i for i in c["inbounds"]}
        for t in ("http-in", "tproxy-in", "ctl-in", "probe-in", "dns-fwd-in"):
            self.assertIn(t, ib)
        users = [a["user"] for a in ib["probe-in"]["settings"]["accounts"]]
        self.assertEqual(users, ["probe-ts-exit", "probe-proxy-welcome", "probe-ts-nano", "probe-utri-ssh"])
        self.assertEqual(sorted(i["port"] for i in c["inbounds"] if i["tag"].startswith("probe-udp2-")), [19250, 19251, 19252])

    def test_every_rule_refers_to_existing_tags(self):
        c = self.cfg()
        outs = {o["tag"] for o in c["outbounds"]}
        ins = {i["tag"] for i in c["inbounds"]} | {"dns-internal"}
        bals = {b["tag"] for b in c["routing"]["balancers"]}
        for r in c["routing"]["rules"]:
            if "outboundTag" in r:
                self.assertIn(r["outboundTag"], outs)
            if "balancerTag" in r:
                self.assertIn(r["balancerTag"], bals)
            for t in r.get("inboundTag", []):
                self.assertIn(t, ins)
        for b in c["routing"]["balancers"]:
            for sel in b["selector"]:
                self.assertTrue(any(o.startswith(sel) for o in outs))

    def test_endpoint_template_keeps_only_the_welcome_placeholder(self):
        files = self.build().files
        text = files["etc/wrt-endpoint/template.json"][0].decode()
        self.assertEqual(find_placeholders(text), ["@WELCOME_IPV4@"])
        self.assertEqual(text.count("@WELCOME_IPV4@"), 2)  # Vision and XHTTP
        self.assertNotIn("198.51.100.7", text)
        main = files["etc/xray/config.json"][0].decode()
        self.assertEqual(find_placeholders(main), [])
        self.assertEqual(files["etc/wrt-endpoint/address"][0], b"198.51.100.7\n")
        self.assertEqual(json.loads(text.replace("@WELCOME_IPV4@", "198.51.100.7")), json.loads(main))

    def test_without_utri_socks_and_with_other_order(self):
        s = mutated(support.golden_spec(), ("relay.socks", DELETE), ("paths", {"order": ["proxy-welcome", "ts-nano"]}),
                    ("hub.xhttp.enabled", False))
        c = self.cfg(s)
        tags = [o["tag"] for o in c["outbounds"]]
        self.assertNotIn("utri-ssh", tags)
        self.assertNotIn("ts-exit", tags)
        self.assertNotIn("proxy-welcome-xhttp", tags)
        bal = {b["tag"]: b for b in c["routing"]["balancers"]}
        self.assertEqual(bal["priority-tcp"]["selector"], ["proxy-welcome"])
        self.assertEqual(bal["priority-ctl"]["selector"], ["proxy-welcome"])
        pr = json.loads(self.build(s).files["etc/wrt-priority.json"][0])
        self.assertNotIn("utri", pr)
        self.assertEqual(pr["last_resort"], [])

    def test_priority_json(self):
        pr = json.loads(self.build().files["etc/wrt-priority.json"][0])
        self.assertEqual([p["tag"] for p in pr["paths"]], ["ts-exit", "proxy-welcome", "ts-nano", "utri-ssh"])
        self.assertEqual(pr["tailnet_peer"], "100.64.0.1")
        self.assertEqual(pr["utri"]["host"], "203.0.113.10")
        self.assertEqual(pr["utri"]["port"], 8080)
        self.assertEqual(pr["utri"]["user"], "lab1-socks")
        self.assertEqual(pr["ctl_rotation"], ["proxy-welcome", "utri-ssh"])

    def test_xray_ts_points_to_ctl_in(self):
        ts = json.loads(self.build().files["etc/xray-ts/config.json"][0])
        to_main = [o for o in ts["outbounds"] if o["tag"] == "to-main"][0]
        self.assertEqual(to_main["settings"]["port"], 1085)


class Files(support.Workdir):
    def test_compat_version_only_for_image_dsa_layout(self):
        for key, value in [("wan.device", "eth0"), ("lan.ports", ["eth1"])]:
            spec = mutated(support.golden_spec(), (key, value))
            self.assertNotIn(b"compat_version", self.build(spec).files["etc/config/system"][0])

    def test_uci_values(self):
        f = {n: d.decode() for n, (d, m) in self.build().files.items() if n.startswith("etc/config/")}
        self.assertIn("option macaddr '02:00:00:00:00:01'", f["etc/config/network"])
        self.assertIn("option ipaddr '192.168.77.1'", f["etc/config/network"])
        self.assertEqual(f["etc/config/dhcp"].count("config host"), 2)
        self.assertIn("option serversfile '/tmp/encrypted-dns.servers'", f["etc/config/dhcp"])
        self.assertIn("option compat_version '1.1'", f["etc/config/system"])
        self.assertIn("option timezone 'MSK-3'", f["etc/config/system"])
        self.assertNotIn("wrt_vpn_wan_ssh", f["etc/config/firewall"])
        self.assertNotIn("dest_port '22'", f["etc/config/firewall"])
        self.assertIn("option port '8080'", f["etc/config/reverse_ssh"])
        self.assertIn("option route 'wan'", f["etc/config/reverse_ssh"])
        # relay port 8080 with a bare-host known_hosts (the init passes HostKeyAlias=<host>)
        files = self.build().files
        for kh in ("etc/ssh/utri-control/known_hosts", "etc/ssh/wrt-utri-socks/known_hosts"):
            self.assertTrue(files[kh][0].decode().startswith("203.0.113.10 ssh-ed25519 "), kh)
            self.assertNotIn(":8080", files[kh][0].decode())
        self.assertIn("option fw_mode 'auto'", f["etc/config/tailscale"])
        self.assertIn("option exit_node '100.64.0.1'", f["etc/config/tailscale"])
        self.assertIn("option key 'FAKE-WIFI-KEY-not-real'", f["etc/config/wireless"])

    def test_every_uci_option_is_single_quoted_and_clean(self):
        import re
        for n, (d, _m) in self.build().files.items():
            if n.startswith("etc/config/"):
                for line in d.decode().splitlines():
                    self.assertTrue(re.fullmatch(r"(config [a-z0-9-]+( '[A-Za-z0-9_.-]+')?|\t(option|list) [A-Za-z0-9_]+ '[^'\\\x00-\x1f]*'|)", line), (n, line))

    def test_conf_and_nft_files(self):
        files = self.build().files
        self.assertEqual(files["etc/wrt-capture.conf"][0].decode().count('SRC_EXCLUDE_V4="192.168.77.152 192.168.77.181"'), 1)
        self.assertNotIn("etc/utri-socks.conf", files)  # wrt-priority2 owns the SOCKS session
        self.assertIn("etc/ssh/wrt-utri-socks/id_ed25519", files)
        self.assertIn("udp sport 41651", files["etc/nftables.d/10-tailscale-force-derp.nft"][0].decode())
        self.assertIn("ip saddr 192.168.77.181", files["etc/nftables.d/11-camera-wan-only.nft"][0].decode())
        self.assertIn("maxseg size set 1240", files["etc/nftables.d/12-tailscale-mss.nft"][0].decode())
        self.assertIn("wrt-ts-exit ensure", files["etc/crontabs/root"][0].decode())
        self.assertEqual(files["etc/wrt-vpn/enabled-services"][0].decode().split(),
                         ["reverse_ssh", "wrt-dns", "xray-ts", "tailscale", "wrt-ts-exit", "xray", "wrt-priority2", "wrt-capture", "wrt-dns-vpn-endpoint"])
        self.assertEqual(files["etc/wrt-endpoint/target"][0], b"/etc/xray/config.json xray 1081 19090\n")

    def test_root_password_is_required(self):
        missing = mutated(support.golden_spec(), ("root_password_file", DELETE))
        for spec, msg in ((missing, "root_password_file: required"),
                          (mutated(missing, ("allow_empty_root_password", False)), "root_password_file: required"),
                          (mutated(support.golden_spec(), ("allow_empty_root_password", True)),
                           "allow_empty_root_password: not together with root_password_file")):
            with self.assertRaises(BundleError) as cm:
                self.build(spec)
            self.assertIn(msg, str(cm.exception))

    def test_allow_empty_root_password(self):
        spec = mutated(support.golden_spec(), ("root_password_file", DELETE), ("allow_empty_root_password", True))
        self.assertNotIn("etc/wrt-vpn/root-password-hash", self.build(spec).files)
        for name, s, warns in (("no-hash.tgz", spec, True), ("hash.tgz", support.golden_spec(), False)):
            rc, _out, err = self.cli_build(s, name)
            self.assertEqual(rc, 0, err)
            rc, out, err = self.cli("check", os.path.join(self.tmp, name))
            self.assertEqual(rc, 0, err)
            self.assertIn("check: ok", out)
            self.assertEqual("WARNING: no root password hash" in err, warns, name)

    def test_tailscale_port(self):
        files = self.build(mutated(support.golden_spec(), ("tailscale.port", DELETE), ("tailscale.force_derp", False))).files
        text = files["etc/config/tailscale"][0].decode()
        self.assertNotIn("option port", text)
        self.assertIn("option log_stderr '1'\n\toption state_file", text)
        for changes, msg in ((("tailscale.port", 41641), "tailscale.port: 41641 is the shared default"),
                             (("tailscale.port", DELETE), "tailscale.port: required with force_derp")):
            with self.assertRaises(BundleError) as cm:
                self.build(mutated(support.golden_spec(), ("tailscale.force_derp", True), changes))
            self.assertIn(msg, str(cm.exception))

    def test_nft_snippets_use_the_spec_wan_device(self):
        s = mutated(support.golden_spec(), ("wan.device", "eth9"))
        files = self.build(s).files
        self.assertIn("option device 'eth9'", files["etc/config/network"][0].decode())
        for n in ("etc/nftables.d/10-tailscale-force-derp.nft", "etc/nftables.d/11-camera-wan-only.nft"):
            text = files[n][0].decode()
            self.assertIn('oifname "eth9"', text, n)
            self.assertNotIn('oifname "wan"', text, n)
        default = self.build().files["etc/nftables.d/11-camera-wan-only.nft"][0].decode()
        self.assertIn('oifname "wan"', default)

    def test_wan_device_and_egress(self):
        from wrtbundle.render import wan_device, wan_egress
        pppoe = {"wan": {"proto": "pppoe", "device": "wan"}}
        # the network config keeps the physical device; only nft matches the PPP interface
        self.assertEqual(wan_device(pppoe), "wan")
        self.assertEqual(wan_egress(pppoe), "pppoe-wan")
        self.assertEqual(wan_egress({"wan": {"proto": "dhcp", "device": "eth9"}}), "eth9")
        self.assertEqual(wan_egress({"wan": {"proto": "dhcp"}}), "wan")

    def test_minimal_spec_is_management_only(self):
        files = self.build(support.minimal_spec()).files
        self.assertEqual(sorted(files), ["etc/config/dhcp", "etc/config/dropbear", "etc/config/firewall", "etc/config/network",
                                         "etc/config/reverse_ssh", "etc/config/system", "etc/dropbear/authorized_keys",
                                         "etc/ssh/utri-control/id_ed25519", "etc/ssh/utri-control/known_hosts",
                                         "etc/wrt-vpn/enabled-services", "etc/wrt-vpn/root-password-hash"])
        self.assertEqual(files["etc/wrt-vpn/enabled-services"][0], b"reverse_ssh\n")
        self.assertIn("option port '22'", files["etc/config/reverse_ssh"][0].decode())

    def test_pppoe_and_modem(self):
        import os
        for name, val in (("pppoe-user", "FAKE-USER"), ("pppoe-pass", "FAKE-PPPOE-PASS"), ("apn", "internet.example.net")):
            p = os.path.join(self.secrets, name)
            with open(p, "w") as fh:
                fh.write(val + "\n")
            os.chmod(p, 0o600)
        s = mutated(support.minimal_spec(), ("wan", {"proto": "pppoe", "pppoe_username_file": "pppoe-user", "pppoe_password_file": "pppoe-pass"}),
                    ("modem", {"proto": "qmi", "device": "/dev/cdc-wdm0", "metric": 200, "apn_file": "apn"}))
        files = self.build(s).files
        net = files["etc/config/network"]
        self.assertEqual(net[1], 0o600)
        self.assertIn("option password 'FAKE-PPPOE-PASS'", net[0].decode())
        self.assertIn("option apn 'internet.example.net'", net[0].decode())
        self.assertIn("list network 'modem'", files["etc/config/firewall"][0].decode())


class SocksOwner(support.Workdir):
    def test_controller_owns_socks_when_wrt_priority2_is_listed(self):
        from wrtbundle.spec import services
        svc = services(support.golden_spec())
        self.assertNotIn("utri-socks", svc)
        self.assertIn("wrt-priority2", svc)
        files = self.build().files
        self.assertNotIn("etc/utri-socks.conf", files)
        self.assertNotIn("utri-socks", files["etc/wrt-vpn/enabled-services"][0].decode().split())
        self.assertEqual(json.loads(files["etc/wrt-priority.json"][0])["utri"]["user"], "lab1-socks")

    def test_utri_socks_service_owns_socks_without_the_controller(self):
        from wrtbundle.spec import services
        s = mutated(support.minimal_spec(), ("relay.socks", {"remote_user": "lab3-socks", "key_file": "socks-key",
                                                              "known_hosts_file": "relay-known-hosts"}),
                    ("relay.port", 8080))
        self.assertEqual(services(s), ["reverse_ssh", "utri-socks"])
        files = self.build(s).files
        conf = files["etc/utri-socks.conf"][0].decode()
        self.assertIn("UTRI_ROUTER_ID=lab3\n", conf)
        self.assertIn("UTRI_PORT=8080\n", conf)
        self.assertEqual(files["etc/wrt-vpn/enabled-services"][0], b"reverse_ssh\nutri-socks\n")


class DnsAndCapture(support.Workdir):
    def test_dns_section_enables_wrt_dns_and_dnsmasq_file_together(self):
        files = self.build().files
        self.assertIn("wrt-dns", files["etc/wrt-vpn/enabled-services"][0].decode().split())
        self.assertIn("serversfile", files["etc/config/dhcp"][0].decode())
        no_dns = self.build(mutated(support.golden_spec(), ("dns", DELETE))).files
        self.assertNotIn("wrt-dns", no_dns["etc/wrt-vpn/enabled-services"][0].decode().split())
        self.assertNotIn("serversfile", no_dns["etc/config/dhcp"][0].decode())
        self.assertNotIn("etc/wrt-dns.json", no_dns)

    def test_capture_section_drives_wrt_capture(self):
        files = self.build(mutated(support.golden_spec(), ("capture", DELETE))).files
        self.assertNotIn("etc/wrt-capture.conf", files)
        self.assertNotIn("wrt-capture", files["etc/wrt-vpn/enabled-services"][0].decode().split())

    def test_camera_ip_is_excluded_from_capture(self):
        s = mutated(support.golden_spec(), ("capture.src_exclude_v4", ["192.168.77.152"]), ("extra_nft.1.ip", "192.168.77.190"))
        conf = self.build(s).files["etc/wrt-capture.conf"][0].decode()
        self.assertIn('SRC_EXCLUDE_V4="192.168.77.152 192.168.77.190"', conf)
        # already listed: not duplicated
        conf = self.build().files["etc/wrt-capture.conf"][0].decode()
        self.assertEqual(conf.count("192.168.77.181"), 1)


class TailscaleEnrolment(support.Workdir):
    def test_keep_needs_the_state_in_the_carry_over(self):
        s = mutated(support.golden_spec(), ("identity", "keep"), ("tailscale.auth_key_file", DELETE))
        with self.assertRaises(BundleError) as cm:
            self.build(s)
        self.assertIn("identity keep needs --carry-over", str(cm.exception))
        with self.assertRaises(BundleError):
            self.build(s, carry_over={"etc/dropbear/dropbear_ed25519_host_key": b"x"})
        files = self.build(s, carry_over={"etc/tailscale/tailscaled.state": b"S\n"}).files
        self.assertIn("etc/tailscale/tailscaled.state", files)

    def test_fresh_needs_an_auth_key(self):
        from wrtbundle.spec import check_semantics
        with self.assertRaises(BundleError):
            check_semantics(mutated(support.golden_spec(), ("tailscale.auth_key_file", DELETE)))

    def test_no_tailscale_section_needs_no_enrolment(self):
        s = mutated(support.golden_spec(), ("tailscale", DELETE), ("firewall_rules", DELETE), ("identity", "keep"))
        self.build(s)


class PlaceholderSecrets(support.Workdir):
    def test_secret_containing_placeholder_text_builds_and_is_never_printed(self):
        import os
        p = os.path.join(self.secrets, "wifi-key")
        with open(p, "w") as f:
            f.write("pw@FOO_BAR@pw!\n")
        os.chmod(p, 0o600)
        rc, out, err = self.cli_build(support.golden_spec())
        self.assertEqual(rc, 0, err)
        self.assertNotIn("FOO_BAR", out + err)
        files = self.build().files
        self.assertIn("@FOO_BAR@", files["etc/config/wireless"][0].decode())

    def test_template_token_failure_names_the_template_only(self):
        with self.assertRaises(BundleError) as cm:
            render.subst("a @MISSING@ b", {}, "uci/x")
        self.assertEqual(str(cm.exception), "unresolved placeholder in uci/x")

    def test_substitution_is_single_pass(self):
        self.assertEqual(render.subst("@A@ @B@", {"A": "@B@", "B": "x"}), "@B@ x")


class Placeholders(unittest.TestCase):
    def test_find_and_subst(self):
        self.assertEqual(find_placeholders("a @FOO@ b @BAR_1@ c@d"), ["@BAR_1@", "@FOO@"])
        self.assertEqual(subst("x @A@ y", {"A": 1}), "x 1 y")

    def test_unresolved_placeholder_fails_the_build(self):
        import tempfile, shutil
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        support.make_secrets.write(tmp + "/s")
        orig = render.TEMPLATES
        shutil.copytree(orig, tmp + "/t")
        p = tmp + "/t/uci/system"
        with open(p, "a") as fh:
            fh.write("\toption x '@UNKNOWN_THING@'\n")
        render.TEMPLATES = tmp + "/t"
        try:
            from wrtbundle.spec import check_semantics
            with self.assertRaises(BundleError) as cm:
                render.build_members(support.minimal_spec(), tmp + "/s")
            self.assertIn("unresolved placeholder in uci/system", str(cm.exception))
        finally:
            render.TEMPLATES = orig


if __name__ == "__main__":
    unittest.main()
