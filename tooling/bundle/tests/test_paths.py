import support  # noqa: F401
import os
import re
import unittest

from wrtbundle import paths

APPLY = os.path.join(support.BUNDLE_DIR, "..", "..", "image", "files", "usr", "sbin", "wrt-bundle-apply")


class PathRules(unittest.TestCase):
    def test_allowed(self):
        for n in ("etc/config/network", "etc/dropbear/authorized_keys", "etc/dropbear/dropbear_ed25519_host_key",
                  "etc/ssh/utri-control/id_ed25519", "etc/ssh/wrt-utri-socks/known_hosts", "etc/xray/config.json",
                  "etc/xray-ts/config.json", "etc/wrt-priority.json", "etc/wrt-priority/x", "etc/wrt-endpoint/template.json",
                  "etc/wrt-wg/key", "etc/wrt-capture.conf", "etc/wrt-dns.json", "etc/utri-socks.conf", "etc/wrt-ts-exit.conf",
                  "etc/wrt-linkmon.conf", "etc/nftables.d/10-x.nft", "etc/tailscale/tailscaled.state", "etc/tailscale/authkey",
                  "etc/crontabs/root", "etc/mwan3.user", "etc/wrt-vpn/enabled-services", "etc/wrt-vpn/bundle-info",
                  "etc/wrt-vpn/root-password-hash", "etc/wrt-vpn/bundle-files"):
            self.assertIsNone(paths.path_problem(n), n)

    def test_refused(self):
        for n in ("", "etc", "etc/", "/etc/config/x", "./etc/config/x", "etc/config/", "etc/config//x", "etc/../etc/config/x",
                  "etc/config/..", "etc/config/.x", "etc/config/a b", "etc/config/a\nb", "etc/shadow", "etc/passwd",
                  "etc/wrt-vpn/backup/x", "etc/wrt-vpn/migrate.d/x", "etc/wrt-vpn/apply.journal", "etc/wrt-vpn/confirm.pending",
                  "etc/xray/sub/x", "etc/nftables.d/x", "etc/dropbear/dropbear_rsa_host_key.pub", "etc/crontabs/other",
                  "etc/wrt-wg/other", "etc/wrt-wg/key/x", "usr/sbin/x", "etc/init.d/x", "etc/rc.local"):
            self.assertIsNotNone(paths.path_problem(n), repr(n))

    def test_identity_files(self):
        self.assertTrue(paths.is_identity("etc/tailscale/tailscaled.state"))
        self.assertTrue(paths.is_identity("etc/dropbear/dropbear_ed25519_host_key"))
        self.assertFalse(paths.is_identity("etc/config/network"))

    def test_router_and_builder_share_one_list(self):
        """The awk list in wrt-bundle-apply and ALLOWED_PATTERNS must be identical."""
        with open(APPLY) as f:
            text = f.read()
        awk = []
        for line in text.splitlines():
            m = re.match(r'\s*ok\[n\+\+\] = "(.*)"$', line)
            if m:
                row = m.group(1)
                # awk string escapes: \\. is a literal backslash-dot, "seg" concatenation
                row = row.replace('" seg "', "@SEG@").replace('" seg', "@SEG@").replace('\\\\', '\\')
                awk.append(row)
        self.assertEqual(awk, paths.ALLOWED_PATTERNS)
        seg = re.search(r'seg = "(.*)"', text).group(1)
        self.assertEqual(seg, paths.SEG)


class ServiceLists(unittest.TestCase):
    def test_ours_lists_agree(self):
        """The image's own service set is spelled out in several scripts; all must match."""
        root = os.path.join(support.BUNDLE_DIR, "..", "..", "image")
        files = ["files/usr/sbin/wrt-bundle-apply", "files/etc/init.d/wrt-vpn-early", "files/etc/init.d/wrt-vpn-services",
                 "tests/qemu/guest.sh"]
        sets = {}
        for f in files:
            with open(os.path.join(root, f)) as fh:
                m = re.search(r'^OURS="([^"]*)"', fh.read(), re.M)
            self.assertIsNotNone(m, f)
            sets[f] = sorted(m.group(1).split())
        first = sets[files[0]]
        for f in files:
            self.assertEqual(sets[f], first, f)
        for s in ("mwan3", "qmi-bearer-reset", "qmi-lte-watchdog"):
            self.assertIn(s, first)


if __name__ == "__main__":
    unittest.main()
