"""Checks rendered Xray configs: flat outbound format, and the real binary.

The flat-format tests always run. The `xray run -test` test is skipped unless
WRT_XRAY_BIN names an Xray executable (CI sets it to the pinned Xray 26.11.9
linux-64 release). Secrets are the fake ones of testdata/make-secrets.

Xray 26.x accepts the flat outbound settings (address/port/id/... directly in
`settings`) and later releases drop the nested `vnext` / `servers` form, so the
builder renders only the flat one.
"""
import support
from support import DELETE, mutated
import json
import os
import subprocess
import unittest

from wrtbundle import BundleError

XRAY = os.environ.get("WRT_XRAY_BIN", "")

# flat settings keys per outbound protocol, from Xray 26.11.9 infra/conf:
# vless.go VLessOutboundConfig, socks.go SocksClientConfig, http.go HttpClientConfig
FLAT_KEYS = {
    "vless": {"address", "port", "id", "flow", "encryption", "level", "email"},
    "socks": {"address", "port", "user", "pass", "level", "email"},
    "http": {"address", "port", "user", "pass", "level", "email", "headers"},
}
NESTED = ("vnext", "servers")
MEMBERS = ("etc/xray/config.json", "etc/wrt-endpoint/template.json", "etc/xray-ts/config.json")


def variants():
    g = support.golden_spec()
    return [
        ("golden", g),
        ("wg", support.wg_spec()),
        ("wg-carrier", mutated(support.wg_spec(), ("wg.carrier_port", 18443))),
        ("no-xhttp-no-socks", mutated(g, ("hub.xhttp.enabled", False), ("relay.socks", DELETE),
                                      ("paths", {"order": ["proxy-welcome", "ts-nano"]}))),
    ]


def config_text(files, member):
    return files[member][0].decode().replace("@WELCOME_IPV4@", "198.51.100.7")


class FlatFormat(support.Workdir):
    def test_all_outbounds_are_flat(self):
        for name, spec in variants():
            files = self.build(spec).files
            for member in MEMBERS:
                with self.subTest(variant=name, member=member):
                    for o in json.loads(config_text(files, member))["outbounds"]:
                        s = o.get("settings", {})
                        for k in NESTED:
                            self.assertNotIn(k, s, "%s: nested %s" % (o["tag"], k))
                        keys = FLAT_KEYS.get(o["protocol"])
                        if keys is not None:
                            self.assertLessEqual(set(s), keys, o["tag"])
                            self.assertIn("address", s, o["tag"])
                            self.assertIn("port", s, o["tag"])

    def test_flat_fields(self):
        cfg = json.loads(self.build().files["etc/xray/config.json"][0])
        out = {o["tag"]: o["settings"] for o in cfg["outbounds"] if "settings" in o}
        self.assertEqual(set(out["proxy-welcome"]), {"address", "port", "id", "flow", "encryption"})
        self.assertEqual(set(out["proxy-welcome-xhttp"]), {"address", "port", "id", "encryption"})
        self.assertEqual(set(out["ts-nano"]), {"address", "port", "id", "encryption"})
        self.assertEqual(set(out["utri-ssh"]), {"address", "port"})
        by_tag = {o["tag"]: o for o in cfg["outbounds"]}
        self.assertNotIn("settings", by_tag["ts-exit"])  # freedom: sockopt only
        self.assertNotIn("settings", by_tag["blocked"])  # blackhole


class TsNanoEncryption(support.Workdir):
    def test_ts_nano_without_encryption_is_an_error(self):
        spec = mutated(support.golden_spec(), ("hub.ts_nano_encryption_file", DELETE))
        with self.assertRaises(BundleError) as cm:
            self.build(spec)
        self.assertIn("hub.ts_nano_encryption_file: required", str(cm.exception))

    def test_without_the_ts_nano_path_no_encryption_is_needed(self):
        spec = mutated(support.golden_spec(), ("hub.ts_nano_encryption_file", DELETE),
                       ("paths", {"order": ["ts-exit", "proxy-welcome", "utri-ssh"]}))
        self.build(spec)

    def test_with_encryption_it_builds(self):
        self.build(support.golden_spec())


@unittest.skipUnless(XRAY and os.access(XRAY, os.X_OK), "WRT_XRAY_BIN not set")
class RealXray(support.Workdir):
    def test_rendered_configs_pass_xray_test(self):
        for name, spec in variants():
            files = self.build(spec).files
            for member in MEMBERS:
                with self.subTest(variant=name, member=member):
                    # Xray infers the format from the extension
                    path = os.path.join(self.tmp, "%s-%s.json" % (name, member.split("/")[1]))
                    with open(path, "w") as f:
                        f.write(config_text(files, member))
                    p = subprocess.run([XRAY, "run", "-test", "-format", "json", "-config", path],
                                       capture_output=True, text=True, timeout=60)
                    out = p.stdout + p.stderr
                    self.assertEqual(p.returncode, 0, "xray run -test failed: %s" % out[-1500:])
                    self.assertIn("Configuration OK", out)


if __name__ == "__main__":
    unittest.main()
