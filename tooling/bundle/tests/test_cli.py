import support
from support import DELETE, mutated
import io
import os
import stat
import subprocess
import sys
import tarfile
import unittest

from wrtbundle import archive


class Build(support.Workdir):
    def test_success_prints_only_the_member_list_and_hash(self):
        rc, out, err = self.cli_build(support.golden_spec())
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        self.assertIn("etc/xray/config.json", out)
        self.assertRegex(out, r"content_sha256: [0-9a-f]{64}")
        self.assert_no_secret(out + err)
        mode = stat.S_IMODE(os.stat(os.path.join(self.tmp, "out.tgz")).st_mode)
        self.assertEqual(mode, 0o600)

    def assert_no_secret(self, text):
        for v in support.secret_values():
            self.assertNotIn(v, text)

    def test_every_failure_mode_prints_no_secret(self):
        cases = []
        # missing secret file
        os.remove(os.path.join(self.secrets, "nano-uuid"))
        cases.append(("missing", support.golden_spec()))
        # wrong mode
        os.chmod(os.path.join(self.secrets, "vision-uuid"), 0o644)
        cases.append(("mode", support.golden_spec()))
        # invalid content (a secret in the wrong shape)
        p = os.path.join(self.secrets, "wifi-key")
        with open(p, "w") as f:
            f.write("short\n")
        cases.append(("content", support.golden_spec()))
        # spec errors, unknown key, bad regex, dependency
        cases.append(("unknown", mutated(support.golden_spec(), ("hub.rogue", "x"))))
        cases.append(("regex", mutated(support.golden_spec(), ("hub.sni", "NOT A DOMAIN"))))
        cases.append(("deps", mutated(support.golden_spec(), ("hub", DELETE))))
        for name, spec in cases:
            with self.subTest(name):
                rc, out, err = self.cli_build(spec, "f-%s.tgz" % name)
                self.assertEqual(rc, 1)
                self.assertTrue(err.startswith("wrt-bundle: "), err)
                self.assert_no_secret(out + err)
                self.assertFalse(os.path.exists(os.path.join(self.tmp, "f-%s.tgz" % name)))

    def test_error_names_the_field(self):
        os.remove(os.path.join(self.secrets, "nano-uuid"))
        rc, out, err = self.cli_build(support.golden_spec())
        self.assertIn("hub.ts_nano_uuid_file: secret file is missing", err)

    def test_out_directory_derives_the_file_name(self):
        rc, out, err = self.cli_build(support.golden_spec(), out=".")
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "bundle-lab1-img-0.1.3-2026-12-19.1.tar.gz")))

    def test_output_is_private_atomic_and_not_overwritten_without_force(self):
        rc, out, err = self.cli_build(support.golden_spec())
        self.assertEqual(rc, 0, err)
        target = os.path.join(self.tmp, "out.tgz")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
        self.assertEqual([n for n in os.listdir(self.tmp) if n.endswith(".tmp")], [])
        with open(target, "rb") as f:
            first = f.read()
        rc, out, err = self.cli_build(mutated(support.golden_spec(), ("serial", "2026-12-19.9")))
        self.assertEqual(rc, 1)
        self.assertIn("use --force", err)
        with open(target, "rb") as f:
            self.assertEqual(f.read(), first)
        sp = self.write_spec(mutated(support.golden_spec(), ("serial", "2026-12-19.9")), "s2.json")
        rc, out, err = self.cli("build", "--spec", sp, "--secrets-dir", self.secrets, "--out", target, "--force")
        self.assertEqual(rc, 0, err)
        with open(target, "rb") as f:
            self.assertNotEqual(f.read(), first)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
        self.assertEqual([n for n in os.listdir(self.tmp) if n.endswith(".tmp")], [])

    def test_bad_spec_file(self):
        p = os.path.join(self.tmp, "bad.json")
        with open(p, "w") as f:
            f.write("{ not json")
        rc, out, err = self.cli("build", "--spec", p, "--secrets-dir", self.secrets, "--out", os.path.join(self.tmp, "x"))
        self.assertEqual(rc, 1)
        self.assertIn("not valid JSON", err)


class AtomicWriter(support.Workdir):
    def test_race_between_temp_creation_and_publish_never_replaces(self):
        from wrtbundle import BundleError, cli
        target = os.path.join(self.tmp, "race.tgz")
        real = cli._tmp_for

        def racing(t):
            r = real(t)
            with open(t, "w") as f:   # the target appears after the check, before publishing
                f.write("someone else")
            return r
        cli._tmp_for = racing
        try:
            with self.assertRaises(BundleError) as cm:
                cli._write_atomic(target, b"mine", False)
        finally:
            cli._tmp_for = real
        self.assertIn("use --force", str(cm.exception))
        with open(target) as f:
            self.assertEqual(f.read(), "someone else")
        self.assertEqual([n for n in os.listdir(self.tmp) if n.endswith(".tmp")], [])
        cli._write_atomic(target, b"forced", True)
        with open(target, "rb") as f:
            self.assertEqual(f.read(), b"forced")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)


class CarryOver(support.Workdir):
    def archive(self, members):
        p = os.path.join(self.tmp, "carry.tgz")
        with tarfile.open(p, "w:gz") as tf:
            for n, d in members.items():
                ti = tarfile.TarInfo(n)
                ti.size = len(d)
                tf.addfile(ti, io.BytesIO(d))
        return p

    def spec_keep(self):
        return mutated(support.golden_spec(), ("identity", "keep"), ("tailscale.auth_key_file", DELETE))

    def test_keep_bundle_carries_identity_files_mode_600(self):
        p = self.archive({"etc/tailscale/tailscaled.state": b"STATE\n", "etc/dropbear/dropbear_ed25519_host_key": b"HK\n"})
        rc, out, err = self.cli_build(self.spec_keep(), extra=("--carry-over", p))
        self.assertEqual(rc, 0, err)
        problems, members = archive.read_archive(os.path.join(self.tmp, "out.tgz"))
        self.assertEqual(problems, [])
        self.assertEqual(members["etc/tailscale/tailscaled.state"], (b"STATE\n", 0o600))
        self.assertIn("etc/dropbear/dropbear_ed25519_host_key", members)
        self.assertNotIn("etc/tailscale/authkey", members)
        self.assertEqual(archive.parse_info(members["etc/wrt-vpn/bundle-info"][0])["identity"], "keep")

    def test_non_identity_member_refused(self):
        p = self.archive({"etc/passwd": b"x\n"})
        rc, out, err = self.cli_build(self.spec_keep(), extra=("--carry-over", p))
        self.assertEqual(rc, 1)
        self.assertIn("not an identity file", err)

    def test_fresh_with_carry_over_refused(self):
        p = self.archive({"etc/tailscale/tailscaled.state": b"STATE\n"})
        rc, out, err = self.cli_build(support.golden_spec(), extra=("--carry-over", p))
        self.assertEqual(rc, 1)
        self.assertIn("only valid with identity keep", err)


class CollectIdentity(support.Workdir):
    def fake_ssh(self, script):
        d = os.path.join(self.tmp, "bin")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, "ssh")
        with open(p, "w") as f:
            f.write("#!/bin/sh\n" + script)
        os.chmod(p, 0o755)
        return d

    def run_cli(self, bindir, *args):
        env = dict(os.environ, PATH=bindir + os.pathsep + os.environ["PATH"])
        p = subprocess.run([sys.executable, support.WRT_BUNDLE] + list(args), capture_output=True, text=True, env=env)
        return p.returncode, p.stdout, p.stderr

    def test_collects_only_identity_files(self):
        src = os.path.join(self.tmp, "src")
        os.makedirs(src + "/etc/tailscale")
        os.makedirs(src + "/etc/dropbear")
        for n in ("etc/tailscale/tailscaled.state", "etc/dropbear/dropbear_ed25519_host_key", "etc/tailscale/stray.log"):
            with open(os.path.join(src, n), "w") as f:
                f.write("FAKE-IDENTITY\n")
        bindir = self.fake_ssh('echo "$@" > %s/ssh.args\ncd %s && tar -czf - etc\n' % (self.tmp, src))
        out = os.path.join(self.tmp, "id.tgz")
        rc, so, se = self.run_cli(bindir, "collect-identity", "lab1", "--out", out)
        self.assertEqual(rc, 0, se)
        with open(os.path.join(self.tmp, "ssh.args")) as f:
            args = f.read()
        self.assertIn("BatchMode=yes lab1 ", args)
        self.assertIn("etc/tailscale", args)
        with tarfile.open(out) as tf:
            self.assertEqual(sorted(tf.getnames()), ["etc/dropbear/dropbear_ed25519_host_key", "etc/tailscale/stray.log", "etc/tailscale/tailscaled.state"])
            self.assertTrue(all(ti.mode == 0o600 for ti in tf))
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        self.assertNotIn("FAKE-IDENTITY", so + se)

    def test_ssh_failure_leaves_no_file(self):
        bindir = self.fake_ssh("echo secret-ish error >&2\nexit 255\n")
        out = os.path.join(self.tmp, "id.tgz")
        rc, so, se = self.run_cli(bindir, "collect-identity", "lab1", "--out", out)
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(out))
        self.assertNotIn("secret-ish", so + se)

    def test_existing_output_needs_force_and_failure_leaves_no_temp(self):
        bindir = self.fake_ssh("exit 255\n")
        out = os.path.join(self.tmp, "id.tgz")
        with open(out, "w") as f:
            f.write("old")
        rc, so, se = self.run_cli(bindir, "collect-identity", "lab1", "--out", out)
        self.assertEqual(rc, 1)
        self.assertIn("use --force", se)
        rc, so, se = self.run_cli(bindir, "collect-identity", "lab1", "--out", out, "--force")
        self.assertEqual(rc, 1)
        with open(out) as f:
            self.assertEqual(f.read(), "old")
        self.assertEqual([n for n in os.listdir(self.tmp) if n.endswith(".tmp")], [])

    def test_router_name_is_validated(self):
        rc, so, se = self.cli("collect-identity", "lab1; reboot", "--out", os.path.join(self.tmp, "x"))
        self.assertEqual(rc, 1)
        self.assertIn("not a valid router id", se)


if __name__ == "__main__":
    unittest.main()
