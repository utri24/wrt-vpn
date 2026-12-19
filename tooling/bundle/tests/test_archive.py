import support
from support import DELETE, mutated
import gzip
import hashlib
import io
import os
import tarfile
import unittest

from wrtbundle import archive, paths


def build(spec, files):
    data, names, info, members = archive.build_archive(spec, files)
    return data, members


class Archive(support.Workdir):
    def make(self, spec=None):
        spec = spec or support.golden_spec()
        return build(spec, self.build(spec).files)

    def path(self, data, name="b.tgz"):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_two_builds_are_byte_identical(self):
        a, _ = self.make()
        b, _ = self.make()
        self.assertEqual(hashlib.sha256(a).digest(), hashlib.sha256(b).digest())
        rc1, out1, _ = self.cli_build(support.golden_spec(), "one.tgz")
        rc2, out2, _ = self.cli_build(support.golden_spec(), "two.tgz")
        self.assertEqual((rc1, rc2), (0, 0))
        with open(os.path.join(self.tmp, "one.tgz"), "rb") as f1, open(os.path.join(self.tmp, "two.tgz"), "rb") as f2:
            self.assertEqual(f1.read(), f2.read())
        self.assertEqual(out1.replace("one.tgz", "x"), out2.replace("two.tgz", "x"))

    def test_serial_drives_the_time_stamps_not_the_clock(self):
        data, members = self.make()
        self.assertEqual(data[4:8], b"\0\0\0\0")
        self.assertEqual(data[3] & 0x08, 0, "no file name in the gzip header")
        tf = tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)))
        # 2026-12-19 00:00:01 UTC
        for ti in tf:
            self.assertEqual(ti.mtime, 1797638401)
            self.assertEqual((ti.uid, ti.gid, ti.uname, ti.gname), (0, 0, "", ""))
            self.assertTrue(ti.isreg())
            self.assertIn(ti.mode, (0o600, 0o644))
        names = [ti.name for ti in tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)))]
        self.assertEqual(names, sorted(names))
        info = archive.parse_info(members[paths.INFO][0])
        self.assertEqual(info["created"], "2026-12-19T00:00:01Z")
        self.assertEqual(info["bundle_version"], "1")
        self.assertEqual(info["identity"], "fresh")
        self.assertEqual(info["image_min"], "img-0.1.3")

    def test_check_accepts_a_good_bundle_and_bundle_files_is_complete(self):
        data, members = self.make()
        problems, got = archive.read_archive(self.path(data))
        self.assertEqual(problems, [])
        self.assertEqual(archive.check_members(got)[0], [])
        listed = members[paths.FILES][0].decode().split()
        self.assertEqual(listed, sorted(n for n in members if n != paths.FILES))
        self.assertIn(paths.INFO, listed)
        rc, out, err = self.cli("check", self.path(data))
        self.assertEqual(rc, 0, err)
        self.assertIn("check: ok", out)

    def tampered(self, mutate, refresh=True):
        """A bundle archive from the golden members after `mutate(members dict)`; the
        member list and the hash are made consistent again so only the mutation is wrong."""
        _data, members = self.make()
        mutate(members)
        if refresh and paths.INFO in members and paths.FILES in members:
            members[paths.FILES] = (("\n".join(sorted(n for n in members if n != paths.FILES)) + "\n").encode(), 0o644)
            self.refresh_hash(members)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for n in sorted(members):
                d, m = members[n]
                ti = tarfile.TarInfo(n)
                ti.size, ti.mode, ti.mtime = len(d), m, 1797638401
                tf.addfile(ti, io.BytesIO(d))
        raw = io.BytesIO()
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            gz.write(buf.getvalue())
        return self.path(raw.getvalue(), "t.tgz")

    def check_fails(self, mutate, needle, refresh=True):
        rc, out, err = self.cli("check", self.tampered(mutate, refresh))
        self.assertEqual(rc, 1, out)
        self.assertIn(needle, err)
        return out, err

    def test_check_path_whitelist(self):
        for bad in ("etc/passwd", "etc/shadow", "etc/rc.local", "etc/init.d/evil", "usr/bin/x", "root/.ssh/authorized_keys",
                    "etc/config/sub/x", "etc/wrt-vpn/backup/x", "etc/wrt-vpn/apply.journal", "etc/xray/a/b",
                    "etc/config/../passwd", "/etc/config/x", "./etc/config/x", "etc//config/x", "etc/config/.hidden",
                    "etc/nftables.d/x.sh", "etc/dropbear/other"):
            with self.subTest(bad):
                self.check_fails(lambda m, b=bad: m.__setitem__(b, (b"x\n", 0o644)), bad + ": ")

    def test_check_names_the_offending_path(self):
        _, err = self.check_fails(lambda m: m.__setitem__("etc/passwd", (b"x\n", 0o644)), "etc/passwd")
        self.assertIn("path not allowed", err)

    def test_check_modes_and_types(self):
        self.check_fails(lambda m: m.__setitem__("etc/config/x", (b"x\n", 0o755)), "mode must be 0600 or 0644")

    def test_check_content_hash_and_members(self):
        self.check_fails(lambda m: m.__setitem__("etc/wrt-capture.conf", (b"changed\n", 0o644)), "content_sha256 does not match", refresh=False)
        self.check_fails(lambda m: m.__setitem__(paths.FILES, (b"etc/xray/config.json\n", 0o644)), "bundle-files: does not list", refresh=False)
        self.check_fails(lambda m: m.pop("etc/wrt-vpn/bundle-info"), "required member missing", refresh=False)
        self.check_fails(lambda m: m.pop("etc/wrt-vpn/enabled-services"), "required member missing")

    def test_check_flags_leftover_placeholders_but_not_the_endpoint_one(self):
        self.check_fails(lambda m: m.__setitem__("etc/wrt-capture.conf", (b"X=@LEFT_OVER@\n", 0o644)), "etc/wrt-capture.conf: unresolved placeholder")
        _, err = self.check_fails(lambda m: m.__setitem__("etc/wrt-capture.conf", (b"X=@LEFT_OVER@\n", 0o644)), "unresolved placeholder")
        self.assertNotIn("LEFT_OVER", err)
        data, _ = self.make()
        self.assertEqual(self.cli("check", self.path(data))[0], 0)

    def refresh_hash(self, m):
        info = archive.parse_info(m[paths.INFO][0])
        info["content_sha256"] = archive.content_sha256(m)
        m[paths.INFO] = ("".join("%s=%s\n" % kv for kv in info.items()).encode(), 0o644)

    def test_check_skips_secret_members_and_never_prints_their_text(self):
        # a Wi-Fi key such as @FOO@ is legal; mode 600 members are not scanned
        def key(m):
            m["etc/config/wireless"] = (b"option key '@FOO_SECRET@'\n", 0o600)
        rc, out, err = self.cli("check", self.tampered(key))
        self.assertEqual(rc, 0, err)
        self.assertNotIn("FOO_SECRET", out + err)

    def test_check_rejects_gzip_name_and_timestamp(self):
        data, _ = self.make()
        stamped = data[:4] + b"\x01\x02\x03\x04" + data[8:]
        rc, out, err = self.cli("check", self.path(stamped))
        self.assertEqual(rc, 1)
        self.assertIn("time stamp", err)
        rc, out, err = self.cli("check", self.path(b"plain text\n"))
        self.assertEqual(rc, 1)

    def test_check_never_prints_contents(self):
        rc, out, err = self.cli("check", self.path(self.make()[0]))
        for v in support.secret_values():
            self.assertNotIn(v, out + err)

    def test_extra_info_problem_cases(self):
        def broken(m):
            m[paths.INFO] = (b"router=lab1\n", 0o644)
        self.check_fails(broken, "bundle-info: key")


class RawMembers(support.Workdir):
    """Members that Python's tarfile writer can produce but a bundle must never contain."""

    def raw(self, entries):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for ti, data in entries:
                tf.addfile(ti, io.BytesIO(data) if data is not None else None)
        p = os.path.join(self.tmp, "raw.tgz")
        with open(p, "wb") as out, gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as gz:
            gz.write(buf.getvalue())
        return p

    def test_links_directories_devices_duplicates_owner(self):
        def ti(name, typ=tarfile.REGTYPE, link="", uid=0, mode=0o644):
            t = tarfile.TarInfo(name)
            t.type, t.linkname, t.uid, t.gid, t.mode = typ, link, uid, uid, mode
            return t
        cases = {
            "symlink": [(ti("etc/config/a", tarfile.SYMTYPE, "/etc/passwd"), None)],
            "hardlink": [(ti("etc/config/a", tarfile.LNKTYPE, "etc/config/b"), None)],
            "dir": [(ti("etc/config", tarfile.DIRTYPE, mode=0o755), None)],
            "chardev": [(ti("etc/config/a", tarfile.CHRTYPE), None)],
            "dup": [(ti("etc/config/a"), b""), (ti("etc/config/a"), b"")],
            "owner": [(ti("etc/config/a", uid=1000), b"")],
        }
        for name, entries in cases.items():
            with self.subTest(name):
                problems, _members = archive.read_archive(self.raw(entries))
                self.assertTrue(problems, name)


if __name__ == "__main__":
    unittest.main()
