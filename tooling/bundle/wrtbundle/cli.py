"""Command line of wrt-bundle: build, check, collect-identity."""
import argparse
import io
import os
import re
import subprocess
import sys
import tarfile

from . import BundleError, archive, paths, render
from .spec import load_spec

ROUTER_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?")


def _read_carry_over(path):
    """Identity members (Tailscale state, host keys) from a collect-identity archive."""
    try:
        tf = tarfile.open(path, "r:gz")
    except (OSError, tarfile.TarError):
        raise BundleError("--carry-over: unreadable archive")
    files = {}
    with tf:
        for ti in tf:
            name = ti.name
            if not ti.isreg() or not paths.is_identity(name) or name in files:
                raise BundleError("--carry-over: archive holds a member that is not an identity file")
            if ti.size > 1 << 20:
                raise BundleError("--carry-over: member too large")
            files[name] = tf.extractfile(ti).read()
    if not files:
        raise BundleError("--carry-over: archive is empty")
    return files


def cmd_build(args):
    spec = load_spec(args.spec)
    carry = _read_carry_over(args.carry_over) if args.carry_over else None
    out = render.build_members(spec, args.secrets_dir, carry)
    data, names, _info, members = archive.build_archive(spec, out.files)
    target = args.out
    if os.path.isdir(target):
        target = os.path.join(target, "bundle-%s-%s-%s.tar.gz" % (spec["router"]["id"], spec["image"], spec["serial"]))
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(target, 0o600)
    print("bundle: %s" % os.path.basename(target))
    for n in names:
        print("  %04o %6d  %s" % (members[n][1], len(members[n][0]), n))
    print("content_sha256: %s" % archive.content_sha256(members))
    return 0


def cmd_check(args):
    problems, members = archive.read_archive(args.bundle)
    more, info = archive.check_members(members) if members else ([], {})
    problems += more
    for n in sorted(members):
        print("  %04o %6d  %s" % (members[n][1], len(members[n][0]), n))
    if info:
        print("router: %s  serial: %s  image: %s (min %s)  identity: %s" % (
            info.get("router"), info.get("serial"), info.get("image"), info.get("image_min"), info.get("identity")))
        print("content_sha256: %s" % info.get("content_sha256"))
    for p in problems:
        print("PROBLEM: " + p, file=sys.stderr)
    if problems:
        print("check: FAILED (%d problem%s)" % (len(problems), "" if len(problems) == 1 else "s"), file=sys.stderr)
        return 1
    print("check: ok")
    return 0


def cmd_collect(args):
    if not ROUTER_RE.fullmatch(args.router):
        raise BundleError("router: not a valid router id")
    # the glob is expanded by the router's shell; names are fixed here
    remote = "cd / && tar -czf - etc/tailscale $(ls etc/dropbear/dropbear_*_host_key 2>/dev/null)"
    cmd = ["ssh", "-o", "BatchMode=yes", args.router, remote]
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            res = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE)
    except OSError:
        raise BundleError("ssh could not be started")
    if res.returncode != 0:
        os.unlink(args.out)
        raise BundleError("collecting identity over ssh failed (exit %d)" % res.returncode)
    os.chmod(args.out, 0o600)
    # keep only identity files (directory entries of the tar are dropped)
    files = {}
    with tarfile.open(args.out, "r:gz") as tf:
        for ti in tf:
            if ti.isreg() and paths.is_identity(ti.name):
                files[ti.name] = tf.extractfile(ti).read()
    if not files:
        os.unlink(args.out)
        raise BundleError("the router returned no identity files")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.USTAR_FORMAT) as tf:
        for n in sorted(files):
            ti = tarfile.TarInfo(n)
            ti.size, ti.mode, ti.uid, ti.gid = len(files[n]), 0o600, 0, 0
            tf.addfile(ti, io.BytesIO(files[n]))
    with open(args.out, "wb") as f:
        f.write(buf.getvalue())
    os.chmod(args.out, 0o600)
    print("identity: %d files collected" % len(files))
    for n in sorted(files):
        print("  " + n)
    return 0


def main(argv):
    ap = argparse.ArgumentParser(prog="wrt-bundle", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build a bundle from a router spec and secret files")
    b.add_argument("--spec", required=True)
    b.add_argument("--secrets-dir", required=True)
    b.add_argument("--carry-over", help="identity archive from collect-identity (identity keep)")
    b.add_argument("--out", required=True, help="file, or a directory (the name is derived)")
    b.set_defaults(fn=cmd_build)
    c = sub.add_parser("check", help="check a bundle archive; never prints contents")
    c.add_argument("bundle")
    c.set_defaults(fn=cmd_check)
    i = sub.add_parser("collect-identity", help="copy host keys and /etc/tailscale off a running router (ssh)")
    i.add_argument("router", help="ssh host alias of the router")
    i.add_argument("--out", required=True)
    i.set_defaults(fn=cmd_collect)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except BundleError as e:
        print("wrt-bundle: " + str(e), file=sys.stderr)
        return 1
