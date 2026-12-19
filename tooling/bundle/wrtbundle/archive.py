"""Deterministic bundle archives: write, read and check (canonical member format)."""
import calendar
import gzip
import hashlib
import io
import re
import tarfile
import time

from . import FORMAT_VERSION, BundleError, paths

PLACEHOLDER = re.compile(rb"@[A-Z][A-Z0-9_]*@")
LEFTOVER_OK = {"etc/wrt-endpoint/template.json": {b"@WELCOME_IPV4@"}}


def created_from_serial(serial):
    """YYYY-MM-DD.N -> (epoch seconds, ISO text): that date 00:00 UTC plus N seconds."""
    date, n = serial.split(".")
    t = calendar.timegm(time.strptime(date, "%Y-%m-%d")) + int(n)
    return t, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def content_sha256(members):
    """sha256 over '<sha256>  <name>' lines of every member except bundle-info, sorted by name."""
    lines = "".join("%s  %s\n" % (hashlib.sha256(members[n][0]).hexdigest(), n)
                    for n in sorted(members) if n != paths.INFO)
    return hashlib.sha256(lines.encode()).hexdigest()


def make_info(spec, members, created_iso):
    ident = spec.get("identity", "keep")
    fields = [
        ("router", spec["router"]["id"]),
        ("bundle_version", FORMAT_VERSION),
        ("serial", spec["serial"]),
        ("created", created_iso),
        ("image", spec["image"]),
        ("image_min", spec.get("image_min", spec["image"])),
        ("identity", ident),
        ("content_sha256", content_sha256(members)),
    ]
    return "".join("%s=%s\n" % kv for kv in fields).encode()


def build_archive(spec, files):
    """files: {name: (bytes, mode)} generated members. Returns (archive bytes, member list, sha)."""
    mtime, created = created_from_serial(spec["serial"])
    members = dict(files)
    listed = sorted(set(members) | {paths.INFO})
    members[paths.FILES] = (("\n".join(listed) + "\n").encode(), 0o644)
    members[paths.INFO] = (b"", 0o644)  # placeholder so the name is known; hash ignores it
    members[paths.INFO] = (make_info(spec, members, created), 0o644)
    for name, (_data, mode) in members.items():
        if mode not in (0o600, 0o644):
            raise BundleError("internal: member %s has mode %o" % (name, mode))
        problem = paths.path_problem(name)
        if problem:
            raise BundleError("internal: member %s: %s" % (name, problem))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name in sorted(members):
            data, mode = members[name]
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), mode, mtime
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.type = tarfile.REGTYPE
            tf.addfile(ti, io.BytesIO(data))
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
        gz.write(buf.getvalue())
    return raw.getvalue(), sorted(members), members[paths.INFO][0], members


def parse_info(data):
    info = {}
    for line in data.decode("ascii", "replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k] = v
    return info


def read_archive(path):
    """Returns (problems, members) where members is {name: (bytes, mode)}.

    Checks the canonical format and the path list; `problems` is a list of strings
    that name members or rules, never contents.
    """
    problems = []
    members = {}
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return ["cannot read the archive"], members
    # gzip header: no file name, mtime 0
    if len(raw) < 10 or raw[:2] != b"\x1f\x8b":
        return ["not a gzip archive"], members
    if raw[4:8] != b"\x00\x00\x00\x00":
        problems.append("gzip header carries a time stamp")
    if raw[3] & 0x08:
        problems.append("gzip header carries a file name")
    try:
        plain = gzip.decompress(raw)
        tar = tarfile.open(fileobj=io.BytesIO(plain), mode="r:")
    except (OSError, tarfile.TarError, EOFError):
        return problems + ["unreadable tar archive"], members
    seen = set()
    with tar:
        for ti in tar:
            n = ti.name
            if n in seen:
                problems.append("%s: duplicate member" % n)
                continue
            seen.add(n)
            if not ti.isreg():
                problems.append("%s: not a regular file" % n)
                continue
            if plain[ti.offset + 257:ti.offset + 265] != b"ustar\x0000":
                problems.append("%s: not a ustar header" % n)
            if ti.uid != 0 or ti.gid != 0:
                problems.append("%s: owner must be 0:0" % n)
            if ti.mode & 0o7777 not in (0o600, 0o644):
                problems.append("%s: mode must be 0600 or 0644" % n)
            p = paths.path_problem(n)
            if p:
                problems.append("%s: %s" % (n, p))
                continue
            members[n] = (tar.extractfile(ti).read(), ti.mode & 0o7777)
    return problems, members


def check_members(members):
    """Content checks of a parsed archive. Returns problems and the info dict."""
    problems = []
    info = {}
    for n in paths.REQUIRED_MEMBERS:
        if n not in members:
            problems.append("%s: required member missing" % n)
    if paths.INFO in members:
        info = parse_info(members[paths.INFO][0])
        for k in ("router", "bundle_version", "serial", "created", "image", "image_min", "identity", "content_sha256"):
            if k not in info:
                problems.append("bundle-info: key %s missing" % k)
        if info.get("bundle_version") not in (None, str(FORMAT_VERSION)):
            problems.append("bundle-info: unsupported bundle_version")
        if info.get("identity") not in (None, "keep", "fresh"):
            problems.append("bundle-info: identity must be keep or fresh")
        if info.get("content_sha256") not in (None, content_sha256(members)):
            problems.append("bundle-info: content_sha256 does not match the members")
        if "serial" in info:
            try:
                mtime, iso = created_from_serial(info["serial"])
                if info.get("created") != iso:
                    problems.append("bundle-info: created does not match the serial")
            except (ValueError, IndexError):
                problems.append("bundle-info: serial is not YYYY-MM-DD.N")
    if paths.FILES in members:
        listed = [x for x in members[paths.FILES][0].decode("ascii", "replace").split("\n") if x]
        expect = sorted(n for n in members if n != paths.FILES)
        if sorted(listed) != expect:
            problems.append("bundle-files: does not list exactly the other members")
    # Only mode 644 members are scanned: mode 600 members carry secrets (a Wi-Fi key may
    # legitimately contain @X@) and were checked at build time. Names only, never text.
    for n, (data, mode) in sorted(members.items()):
        if mode != 0o644:
            continue
        if set(PLACEHOLDER.findall(data)) - LEFTOVER_OK.get(n, set()):
            problems.append("%s: unresolved placeholder" % n)
    return problems, info
