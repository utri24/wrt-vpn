"""Canonical member rules and the allowed path list of a bundle.

The same list is enforced on the router by /usr/sbin/wrt-bundle-apply (awk, in
image/files); tests/test_paths.py checks that both lists are identical.
"""
import re

SEG = r"[A-Za-z0-9_@+-][A-Za-z0-9._@+-]*"
NAME = re.compile(r"^" + SEG + r"(/" + SEG + r")*$")

# Same regexes, in the same order, as the `ok[n++]` rows of wrt-bundle-apply.
ALLOWED_PATTERNS = [
    r"^etc/config/@SEG@$",
    r"^etc/dropbear/authorized_keys$",
    r"^etc/dropbear/dropbear_[a-z0-9]+_host_key$",
    r"^etc/ssh/utri-control/@SEG@$",
    r"^etc/ssh/wrt-utri-socks/@SEG@$",
    r"^etc/xray/@SEG@$",
    r"^etc/xray-ts/@SEG@$",
    r"^etc/wrt-priority\.json$",
    r"^etc/wrt-priority/@SEG@$",
    r"^etc/wrt-endpoint/@SEG@$",
    r"^etc/wrt-wg/key$",
    r"^etc/wrt-capture\.conf$",
    r"^etc/wrt-dns\.json$",
    r"^etc/utri-socks\.conf$",
    r"^etc/wrt-ts-exit\.conf$",
    r"^etc/wrt-linkmon\.conf$",
    r"^etc/nftables\.d/@SEG@\.nft$",
    r"^etc/tailscale/@SEG@$",
    r"^etc/crontabs/root$",
    r"^etc/mwan3\.user$",
    r"^etc/wrt-vpn/(enabled-services|bundle-info|root-password-hash|bundle-files)$",
]
_COMPILED = [re.compile(p.replace("@SEG@", SEG)) for p in ALLOWED_PATTERNS]

# members that carry the bundle's own metadata
INFO = "etc/wrt-vpn/bundle-info"
FILES = "etc/wrt-vpn/bundle-files"
SERVICES = "etc/wrt-vpn/enabled-services"
REQUIRED_MEMBERS = (INFO, FILES, SERVICES)

# identity carry-over (collect-identity archives and `keep` bundles)
IDENTITY = [
    re.compile(r"^etc/tailscale/" + SEG + r"$"),
    re.compile(r"^etc/dropbear/dropbear_[a-z0-9]+_host_key$"),
]


def path_problem(name):
    """None when `name` is an allowed, normalised, relative member path."""
    if not NAME.fullmatch(name):
        return "not a normalised relative path"
    if not any(p.fullmatch(name) for p in _COMPILED):
        return "path not allowed in a bundle"
    return None


def is_identity(name):
    return any(p.fullmatch(name) for p in IDENTITY)
