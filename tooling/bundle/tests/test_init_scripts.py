"""Template-level check: the relay init scripts pass HostKeyAlias with a non-22 relay port."""
import os
import subprocess
import tempfile
import unittest

import support

TEMPLATES = os.path.join(os.path.dirname(support.BUNDLE_DIR), "templates")

STUBS = r'''
config_load() { :; }
config_foreach() { "$1" relay1; }
config_get_bool() { eval "$1=1"; }
config_get() {
    case "$3" in
    host) v=203.0.113.10 ;; remote_port) v=2401 ;; route) v=wan ;; port) v=8080 ;;
    *) v="$4" ;;
    esac
    eval "$1=\$v"
}
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_add_reload_trigger() { :; }
procd_set_param() { [ "$1" = command ] && { shift; printf '%s\n' "$@"; }; }
logger() { :; }
'''


def run_init(rel, tail, subst=None):
    """Source an init script with procd stubs and return the lines of the procd command."""
    with open(os.path.join(TEMPLATES, rel)) as f:
        src = f.read()
    for a, b in (subst or {}).items():
        src = src.replace(a, b)
    src = "".join(l for l in src.splitlines(True) if not l.startswith("#!") and not l.startswith(". /lib/functions.sh"))
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "init.sh")
        with open(path, "w") as f:
            f.write(STUBS + src + "\n" + tail + "\n")
        return subprocess.run(["sh", path], capture_output=True, text=True, check=True).stdout.splitlines()


class InitScripts(unittest.TestCase):
    def test_reverse_ssh_wan_uses_port_and_host_key_alias(self):
        out = run_init("reverse_ssh/reverse_ssh.init", "start_relay relay1")
        self.assertIn("HostKeyAlias=203.0.113.10", out)
        self.assertEqual(out[out.index("-p") + 1], "8080")

    def test_utri_socks_uses_port_and_host_key_alias(self):
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "utri-socks.conf")
            with open(conf, "w") as f:
                f.write("UTRI_ROUTER_ID=lab1\nUTRI_PORT=8080\nUTRI_HOST=203.0.113.10\n")
            out = run_init("utri-socks/utri-socks.init", "start_service", {"/etc/utri-socks.conf": conf})
        self.assertIn("HostKeyAlias=203.0.113.10", out)
        self.assertEqual(out[out.index("-p") + 1], "8080")


if __name__ == "__main__":
    unittest.main()
