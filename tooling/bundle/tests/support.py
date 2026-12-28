"""Shared helpers: import path, spec/secrets fixtures, CLI runner."""
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BUNDLE_DIR = os.path.dirname(HERE)
sys.path.insert(0, BUNDLE_DIR)
TESTDATA = os.path.join(BUNDLE_DIR, "testdata")
WRT_BUNDLE = os.path.join(BUNDLE_DIR, "wrt-bundle")

sys.path.insert(0, TESTDATA)
import importlib.machinery  # noqa: E402
import importlib.util  # noqa: E402

_loader = importlib.machinery.SourceFileLoader("make_secrets", os.path.join(TESTDATA, "make-secrets"))
_spec = importlib.util.spec_from_loader("make_secrets", _loader)
make_secrets = importlib.util.module_from_spec(_spec)
_loader.exec_module(make_secrets)

from wrtbundle import archive, render  # noqa: E402,F401


def golden_spec():
    with open(os.path.join(TESTDATA, "spec.json")) as f:
        return json.load(f)


def lte_spec():
    """The lab2-like spec: QMI modem, mwan3 failover, ts-exit priorities, ip rules, pinned routes."""
    with open(os.path.join(TESTDATA, "spec-lte.json")) as f:
        return json.load(f)


def wg_spec():
    """spec-lte plus the wg section."""
    with open(os.path.join(TESTDATA, "spec-wg.json")) as f:
        return json.load(f)


def minimal_spec():
    with open(os.path.join(TESTDATA, "spec-minimal.json")) as f:
        return json.load(f)


def secret_values():
    """Every secret string of the fake secret files (what must never be printed)."""
    vals = []
    for text in make_secrets.files().values():
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("-----"):
                vals.append(line)
    return sorted(set(vals))


class Workdir(unittest.TestCase):
    """A temp directory with a secrets directory and helpers."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wrt-bundle-test.")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.secrets = os.path.join(self.tmp, "secrets")
        make_secrets.write(self.secrets)

    def write_spec(self, spec, name="spec.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w") as f:
            json.dump(spec, f)
        return path

    def build(self, spec=None, carry_over=None):
        spec = spec if spec is not None else golden_spec()
        from wrtbundle.render import build_members
        from wrtbundle.spec import check_semantics
        check_semantics(spec)
        return build_members(spec, self.secrets, carry_over)

    def cli(self, *args):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        p = subprocess.run([sys.executable, WRT_BUNDLE] + list(args), capture_output=True, text=True, env=env)
        return p.returncode, p.stdout, p.stderr

    def cli_build(self, spec, out="out.tgz", extra=()):
        sp = self.write_spec(spec)
        return self.cli("build", "--spec", sp, "--secrets-dir", self.secrets, "--out", os.path.join(self.tmp, out), *extra)


def mutated(spec, *edits):
    """edits: (dotted path, value | DELETE)."""
    s = copy.deepcopy(spec)
    for path, value in edits:
        parts = path.split(".")
        cur = s
        for p in parts[:-1]:
            cur = cur[int(p)] if isinstance(cur, list) else cur[p]
        if value is DELETE:
            del cur[parts[-1]]
        elif isinstance(cur, list):
            cur[int(parts[-1])] = value
        else:
            cur[parts[-1]] = value
    return s


DELETE = object()
