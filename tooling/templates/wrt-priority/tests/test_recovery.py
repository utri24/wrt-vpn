import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / 'wrt-priority'

class RecoveryTest(unittest.TestCase):
    def run_scenario(self, body):
        source = SCRIPT.read_text()
        functions = source[source.index('trail() {'):source.index('# Is the tailnet peer')]
        with tempfile.TemporaryDirectory() as state:
            script = '''set -eu
cd "$1"
WINDOW=10 FAIL_STREAK=2 OK_STREAK=3 GOOD_RATIO=80
FLAKY_MIN_SAMPLES=5 FLAKY_RATIO=60 FAILBACK_OK=5 FAILBACK_RATIO=90
SCORE_MAX=5 SCORE_MIN=-3 FAST_INTERVAL=15
logger() { echo "$*" >> messages; }
date() { cat now; }
echo a > current
echo 0 > now
''' + functions + '''
current_of() { cat current; }
switch_to() { echo "$3" > current; echo "$4" >> switches; date +%s > "$1.last-switch"; }
''' + body
            return subprocess.run(['sh', '-c', script, 'test', state], text=True, capture_output=True)

    def test_blackout_recovery(self):
        result = self.run_scenario('''
for i in $(seq 1 10); do echo ok > tcp-a.probe; echo ok > tcp-b.probe; choose tcp a b; done
for i in $(seq 1 16); do echo fail > tcp-a.probe; echo fail > tcp-b.probe; choose tcp a b; done
for i in $(seq 1 20); do echo ok > tcp-a.probe; echo ok > tcp-b.probe; choose tcp a b; done
[ ! -f switches ] || { cat switches; exit 1; }
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_only_standby_recovers(self):
        result = self.run_scenario('''
for i in 1 2 3; do echo fail > tcp-a.probe; echo fail > tcp-b.probe; choose tcp a b; done
echo ok > tcp-b.probe; choose tcp a b
[ "$(cat current)" = b ]
[ "$(cat switches)" = recover ]
[ "$(grep -c wan-down messages)" = 1 ]
[ "$(grep -c wan-up messages)" = 1 ]
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_hard_failure_during_dwell(self):
        result = self.run_scenario('''
for i in $(seq 1 10); do echo ok > tcp-a.probe; echo ok > tcp-b.probe; choose tcp a b; done
echo fail > tcp-a.probe; choose tcp a b; choose tcp a b
[ "$(cat current)" = b ]
echo ok > tcp-a.probe; echo fail > tcp-b.probe; choose tcp a b; choose tcp a b
[ "$(cat current)" = a ]
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_real_flaky_ratio(self):
        result = self.run_scenario('''
for i in 1 2 3 4 5 6; do
  case "$i" in 1|3|5) r=fail;; *) r=ok;; esac
  echo "$r" > tcp-a.probe
  case "$i" in 2|4) echo fail > tcp-b.probe;; *) echo ok > tcp-b.probe;; esac
  choose tcp a b
done
[ "$(cat current)" = b ]
[ "$(cat switches)" = flaky ]
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

if __name__ == '__main__':
    unittest.main()
