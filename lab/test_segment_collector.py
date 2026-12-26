# SPDX-License-Identifier: GPL-2.0-only
"""Run one collector iteration with synthetic interfaces and shell stubs."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "files" / "collect.sh"
STUBS = r"""
uci() {
    [ "$*" = "-q get perimeter.main.extra_lans" ] || exit 2
    [ -n "$EXTRA" ] || return 1
    printf '%s\n' "$EXTRA"
}
nft() {
    echo "$*" >> calls
    case "$*" in
        "list table inet perimeter_review") return 1 ;;
        "-f -") cat > rules ;;
        "-j -a list table inet perimeter_review") echo snapshot ;;
        *) exit 2 ;;
    esac
}
chgrp() { :; }
sleep() { echo "$1"; exit 0; }
"""


class CollectorTest(unittest.TestCase):
    def collect(self, extra="", missing=None, invalid=False):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("wan", "br-lan", "br-iot"):
                if name != missing:
                    (root / name).mkdir()
            (root / "counters").write_text("stale")
            script = SCRIPT.read_text().replace("/var/run/perimeter-review", ".")
            script = script.replace("/sys/class/net/", "./")
            result = subprocess.run(
                ["sh", "-s", "--", "wan", "br-lan"], input=STUBS + script,
                cwd=root, env=dict(os.environ, EXTRA=extra), text=True,
                capture_output=True, timeout=3)
            if invalid:
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse((root / "calls").exists())
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            if missing:
                self.assertEqual(result.stdout.strip(), "15")
                self.assertFalse((root / "counters").exists())
                self.assertNotIn("-j", (root / "calls").read_text())
                return
            self.assertEqual(result.stdout.strip(), "300")
            self.assertEqual((root / "counters").read_text().strip(), "snapshot")
            return (root / "rules").read_text()

    def test_single_and_aggregate(self):
        single = self.collect()
        match = 'iifname "br-lan" oifname "wan"'
        self.assertIn(match + " ct state new counter name out_new", single)
        self.assertIn(match + " counter name out_bytes", single)
        self.assertEqual(single.count("create table"), 1)
        self.assertEqual(single.count("counter name in_before"), 2)
        self.assertEqual(single.count("counter name in_after"), 2)
        for hook in ("input", "forward"):
            for side, priority in (("before", -11), ("after", 1)):
                self.assertIn(f'chain {hook}_{side} {{\n\t\ttype filter hook {hook} priority {priority}; policy accept;', single)
        both = self.collect(" \tbr-iot \n")
        self.assertEqual(both, single.replace(match, 'iifname { "br-lan", "br-iot" } oifname "wan"'))
        self.assertEqual(both.count('iifname {'), 2)

    def test_reject_before_nft(self):
        for extra in ("wan", "br-lan", "br-iot\tbr-iot", "br-i*", ".", "..",
                      "br/iot", 'br-"iot', "x;id", "$(echo br-iot)", "x" * 16):
            with self.subTest(extra=extra):
                self.collect(extra, invalid=True)

    def test_missing_interface_removes_snapshot(self):
        for missing in ("wan", "br-lan", "br-iot"):
            with self.subTest(missing=missing):
                self.collect("br-iot", missing)


if __name__ == "__main__":
    unittest.main()
