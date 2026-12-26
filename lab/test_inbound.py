"""Run the real observer and embedded awk in isolation, without nft or root."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = r"C:\Program Files\Git\usr\bin\bash.exe" if os.name == "nt" else "bash"
OWNER = "0123456789abcdef" * 2
MOCKS = r"""
stat() { if [ "$mode" = unsafe ]; then echo 0:755; else echo 0:700; fi; }
jsonfilter() {
    if [ "$mode" = restart ] && [ -f frozen ]; then echo changed; else echo test; fi
}
sleep() { :; }
date() {
    if [ ! -f frozen ]; then echo 1700000000
    elif [ "$mode" = gap ]; then echo 1700000090
    else echo 1700000060; fi
}
nft() {
    echo "$*" >>calls
    case "$*" in
        '-f rules') cp rules captured; touch active;;
        '-f freeze') touch frozen;;
        'list chain inet perimeter_inbound owner_'*) [ -f active ] && [ "$mode" != foreign ];;
        'list table inet perimeter_inbound') [ -f active ];;
        'delete table inet perimeter_inbound') rm active;;
        '-nn -t list table inet perimeter_inbound')
            if [ "$mode" = broken ]; then grep -v 'update @a4p' rules; else cat rules; fi;;
        '-nn list table inet perimeter_inbound') cat fixture; [ "$mode" != failed ];;
        *) return 98;;
    esac
}
"""


def table(entries=(), extra=0):
    groups = {s + f + p: [] for s in 'ba' for f in '46' for p in 'px'}
    totals = dict(b=extra, a=0)
    for ip, proto, port, before, after in entries:
        for side, count in [('b', before), ('a', after)]:
            if not count:
                continue
            name = side + ('6' if ':' in ip else '4') + ('x' if port is None else 'p')
            key = f'{ip} . {proto}' + ('' if port is None else f' . {port}')
            groups[name].append(f'{key} timeout 2m expires 57s counter packets {count} bytes 99')
            totals[side] += count
    out = ['table inet perimeter_inbound {']
    for side, n in totals.items():
        out.append(f'counter seen_{side} {{\n packets {n} bytes 100\n}}')
    for name, rows in groups.items():
        out.append('set ' + name + ' {')
        if rows:
            out.append('elements = { ' + ',\n'.join(rows) + ' }')
        out.append('}')
    return '\n'.join(out + ['}', ''])


class Package(unittest.TestCase):
    def test_admin_only_sample(self):
        groups = json.loads((ROOT / 'files/inbound-acl.json').read_text())
        self.assertEqual(set(groups), {'perimeter-inbound'})
        group = groups['perimeter-inbound']
        self.assertEqual(set(group), {'description', 'write'})
        self.assertEqual(group['write'], {
            'ubus': {'file': ['read']},
            'file': {'/tmp/perimeter-inbound/current': ['read']},
        })

    def test_aggregate_only_reporter(self):
        groups = json.loads((ROOT / 'files/acl.json').read_text())
        self.assertEqual(set(groups), {'perimeter-review'})
        group = groups['perimeter-review']
        self.assertEqual(set(group), {'description', 'read'})
        self.assertEqual(group['read'], {
            'ubus': {'file': ['read']},
            'file': {prefix + '/perimeter-review/public/status.json': ['read']
                     for prefix in ('/var/run', '/tmp/run')},
        })

    def test_install_paths(self):
        lines = (ROOT / 'Makefile').read_text().splitlines()
        self.assertCountEqual([line.split() for line in lines if '/acl.d/' in line], [
            ['$(INSTALL_DATA)', './files/' + source, '$(1)/usr/share/rpcd/acl.d/' + dest]
            for source, dest in [('acl.json', 'perimeter-review.json'),
                                 ('inbound-acl.json', 'perimeter-inbound.json')]
        ])


class Observer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT / 'lab')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.work = self.base / 'state'
        self.work.mkdir()
        (self.base / 'wan').touch()
        (self.work / 'uuid').write_bytes((OWNER + '\n').encode())
        script = (ROOT / 'files/inbound.sh').read_text()
        for old, new in [('/tmp/perimeter-inbound', '"$PWD/state"'),
                         ('/proc/sys/kernel/random/uuid', 'uuid'),
                         ('/sys/class/net/', '../'),
                         ('/var/run/perimeter-review/public/status.json', '../status')]:
            self.assertIn(old, script)
            script = script.replace(old, new)
        (self.base / 'observer').write_bytes((MOCKS + script).encode())

    def invoke(self, mode='', wan='wan', success=True):
        env = {k: os.environ[k] for k in ('SystemRoot', 'TMP', 'TEMP') if k in os.environ}
        result = subprocess.run([BASH, '--posix', 'observer', wan, '--once'] if wan != '--stop'
                                else [BASH, '--posix', 'observer', wan], cwd=self.base,
                                capture_output=True, env=dict(env, mode=mode), timeout=15)
        self.assertEqual(result.stdout + result.stderr, b'')
        self.assertEqual(result.returncode == 0, success, (mode, result.returncode))

    def sample(self, fixture, expected, mode='', duration=60):
        (self.work / 'frozen').unlink(missing_ok=True)
        (self.work / 'fixture').write_bytes(fixture.encode())
        self.invoke(mode)
        current = self.work / 'current'
        self.assertEqual(current.read_text(), f'1 test 1700000000 {1700000000 + duration} {expected}\n')
        if os.name == 'posix':
            self.assertEqual(current.stat().st_mode & 0o777, 0o600)
        for item in ('owner', 'active', 'pid', 'rules', 'freeze', 'next'):
            self.assertFalse((self.work / item).exists(), item)

    def test_rank_and_stop(self):
        rows = [('192.0.2.1', 6, 443, 101, 101), ('192.0.2.1', 6, 80, 9, 6),
                ('2001:db8::1', 'udp', 53, 17, 10), ('2001:db8::2', 58, None, 2, 0),
                ('198.51.100.3', 'tcp', 443, 55, 55)]
        self.sample(table(rows), 'ok 3 12\n2001:db8::1 17 53 7\n192.0.2.1 6 80 3\n2001:db8::2 58 - 2')
        rules = (self.work / 'captured').read_text()
        self.assertEqual(rules.count('size 128;'), 8)
        self.assertEqual(rules.count('timeout 2m;'), 8)
        self.assertEqual(rules.count('iifname "wan"'), 16)
        self.assertNotRegex(rules, r'\b(drop|reject|log|queue|dnat|snat)\b')
        for hook in ('input', 'forward'):
            for prio in (-11, 1):
                self.assertIn(f'hook {hook} priority {prio};', rules)
        self.invoke(wan='--stop')
        self.assertFalse((self.work / 'current').exists())

    def test_empty_and_accepted(self):
        self.sample(table(), 'ok 0 0')
        self.sample(table([('203.0.113.7', 17, 53, 12, 12)]), 'ok 0 0')

    def test_limits(self):
        rows = [('192.0.2.4', 6, i, i, 0) for i in range(1, 129)]
        self.sample(table(rows), 'limited')
        self.sample(table(rows[:10]), 'ok 10 55' + ''.join(f'\n192.0.2.4 6 {i} {i}' for i in range(10, 2, -1)))
        self.sample(table(rows[:1], extra=1), 'limited')
        self.sample(table([('192.0.2.1', 6, 80, 3, 4)]), 'limited')

    def test_invalid(self):
        valid = table([('192.0.2.1', 6, 443, 2, 1)])
        for old, new in [('443', '65536'), ('192.0.2.1', '192.0.2.300'), ('set a6p', 'missing')]:
            self.sample(valid.replace(old, new), 'invalid')
        self.sample(valid, 'invalid', 'failed')
        self.sample(valid, 'mismatch', 'restart')
        self.sample(valid, 'mismatch', 'gap', 90)

    def test_invalid_ipv6(self):
        self.sample(table([('2001:::1', 6, 443, 2, 1)]), 'invalid')

    def test_valid_addresses(self):
        addresses = ['192.0.2.255', '2001:0DB8:0:1:2:3:4:ffff', '2001:db8::',
                     '::1', '::', '::ffff:192.0.2.1', '2001:db8:1:2:3:4:198.51.100.3']
        rows = [(ip, 6, 443, 8 - i, 1) for i, ip in enumerate(addresses)]
        self.sample(table(rows), 'ok 7 28' + ''.join(
            f'\n{ip} 6 443 {7-i}' for i, ip in enumerate(addresses)))

    def test_bad_key_suppresses_all_rankings(self):
        for ip in ('192.0.2.01', '192.0.2', '192.0.2.256', '192.0.2.1.1',
                   '2001::db8::1', '2001:db8:1:2:3:4:5', '2001:db8:1:2:3:4:5:6:7',
                   '2001:db8:1:2:3:4:5::6', '2001:db8::abcd0', '2001:db8::g',
                   '::ffff:192.0.2.256', '::ffff:192.0.2.01', '2001:db8:1:2:3:4:5:192.0.2.1',
                   '2001:db8:1:2:3:192.0.2.1', '::192.0.2.1:1'):
            with self.subTest(ip=ip):
                self.sample(table([('192.0.2.2', 6, 443, 8, 2), (ip, 17, 53, 1, 0)]), 'invalid')

    def test_unsafe_directory(self):
        self.invoke('unsafe', success=False)
        self.assertFalse((self.work / 'calls').exists())
        self.assertFalse((self.work / 'current').exists())

    def test_incomplete_layout(self):
        self.invoke('broken', success=False)
        for name in ('current', 'owner', 'active', 'pid'):
            self.assertFalse((self.work / name).exists())

    def test_foreign_owner(self):
        (self.work / 'owner').write_bytes((OWNER + '\n').encode())
        (self.work / 'active').touch()
        self.invoke('foreign', success=False)
        self.assertTrue((self.work / 'active').exists())
        self.assertNotIn('delete', (self.work / 'calls').read_text())

    def test_bad_interfaces(self):
        for wan in ('bad name', 'bad;name', '../wan', '-wan', 'w' * 16):
            self.invoke(wan=wan, success=False)
        self.assertFalse((self.work / 'calls').exists())


if __name__ == '__main__':
    unittest.main()
