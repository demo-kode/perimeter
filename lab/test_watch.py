"""Run watch.sh across synthetic intervals using only local fixture files."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = r'C:\Program Files\Git\usr\bin\bash.exe' if os.name == 'nt' else 'bash'
FW = """firewall.defaults=defaults
firewall.defaults.flow_offloading='0'
firewall.wan=zone
firewall.wan.input='REJECT'
firewall.private=redirect
firewall.private.dest_ip='192.0.2.44'
"""
LOGIN = 'dropbear[23]: Password auth succeeded for synthetic-private'
MOCK = r"""
n=0
date() { cat "$n/wall"; }
df() {
    if [ -f "$n/end" ]; then cp "$n/end" "$n/uptime"; fi
    cat "$n/df"
}
chgrp() { [ "$1" = perisense ]; }
nft() {
    echo nft >>"$n/calls"
    if [ "$6" = perimeter_inbound ]; then
        echo read >>"$n/reads"
        if [ -f "$n/retry" ] && [ -f "$n/recovered" ]; then
            cat "$n/recovered"
            return
        fi
    fi
    cat "$n/$6"
}
uci() {
    case "$3" in
        perimeter.main) echo perimeter.main.extra_lans=guest;;
        perimeter.main.extra_lans) cat "$n/extra";;
        perimeter.main.wan) cat "$n/configwan";;
        perimeter.main.lan) cat "$n/configlan";;
        firewall|upnpd) echo settings >>"$n/calls"; cat "$n/$3";;
        *) return 1;;
    esac
}
logread() {
    [ "$*" = "-l 128" ] || return 1
    echo logread >>"$n/calls"
    cat "$n/log"
}
sleep() {
    if [ "$1" = 1 ]; then
        echo retry >>"$n/retry"
        return
    fi
    [ "$1" = 60 ] || exit 12
    if [ -f watch ]; then cp watch "$n/result" || exit 13; fi
    echo delay >>"$n/delay"
    n=$((n+1))
    if [ ! -d "$n" ]; then rm -f watch; exit 0; fi
}
"""


def old_hooks(table):
    rows = []
    for hook in ('input', 'forward'):
        for side, priority in [('before', -11), ('after', 1)]:
            if table == 'fw4':
                rows.extend([f'chain {hook} {{', f'type filter hook {hook} priority 0; policy drop;', '}'])
                break
            suffix = side if table == 'perimeter_review' else side[0]
            rows.extend([f'chain {hook}_{suffix} {{', f'type filter hook {hook} priority {priority}; policy accept;'])
            if table == 'perimeter_review':
                rows.append(f'iifname "wan" counter name "in_{side}"')
                if hook == 'forward' and side == 'after':
                    for name in ('out_new', 'out_bytes'):
                        rows.append(f'iifname "lan" oifname "wan" counter name "{name}"')
            else:
                for key in ('4p', '4x', '6p', '6x'):
                    rows.append(f'iifname "wan" update @{suffix}{key} {{ counter }}')
            rows.append('}')
    return '\n'.join(rows) + '\n'


GUARDS = """chain perimeter_access {
    type filter hook input priority -10; policy accept;
    iifname "lo" return
    iifname != "lan" tcp dport { 22, 80, 443 } counter drop
    tcp dport { 22, 80, 443 } meta mark & 0x40000000 == 0 counter drop
}
chain perimeter_separate {
    type filter hook forward priority -10; policy accept;
    iifname "guest" oifname "lan" counter drop
    iifname "lan" oifname "guest" counter drop
}"""


def hooks(table):
    rows = [f'table inet {table} {{']
    if table == 'fw4':
        rows.append(GUARDS.replace('counter drop', 'counter packets 10 bytes 512 drop')
                    .replace('22, 80, 443', '443, 22, 80').replace('& 0x40000000 == 0', 'and 0x40000000 == 0x00000000'))
        for hook in ('input', 'forward'):
            rows.extend([f'chain {hook} {{', f'type filter hook {hook} priority 0; policy drop;',
                         'ct state established,related accept',
                         f'iifname "wan" jump {hook}_wan comment "!fw4: WAN traffic"', '}',
                         f'chain {hook}_wan {{', 'counter packets 3 bytes 200 drop', '}'])
    else:
        review = table == 'perimeter_review'
        for hook in ('input', 'forward'):
            for side, priority in [('before', -11), ('after', 1)]:
                suffix = side if review else side[0]
                rows.extend([f'chain {hook}_{suffix} {{',
                             f'type filter hook {hook} priority {priority}; policy accept;'])
                if review:
                    rows.append(f'iifname "wan" counter name "in_{side}"')
                    if hook == 'forward' and side == 'after':
                        prefix = 'iifname { "guest", "lan" } oifname "wan" '
                        rows.extend([prefix + 'ct state new counter name "out_new"',
                                     prefix + 'counter name "out_bytes"'])
                else:
                    for family, ip in [(4, 'ip'), (6, 'ip6')]:
                        prefix = f'iifname "wan" meta nfproto ipv{family} ct state invalid,new meta l4proto '
                        target = f'{{ udp, tcp }} counter name "seen_{suffix}" update @{suffix}{family}'
                        rows.append(prefix + target + f'p {{ {ip} saddr . meta l4proto . th dport counter }}')
                        rows.append(prefix + '!= ' + target + f'x {{ {ip} saddr . meta l4proto counter }}')
                rows.append('}')
    return '\n'.join(rows + ['}', ''])


def nested():
    listing = hooks('fw4').replace('priority 0; policy drop;', 'priority 0; policy accept;')
    listing = listing.replace('iifname "wan" jump', 'iifname { "guest2", "wan" } jump')
    for hook, exception in [('input', 'udp dport 68 accept'), ('forward', 'ct status dnat accept')]:
        listing = listing.replace('counter packets 3 bytes 200 drop',
                                  f'{exception}\njump deny_{hook}', 1)
    return listing.rstrip()[:-1] + """ct helper ftp {
    type "ftp" protocol tcp
}
chain deny_input {
    jump handle_reject
}
chain deny_forward {
    goto handle_reject
}
chain handle_reject {
    meta l4proto tcp counter packets 4 bytes 100 reject with tcp reset
    reject with icmpx type port-unreachable
}
}
"""


def stock(guards=True):
    listing = (ROOT / 'lab/fw4-stock.nft').read_text()
    return listing.rstrip()[:-1] + GUARDS + '\n}\n' if guards else listing


def named_stock(legacy=False):
    types = 'destination-unreachable, time-exceeded, echo-request, echo-reply'
    pairs = 'parameter-problem . no-route, parameter-problem . admin-prohibited'
    neighbors = 'nd-neighbor-solicit, nd-neighbor-advert'
    inbound = types + ', nd-router-solicit, nd-router-advert'
    if legacy:
        types += ', packet-too-big'
        inbound += ', packet-too-big, ' + neighbors
        inbound_pairs = pairs
    else:
        pairs = 'packet-too-big . no-route, ' + pairs
        inbound_pairs = pairs + ', nd-neighbor-solicit . no-route, nd-neighbor-advert . no-route'
    fw = stock()
    for numeric, symbolic in [
        ('1, 3, 128, 129, 133, 134', inbound),
        ('1, 3, 128, 129', types),
        ('2 . 0, 4 . 0, 4 . 1, 135 . 0, 136 . 0', inbound_pairs),
        ('2 . 0, 4 . 0, 4 . 1', '4 . 0, 4 . 1' if legacy else pairs),
    ]:
        assert fw.count('{ ' + numeric + ' }') == 1
        fw = fw.replace('{ ' + numeric + ' }', '{ ' + symbolic + ' }')
    return fw


def drop_helpers():
    fw = stock()
    for side, counts in [('from', '12 bytes 700'), ('to', '3 bytes 210')]:
        fw = fw.replace('reject_' + side + '_wan', 'drop_' + side + '_wan')
        fw = fw.replace(counts + ' jump handle_reject', counts + ' drop')
    return fw


class Layout(unittest.TestCase):
    """Exercise the packaged parser directly so each rule fault is isolated."""
    def check(self, table, listing, expected=1, extra='guest'):
        source = (ROOT / 'files/watch.sh').read_text()
        parser = source[source.index('layout_check() {'):source.index('\nhooks() {')]
        # Keep the expanded parser off the Windows command line.
        command = parser + '\nwan=wan; lan=lan; extra=$2; layout_check "$1" <<\'LISTING\'\n' + listing + '\nLISTING\n'
        result = subprocess.run([BASH, '--posix', '-s', '--', table, extra],
                                input=command.encode(), capture_output=True, timeout=10)
        self.assertEqual(result.returncode, expected, result.stderr)

    def test_stock(self):
        self.check('fw4', stock(False), 2, extra='')
        self.check('fw4', stock(), 0)
        alternatives = [
            ('ip6 daddr fe80::/10', 'ip6 saddr fc00::/6 ip6 daddr fc00::/6'),
            ('ip protocol igmp', 'meta nfproto ipv4 meta l4proto igmp'),
            ('130 . 0, 131 . 0, 132 . 0, 143 . 0',
             'mld-listener-query . 0, mld-listener-report . 0, mld-listener-done . 0, mld2-listener-report . 0'),
            ('tcp flags & (fin | syn | rst | ack) == syn', 'tcp flags syn / fin,syn,rst,ack'),
            ('established : accept, related : accept', 'invalid : drop, established : accept, related : accept'),
            ('iifname "wan"', 'iifname { "wan6", "wan" }'),
        ]
        for verb in ('add', 'offload'):
            alternatives.append(('iifname "lan" jump forward_lan',
                                 f'meta l4proto {{ tcp, udp }} flow {verb} @ft\niifname "lan" jump forward_lan'))
        for old, new in alternatives:
            with self.subTest(new=new):
                self.assertIn(old, stock())
                self.check('fw4', stock().replace(old, new), 0)

    def test_stock_tuples(self):
        self.check('fw4', named_stock(), 0)
        self.check('fw4', named_stock().replace('. no-route', '. 0'), 0)
        self.check('fw4', named_stock(legacy=True), 0)
        for fw, packet, neighbor in [(stock(), '2', '135'), (named_stock(), 'packet-too-big', 'nd-neighbor-solicit')]:
            before, forward = fw.split('chain forward_wan {')
            for side in ('input', 'forward'):
                with self.subTest(side=side, packet=packet):
                    parts = [before, forward]
                    i = int(side == 'forward')
                    code = packet + (' . 0' if packet == '2' else ' . no-route')
                    self.assertIn('{ ' + code, parts[i])
                    parts[i] = parts[i].replace('{ ' + code, '{ ' + packet + ' . 1')
                    self.check('fw4', 'chain forward_wan {'.join(parts))
            for key in ('icmpv6 type { ', 'icmpv6 type . icmpv6 code { '):
                extra = neighbor + (' . 0' if 'code' in key else '')
                self.check('fw4', before + 'chain forward_wan {' + forward.replace(key, key + extra + ', '))
        for old, new in [('135 . 0', '135 . 1'), ('136 . 0', '136 . 1'), ('143 . 0', '2 . 0'),
                         ('4 . 1', '130 . 0'), ('133, 134', '133, 143')]:
            self.check('fw4', stock().replace(old, new))

    def test_conditional_denials(self):
        for hook, zone in [('input', 'reject_from_wan'), ('forward', 'reject_to_wan')]:
            base = f'iifname "wan" jump {hook}_wan'
            no_fallback = stock().replace(base + '\n        jump handle_reject', base)
            for rule in ('tcp dport { 22, 80, 443 } counter packets 5 bytes 100 jump handle_reject',
                         'meta nfproto ipv4 udp dport 33434-33689 counter packets 1 bytes 80 reject',
                         'ip saddr 192.0.2.0/24 drop', 'ip6 saddr 2001:db8::/32 counter packets 0 bytes 0 drop'):
                with self.subTest(hook=hook, rule=rule):
                    fw = no_fallback.replace('jump ' + zone, rule)
                    self.check('fw4', fw, 0)
                    accept = fw.replace(f'hook {hook} priority 0; policy drop', f'hook {hook} priority 0; policy accept')
                    self.check('fw4', accept)
                    self.check('fw4', accept.replace(base, base + '\n        jump handle_reject'), 0)
                    self.check('fw4', fw.replace(rule, rule + '\n        accept'))
        for rule in ('tcp dport { 22, 22 } drop', 'tcp dport { 22, 999 } reject',
                     'udp dport 33434-33690 drop', 'ip saddr 192.0.2.0/33 drop',
                     'ip6 saddr 2001:db8::/129 drop', 'meta nfproto ipv4 ip6 saddr 2001:db8::/32 drop',
                     'tcp dport { 22, 443 } jump missing', 'ip saddr 192.0.2.0/24 accept'):
            with self.subTest(rule=rule):
                self.check('fw4', stock().replace('jump reject_from_wan', rule))

    def test_wan_management_reject(self):
        rule = 'tcp dport { 22, 23, 80, 443 } counter packets 4 bytes 240 jump handle_reject'
        fw = stock().replace('jump reject_from_wan', rule + '\n        jump reject_from_wan')
        self.check('fw4', fw, 0)
        self.check('fw4', fw.replace('22, 23, 80, 443', '443, 80, 22, 23'), 0)
        for ports in ('22, 23, 443', '22, 23, 80, 23', '22, 24, 80, 443', '22, 23, 80, 443, 500'):
            with self.subTest(ports=ports):
                self.check('fw4', fw.replace('22, 23, 80, 443', ports))
        for verdict in ('accept', 'jump missing', 'return'):
            self.check('fw4', fw.replace(rule, rule.replace('jump handle_reject', verdict)))
        # A management reject does not protect any other destination port.
        self.check('fw4', fw.replace('jump reject_from_wan', 'accept'))
        no_fallback = fw.replace('jump reject_from_wan', '').replace(
            'jump input_wan\n        jump handle_reject', 'jump input_wan').replace(
            'hook input priority 0; policy drop', 'hook input priority 0; policy accept')
        self.check('fw4', no_fallback)
        self.check('fw4', fw.replace('22, 80, 443', '22, 23, 80, 443'))

    def test_drop_helpers(self):
        fw = drop_helpers()
        self.check('fw4', fw, 0)
        base = 'iifname "wan" jump forward_wan'
        fw = fw.replace(base + '\n        jump handle_reject', base)
        self.check('fw4', fw, 0)
        self.check('fw4', fw.replace('hook forward priority 0; policy drop', 'hook forward priority 0; policy accept'))
        for old, new in [('12 bytes 700 drop', '12 bytes 700 accept'),
                         ('3 bytes 210 drop', '3 bytes 210 return'),
                         ('iifname "wan" counter', 'oifname "wan" counter'),
                         ('oifname "wan" counter', 'iifname "wan" counter'),
                         ('jump drop_from_wan', 'jump drop_to_wan')]:
            self.assertIn(old, fw)
            self.check('fw4', fw.replace(old, new))

    def test_stock_fallthrough(self):
        # Remove only the base forward reject. The zone reject covers WAN output alone.
        base = 'iifname "wan" jump forward_wan'
        fw = stock().replace(base + '\n        jump handle_reject', base)
        self.assertNotEqual(fw, stock())
        self.check('fw4', fw, 0)
        accept = fw.replace('hook forward priority 0; policy drop', 'hook forward priority 0; policy accept')
        self.check('fw4', accept)
        self.check('fw4', accept.replace(base, base + '\n        jump handle_reject'), 0)
        self.check('fw4', fw.replace(base, base + '\n        accept'))
        self.check('fw4', fw.replace(base, base + '\n        return'))

    def test_stock_modified(self):
        for old, new in [
            ('iif "lo"', 'iif "wan"'), ('related : accept', 'new : accept'),
            ('burst 50 packets return', 'burst 50 packets accept'),
            ('oifname "lan" counter', 'oifname "guest" counter'),
            ('oifname "lan" counter', 'counter'), ('udp dport 500', 'udp dport 501'),
            ('meta l4proto esp', 'meta l4proto tcp'), ('143 . 0', '143 . 1'),
            ('4 . 1', '4 . 7'), ('ip6 daddr fe80::/10', 'ip6 daddr ::/0'),
            ('iifname "wan" counter', 'oifname "wan" counter'),
            ('oifname "wan" counter', 'oifname "guest" counter'),
            ('jump reject_from_wan', 'jump reject_to_wan'),
            ('reject with icmpx type port-unreachable', 'accept'),
        ]:
            with self.subTest(old=old, new=new):
                self.assertIn(old, stock())
                self.check('fw4', stock().replace(old, new, 1))

    def test_old_incomplete_layouts(self):
        for table in ('fw4', 'perimeter_review', 'perimeter_inbound'):
            with self.subTest(table=table):
                self.check(table, f'table inet {table} {{\n' + old_hooks(table) + '}\n')
                self.check(table, hooks(table).rstrip()[:-1])
                self.check(table, hooks(table), 0)

    def mutations(self, table, changes):
        original = hooks(table)
        for old, new in changes:
            with self.subTest(old=old, new=new):
                self.assertIn(old, original)
                self.check(table, original.replace(old, new, 1))

    def test_fw4(self):
        self.mutations('fw4', [
            ('priority -10', 'priority 10'), ('hook forward priority -10', 'hook input priority -10'),
            ('iifname != "lan"', 'iifname "lan"'), ('443, 22, 80', '443, 22, 22'),
            ('0x40000000', '0x20000000'), ('512 drop', '512 accept'),
            ('iifname "guest" oifname "lan" counter packets 10 bytes 512 drop', ''),
            ('iifname "lan" oifname "guest" counter packets 10 bytes 512 drop', ''),
            ('jump input_wan', 'jump input_unknown'), ('jump forward_wan', 'accept'),
            ('counter packets 3 bytes 200 drop', ''), ('priority 0;', 'priority -1;'),
            ('iifname "wan"', 'iifname "other"'), ('chain perimeter_access', 'chain missing'),
            ('chain perimeter_separate', 'chain missing')])

    def test_denial_paths(self):
        fw = nested()
        self.check('fw4', fw, 0)
        self.check('fw4', fw.replace('established,related', '{ related, established }'), 0)
        for hook in ('input', 'forward'):
            jump = f'jump {hook}_wan'
            target = f'jump deny_{hook}'
            for replacement in ('accept', 'counter accept', 'return', 'jump missing',
                                f'jump {hook}_wan', 'accept\n' + target, 'jump empty'):
                with self.subTest(hook=hook, target=replacement):
                    self.check('fw4', fw.replace(target, replacement))
            for replacement in ('accept\n' + jump, 'counter accept\n' + jump, 'goto missing'):
                with self.subTest(hook=hook, dispatch=replacement):
                    self.check('fw4', fw.replace(jump, replacement))
        for replacement in ('accept', 'return', 'jump deny_input', 'goto handle_reject',
                            'meta l4proto tcp reject with tcp reset', 'jump nonexistent'):
            with self.subTest(helper=replacement):
                self.check('fw4', fw.replace('reject with icmpx type port-unreachable', replacement))
        for members in ('"other", "wan2"', '"wan", "wan"', '"wan*"'):
            self.check('fw4', fw.replace('"guest2", "wan"', members))

    def test_bounded_walk(self):
        fw = nested()
        extra = ''.join(f'chain hop{i} {{\njump hop{i+1}\n}}\n' for i in range(10))
        extra += 'chain hop10 {\ndrop\n}\n'
        self.check('fw4', fw.replace('jump deny_input', 'jump hop0').replace('chain deny_input', extra + 'chain deny_input'))
        self.check('fw4', fw.replace('udp dport 68 accept', 'udp dport 68 accept\n'*769))

    def test_aggregate(self):
        single = hooks('perimeter_review').replace('{ "guest", "lan" }', '"lan"')
        self.check('perimeter_review', single, 0, extra='')
        self.check('perimeter_review', single.replace('ct state new ', ''), extra='')
        self.check('perimeter_review', single.replace('counter name "out_new"',
                   'counter name "out_new"\n' + next(line for line in single.splitlines() if 'out_new' in line)), extra='')
        self.mutations('perimeter_review', [
            ('ct state new ', ''), ('ct state new', 'ct state established'),
            ('counter name "out_bytes"', 'ct state new counter name "out_bytes"'),
            ('"out_bytes"', '"out_new"'), ('"in_before"', '"in_after"'),
            ('iifname "wan"', 'oifname "wan"'), ('oifname "wan"', 'oifname "other"'),
            ('"guest", "lan"', '"guest", "guest"'), ('"guest", "lan"', '"guest", "other"'),
            ('"guest", "lan"', '"guest", "lan", "extra"'), ('{ "guest", "lan" }', '"lan"'),
            ('priority -11;', 'priority -1;'), ('hook input', 'hook forward')])

    def test_inbound(self):
        self.mutations('perimeter_inbound', [
            ('@b4p', '@b4x'), ('@a6x', '@b6x'), ('@b6p', '@b4p'),
            ('ip6 saddr', 'ip saddr'), ('ip saddr', 'ip daddr'), ('th dport', 'th sport'),
            ('"seen_b"', '"seen_a"'), ('!= { udp, tcp }', '{ udp, tcp }'),
            ('invalid,new', 'new'), ('meta nfproto ipv4', 'meta nfproto ipv6'),
            ('iifname "wan"', 'iifname "other"'), ('priority 1;', 'priority 0;')])
        listing = hooks('perimeter_inbound')
        rules = [line for line in listing.splitlines() if 'update @' in line]
        self.check('perimeter_inbound', listing.replace(rules[1], rules[0], 1))
        self.check('perimeter_inbound', listing.replace('invalid,new', '{ new, invalid }'), 0)


class Watcher(unittest.TestCase):
    def simulate(self, *steps):
        script = (ROOT / 'files/watch.sh').read_text()
        for old, new in [('/var/run/perimeter-review', '.'), ('/sys/class/net/', '$n/'),
                         ('/etc/nftables.d/85-perimeter-wired.nft', '"$n/guards"'),
                         ('/etc/config/upnpd', '"$n/upnpd"'), ('/proc/', '"$n"/')]:
            self.assertIn(old, script)
            script = script.replace(old, new)
        with tempfile.TemporaryDirectory(dir=ROOT / 'lab') as folder:
            base = Path(folder)
            for n, change in enumerate(steps):
                d = base / str(n)
                d.mkdir()
                inputs = {key: hooks(key) for key in ('fw4', 'perimeter_review', 'perimeter_inbound')}
                inputs.update(wan='', lan='', guest='', configlan='lan', configwan='wan',
                              extra='guest', guards=GUARDS, firewall=FW, log=LOGIN, uptime=str(100+n*60),
                              wall=str(1800000000+n*60), meminfo='MemAvailable: 16384 kB',
                              df='overlay 4000 2976 1024 74% /overlay',
                              stat=f'cpu {100+n*20} 0 0 {400+n*70} {n*10} 0 0 0')
                inputs.update(change)
                for key, content in inputs.items():
                    if content is not None:
                        (d / key).write_bytes((content + '\n').encode())
            (base / 'watch.sh').write_bytes((MOCK + script).encode())
            env = {k: os.environ[k] for k in ('SystemRoot', 'TMP', 'TEMP') if k in os.environ}
            result = subprocess.run([BASH, '--posix', 'watch.sh', 'wan', 'lan'], cwd=base,
                                    capture_output=True, env=env, timeout=60)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'', b''))
            self.assertEqual({p.name for p in base.iterdir() if p.is_file()}, {'watch.sh'})
            rows = []
            self.timing = []
            for n, step in enumerate(steps):
                d = base / str(n)
                def count(name):
                    path = d / name
                    return len(path.read_text().splitlines()) if path.exists() else 0
                self.assertEqual(count('delay'), 1)
                self.timing.append((count('reads'), count('retry')))
                if 'end' in step and float(step['end']) - (100+n*60) > 90:
                    self.assertFalse((d / 'result').exists())
                    rows.append(None)
                    continue
                raw = (d / 'result').read_bytes()
                self.assertLessEqual(len(raw), 256)
                self.assertRegex(raw, rb'^1( -?[0-9]+){20}\n$')
                row = list(map(int, raw.split()))
                if row[5]:
                    self.assertFalse((d / 'calls').exists())
                rows.append(row)
            return rows

    def test_drift_and_reversion(self):
        a, b, c, d, e, f = self.simulate(
            {}, dict(firewall=FW.replace('REJECT', 'DROP')),
            dict(firewall=FW.replace('192.0.2.44', '192.0.2.45')),
            dict(upnpd="upnpd.config.enabled='1'"),
            dict(firewall=FW.replace("'0'", "'1'")), {})
        self.assertEqual(a[6:11], [0, 0, 1, 0, 0])
        self.assertEqual(b[6:8], [1, 0])
        self.assertEqual(c[6:8], [2, 1])
        self.assertEqual(d[6:10], [2, 1, 1, 2])
        self.assertEqual(e[6:11], [1, 2, 1, 0, 1])
        self.assertEqual(f[6:8], [2, 2])

    def test_resources(self):
        a, b, c, d, e, f = self.simulate(
            {}, {}, dict(stat='cpu 210 0 0 480 10 0 0 0'),
            dict(meminfo='MemAvailable: 16383 kB'), dict(df='overlay 4000 2977 1023 74% /overlay'),
            dict(stat='', meminfo='', df=''))
        self.assertEqual(a[1:6], [16384, 1024, -1, 0, 0])
        self.assertEqual(b[3], 20)
        self.assertEqual(c[3], 90)
        for row in (c, d, e):
            self.assertEqual(row[5:11], [1, -1, -1, -1, -1, -1])
            self.assertEqual(row[12:15], [-1]*3)
            self.assertEqual(row[16:], [-1]*5)
        self.assertEqual(f[1:4], [-1]*3)
        self.assertEqual(f[16], 0)

    def test_coverage(self):
        a, b, c = self.simulate({}, dict(lan=None, fw4='',
            perimeter_review=hooks('perimeter_review').replace('-11;', '-1;'),
            perimeter_inbound=hooks('perimeter_inbound').replace('update @a6x', 'missing')),
            dict(firewall=FW + 'x'*65536, log='x'*32768))
        self.assertEqual(a[11:15], [1]*4)
        self.assertEqual(b[11:15], [0]*4)
        self.assertEqual(c[6:11], [-1]*5)
        self.assertEqual(c[16:], [-1]*5)

    def test_reference(self):
        fw = hooks('fw4')
        bare = 'table inet fw4 {\nchain input {' + fw.split('\nchain input {', 1)[1]
        rows = self.simulate(dict(guards=None, fw4=bare), {},
                             dict(fw4=fw.replace('3 bytes 200', '99 bytes 900')),
                             dict(fw4=fw.replace('established,related', 'established')),
                             dict(guards=None, fw4=bare), dict(fw4=bare),
                             dict(guards=GUARDS.replace('443', '444')), {})
        self.assertEqual([r[12] for r in rows], [-1, 1, 1, 0, 0, 0, 0, 1])

    def test_devices_and_turnover(self):
        listing = hooks('perimeter_inbound')
        frozen = '\n'.join(line for line in listing.splitlines() if 'update @' not in line)
        reverse = hooks('perimeter_review').replace('"guest", "lan"', '"lan", "guest"')
        rows = self.simulate(dict(perimeter_review=reverse), dict(perimeter_inbound=frozen),
                             dict(perimeter_inbound=None), {}, dict(extra='guest guest'),
                             dict(configwan='other'), dict(configlan='other'), dict(guest=None))
        self.assertEqual([r[11:15] for r in rows[:4]],
                         [[1, 1, 1, 1], [1, 1, 1, -1], [1, 1, 1, -1], [1, 1, 1, 1]])
        self.assertEqual([r[11:15] for r in rows[4:]], [[0, 0, 0, 0]]*4)

    def test_log_boundaries(self):
        lines = '\n'.join([LOGIN, 'dropbear[24]: Pubkey auth succeeded for synthetic-private',
                           'dropbear[25]: Bad password attempt for synthetic-private',
                           'uhttpd[80]: luci: accepted login for synthetic-private',
                           'uhttpd[81]: luci: failed login for synthetic-private'])
        rows = self.simulate({}, dict(log=lines), dict(log=lines), dict(log=lines+'\n'+lines),
                             dict(log='rotated'), dict(log=None), {}, dict(wall='1800000900'))
        self.assertEqual([r[16] for r in rows], [0, 1, 1, 0, 0, -1, 0, 0])
        self.assertEqual(rows[1][17:], [1]*4)
        self.assertEqual(rows[2][17:], [0]*4)
        self.assertEqual(rows[-1][15], 1)
        for row in rows:
            if row[16] != 1:
                self.assertEqual(row[17:], [-1]*4)

    def test_helper_reference(self):
        layout = nested()
        variants = [layout, layout.replace('4 bytes 100', '81 bytes 2345'),
                    layout.replace('port-unreachable', 'admin-prohibited'), layout]
        self.assertEqual([r[12] for r in self.simulate(*(dict(fw4=v) for v in variants))], [1, 1, 0, 1])

    def test_stock_reference(self):
        fw = stock()
        rows = self.simulate(dict(guards=None, fw4=stock(False)), dict(fw4=fw),
                             dict(fw4=fw.replace('5 bytes 600', '12 bytes 800')),
                             dict(fw4=fw.replace('counter packets 5 bytes 600 accept', 'accept')),
                             dict(fw4=fw.replace('oifname "lan"', 'oifname "guest"')),
                             dict(fw4=fw))
        self.assertEqual([r[12] for r in rows], [-1, 1, 1, 0, 0, 1])

    def test_drop_reference(self):
        fw = drop_helpers()
        variants = [fw, fw.replace('3 bytes 210', '500 bytes 6000'),
                    fw.replace('oifname "wan" counter packets 3 bytes 210 drop', 'oifname "wan" drop'),
                    fw.replace('12 bytes 700 drop', '12 bytes 700 accept'), fw]
        self.assertEqual([r[12] for r in self.simulate(*(dict(fw4=v) for v in variants))], [1, 1, 0, 0, 1])

    def test_retry(self):
        valid = hooks('perimeter_inbound')
        frozen = '\n'.join(line for line in valid.splitlines() if 'update @' not in line)
        rows = self.simulate({}, dict(perimeter_inbound=frozen, recovered=valid),
                             dict(perimeter_inbound=None, recovered=valid),
                             dict(perimeter_inbound=frozen), dict(perimeter_inbound=None),
                             dict(perimeter_inbound=frozen, meminfo='MemAvailable: 1024 kB'))
        self.assertEqual([r[14] for r in rows], [1, 1, 1, -1, -1, -1])
        self.assertEqual(self.timing, [(1, 0)] + [(2, 1)]*4 + [(0, 0)])

    def test_slow_pass(self):
        rows = self.simulate({}, dict(end='165.001'), {}, {}, dict(end='431'), {}, {})
        self.assertEqual(rows[1][4], 5001)
        self.assertEqual(rows[1][16:], [-1]*5)
        self.assertEqual([rows[n][5] for n in (2, 3, 5, 6)], [1, 0, 1, 0])
        self.assertIsNone(rows[4])
        self.assertEqual([rows[n][16] for n in (3, 6)], [0, 0])

    def test_log_capacity(self):
        full = '\n'.join([LOGIN] + [f'dropbear[{100+i}]: Bad password attempt' for i in range(127)])
        rows = self.simulate({}, dict(log=full), dict(log=full + '\nextra'), dict(log='new boundary'))
        self.assertEqual(rows[1][16:], [1, 0, 127, 0, 0])
        self.assertEqual([r[16:] for r in rows[2:]], [[0, -1, -1, -1, -1]]*2)


if __name__ == '__main__':
    unittest.main()
