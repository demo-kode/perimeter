# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the standalone source exporter and installed first-run command offline."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALL = {
    'configure-local.sh': ('BIN', 'usr/sbin/perimeter-setup'),
    'files/perimeter.init': ('BIN', 'etc/init.d/perimeter-review'),
    'files/perimeter.config': ('CONF', 'etc/config/perimeter'),
    'files/collect.sh': ('BIN', 'usr/libexec/perimeter-collect'),
    'files/watch.sh': ('BIN', 'usr/libexec/perimeter-watch'),
    'files/inbound.sh': ('BIN', 'usr/libexec/perimeter-inbound'),
    'files/dns-watch.sh': ('BIN', 'usr/libexec/perimeter-dns'),
    'files/menu.json': ('DATA', 'usr/share/luci/menu.d/perimeter-review.json'),
    'files/acl.json': ('DATA', 'usr/share/rpcd/acl.d/perimeter-review.json'),
    'files/inbound-acl.json': ('DATA', 'usr/share/rpcd/acl.d/perimeter-inbound.json'),
    'files/perimeter.js': ('DATA', 'www/luci-static/resources/view/perimeter.js'),
}
MANIFEST = set(INSTALL) | {
    'Makefile', 'src/go.mod', 'src/health.go', 'src/main_linux.go',
    'src/monitor.go', 'src/review.go', 'src/session.go', 'src/watch.go',
}


def standalone(root):
    source = root / 'standalone'
    for name in MANIFEST | {'tools/export-package.py'}:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, path)
    return source


def export(source, dest):
    return subprocess.run([sys.executable, '-I', '-B', str(source / 'tools/export-package.py'), str(dest)],
                          cwd=source.parent, capture_output=True, text=True, timeout=15)


class Package(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.src = standalone(self.root)
        self.dest = self.root / 'SDK package'

    def test_exact_export(self):
        for name in ('.git/config', '.artifacts/private.tgz', 'files/account.key', 'files/.env',
                     'tools/secret', 'src/watch_test.go', 'src/extra.go', 'lab/data', 'windows-service/app.exe'):
            path = self.src / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b'private decoy')
        result = export(self.src, self.dest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({p.relative_to(self.dest).as_posix() for p in self.dest.rglob('*')},
                         MANIFEST | {'files', 'src'})
        for name in MANIFEST:
            self.assertEqual((self.dest / name).read_bytes(), (ROOT / name).read_bytes())
            self.assertFalse((self.dest / name).samefile(self.src / name))

    def test_production_go_sources(self):
        # Discover new inputs before staging any synthetic extra.go decoy.
        production = {path.relative_to(ROOT).as_posix() for path in (ROOT / 'src').rglob('*.go')
                      if not path.name.endswith('_test.go')}
        result = export(self.src, self.dest)
        self.assertEqual(result.returncode, 0, result.stderr)
        exported = {path.relative_to(self.dest).as_posix() for path in self.dest.rglob('*.go')}
        self.assertEqual(production, exported)

    def test_existing_destination(self):
        self.dest.mkdir()
        self.assertNotEqual(export(self.src, self.dest).returncode, 0)
        self.assertFalse(list(self.dest.iterdir()))
        sentinel = self.dest / 'Makefile'
        sentinel.write_bytes(b'keep')
        self.assertNotEqual(export(self.src, self.dest).returncode, 0)
        self.assertEqual(sentinel.read_bytes(), b'keep')
        self.assertEqual(list(self.dest.iterdir()), [sentinel])

    def test_missing_and_hardlinked_inputs(self):
        for name in ('configure-local.sh', 'files/watch.sh', 'src/go.mod'):
            with self.subTest(name=name):
                path = self.src / name
                path.unlink()
                self.assertNotEqual(export(self.src, self.dest).returncode, 0)
                self.assertFalse(self.dest.exists())
                private = self.root / path.name
                private.write_bytes(b'private')
                os.link(private, path)
                self.assertNotEqual(export(self.src, self.dest).returncode, 0)
                self.assertFalse(self.dest.exists())
                path.unlink()
                shutil.copyfile(ROOT / name, path)

    def test_linked_parents(self):
        def link(path, target):
            if os.name == 'nt' and hasattr(Path, 'is_junction'):
                import _winapi
                _winapi.CreateJunction(str(target), str(path))
            else:
                path.symlink_to(target, target_is_directory=True)

        link(self.root / 'alias', self.root / 'standalone')
        self.assertNotEqual(export(self.src, self.root / 'alias' / 'new').returncode, 0)
        self.assertFalse((self.src / 'new').exists())
        (self.src / 'files').rename(self.root / 'real')
        link(self.src / 'files', self.root / 'real')
        self.assertNotEqual(export(self.src, self.dest).returncode, 0)
        self.assertFalse(self.dest.exists())

    def test_file_symlink(self):
        path = self.src / 'files/menu.json'
        private = self.root / 'private'
        path.rename(private)
        try:
            path.symlink_to(private)
        except OSError as exc:
            if getattr(exc, 'winerror', None) == 1314:
                self.skipTest('File symlink creation unavailable on this host')
            raise
        self.assertNotEqual(export(self.src, self.dest).returncode, 0)
        self.assertFalse(self.dest.exists())


def wiring(package):
    make = (package / 'Makefile').read_text()
    block = make.split('define Package/perimeter-review/install\n')[1].split('endef')[0]
    entries = re.findall(r'^\s*\$\(INSTALL_(BIN|CONF|DATA)\) \./(\S+) \$\(1\)/(\S+)$', block, re.M)
    return make, block, {src: (kind, dest) for kind, src, dest in entries}


STUBS = r"""
id() { echo 0; }
ifstatus() {
    case "$1" in wan) echo wan.20;; lan) echo br-main;; *) exit 90;; esac
}
jsonfilter() { [ "$2" = '@.l3_device' ] || exit 91; cat; }
ubus() {
    case "$CASE" in
        active) echo '{"instances":{"agent":{"running":true}}}';;
        pid) echo '{"instances":{"agent":{"pid":42}}}';;
        ubus_fail) return 1;;
        *) echo '{"triggers":[]}';;
    esac
}
nft() {
    [ "$*" = 'list tables' ] || exit 92
    echo 'table inet fw4'
    case "$CASE" in
        inbound) echo 'table inet "perimeter_inbound"';;
        review) echo 'table inet perimeter_review';;
        nft_fail) return 1;;
        malformed) echo incomplete;;
        late_table) if [ -e checked ]; then echo 'table inet perimeter_review'; fi;;
    esac
    : >checked
}
uci() {
    case "$*" in
        changes)
            case "$CASE" in
                pending) echo edits;;
                late_edits) if [ -e checked ]; then echo edits; fi;;
                uci_fail) return 1;;
            esac
            return 0;;
        '-q get perimeter.main.enabled') if [ "$CASE" = enabled ]; then echo 1; else echo 0; fi; return;;
        '-q get perimeter.main.cloud') if [ "$CASE" = cloud ]; then echo 1; else echo 0; fi; return;;
    esac
    [ "$1" = -t ] && [ -d "$2" ] || exit 93
    delta_path=$2
    shift 2
    case "$*" in
        '-q get perimeter.main.extra_lans') [ "$CASE" = previous ];;
        'commit perimeter')
            if [ "$CASE" = commit_fail ]; then return 1; fi
            cat "$delta_path/perimeter" >saved
            echo commit >>events;;
        set\ *|delete\ *)
            if [ "$CASE" = write_fail ] && [ "$2" = perimeter.main.enabled=1 ]; then return 1; fi
            echo "$*" >>"$delta_path/perimeter";;
        *) exit 94;;
    esac
}
cp() {
    [ "$CASE" != backup_fail ] || return 1
    cat "$1" >"$2"
    echo backup >>events
}
"""
SERVICE = """#!/bin/sh
echo "$1" >>events
[ "$CASE" != "$1" ]
"""


class GatewayGuide(unittest.TestCase):
    def setUp(self):
        guide = (ROOT / 'SETUP.md').read_text()
        self.blocks = re.findall(r'^```sh\n(.*?)^```$', guide, re.M | re.S)

    def block(self, marker):
        matches = [block for block in self.blocks if marker in block]
        self.assertEqual(len(matches), 1, marker)
        return matches[0]

    def check_commands(self, script, failure, expected):
        # No external commands on PATH. Record argv boundaries so unquoted
        # paths, extra flags and unexpected calls cannot pass unnoticed.
        mocks = r"""
PATH=/nonexistent
private=$(pwd -P)
record() {
    printf '%s' "$1" >>calls
    shift
    printf '|%s' "$@" >>calls
    printf '\n' >>calls
}
apk() {
    record apk "$@"
    case " $* " in
        *' verify '*) [ "$fail" != verify ];;
        *' add '*) [ "$fail" != add ];;
        *' update '*) [ "$fail" != update ];;
        *) return 99;;
    esac
}
stat() { record stat "$@"; }
sha256sum() {
    IFS= read -r line || return 98
    record sha256sum "$@" "$line"
    [ "$fail" != fingerprint ]
}
command() { record command "$@"; [ "$fail" != missing ]; }
"""
        with tempfile.TemporaryDirectory(prefix='private install ') as tmp:
            root = Path(tmp)
            code = mocks + '\nfail=' + failure + '\nprintf "%s" "$private" >cwd\n' + script
            result = subprocess.run([shutil.which('sh'), '-c', code], cwd=root, capture_output=True,
                                    env={k: os.environ[k] for k in ('SystemRoot', 'TEMP', 'TMP') if k in os.environ},
                                    timeout=10)
            private = (root / 'cwd').read_text()
            self.assertTrue(private.startswith('/') and ' ' in private)
            self.assertEqual((root / 'calls').read_text().splitlines(),
                             [line.replace('$private', private) for line in expected])
            self.assertEqual(result.returncode == 0, not failure, result.stderr)

    def test_feed_prerequisites(self):
        script = self.block('apk update')
        calls = ['apk|update', 'apk|add|firewall4|ca-bundle|coreutils-stat', 'stat|-c|%u|/tmp']
        for failure, count in [('', 3), ('update', 1), ('add', 2)]:
            with self.subTest(failure=failure):
                self.check_commands(script, failure, calls[:count])

    def test_verified_local_install(self):
        script = self.block('REPLACE_WITH_TRUSTED_SHA256')
        self.assertNotIn('--allow-untrusted', script)
        self.assertNotIn('/etc/apk', script)
        digest = 'ab' * 32
        script = script.replace('REPLACE_WITH_TRUSTED_SHA256', digest)
        script = script.replace('/tmp/perimeter-install', '$private')
        calls = [f'sha256sum|-c|-|{digest}  $private/keys/public-key.pem',
                 'apk|--keys-dir|$private/keys|verify|$private/perimeter.apk',
                 'apk|--keys-dir|$private/keys|--no-network|add|$private/perimeter.apk',
                 'command|-v|perimeter-setup']
        for failure, count in [('', 4), ('fingerprint', 1), ('verify', 2), ('add', 3), ('missing', 4)]:
            with self.subTest(failure=failure):
                self.check_commands(script, failure, calls[:count])


class Setup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        root = Path(folder.name).resolve()
        package = root / 'package'
        result = export(standalone(root), package)
        if result.returncode:
            raise AssertionError(result.stderr)
        cls.package = package

    def test_package_wiring(self):
        make, block, entries = wiring(self.package)
        self.assertEqual(entries, INSTALL)
        self.assertIn('$(call GoPackage/Package/Install/Bin,$(1))', block)
        dirs = {p for line in block.splitlines() if '$(INSTALL_DIR)' in line
                for p in re.findall(r'\$\(1\)/(\S+)', line)}
        for _, dest in entries.values():
            self.assertIn(dest.rsplit('/', 1)[0], dirs)
        self.assertRegex(make, r'(?m)^PKG_RELEASE:=8$')
        package = make.split('define Package/perimeter-review\n')[1].split('endef')[0]
        deps = re.findall(r'^\s*DEPENDS:=(.*)$', package, re.M)
        self.assertEqual(len(deps), 1)
        self.assertTrue({'$(GO_ARCH_DEPENDS)', '+firewall4', '+ca-bundle', '+coreutils-stat'}
                        .issubset(deps[0].split()), deps)
        self.assertIn('define Package/perimeter-review/conffiles\n/etc/config/perimeter\nendef', make)
        config = (self.package / 'files/perimeter.config').read_text()
        options = re.findall(r"^\s*option\s+(\w+)\s+'([^']*)'", config, re.M)
        self.assertEqual([v for k, v in options if k in ('enabled', 'cloud')], ['0', '0'])

    def setup_case(self, case, answers='\n\n\nENABLE\n', events=(), success=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('wan.20', 'br-main', 'guest', 'iot', 'lo', '-bad', 'abcdefghijklmnop'):
                (root / 'net' / name).mkdir(parents=True)
            (root / 'tmp').mkdir()
            # Model the Makefile's install macros. Redirect absolute router
            # paths and replace service executables before running setup.
            for src, (kind, dest) in wiring(self.package)[2].items():
                path = root / dest
                path.parent.mkdir(parents=True, exist_ok=True)
                data = (self.package / src).read_bytes()
                if src == 'configure-local.sh':
                    self.assertTrue(data.startswith(b'#!/bin/sh\n'))
                    body = data.decode().replace('/sys/class/net/', './net/')
                    for prefix in ('/usr/', '/tmp/', '/etc/'):
                        body = body.replace(prefix, '.' + prefix)
                    data = body.replace('set -eu\n', STUBS + '\nset -eu\n', 1).encode()
                elif src == 'files/perimeter.init':
                    data = SERVICE.encode()
                elif kind == 'BIN':
                    data = b'#!/bin/sh\necho unexpected >>events\nexit 95\n'
                path.write_bytes(data)
                path.chmod(0o755 if kind == 'BIN' else 0o600)
            config = (root / 'etc/config/perimeter').read_bytes()
            result = subprocess.run(['sh', '-c', 'PATH=./usr/sbin:$PATH; '
                                     '[ "$(command -v perimeter-setup)" -ef ./usr/sbin/perimeter-setup ] '
                                     '&& perimeter-setup'],
                                    input=answers.encode(), cwd=root, capture_output=True,
                                    env={'PATH': '/usr/bin:/bin', 'CASE': case,
                                         **{k: os.environ[k] for k in ('SystemRoot', 'TEMP', 'TMP') if k in os.environ}},
                                    executable=shutil.which('sh'), timeout=10)
            detail = (case, answers, result.stdout, result.stderr)
            self.assertEqual(result.returncode == 0, success, detail)
            log = root / 'events'
            self.assertEqual(log.read_text().splitlines() if log.exists() else [], list(events), detail)
            self.assertFalse(list((root / 'tmp').glob('perimeter-changes.*')), detail)
            backups = list((root / 'tmp').glob('perimeter-before.*'))
            if 'backup' in events:
                self.assertEqual(len(backups), 1)
                self.assertEqual(backups[0].read_bytes(), config)
            elif case != 'backup_fail':
                self.assertEqual(backups, [])
            saved = root / 'saved'
            self.assertEqual(saved.exists(), 'commit' in events)
            return (result.stdout + result.stderr).decode(), saved.read_text().splitlines() if saved.exists() else []

    def test_refusal(self):
        for case, reason in {
            'pending': 'pending UCI', 'late_edits': 'pending UCI',
            'enabled': 'Existing monitor', 'cloud': 'Existing monitor',
            'active': 'service instances', 'pid': 'service instances',
            'ubus_fail': 'Cannot check the Perimeter service', 'uci_fail': 'Cannot check pending',
            'inbound': 'must be unused', 'review': 'must be unused', 'late_table': 'must be unused',
            'nft_fail': 'Cannot read nftables', 'malformed': 'Check firewall4',
        }.items():
            with self.subTest(case=case):
                output, _ = self.setup_case(case)
                self.assertIn(reason, output)
                self.assertEqual('Type ENABLE' in output, case.startswith('late_'))

    def test_devices_and_cancel(self):
        for value in ('missing', 'lo', '.', '..', '-bad', 'a/b', '*', 'wan;id', 'abcdefghijklmnop', 'br-main'):
            with self.subTest(value=value):
                output, _ = self.setup_case('device', value + '\n\n\nENABLE\n')
                self.assertIn('distinct' if value == 'br-main' else 'Invalid', output)
        for extra in ('guest guest', 'wan.20', 'iot missing'):
            with self.subTest(extra=extra):
                self.setup_case('device', '\n\n' + extra + '\nENABLE\n')
        for answer in ('', 'enable', 'yes'):
            output, _ = self.setup_case('cancel', '\n\n\n' + answer + '\n', success=True)
            self.assertIn('Cancelled', output)

    def test_success(self):
        for case, extra in [('single', ''), ('previous', ''), ('multiple', 'iot guest')]:
            with self.subTest(case=case):
                output, saved = self.setup_case(case, '\n\n' + extra + '\nENABLE\n',
                                                ('backup', 'commit', 'enable', 'start'), True)
                self.assertIn('[wan.20]', output)
                self.assertIn('[br-main]', output)
                self.assertIn('review DNS', output)
                expected = ['set perimeter.main.wan=wan.20', 'set perimeter.main.lan=br-main']
                if extra:
                    expected.append('set perimeter.main.extra_lans=' + extra)
                elif case == 'previous':
                    expected.append('delete perimeter.main.extra_lans')
                self.assertEqual(saved, expected + ['set perimeter.main.cloud=0', 'set perimeter.main.enabled=1'])

    def test_failures(self):
        self.setup_case('backup_fail')
        for case in ('write_fail', 'commit_fail'):
            self.setup_case(case, events=('backup',))
        for case in ('enable', 'start'):
            events = ['backup', 'commit', 'enable']
            if case == 'start':
                events.append('start')
            output, _ = self.setup_case(case, events=events)
            self.assertIn('Settings saved', output)
            self.assertIn('backup', output)


if __name__ == '__main__':
    unittest.main(verbosity=2)
