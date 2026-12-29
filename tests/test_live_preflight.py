"""Offline live-helper preflight checks. Never enter the staging or network paths."""

import base64
from contextlib import redirect_stdout
import hashlib
from io import BytesIO, StringIO
import json
from pathlib import Path, PurePosixPath
import stat
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch


HERE = Path(__file__).parent
PAIRS = ('first', 'second')
with patch.object(sys, 'path', [str(HERE/'acceptance')] + sys.path), \
        patch.dict(sys.modules, requests=Mock(), multi_instance=Mock(PAIRS=PAIRS)):
    import live_transport_probe as probe
    import live_named as named


NOW = 1800000000
LABELS = ('XX#1', 'XX#2')
NAMES = ('xx-1.conf', 'xx-2.conf')
KEYS = [base64.b64encode(bytes([i])*32).decode() for i in range(1, 7)]
PRINTS = [hashlib.sha256(bytes([i])*32).hexdigest() for i in (1, 2)]


def record(i):
    return dict(profile=NAMES[i], status='valid', expires_at=NOW+3600,
                expiry_evidence=dict(kind='provider_record', observed_at=NOW-10,
                                     reference='proton-certificate-list'),
                credential_public_key_sha256=PRINTS[i])


def receipt(rows):
    raw = json.dumps(rows).encode()
    path = Mock()
    path.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000, st_nlink=1,
                                             st_size=len(raw), st_dev=1, st_ino=2, st_mtime_ns=3, st_ctime_ns=4)
    path.open.return_value = BytesIO(raw)
    return path


class ReceiptTests(unittest.TestCase):
    def test_proton_expiry_emits_only_public_key_digest_for_identity(self):
        args = SimpleNamespace(profile_action='proton-expiry', client_version=None, wireguard=NAMES)
        expiry = Mock(side_effect=[dict(expires_at=row['expires_at'], expiry_evidence=row['expiry_evidence'],
                                        credential_public_key=key)
                                   for row, key in zip((record(0), record(1)), KEYS)])
        output = StringIO()
        package = ModuleType('mole_pkg')
        package.__path__ = [str(HERE.parent/'mole_pkg')]
        modules = {
            'mole_pkg': package,
            'mole_pkg.config': Mock(),
            'mole_pkg.profile_resolver': Mock(),
            'mole_pkg.profiles': Mock(_read=Mock(return_value=b'synthetic input')),
            'mole_pkg.proton_expiry': Mock(wireguard_identity=Mock(side_effect=KEYS[:2]),
                                          lookup_from_proton=Mock(return_value=expiry)),
        }
        with patch.dict(sys.modules, modules), patch('time.time', return_value=NOW), redirect_stdout(output):
            sys.modules.pop('mole_pkg.profile_commands', None)
            from mole_pkg.profile_commands import cmd_profiles
            self.assertEqual(cmd_profiles(args), 0)
        self.assertEqual(json.loads(output.getvalue()), [record(0), record(1)])

    def setUp(self):
        for guard in (patch.object(probe, 'os', environ={}, getuid=lambda: 1000),
                      patch.object(probe.time, 'time', return_value=NOW)):
            guard.start()
            self.addCleanup(guard.stop)

    def test_missing_or_invalid_digest_is_not_evidence(self):
        for value in (None, 1, '0'*63, 'A'*64, 'z'*64, '0'*65):
            row = record(0)
            if value is None:
                del row['credential_public_key_sha256']
            else:
                row['credential_public_key_sha256'] = value
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                probe.expiry_receipt(receipt([row, record(1)]), NAMES)

    def test_receipt_binds_exact_basenames_in_arbitrary_order(self):
        sources = ('/first/West Profile.conf', '/second/other-name.conf')
        rows = [dict(record(i), profile=Path(source).name) for i, source in enumerate(sources)]
        checked = probe.expiry_receipt(receipt(rows[::-1]), sources)
        self.assertEqual([checked[source][2] for source in sources], PRINTS)

    def test_duplicate_source_basenames_and_duplicate_rows_are_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'duplicate'):
            probe.expiry_receipt(receipt([record(0), record(1)]), ('a/shared.conf', 'b/shared.conf'))
        with self.assertRaises(RuntimeError):
            probe.expiry_receipt(receipt([record(0), record(0)]), NAMES)

    def test_reject_changed_size_even_when_extra_bytes_are_whitespace(self):
        path = receipt([record(0), record(1)])
        path.open.return_value = BytesIO(path.open.return_value.getvalue() + b' '*16385)
        with self.assertRaises(RuntimeError):
            probe.expiry_receipt(path, NAMES)

    def test_out_of_range_observation_is_rejected_without_numeric_conversion(self):
        probe.time.time.return_value = float(NOW)
        for value in (10**400, NOW+1, NOW-86400, True):
            row = record(1)
            row['expiry_evidence']['observed_at'] = value
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                probe.expiry_receipt(receipt([record(0), row]), NAMES)


class TrackerTests(unittest.TestCase):
    def test_named_client_must_not_compete_for_the_lease_or_discover_peers(self):
        prefs = dict(listen_port=41789, upnp=False, dht=False, pex=False, lsd=False)
        named.verify_test_client(prefs, 41789)
        for field in ('dht', 'pex', 'lsd', 'upnp', 'listen_port'):
            for value in (True, None):
                with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                    named.verify_test_client(dict(prefs, **{field: value}), 41789)
        with self.assertRaises(RuntimeError):
            named.verify_test_client(prefs, 41790)

    def test_uses_effective_ids_inside_both_qbit_namespaces(self):
        with patch.object(named, 'Path') as path, patch.object(named, 'call') as call:
            path.return_value.read_text.return_value = 'Uid:\t9\t101\t9\t101\nGid:\t8\t202\t8\t202\n'
            call.return_value.stdout = '8.8.8.8 STREAM\n'
            call.return_value.returncode = 0
            self.assertTrue(named.tracker_dns((11, 22)))
            path.assert_called_once_with('/proc/22/status')
            call.assert_called_once_with(
                'nsenter', '--target', '22', '--mount', '--net', '--', 'setpriv',
                '--reuid=101', '--regid=202', '--clear-groups', '--no-new-privs',
                '--bounding-set=-all', 'getent', 'ahostsv4', named.TRACKER, timeout=6, check=False)

    def test_unresolved_name_is_distinct_from_failure_to_run_client_check(self):
        with patch.object(named, 'Path') as path, patch.object(named, 'call') as call:
            path.return_value.read_text.return_value = 'Uid: 9 101 9 101\nGid: 8 202 8 202'
            call.return_value.stdout = ''
            call.return_value.returncode = 2
            self.assertFalse(named.tracker_dns((11, 22)))
            call.return_value.returncode = 1
            with self.assertRaises(RuntimeError):
                named.tracker_dns((11, 22))

    def test_does_not_fall_back_to_root(self):
        for status in ('', 'Uid: 1 0 1 1\nGid: 2 2 2 2', 'Uid: 1 1 1 1\nGid: 2 0 2 2'):
            with self.subTest(status=status), patch.object(named, 'Path') as path, \
                    patch.object(named, 'call') as call:
                path.return_value.read_text.return_value = status
                call.return_value.stdout = '8.8.8.8 STREAM\n'
                with self.assertRaises(RuntimeError):
                    named.tracker_dns((11, 22))
                call.assert_not_called()


class StandaloneResolverTests(unittest.TestCase):
    def setUp(self):
        self.modes = modes = {'/etc/resolv.conf': stat.S_IFREG | 0o644,
                              '/etc/nsswitch.conf': stat.S_IFREG | 0o644}
        self.contents = contents = {}

        class MemoryPath(PurePosixPath):
            """Only the probe's synthetic files, with creation masked by 077."""
            def lstat(self):
                if str(self) not in modes:
                    raise FileNotFoundError(str(self))
                return SimpleNamespace(st_mode=modes[str(self)])

            def mkdir(self, mode=0o777, parents=False, exist_ok=False):
                if parents and str(self.parent) not in modes:
                    self.parent.mkdir(parents=True)
                modes[str(self)] = stat.S_IFDIR | (mode & 0o700)

            def write_text(self, text):
                contents[str(self)] = text
                modes[str(self)] = stat.S_IFREG | 0o600

            def chmod(self, mode):
                modes[str(self)] = stat.S_IFMT(modes[str(self)]) | mode

            def read_text(self):
                return contents[str(self)]

        self.scratch = MemoryPath('/scratch')
        self.root = self.scratch/'0'
        for guard in (patch.object(probe, 'Path', MemoryPath), patch.object(probe, 'TMP', self.scratch),
                      patch.object(probe, 'os'), patch.object(probe, 'command'),
                      patch.object(probe, 'unshare'), patch.object(probe, 'root_snapshot'),
                      patch.object(probe, 'begin_tunnel'), patch.object(probe, 'mappings', return_value=('', 1, 60)),
                      patch.object(probe, 'qbit_session', return_value=(Mock(pid=22, poll=Mock(return_value=None)), None)),
                      patch.object(probe, 'requests', RequestException=OSError), patch.object(probe, 'put_json'),
                      patch.object(probe, 'time', monotonic=lambda: 1)):
            guard.start()
            self.addCleanup(guard.stop)
        probe.os.stat.side_effect = [SimpleNamespace(st_ino=n) for n in (1, 2)]
        probe.os.statvfs.return_value = SimpleNamespace(f_blocks=1, f_frsize=4096)
        probe.command.return_value = 'tmpfs'
        probe.private_ram()
        probe.os.stat.side_effect = None
        probe.command.reset_mock()

    def worker(self, status):
        self.contents['/proc/22/status'] = status
        # Stop at the resolver: even a successful lookup needs a public answer.
        probe.command.return_value = '127.0.0.1 STREAM\n'
        with patch.object(probe, 'configure_mounts'):
            self.assertEqual(probe.worker(Mock(), Mock(), (), 0, (), 1, 2), 2)
        self.assertEqual(probe.put_json.call_args.args[1]['error'], 'qbittorrent-resolver')

    def test_worker_uses_effective_qbit_ids_after_namespace_checks(self):
        self.worker('Uid: 9 101 9 101\nGid: 8 202 8 202\n')
        probe.command.assert_called_once_with(
            'setpriv', '--reuid=101', '--regid=202', '--clear-groups', '--no-new-privs',
            '--bounding-set=-all', 'getent', 'ahostsv4', probe.TRACKER, timeout=5)
        self.assertEqual(stat.S_IMODE(self.modes[str(self.scratch)]), 0o755)
        self.assertEqual(stat.S_IMODE(self.modes[str(self.root)]), 0o755)

    def test_missing_or_invalid_effective_identity_never_runs_getent(self):
        for status in ('', 'Uid: 1 0 1 1\nGid: 2 2 2 2', 'Uid: 1 1 1 1\nGid: 2 0 2 2',
                       'Uid: 1 1 1 1\nGid: 2 4294967295 2 2', 'Uid: 1 1 1 1\nGid: 2 x 2 2'):
            with self.subTest(status=status):
                self.worker(status)
                probe.command.assert_not_called()

    def test_private_run_and_sanitized_files_are_readable_under_restrictive_umask(self):
        self.root.mkdir()
        for target in ('/run/resolvconf/resolv.conf', '/run/systemd/resolve/stub-resolv.conf',
                       '/run/systemd/resolve/resolv.conf'):
            for link in (target, '..'+target):
                with self.subTest(link=link):
                    self.modes['/etc/resolv.conf'] = stat.S_IFLNK
                    probe.os.readlink.return_value = link
                    probe.configure_mounts(self.root)
                    runtime = self.root/'runtime'
                    resolver = runtime/target[len('/run/'):]
                    self.assertEqual(self.contents[str(resolver)],
                                     'nameserver '+probe.GATEWAY+'\noptions timeout:1 attempts:2\n')
                    self.assertEqual(stat.S_IMODE(self.modes[str(resolver)]), 0o644)
                    for directory in resolver.parents:
                        if directory == self.root:
                            break
                        self.assertEqual(stat.S_IMODE(self.modes[str(directory)]), 0o755)
                    self.assert_private_mounts()

    def assert_private_mounts(self):
        mounts = {c.args[-1]: c.args[-2] for c in probe.command.call_args_list}
        self.assertEqual(mounts['/run'], str(self.root/'runtime'))
        nss = mounts['/etc/nsswitch.conf']
        self.assertEqual(self.contents[nss], 'passwd: files\ngroup: files\nhosts: files dns\n')
        self.assertEqual(stat.S_IMODE(self.modes[nss]), 0o644)
        for path in ('/home', '/var/lib', '/root'):
            self.assertEqual(mounts[path], str(self.root/'empty'))
        self.assertNotIn('/data', mounts)

    def test_regular_resolver_is_covered_without_requiring_a_data_mount(self):
        self.root.mkdir()
        probe.configure_mounts(self.root)
        self.assert_private_mounts()
        source, = [c.args[-2] for c in probe.command.call_args_list if c.args[-1] == '/etc/resolv.conf']
        self.assertEqual(self.contents[source], 'nameserver '+probe.GATEWAY+'\noptions timeout:1 attempts:2\n')
        self.assertEqual(stat.S_IMODE(self.modes[source]), 0o644)
        probe.os.readlink.assert_not_called()

    def test_other_top_level_data_directories_remain_hidden_when_present(self):
        self.root.mkdir()
        entries = [SimpleNamespace(name=name, path='/'+name, is_dir=Mock(return_value=directory))
                   for name, directory in (('data', True), ('archive', True), ('usr', True),
                                           ('tmp', True), ('link', False))]
        probe.os.scandir.return_value.__enter__.return_value = entries
        probe.configure_mounts(self.root)
        mounts = {c.args[-1]: c.args[-2] for c in probe.command.call_args_list}
        for path in ('/data', '/archive'):
            self.assertEqual(mounts.get(path), str(self.root/'empty'))
        for path in ('/usr', '/tmp', '/link'):
            self.assertNotIn(path, mounts)
        entries[-1].is_dir.assert_called_once_with(follow_symlinks=False)

    def test_worker_rechecks_layout_before_tunnel_if_system_resolver_changed(self):
        self.modes['/etc/resolv.conf'] = stat.S_IFLNK
        probe.os.readlink.return_value = '/outside'
        self.assertEqual(probe.worker(Mock(), Mock(), (), 0, (), 1, 2), 2)
        probe.begin_tunnel.assert_not_called()
        probe.mappings.assert_not_called()
        probe.command.assert_not_called()

    def test_unsupported_layout_fails_before_inventory_mounts_or_tunnels(self):
        for path, mode, link in (('/etc/resolv.conf', stat.S_IFIFO, None),
                                 ('/etc/resolv.conf', stat.S_IFLNK, '/run/other/resolv.conf'),
                                 ('/etc/resolv.conf', stat.S_IFLNK, '../run/resolvconf/../other/resolv.conf'),
                                 ('/etc/nsswitch.conf', stat.S_IFLNK, '/outside')):
            with self.subTest(path=path, link=link), patch.dict(self.modes, {path: mode}), \
                    patch.object(probe, 'check_pair', side_effect=StagingReached), \
                    patch.object(probe, 'private_ram', side_effect=StagingReached):
                probe.os.readlink.return_value = link
                with self.assertRaisesRegex(RuntimeError, 'resolver|nsswitch'):
                    probe.run_pair([])
                probe.root_snapshot.assert_not_called()
                probe.check_pair.assert_not_called()
                probe.private_ram.assert_not_called()
                probe.command.assert_not_called()


class StagingReached(AssertionError):
    """Stop immediately before the first staging operation."""


class NamedStartTests(unittest.TestCase):
    def test_isolated_start_rechecks_both_profiles_after_configuration(self):
        for soak, window in ((False, 180), (True, 1340)):
            policy = {name: dict(candidate=dict(entry_ip='192.0.2.1', expires_at=NOW+window+5),
                                 observed_at=NOW-10) for name in PAIRS}
            policy[PAIRS[0]]['candidate']['expires_at'] = NOW+3600
            files = {}

            def path(name):
                return files.setdefault(name, MagicMock())

            path('/run/qa-live-soak').is_file.return_value = soak
            with self.subTest(soak=soak), patch.dict(sys.modules, {'mole_pkg.instance': Mock()}), \
                    patch.object(named, 'INPUT') as inputs, patch.object(named, 'Path', path), \
                    patch.object(named, 'safe'), patch.object(named, 'configure') as configure, \
                    patch.object(named, 'call'), patch.object(named, 'threading'), \
                    patch.object(named, 'TRANSIT', dict.fromkeys(PAIRS)), patch.object(named, 'ctl') as ctl, \
                    patch.object(named, 'units', return_value=('a', 'b')), patch.object(named, 'local', return_value=()), \
                    patch.object(named.time, 'time', return_value=NOW) as clock, redirect_stdout(StringIO()):
                inputs.__truediv__.return_value.read_text.return_value = json.dumps(policy)
                configure.side_effect = lambda *_: setattr(clock, 'return_value', NOW+10)
                ctl.side_effect = lambda action, *_: '0' if action == 'show' else None
                with patch.object(named, 'check_live', side_effect=StagingReached), \
                        self.assertRaisesRegex(RuntimeError, 'expiry'):
                    named.orchestrate_live()
                ctl.assert_not_called()
                path('/etc/mole/nsswitch-qbittorrent.conf').chmod.assert_called_once_with(0o644)
                for name in PAIRS:
                    resolver = path('/etc/netns/mole-i-'+name)/'resolv.conf'
                    resolver.write_text.assert_called_once_with(
                        'nameserver 10.2.0.1\noptions timeout:1 attempts:2\n')
                    resolver.chmod.assert_called_once_with(0o644)


class LivePreflight(unittest.TestCase):
    def setUp(self):
        self.inodes = {'/proc/self/ns/net': '100', '/run/netns/vpn': '200',
                       '/run/netns/mole-i-third': '300', '/proc/44/ns/net': '400'}
        self.active = dict(zip(self.inodes, KEYS[2:]))
        self.namespaces = '100 1\n200 22\n400 44\n'
        self.profiles = [('8.8.8.'+str(i+1), '10.0.0.1/32', KEYS[i+2], KEYS[i+4], KEYS[i])
                         for i in range(2)]
        self.rows = [record(0), record(1)]
        self.raw = {}
        for label, (endpoint, address, private, peer, _) in zip(NAMES, self.profiles):
            self.raw[label] = (f'[Interface]\nAddress={address}\nPrivateKey={private}\n'
                               f'[Peer]\nPublicKey={peer}\nEndpoint={endpoint}:51820\n')
        for guard in (patch.object(probe, 'command', side_effect=self.command),
                      patch.object(probe, 'root_snapshot'), patch.object(named, 'root_snapshot'),
                      patch.object(probe, 'resolver_layout', return_value=None),
                      patch.object(probe, 'os', environ={}, getuid=lambda: 1000),
                      patch.object(probe.time, 'time', return_value=NOW),
                      patch.object(probe.time, 'monotonic', return_value=1000),
                      patch.object(probe, 'private_ram', side_effect=StagingReached),
                      patch.object(named, 'os', getuid=lambda: 1000, geteuid=lambda: 1000),
                      patch.object(named, 'tempfile', TemporaryDirectory=Mock(side_effect=StagingReached))):
            guard.start()
            self.addCleanup(guard.stop)

    def command(self, *args, **kwargs):
        privileged = args[:2] == ('sudo', '-n')
        cmd = args[2:] if privileged else args
        if cmd[:3] == ('ip', 'netns', 'list'):
            return 'vpn (id: 0)\nmole-i-third\n'
        if cmd[0] == 'lsns':
            return self.namespaces
        if cmd[:2] == ('stat', '-Lc'):
            return ''.join(self.inodes[path]+'\n' for path in cmd if path.startswith('/'))
        if cmd[-4:] == ('wg', 'show', 'all', 'public-key'):
            path = next((s[6:] for s in cmd if s.startswith('--net=')), '/proc/self/ns/net')
            return 'wg0\t' + self.active[path] + '\n'
        if cmd[0] == 'timedatectl':
            return 'yes'
        if cmd[:2] == ('stat', '-f'):
            return 'tmpfs'
        if cmd[0] == 'stat' and privileged:
            return f'{NOW-20} {NOW-20} {len(self.raw[cmd[-1]])} 8180 1 2'
        if cmd[0] == 'dd' and privileged:
            return self.raw[cmd[1][3:]].encode()
        if cmd == ('wg', 'pubkey'):
            return next(row[4] for row in self.profiles if row[2]+'\n' == kwargs['user_input'])
        raise AssertionError('unexpected preflight command')

    def transport(self):
        evidence = probe.expiry_receipt(receipt(self.rows), NAMES)
        staging = [(label, 'XX', *evidence[name]) for label, name in zip(LABELS, NAMES)]
        probe.run_pair(self.profiles, staging)

    def supervisor(self, names=NAMES, *, soak=False, labels=LABELS):
        args = [value for label, name in zip(labels, names) for value in (label, 'XX', name)]
        with patch.dict(sys.modules, live_transport_probe=probe, requests=Mock()), \
                patch.object(named, 'Path') as path:
            path.return_value.__truediv__.return_value.stat.return_value.st_uid = 1000
            named.supervise(receipt(self.rows), args, soak=soak)

    def staged(self, names, *, labels=LABELS):
        args = [value for label, name in zip(labels, names) for value in (label, 'XX', name)]
        with patch.object(probe, 'profile', side_effect=self.profiles) as read:
            try:
                probe.run_staged(receipt(self.rows), args)
            finally:
                if read.called:
                    self.assertEqual([c.args for c in read.call_args_list],
                                     [(Path(name), NOW-10) for name in names])

    def test_live_entries_use_supplied_filenames_and_bind_each_digest(self):
        paths = ('/first/custom A.conf', '/second/Beta.conf')
        self.raw = dict(zip(paths, self.raw.values()))
        self.rows = [dict(record(i), profile=Path(path).name) for i, path in enumerate(paths)]
        self.rows.reverse()
        for entry in (self.supervisor, self.staged):
            with self.subTest(entry=entry.__name__), self.assertRaises(StagingReached):
                entry(paths)
        self.rows[0]['credential_public_key_sha256'] = PRINTS[0]
        for entry in (self.supervisor, self.staged):
            with self.subTest(entry=entry.__name__), self.assertRaisesRegex(RuntimeError, 'credential'):
                entry(paths)

    def test_synthetic_server_filenames_do_not_authorize_different_sources(self):
        for paths in (('other-a.conf', 'other-b.conf'), ('a/shared.conf', 'b/shared.conf')):
            self.raw.update(zip(paths, (self.raw[name] for name in NAMES)))
            for entry in (self.supervisor, self.staged):
                with self.subTest(paths=paths, entry=entry.__name__), self.assertRaises(RuntimeError):
                    entry(paths)

    def test_live_labels_match_regional_import_names(self):
        for entry in (self.supervisor, self.staged):
            with self.subTest(entry=entry.__name__), self.assertRaises(StagingReached):
                entry(NAMES, labels=('XX-NW#1', 'XX-EAST-1#2'))
            with self.subTest(entry=entry.__name__), self.assertRaisesRegex(RuntimeError, 'labels'):
                entry(NAMES, labels=('XX-#1', 'XX#2'))

    def test_duplicate_server_names_are_rejected_even_for_independent_clients(self):
        for entry in (self.supervisor, self.staged):
            with self.subTest(entry=entry.__name__), self.assertRaises(RuntimeError):
                entry(NAMES, labels=(LABELS[0], LABELS[0]))

    def test_mode_specific_expiry_covers_the_entire_outer_timeout(self):
        for soak, window in ((False, 180), (True, 1340)):
            self.rows[1]['expires_at'] = NOW+window
            with self.subTest(soak=soak), self.assertRaisesRegex(RuntimeError, 'expiry'):
                self.supervisor(soak=soak)
            self.rows[1]['expires_at'] += 1
            with self.subTest(soak=soak), self.assertRaises(StagingReached):
                self.supervisor(soak=soak)
        self.rows[1]['expires_at'] = NOW+120
        with self.assertRaisesRegex(RuntimeError, 'expiry'):
            self.transport()

    def test_complete_inventory_including_processless_named_and_foreign_namespaces(self):
        self.assertEqual(probe.active_peers(), set(KEYS[2:]))
        self.assertFalse(any('docker' in call.args for call in probe.command.call_args_list))

    def test_incomplete_or_ambiguous_inventory_fails_closed(self):
        for listing in ('', '100 1\n400\n', '100 1\n400 bogus\n', '100 1\n401 44\n'):
            self.namespaces = listing
            with self.subTest(listing=listing), self.assertRaises(RuntimeError):
                probe.active_peers()

    def test_malformed_key_is_not_silently_ignored(self):
        self.active['/proc/44/ns/net'] = 'invalid'
        with self.assertRaises(RuntimeError):
            probe.active_peers()

    def test_inventory_change_during_scan_stops_both_helpers(self):
        def changing_inventory(*args, **kwargs):
            if args[-4:] == ('wg', 'show', 'all', 'public-key'):
                self.namespaces = '100 1\n200 22\n'
            return self.command(*args, **kwargs)

        probe.command.side_effect = changing_inventory
        for entry in (self.transport, self.supervisor):
            self.namespaces = '100 1\n200 22\n400 44\n'
            with self.subTest(entry=entry.__name__), self.assertRaisesRegex(RuntimeError, 'inventory changed'):
                entry()

    def test_expiry_must_still_cover_the_window_after_inventory(self):
        def slow_inventory(*args):
            probe.time.time.return_value = NOW+10
            return set()

        with patch.object(probe, 'active_peers', side_effect=slow_inventory):
            for entry, window in ((self.transport, 120), (self.supervisor, 180),
                                  (lambda: self.supervisor(soak=True), 1340)):
                self.rows[0]['expires_at'] = NOW+window+5
                probe.time.time.return_value = NOW
                with self.subTest(window=window), self.assertRaisesRegex(RuntimeError, 'expiry'):
                    entry()

    def test_both_named_modes_stage_the_same_fixed_exit_observers(self):
        def until_source(*args, **kwargs):
            if args[0] == 'curl':
                raise StagingReached
            return self.command(*args, **kwargs)

        probe.command.side_effect = until_source
        with patch.object(named, 'tempfile'), patch.object(named, 'socket') as sockets, \
                patch.object(named, 'threading'), redirect_stdout(StringIO()):
            sockets.getaddrinfo.return_value = [(0, 0, 0, '', ('8.8.8.8', 443))]
            for soak in (False, True):
                with self.subTest(soak=soak):
                    sockets.getaddrinfo.reset_mock()
                    with self.assertRaises(StagingReached):
                        self.supervisor(soak=soak)
                    self.assertEqual([c.args[:2] for c in sockets.getaddrinfo.call_args_list],
                                     [('api.ipify.org', 443), ('checkip.amazonaws.com', 443)])

    def test_named_rechecks_expiry_immediately_before_launch(self):
        def slow_setup(*args, **kwargs):
            if args[0] == 'curl':
                probe.time.time.return_value = NOW+10
                return '8.8.4.4'
            return self.command(*args, **kwargs)

        probe.command.side_effect = slow_setup
        with patch.object(named, 'tempfile'), patch.object(named, 'socket') as sockets, \
                patch.object(named, 'threading'), patch.object(named, 'subprocess') as child, \
                redirect_stdout(StringIO()):
            sockets.getaddrinfo.return_value = [(0, 0, 0, '', ('8.8.8.8', 443))]
            for soak, window in ((False, 180), (True, 1340)):
                probe.time.time.return_value = NOW
                self.rows[0]['expires_at'] = NOW+window+5
                with self.subTest(soak=soak), self.assertRaisesRegex(RuntimeError, 'expiry'):
                    self.supervisor(soak=soak)
                child.run.assert_not_called()
                probe.time.time.return_value = NOW
                self.rows[0]['expires_at'] = NOW+window+11
                self.supervisor(soak=soak)
                child.run.assert_called_once()
                self.assertEqual(child.run.call_args.args[0][-2], '--live-soak' if soak else '--live-named')
                self.assertEqual(child.run.call_args.kwargs, dict(check=True, timeout=1330 if soak else 170))
                child.run.reset_mock()

    def test_staged_trial_uses_verified_materialization_and_store_deadline(self):
        prof = self.profiles[0]
        materialized = tuple(list(prof))
        profiles = Mock()
        profiles.load_bundle.return_value.profiles = [
            SimpleNamespace(credential_public_key=prof[4], expires_at=NOW+3600)]
        store = profiles.ProfileStore.return_value
        store.read_activation.return_value = None
        modules = {'mole_pkg.profiles': profiles, 'mole_pkg.providers.proton_profiles': Mock(),
                   'mole_pkg.utils': Mock()}
        scratch = MagicMock()
        scratch.__truediv__.return_value = scratch
        scratch.exists.return_value = False

        def mock_provider_run(coro):
            coro.close()
            return True

        args = (0, prof, LABELS[0], 'XX', NOW+3600, NOW-10)
        with patch.dict(sys.modules, modules), patch.object(probe, 'TMP', scratch), \
                patch.object(probe, 'asyncio', run=mock_provider_run), redirect_stdout(StringIO()), \
                patch.object(probe, 'profile', return_value=materialized) as read:
            store.credential_bound.return_value = 1120
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                probe.stage_profile(*args)
            store.credential_bound.return_value = 1121
            staged, deadline = probe.stage_profile(*args)
            self.assertIs(staged, materialized)
            self.assertEqual(deadline, 1121)
            read.return_value = self.profiles[1]
            with self.assertRaisesRegex(RuntimeError, 'materialize'):
                probe.stage_profile(*args)

    def test_staging_must_not_exhaust_first_clients_wall_or_monotonic_window(self):
        def delay():
            clock.return_value += 10
            return []

        self.rows[0]['expires_at'] = NOW+125
        staged = [(self.profiles[0], 1125), (self.profiles[1], 4600)]
        with patch.object(sys, 'path', list(sys.path)), patch.object(Path, 'resolve', return_value=HERE/'a'/'b'), \
                patch.object(probe, 'private_ram'), patch.object(probe, 'stage_profile') as stage, \
                patch.object(probe, 'specimens', side_effect=delay), patch.object(probe, 'socket') as sockets:
            sockets.socket.side_effect = StagingReached
            for clock in (probe.time.time, probe.time.monotonic):
                probe.time.time.return_value = NOW
                probe.time.monotonic.return_value = 1000
                stage.side_effect = staged
                with self.subTest(clock=clock), self.assertRaisesRegex(RuntimeError, 'expiry|deadline'):
                    self.transport()
                sockets.socket.assert_not_called()

    def test_both_reject_active_second_client_before_staging(self):
        for handle in self.inodes:
            with patch.dict(self.active, {handle: KEYS[1]}):
                for entry in (self.transport, self.supervisor):
                    with self.subTest(handle=handle, entry=entry.__name__), \
                            self.assertRaisesRegex(RuntimeError, 'running VPN'):
                        entry()

    def test_both_reject_wrong_client_under_correct_label_before_staging(self):
        self.rows[1]['credential_public_key_sha256'] = PRINTS[0]
        for entry in (self.transport, self.supervisor):
            with self.subTest(entry=entry.__name__), self.assertRaisesRegex(RuntimeError, 'credential'):
                entry()

    def test_matching_receipts_do_not_allow_one_client_twice(self):
        self.profiles[1] = (*self.profiles[1][:4], KEYS[0])
        self.rows[1]['credential_public_key_sha256'] = PRINTS[0]
        for entry in (self.transport, self.supervisor):
            with self.subTest(entry=entry.__name__), self.assertRaisesRegex(RuntimeError, 'independent'):
                entry()

    def test_named_rejects_replaced_source_before_staging(self):
        def replace_on_read(*args, **kwargs):
            result = self.command(*args, **kwargs)
            if args[:3] == ('sudo', '-n', 'dd'):
                self.raw[NAMES[0]] += '\n'
            return result

        probe.command.side_effect = replace_on_read
        with self.assertRaisesRegex(RuntimeError, 'changed during read'):
            self.supervisor()

    def test_transport_rejects_replaced_source_before_key_derivation(self):
        path = receipt(self.rows)
        meta = path.lstat.return_value
        meta.st_mtime = meta.st_ctime = NOW-20
        path.lstat.side_effect = [meta, SimpleNamespace(**dict(vars(meta), st_ino=3))]
        with self.assertRaisesRegex(RuntimeError, 'changed during read'):
            probe.profile(path, NOW-10)
        probe.command.assert_not_called()

    def test_distinct_unused_clients_with_matching_receipts_reach_staging(self):
        self.rows.reverse()
        for entry in (self.transport, self.supervisor):
            with self.subTest(entry=entry.__name__), self.assertRaises(StagingReached):
                entry()

    def test_unstaged_pair_also_checks_foreign_namespaces(self):
        self.active['/proc/44/ns/net'] = KEYS[0]
        with self.assertRaisesRegex(RuntimeError, 'running VPN'):
            probe.run_pair(self.profiles)


class SnapshotTests(unittest.TestCase):
    def test_snapshot_does_not_require_default_pair_to_be_active(self):
        with patch.object(probe, 'command', side_effect=['ActiveState=inactive', '[]', '', '']):
            self.assertEqual(probe.root_snapshot(), ('ActiveState=inactive', (), '', ''))
