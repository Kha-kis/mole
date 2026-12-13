"""Synthetic profile parsing and private-store safety contracts."""
import base64
import copy
import importlib
import json
import os
from pathlib import Path
import tempfile
import stat
import unittest
from unittest.mock import patch


PRIVATE = base64.b64encode(bytes(range(32))).decode()
PUBLIC = 'j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8='
PEER = base64.b64encode(bytes(range(32, 64))).decode()
VALID_PROFILE = ('[Interface]\nPrivateKey = ' + PRIVATE + '\nAddress = 10.2.0.2/32\n'
                 'DNS = 10.2.0.1\n\n[Peer]\nPublicKey = ' + PEER + '\n'
                 'Endpoint = 8.8.8.8:51820\nAllowedIPs = 0.0.0.0/0\n'
                 'PersistentKeepalive = 25\n')


def write_private(path, content):
    path.write_text(content)
    path.chmod(0o600)


def manifest():
    return dict(schema=1, preferred_id='first', profiles=[dict(
        id='first', server_name='US#1', hostname='node.example.org', country='US',
        file='first.conf', endpoint_ip='8.8.8.8', endpoint_port=51820,
        peer_public_key=PEER, expires_at=2000,
        expiry_evidence=dict(kind='operator_attested', observed_at=900, reference='portal'),
        p2p=True, natpmp=True)])


class ProfileModule(unittest.TestCase):
    def setUp(self):
        # Missing feature is an explicit assertion, not a collection/import failure.
        try:
            self.p = importlib.import_module('mole_pkg.profiles')
        except ModuleNotFoundError:
            self.fail('profile parsing/store feature is not implemented')


class ProfileParsing(ProfileModule):
    def test_one_peer_without_hooks(self):
        value = self.p.parse_profile(VALID_PROFILE)
        self.assertEqual(value.address, '10.2.0.2/32')
        self.assertEqual(value.endpoint_ip, '8.8.8.8')
        self.assertEqual(value.endpoint_port, 51820)
        self.assertNotIn(PRIVATE, repr(value))
        mutations = [VALID_PROFILE + '\n[Peer]\nPublicKey = duplicate\n',
                     VALID_PROFILE.replace('DNS =', 'PostUp ='),
                     VALID_PROFILE.replace('10.2.0.2/32', '10.2.0.2/24'),
                     VALID_PROFILE.replace('8.8.8.8:51820', 'host.example.org:51820'),
                     VALID_PROFILE.replace(':51820', ':1234'),
                     VALID_PROFILE.replace('0.0.0.0/0', '::/0'),
                     VALID_PROFILE.replace(PRIVATE, 'not-a-key'),
                     '[DEFAULT]\nPostUp = evil\n' + VALID_PROFILE,
                     VALID_PROFILE.replace('[Peer]', ' PrivateKey = secret\n[Peer]'),
                     VALID_PROFILE + 'PublicKey = ' + PEER + '\n',
                     VALID_PROFILE + 'x' * 65536]
        for text in mutations:
            with self.subTest(length=len(text)):
                with self.assertRaisesRegex(ValueError, '^profile_invalid$') as caught:
                    self.p.parse_profile(text)
                self.assertNotIn(PRIVATE, str(caught.exception))


class ProfileClock(ProfileModule):
    def test_nonextending_validity(self):
        self.assertEqual(self.p.credential_deadline(2000, 1000, 10, None), 1010)
        self.assertEqual(self.p.credential_deadline(2000, 900, 20, 1010), 1010)
        for value in (float('nan'), float('inf'), True, -1):
            with self.assertRaises(ValueError):
                self.p.credential_deadline(value, 1000, 10, None)


class ProfileCandidate(ProfileModule):
    def test_normalization_does_not_invent_entitlement(self):
        value = dict(source='provisioned', name='US#1', hostname='node.example.org',
                     country='US', entry_ip='8.8.8.8', port=51820, public_key=PEER,
                     profile_id='first', profile_revision='a' * 32,
                     profile_digest='b' * 64, credential_public_key=PUBLIC,
                     expires_at=2000)
        checked = self.p.canonical_profile_candidate(value)
        self.assertEqual(checked['entry_ip'], '8.8.8.8')
        self.assertNotIn('tier', checked)
        self.assertNotIn('load', checked)
        for key, invalid in [('source', 'live'), ('port', True), ('profile_revision', '../escape'),
                             ('credential_public_key', 'secret-invalid'), ('expires_at', float('nan'))]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, '^profile_invalid$'):
                self.p.canonical_profile_candidate(dict(value, **{key: invalid}))


class ProfileStoreSafety(ProfileModule):
    def setUp(self):
        super().setUp()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.source = self.directory / 'input'
        self.source.mkdir(mode=0o700)
        self.root = self.directory / 'store'
        self.root.mkdir(mode=0o700)
        self.store = self.p.ProfileStore(self.root, os.geteuid())
        self.input = self.source / 'manifest.json'
        write_private(self.source / 'first.conf', VALID_PROFILE)
        write_private(self.input, json.dumps(manifest()))

    def test_stage_is_private_immutable_and_not_activation(self):
        revision = self.store.stage(self.input, 1000)
        self.assertFalse((self.root / 'current.json').exists())
        bundle = self.p.load_bundle(self.root, revision, 1000)
        self.assertEqual(bundle.preferred_id, 'first')
        self.assertEqual(bundle.profiles[0].credential_public_key, PUBLIC)
        summary = self.store.inspect(revision, 1000)
        self.assertNotIn(PRIVATE, json.dumps(summary))
        self.assertNotIn('portal', json.dumps(summary))
        self.assertEqual((self.root / 'bundles' / revision / 'first.conf').stat().st_mode & 0o777, 0o600)
        write_private(self.root / 'bundles' / revision / 'first.conf', VALID_PROFILE + '#changed\n')
        with self.assertRaises(ValueError):
            self.p.load_bundle(self.root, revision, 1000)

    def test_hostile_paths_and_interrupted_publish(self):
        leaf = self.source / 'first.conf'
        leaf.unlink()
        leaf.symlink_to(self.input)
        with self.assertRaises(ValueError):
            self.store.stage(self.input, 1000)
        leaf.unlink()
        os.mkfifo(str(leaf), 0o600)
        with self.assertRaises(ValueError):
            self.store.stage(self.input, 1000)
        leaf.unlink()
        write_private(leaf, VALID_PROFILE)
        leaf.chmod(0o644)
        with self.assertRaises(ValueError):
            self.store.stage(self.input, 1000)
        leaf.chmod(0o600)
        self.source.chmod(0o777)
        with self.assertRaises(ValueError):
            self.store.stage(self.input, 1000)
        self.source.chmod(0o700)
        before = list((self.root / 'bundles').iterdir()) if (self.root / 'bundles').exists() else []
        with patch('mole_pkg.profiles.os.replace', side_effect=OSError('sentinel-secret')):
            with self.assertRaisesRegex(ValueError, '^profile_invalid$'):
                self.store.stage(self.input, 1000)
        self.assertFalse((self.root / 'current.json').exists())
        after = list((self.root / 'bundles').iterdir()) if (self.root / 'bundles').exists() else []
        self.assertEqual(after, before)

    def test_malformed_metadata_rejected_without_publish(self):
        for mutation in ('traversal', 'expiry', 'boolean', 'duplicate', 'endpoint', 'capability'):
            value = copy.deepcopy(manifest())
            row = value['profiles'][0]
            if mutation == 'traversal': row['file'] = '../first.conf'
            if mutation == 'expiry': row['expires_at'] = float('nan')
            if mutation == 'boolean': row['expires_at'] = True
            if mutation == 'duplicate': value['profiles'].append(copy.deepcopy(row))
            if mutation == 'endpoint': row['endpoint_ip'] = '1.1.1.1'
            if mutation == 'capability': row['p2p'] = 'yes'
            write_private(self.input, json.dumps(value))
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.store.stage(self.input, 1000)
        write_private(self.input, '{"schema":1,"schema":1}')
        with self.assertRaises(ValueError):
            self.store.stage(self.input, 1000)

    def test_clock_rollback_and_same_key_relabel_rejected(self):
        self.store.stage(self.input, 1000)
        with self.assertRaisesRegex(ValueError, '^profile_clock_invalid$'):
            self.store.stage(self.input, 999)
        value = manifest()
        value['profiles'][0]['expires_at'] = 3000
        write_private(self.input, json.dumps(value))
        with self.assertRaises(ValueError):
            self.store.stage(self.input, 1001)

    def test_private_store_modes_and_fixed_constructor_errors(self):
        revision = self.store.stage(self.input, 1000)
        bundle = self.root / 'bundles' / revision
        bundle.chmod(0o755)
        with self.assertRaisesRegex(ValueError, '^profile_invalid$'):
            self.p.load_bundle(self.root, revision, 1000)
        with self.assertRaisesRegex(ValueError, '^profile_invalid$'):
            self.p.ProfileStore(self.root / 'missing-secret-label', os.geteuid())

    def test_wrong_owner_and_source_mutation_reject(self):
        original = os.fstat
        from types import SimpleNamespace
        def wrong_owner(fd):
            info = original(fd)
            if stat.S_ISREG(info.st_mode):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=os.geteuid() + 100,
                                       st_nlink=1, st_size=info.st_size)
            return info
        with patch('mole_pkg.profiles.os.fstat', side_effect=wrong_owner):
            with self.assertRaisesRegex(ValueError, '^profile_invalid$'):
                self.store.stage(self.input, 1000)
        mutated = [False]
        def change_during_read(fd):
            info = original(fd)
            if stat.S_ISREG(info.st_mode) and not mutated[0]:
                mutated[0] = True
                with self.input.open('a') as handle:
                    handle.write(' ')
            return info
        with patch('mole_pkg.profiles.os.fstat', side_effect=change_during_read):
            with self.assertRaisesRegex(ValueError, '^profile_invalid$'):
                self.store.stage(self.input, 1000)
        self.assertFalse((self.root / 'current.json').exists())

    def test_faults_never_publish_a_failed_bundle(self):
        for operation in ('replace', 'fsync'):
            original = getattr(os, operation)
            for fail_at in range(1, 9):
                calls = [0]
                def fail_selected(*args, **kwargs):
                    calls[0] += 1
                    if calls[0] == fail_at:
                        raise OSError('secret-error-must-not-leak')
                    return original(*args, **kwargs)
                before = set((self.root / 'bundles').iterdir()) if (self.root / 'bundles').exists() else set()
                with self.subTest(operation=operation, fail_at=fail_at):
                    with patch('mole_pkg.profiles.os.' + operation, side_effect=fail_selected):
                        try:
                            self.store.stage(self.input, 1000)
                        except ValueError as error:
                            self.assertEqual(str(error), 'profile_invalid')
                            after = set((self.root / 'bundles').iterdir()) if (self.root / 'bundles').exists() else set()
                            self.assertEqual(after, before)
