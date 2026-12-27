import asyncio
import base64
import builtins
import importlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from mole_pkg.config import Config
from mole_pkg.mole import Mole, get_vpn_provider
from mole_pkg.profiles import ProfileStore
from mole_pkg.utils import VPNState
from tests.test_profiles import PRIVATE, PEER, VALID_PROFILE, manifest, write_private


class ProfileProvider(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        try:
            self.module = importlib.import_module('mole_pkg.providers.proton_profiles')
        except ModuleNotFoundError:
            self.fail('local profile provider is not implemented')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store_root = self.root / 'profiles'
        self.store_root.mkdir(mode=0o700)
        data = manifest()
        second = dict(data['profiles'][0], id='second', server_name='US#2', file='second.conf', endpoint_ip='8.8.4.4')
        data['profiles'].append(second)
        write_private(self.root / 'first.conf', VALID_PROFILE)
        write_private(self.root / 'second.conf', VALID_PROFILE.replace('8.8.8.8', '8.8.4.4'))
        write_private(self.root / 'manifest.json', json.dumps(data))
        boot = patch('mole_pkg.profiles.boot_identity', return_value='synthetic-boot-1')
        self.boot = boot.start()
        self.addCleanup(boot.stop)
        sync = patch('mole_pkg.profiles._sync_clock', create=True)
        sync.start()
        self.addCleanup(sync.stop)
        self.clock = patch('mole_pkg.providers.proton_profiles.time.time', return_value=1000)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.store = ProfileStore(self.store_root, os.geteuid())
        self.revision = self.store.stage(self.root / 'manifest.json', 1000)
        write_private(self.store_root / 'current.json', json.dumps(dict(
            schema=1, revision=self.revision, profile_id='first', generation=1)))
        self.path = self.root / 'config'
        self.path.write_text('VPN_PROVIDER=proton\nPROTON_CONNECTION_MODE=provisioned\n'
            'PROTON_FAILOVER_ENABLED=true\nPROTON_FAILOVER_SERVERS=US#1,US#2\n'
            'PROTON_SERVER=US#1\nPORT_FORWARD=false\nTORRENT_CLIENT=none\n'
            'PROTON_PROFILE_DIR=' + str(self.store_root) + '\nSTATE_DIR=' + str(self.root) + '\n'
            'WG_CONF=' + str(self.root / 'mole.conf') + '\n')
        self.config = Config(str(self.path))
        self.provider = get_vpn_provider(self.config, VPNState())

    async def test_no_account_calls_on_every_trigger(self):
        original = builtins.__import__
        def forbidden(name, *args, **kwargs):
            if name in ('proton', 'proton.api', 'mole_pkg.providers.proton'):
                raise AssertionError('unexpected account dependency')
            return original(name, *args, **kwargs)
        with patch('builtins.__import__', side_effect=forbidden):
            for reason in ('startup', 'scheduled', 'transport', 'mapping', 'explicit'):
                mole = Mole(str(self.path))
                async def connected(old):
                    mole.state.connected = mole.state.tunnel_ready = True
                    return True
                with patch.object(mole, '_connect_vpn', side_effect=connected), patch.object(
                        mole, '_start_torrent_sync'):
                    self.assertTrue(await mole._full_renewal(reason), reason)
                self.assertEqual(mole.state.server_ip, '8.8.8.8')
                self.assertFalse((self.root / 'proton_session.json').exists())
                self.assertFalse((self.root / 'proton_certificate.json').exists())

    async def test_finite_approved_candidates(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        first = dict(self.provider._selected_server)
        self.assertEqual(first['entry_ip'], '8.8.8.8')
        self.provider.record_server_failure('transport')
        self.assertTrue(await self.provider.get_server())
        self.assertEqual(self.provider._selected_server['entry_ip'], '8.8.4.4')
        self.provider.record_server_failure('transport')
        self.assertFalse(await self.provider.get_server())
        self.assertFalse(await self.provider.restore_server(dict(first, entry_ip='1.1.1.1')))

    async def test_disabled_failover_stays_pinned(self):
        self.config._data['PROTON_FAILOVER_ENABLED'] = 'false'
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        self.assertEqual(self.provider._selected_server['name'], 'US#1')
        self.provider.record_server_failure('transport')
        self.assertFalse(await self.provider.get_server())

    async def test_implicit_preferred_outside_allowlist_does_not_block_recovery(self):
        self.config._data.update(PROTON_SERVER='', PROTON_FAILOVER_SERVERS='US#9,US#2')
        for trial in (None, self.revision):
            with self.subTest(trial=trial is not None):
                self.provider._trial_revision = trial
                self.assertTrue(await self.provider.prepare_recovery())
                self.assertTrue(await self.provider.get_server())
                self.assertEqual(self.provider._selected_server['name'], 'US#2')

    async def test_ineligible_implicit_preferred_starts_in_approved_order(self):
        data = json.loads((self.root / 'manifest.json').read_text())
        data['profiles'][0]['natpmp'] = False
        data['profiles'].append(dict(data['profiles'][1], id='third', server_name='US#3',
                                     file='third.conf', endpoint_ip='1.1.1.1'))
        write_private(self.root / 'third.conf', VALID_PROFILE.replace('8.8.8.8', '1.1.1.1'))
        write_private(self.root / 'manifest.json', json.dumps(data))
        self.provider._trial_revision = self.store.stage(self.root / 'manifest.json', 1000)
        self.config._data.update(PROTON_SERVER='', PROTON_FAILOVER_SERVERS='US#2,US#1,US#3', PORT_FORWARD='true')
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        self.assertEqual(self.provider._selected_server['name'], 'US#2')
        self.provider.record_server_failure('transport')
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        self.assertEqual(self.provider._selected_server['name'], 'US#3')

    async def test_invalid_explicit_pin_does_not_fall_back(self):
        for pin, approved, enabled in (('US#1', 'US#2', 'true'),
                                       ('US#9', 'US#9,US#2', 'true'),
                                       ('US#2', 'US#1,US#2', 'false')):
            with self.subTest(pin=pin, enabled=enabled):
                self.config._data.update(PROTON_SERVER=pin, PROTON_FAILOVER_SERVERS=approved,
                                         PROTON_FAILOVER_ENABLED=enabled)
                self.assertFalse(await self.provider.prepare_recovery())
                self.assertEqual(self.provider.state.recovery_reason, 'profile_invalid')
                self.assertFalse(await self.provider.get_server())

    async def test_rollback_can_only_recover_exact_prior_profile(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        other = dict(self.provider._selected_server)
        self.assertEqual(other['profile_id'], 'first')
        write_private(self.store_root / 'current.json', json.dumps(dict(
            schema=1, revision=self.revision, profile_id='second', generation=3)))
        self.provider._rollback_profile_id = 'second'
        self.assertFalse(self.provider.authorization_current(other))
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        self.assertEqual(self.provider._selected_server['profile_id'], 'second')
        self.assertFalse(await self.provider.restore_server(other))
        self.provider.record_server_failure('transport')
        self.assertFalse(await self.provider.get_server())

    async def test_rollback_does_not_ignore_allowlist_or_invalid_pin(self):
        self.provider._rollback_profile_id = 'first'
        for pin, approved in (('', 'US#2'), ('US#9', 'US#1,US#2,US#9')):
            with self.subTest(pin=pin, approved=approved):
                self.config._data.update(PROTON_SERVER=pin, PROTON_FAILOVER_SERVERS=approved)
                self.assertFalse(await self.provider.prepare_recovery())
                self.assertFalse(await self.provider.get_server())

    async def test_clock_probe_is_only_used_for_new_anchor_and_bound_to_boot(self):
        anchor = self.store_root / 'clock.json'
        probe = AsyncMock(return_value=SimpleNamespace(returncode=0, stdout='yes\n'))
        with patch.object(self.provider, '_lease_command', probe):
            self.assertTrue(await self.provider.prepare_recovery())
            probe.assert_not_awaited()
            initial = anchor.read_bytes()
            self.boot.side_effect = ['synthetic-boot-2', 'synthetic-boot-3']
            self.assertFalse(await self.provider.prepare_recovery())
            self.assertEqual(self.provider.state.recovery_reason, 'profile_clock_invalid')
            self.assertEqual(anchor.read_bytes(), initial)
            self.boot.side_effect = None
            self.boot.return_value = 'synthetic-boot-3'
            self.assertTrue(await self.provider.prepare_recovery())
            self.assertEqual(json.loads(anchor.read_text())['boot_id'], self.boot.return_value)
            self.assertEqual(probe.await_count, 2)

    async def test_clock_probe_failure_clears_previously_valid_candidates(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        anchor = self.store_root / 'clock.json'
        before = anchor.read_bytes()
        self.boot.return_value = 'synthetic-boot-2'
        for error in (asyncio.TimeoutError(), FileNotFoundError()):
            with self.subTest(error=type(error)), patch.object(
                    self.provider, '_lease_command', AsyncMock(side_effect=error)):
                self.assertFalse(await self.provider.prepare_recovery())
                self.assertEqual(self.provider.state.recovery_reason, 'profile_clock_invalid')
                self.assertFalse(await self.provider.get_server())
                self.assertEqual(anchor.read_bytes(), before)

    async def test_queue_and_recover_when_only_nonpreferred_candidate_is_unexpired(self):
        data = json.loads((self.root / 'manifest.json').read_text())
        data['profiles'][0]['expires_at'] = 1200
        replacement = base64.b64encode(bytes(range(64, 96))).decode()
        (self.store_root / 'clock.json').unlink()
        write_private(self.root / 'first.conf', VALID_PROFILE.replace(PRIVATE, replacement))
        write_private(self.root / 'manifest.json', json.dumps(data))
        revision = self.store.stage(self.root / 'manifest.json', 1000)
        self.config._data['PROTON_SERVER'] = ''
        with patch('mole_pkg.profiles.time.time', return_value=1300):
            self.store.request_activation(revision, 1)
            self.provider._trial_revision = revision
            self.assertTrue(await self.provider.prepare_recovery())
            self.assertTrue(await self.provider.get_server())
            self.assertEqual(self.provider._selected_server['name'], 'US#2')

    async def test_named_registration_rechecks_selection_after_reservation(self):
        from mole_pkg.instance import Instance

        self.config.instance = Instance('alpha', '10.230.12.0/30')
        self.assertTrue(await self.provider.prepare_recovery())
        for change in ('expired', 'replaced'):
            with self.subTest(change=change):
                self.assertTrue(await self.provider.get_server())
                selected = self.provider._selected_server
                key = selected['credential_public_key']

                async def during_reservation(instance, reserved):
                    self.assertEqual(reserved, key)
                    if change == 'expired':
                        self.provider._deadlines[key] = 0
                    else:
                        self.provider._selected_server = None

                with patch.dict(self.provider._deadlines), patch(
                        'mole_pkg.client_claims.reserve', side_effect=during_reservation) as reserve:
                    self.assertFalse(await self.provider.register_wireguard())
                    reserve.assert_awaited_once_with(self.config.instance, key)
                self.assertFalse((self.root / 'mole.conf').exists())

    async def test_private_render_and_binding(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        selected = dict(self.provider._selected_server)
        self.assertTrue(self.provider.authorization_current(selected))
        self.assertTrue(await self.provider.register_wireguard())
        content = (self.root / 'mole.conf').read_text()
        self.assertIn('PrivateKey = ' + PRIVATE, content)
        self.assertIn('PublicKey = ' + PEER, content)
        self.assertIn('Address = 10.2.0.2/32', content)
        self.assertNotIn('DNS = 10.2.0.1', content)
        self.assertNotIn('PostUp', content)
        self.assertEqual((self.root / 'mole.conf').stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.provider.authorization_current(dict(selected, profile_digest='0' * 64)))
        with patch('mole_pkg.providers.proton_profiles.time.time', return_value=2000):
            self.assertFalse(self.provider.authorization_current(selected))

    async def test_tamper_and_missing_profile_fail_closed(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        old = dict(self.provider._selected_server)
        write_private(self.store_root / 'bundles' / self.revision / 'first.conf', VALID_PROFILE + '#tampered\n')
        self.assertFalse(self.provider.authorization_current(old))
        self.assertFalse(await self.provider.prepare_recovery())
        self.assertFalse(await self.provider.get_server())

    async def test_same_endpoint_new_credential_invalidates_old_scope(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        old = dict(self.provider._selected_server)
        scope = self.provider._validated_scope
        replacement = base64.b64encode(bytes(range(64, 96))).decode()
        write_private(self.root / 'first.conf', VALID_PROFILE.replace(PRIVATE, replacement))
        revision = self.store.stage(self.root / 'manifest.json', 1000)
        write_private(self.store_root / 'current.json', json.dumps(dict(
            schema=1, revision=revision, profile_id='first', generation=2)))
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        self.assertNotEqual(self.provider._validated_scope, scope)
        self.assertNotEqual(self.provider._selected_server['credential_public_key'], old['credential_public_key'])
        self.assertFalse(self.provider.authorization_current(old))

    async def test_distinct_endpoint_count_not_duplicate_profile_count(self):
        data = manifest()
        data['profiles'].append(dict(data['profiles'][0], id='duplicate', file='duplicate.conf', server_name='US#2'))
        write_private(self.root / 'duplicate.conf', VALID_PROFILE)
        write_private(self.root / 'manifest.json', json.dumps(data))
        revision = self.store.stage(self.root / 'manifest.json', 1000)
        write_private(self.store_root / 'current.json', json.dumps(dict(
            schema=1, revision=revision, profile_id='first', generation=2)))
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        self.provider.record_server_failure('transport')
        self.assertFalse(await self.provider.get_server())
