"""Independent-review counterexamples, reproduced before their fixes."""
import argparse
import asyncio
import contextlib
import io
import json
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

from mole_pkg import cli
from mole_pkg.mole import Mole, get_vpn_provider
from mole_pkg.profiles import ProfileStore
from mole_pkg.utils import VPNState
from tests import test_profile_provider as provider_fixtures
from tests import test_profile_activation as activation_fixtures
from tests.test_profiles import write_private


class ProfileReview(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        provider_fixtures.ProfileProvider.setUp(self)

    async def test_restart_does_not_extend_deadline_when_wall_lags(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        identity = self.provider._selected_server['credential_public_key']
        original_deadline = self.provider._deadlines[identity]
        await asyncio.sleep(.03)  # monotonic advances; fixture UTC stays at 1000.
        replacement = get_vpn_provider(self.config, VPNState())
        self.assertTrue(await replacement.prepare_recovery())
        self.assertLessEqual(replacement._deadlines[identity], original_deadline)

    async def test_new_boot_requires_checked_clock_before_reanchoring(self):
        self.assertTrue(await self.provider.prepare_recovery())
        replacement = get_vpn_provider(self.config, VPNState())
        clock_reply = AsyncMock(return_value=Mock(returncode=0, stdout='no\n'))
        with patch('mole_pkg.profiles.boot_identity', return_value='00000000-0000-0000-0000-000000000001', create=True), patch.object(
                replacement, '_lease_command', clock_reply):
            self.assertFalse(await replacement.prepare_recovery())
            clock_reply.return_value.stdout = 'yes\n'
            self.assertTrue(await replacement.prepare_recovery())
        self.assertGreaterEqual(clock_reply.await_count, 2)

    async def test_staging_delay_does_not_add_credential_lifetime(self):
        from mole_pkg import profiles
        root = self.root / 'clock-pair'
        root.mkdir(mode=0o700)
        store = ProfileStore(root, self.store.owner_uid)
        original = profiles._record
        clock = [10.0]
        def slow_derivation(*args, **kwargs):
            result = original(*args, **kwargs)
            clock[0] = 510.0
            return result
        with patch('mole_pkg.profiles.time.monotonic', side_effect=lambda: clock[0]), patch.object(
                profiles, '_record', side_effect=slow_derivation):
            store.stage(self.root / 'manifest.json', 1000)
        deadlines = json.loads((root / 'clock.json').read_text())['deadlines']
        self.assertEqual(set(deadlines.values()), {1010.0})

    async def test_import_writer_lock_does_not_invalidate_active_candidate(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        selected = dict(self.provider._selected_server)
        with self.store._lock():
            self.assertTrue(self.provider.authorization_current(selected))

    async def test_import_cannot_change_active_key_expiry_metadata(self):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        selected = dict(self.provider._selected_server)
        clock_before = (self.store_root / 'clock.json').read_bytes()
        data = json.loads((self.root / 'manifest.json').read_text())
        for row in data['profiles']:
            row['expires_at'] = 1500
        write_private(self.root / 'manifest.json', json.dumps(data))
        with self.assertRaises(ValueError):
            self.store.stage(self.root / 'manifest.json', 1000)
        self.assertEqual((self.store_root / 'clock.json').read_bytes(), clock_before)
        self.assertTrue(self.provider.authorization_current(selected))

    async def test_interrupted_rollback_can_finish_again(self):
        candidate = self.store.stage(self.root / 'manifest.json', 1000)
        self.store.request_activation(candidate, 1)
        request = self.store.begin_activation(self.store.read_activation())
        write_private(self.store_root / 'current.json', json.dumps(dict(
            schema=1, revision=candidate, profile_id='first', generation=2)))
        from mole_pkg import profiles
        original = profiles._atomic
        def interrupted(path, value, owner):
            if path.name == 'activation-result.json':
                raise OSError('synthetic interruption after pointer restore')
            return original(path, value, owner)
        with patch.object(profiles, '_atomic', side_effect=interrupted):
            with self.assertRaises(ValueError):
                self.store.finish_activation(request, False, 'first', 'interrupted')
        self.assertEqual(json.loads((self.store_root / 'current.json').read_text())['generation'], 3)
        self.store.finish_activation(self.store.read_activation(), False, 'first', 'interrupted')
        self.assertIsNone(self.store.read_activation())
        self.assertEqual(json.loads((self.store_root / 'current.json').read_text())['generation'], 3)

    async def test_activation_rejects_previous_generation_dns(self):
        mole = Mole(str(self.path))
        mole.state.generation = 2
        await activation_fixtures.ProfileActivation.install_evidence(self, mole)
        mole.state.dns_generation = 1
        with patch.object(mole, '_check_dns_health', new_callable=AsyncMock, return_value=False):
            self.assertFalse(await mole._profile_activation_ready())

    async def test_late_dns_probe_cannot_publish_into_new_generation(self):
        mole = Mole(str(self.path))
        await activation_fixtures.ProfileActivation.install_evidence(self, mole)
        entered, release = asyncio.Event(), asyncio.Event()
        async def probe():
            entered.set()
            await release.wait()
            return True
        with patch.object(mole, '_probe_dns', side_effect=probe):
            task = asyncio.create_task(mole._check_dns_health())
            await entered.wait()
            mole.state.generation += 1
            mole.state.dns_ready = False
            mole.state.dns_generation = None
            release.set()
            self.assertFalse(await task)
        self.assertFalse(mole.state.dns_ready)
        self.assertIsNone(mole.state.dns_generation)

    async def test_preferred_id_wins_over_duplicate_server_names(self):
        data = json.loads((self.root / 'manifest.json').read_text())
        data['preferred_id'] = 'second'
        data['profiles'][1]['server_name'] = 'US#1'
        write_private(self.root / 'manifest.json', json.dumps(data))
        revision = self.store.stage(self.root / 'manifest.json', 1000)
        write_private(self.store_root / 'current.json', json.dumps(dict(
            schema=1, revision=revision, profile_id='second', generation=2)))
        for enabled in ('false', 'true'):
            self.config._data['PROTON_FAILOVER_ENABLED'] = enabled
            provider = get_vpn_provider(self.config, VPNState())
            self.assertTrue(await provider.prepare_recovery())
            self.assertTrue(await provider.get_server())
            self.assertEqual(provider._selected_server['profile_id'], 'second')
            if enabled == 'false':
                provider.record_server_failure('transport')
                self.assertFalse(await provider.get_server())

    async def test_expired_or_unconfigured_startup_is_bounded_not_crashed(self):
        mole = Mole(str(self.path))
        with patch('time.time', return_value=2000):
            self.assertFalse(await asyncio.wait_for(mole._full_renewal('startup'), 1))
        self.assertGreater(mole._recovery_not_before, time.monotonic())
        self.assertEqual(mole.state.last_error, 'profile_expired')
        (self.store_root / 'current.json').unlink()
        other = Mole(str(self.path))
        self.assertFalse(await asyncio.wait_for(other._full_renewal('startup'), 1))
        self.assertGreater(other._recovery_not_before, time.monotonic())

    async def test_pia_state_does_not_inherit_profile_requirements(self):
        self.path.write_text(self.path.read_text().replace('VPN_PROVIDER=proton', 'VPN_PROVIDER=pia'))
        mole = Mole(str(self.path))
        self.assertEqual(mole.state.connection_mode, 'api')

    async def test_console_status_exposes_profile_state_when_namespace_absent(self):
        self.store.request_activation(self.revision, 1)
        output = io.StringIO()
        with patch.object(cli, 'Config', return_value=self.config), patch.object(
                cli, 'run_cmd', return_value=Mock(stdout='', stderr='', returncode=0)), patch(
                'mole_pkg.cli.subprocess.run', return_value=Mock(stdout='inactive', returncode=0)), contextlib.redirect_stdout(output):
            self.assertEqual(cli.cmd_status(argparse.Namespace(config=str(self.path))), 0)
        self.assertIn('Profile:', output.getvalue())
        self.assertIn('Credential:', output.getvalue())
        self.assertIn('Activation: requested', output.getvalue())
