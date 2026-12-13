import asyncio
import base64
import builtins
import importlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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
        self.clock = patch('mole_pkg.providers.proton_profiles.time.time', return_value=1000)
        self.clock.start()
        self.addCleanup(self.clock.stop)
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
