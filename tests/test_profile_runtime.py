import asyncio
import json
import os
import time
import unittest
from unittest.mock import AsyncMock, patch

from mole_pkg.mole import Mole
from mole_pkg.network import ValidationGate
from mole_pkg.utils import VPNState, _process_identity, write_runtime_readiness, read_runtime_readiness
from mole_pkg.validation import Attempt, ValidationRound, ExitValidator
from tests import test_profile_provider as fixtures


class ProfileRuntime(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fixtures.ProfileProvider.setUp(self)

    async def attempt(self, remaining=1000):
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        return Attempt(_process_identity(os.getpid()), 0, 'a' * 64,
                       self.provider._selected_server, 'b' * 64, time.monotonic() + 90,
                       credential_deadline=time.monotonic() + remaining)

    async def test_expiry_closes_before_failover(self):
        mole = Mole(str(self.path))
        mole.provider = self.provider
        mole._validation_attempt = await self.attempt()
        events = []
        async def revoked(attempt):
            events.append('revoke')
        mole._validation_gate = type('Gate', (), {'revoke': staticmethod(revoked)})()
        mole.state.tunnel_ready = mole.state.connected = mole.state.gate_open = True
        with patch('time.time', return_value=2000):
            self.assertFalse(await mole._enforce_profile_validity())
        self.assertEqual(events, ['revoke'])
        self.assertFalse(mole.state.gate_open)
        self.assertFalse(mole.state.client_ready)
        self.assertEqual(mole.state.credential_status, 'expired')

    async def test_kernel_grant_cannot_outlive_credentials(self):
        attempt = await self.attempt(20)
        gate = ValidationGate('qa-profile', '10.200.200.1/32')
        gate.attempt = attempt
        with patch.object(gate, '_command', new_callable=AsyncMock) as command, patch.object(
                gate, '_verify_base', new_callable=AsyncMock, return_value=[]):
            round_ = await gate.prepare_round(attempt)
        self.assertLessEqual(round_.acknowledged_mono + round_.fence_max_ttl, attempt.credential_deadline)
        self.assertNotIn('timeout 90s', command.call_args.args[0])
        self.assertNotIn('timeout 90s', gate.grant_rules(round_))
        with patch('time.monotonic', return_value=attempt.credential_deadline):
            with self.assertRaises((ValueError, RuntimeError)):
                gate.grant_rules(round_)

    async def test_validator_schema_compatibility(self):
        validator = ExitValidator(self.config, None)
        self.config._data['PROTON_EXIT_VALIDATOR'] = '/usr/bin/true'
        with patch('mole_pkg.validation.trusted_executable', return_value='/usr/bin/true'), patch(
                'mole_pkg.validation.bounded_json_command', new_callable=AsyncMock) as command:
            command.return_value = {'policy_revision': 'b' * 64}
            with self.assertRaises(ValueError):
                await validator.describe_profiles('c' * 64, time.monotonic() + 10)
            command.return_value['capabilities'] = ['provisioned_profiles_v1']
            self.assertEqual(await validator.describe_profiles('c' * 64, time.monotonic() + 10), 'b' * 64)
        attempt = await self.attempt()
        self.assertEqual(attempt.to_dict()['candidate']['source'], 'provisioned')
        self.assertNotIn('tier', attempt.to_dict()['candidate'])

    async def test_status_and_warning_thresholds(self):
        mole = Mole(str(self.path))
        mole.provider = self.provider
        mole._validation_attempt = await self.attempt()
        mole.state.profile_id = 'first'
        mole.state.profile_revision = self.revision
        mole.state.connection_mode = 'provisioned'
        mole.state.credential_expires_at = 2000
        mole.state.credential_deadline = time.monotonic() + 1000
        mole.state.credential_status = 'valid'
        mole.state.recovery_mode = 'validated'
        mole.state.tunnel_ready = mole.state.authorization_ready = mole.state.gate_open = True
        mole.state.tunnel_deadline = time.monotonic() + 120
        mole.state.authorization_deadline = time.monotonic() + 80
        mole.state.gate_verification_deadline = time.monotonic() + 60
        mole.state.dns_ready = True
        mole.state.dns_deadline = time.monotonic() + 50
        mole.state.dns_generation = mole.state.generation
        mole.state.forwarding_required = mole.state.client_required = False
        mole.state.discovery_source = 'provisioned'
        write_runtime_readiness(self.root, mole.state)
        result = read_runtime_readiness(self.root)
        self.assertEqual(result.get('connection_mode'), 'provisioned')
        self.assertTrue(result['workload_ready'])
        self.assertEqual(result['discovery_source'], 'provisioned')
        with patch('time.time', return_value=2000):
            self.assertFalse(read_runtime_readiness(self.root)['workload_ready'])

    async def test_component_failures_are_independent(self):
        mole = Mole(str(self.path))
        mole.state.tunnel_ready = True
        mole.state.port = 34567
        mole.state.port_deadline = time.monotonic() - 1
        mole.state.dns_ready = False
        mole.state.client_ready = False
        self.assertFalse(mole.provider.forwarding_valid())
        self.assertTrue(mole.state.tunnel_ready)
        self.assertFalse(mole.state.dns_ready)
        self.assertFalse(mole.state.client_ready)

    async def test_pia_ignores_unrelated_proton_mode(self):
        mole = Mole.__new__(Mole)
        mole.config = self.config
        mole.config._data['VPN_PROVIDER'] = 'pia'
        self.assertFalse(mole._validated_mode)

    async def test_warning_thresholds_are_deduplicated(self):
        mole = Mole(str(self.path))
        mole.provider = self.provider
        self.assertTrue(await self.provider.prepare_recovery())
        self.assertTrue(await self.provider.get_server())
        selected = dict(self.provider._selected_server)
        events = []
        with patch.object(self.provider, 'authorization_current', return_value=True), patch(
                'mole_pkg.mole.log.warning', side_effect=lambda *args: events.append(args[1])):
            for remaining in (30*86400, 30*86400, 14*86400, 14*86400, 7*86400, 86400, 86400):
                candidate = dict(selected, expires_at=1000 + remaining)
                self.provider._selected_server = candidate
                self.provider._deadlines[candidate['credential_public_key']] = time.monotonic() + remaining
                self.assertTrue(await mole._enforce_profile_validity())
        self.assertEqual(events, [30, 14, 7, 1])
