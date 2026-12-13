import asyncio
import json
import os
import time
import unittest
from unittest.mock import AsyncMock, PropertyMock, patch

from mole_pkg.mole import Mole
from mole_pkg.utils import _process_identity
from mole_pkg.validation import Attempt
from tests import test_profile_provider as fixtures


class ProfileActivation(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fixtures.ProfileProvider.setUp(self)
        self.candidate = self.store.stage(self.root / 'manifest.json', 1000)

    def request(self):
        self.assertTrue(hasattr(self.store, 'request_activation'), 'activation store is not implemented')
        self.store.request_activation(self.candidate, 1)
        return self.store.read_activation()

    async def install_evidence(self, mole):
        self.assertTrue(await mole.provider.prepare_recovery())
        self.assertTrue(await mole.provider.get_server())
        mole._validation_attempt = Attempt(_process_identity(os.getpid()), mole.state.generation,
            'a' * 64, mole.provider._selected_server, 'b' * 64, time.monotonic() + 90,
            credential_deadline=time.monotonic() + 1000)
        mole._validation_gate = type('Gate', (), {'verify_open': AsyncMock(return_value=True),
                                                 'revoke': AsyncMock(return_value=None)})()
        mole.state.tunnel_ready = mole.state.authorization_ready = mole.state.gate_open = True
        mole.state.tunnel_deadline = mole.state.authorization_deadline = time.monotonic() + 90
        mole.state.dns_ready = True
        mole.state.dns_deadline = time.monotonic() + 60
        mole.state.dns_generation = mole.state.generation
        return True

    async def test_import_is_nonmutating(self):
        before = (self.store_root / 'current.json').read_bytes()
        request = self.request()
        self.assertEqual((self.store_root / 'current.json').read_bytes(), before)
        self.assertEqual(request.revision, self.candidate)
        with self.assertRaisesRegex(ValueError, '^profile_store_conflict$'):
            self.store.request_activation(self.revision, 1)
        self.assertEqual((self.store_root / 'current.json').read_bytes(), before)

    async def test_stale_requests_cannot_commit(self):
        self.assertTrue(hasattr(self.store, 'request_activation'), 'activation store is not implemented')
        with self.assertRaisesRegex(ValueError, '^profile_store_conflict$'):
            self.store.request_activation(self.candidate, 0)
        request = self.request()
        request = self.store.begin_activation(request)
        self.store.finish_activation(request, True, 'first', 'accepted')
        with self.assertRaisesRegex(ValueError, '^profile_store_conflict$'):
            self.store.finish_activation(request, True, 'first', 'accepted')
        current = json.loads((self.store_root / 'current.json').read_text())
        self.assertEqual(current['generation'], 2)
        self.assertEqual(current['revision'], self.candidate)

    async def test_commit_after_complete_acceptance(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        async def accepted(reason):
            self.assertEqual(mole.provider._trial_revision, self.candidate)
            self.assertEqual(json.loads((self.store_root / 'current.json').read_text())['revision'], self.revision)
            return await self.install_evidence(mole)
        with patch.object(mole, '_full_renewal_owned', side_effect=accepted):
            self.assertTrue(await mole._activate_profile_bundle(request))
        self.assertEqual(json.loads((self.store_root / 'current.json').read_text())['revision'], self.candidate)
        self.assertIsNone(self.store.read_activation())
        self.assertEqual(mole.state.activation_status, 'committed')

    async def test_failed_candidate_revalidates_previous(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        attempts = []
        async def attempt(reason):
            attempts.append(mole.provider._trial_revision)
            return await self.install_evidence(mole) if mole.provider._trial_revision is None else False
        with patch.object(mole, '_full_renewal_owned', side_effect=attempt), patch.object(
                mole, '_stop_validation', new_callable=AsyncMock):
            self.assertFalse(await mole._activate_profile_bundle(request))
        self.assertEqual(attempts, [self.candidate, None])
        self.assertEqual(json.loads((self.store_root / 'current.json').read_text())['revision'], self.revision)
        self.assertEqual(mole.state.activation_status, 'rolled_back')

    async def test_crash_and_rollback_matrix(self):
        request = self.store.begin_activation(self.request())
        before = json.loads((self.store_root / 'current.json').read_text())
        # Simulate interrupted publication after new pointer, before final receipt.
        (self.store_root / 'current.json').write_text(json.dumps(dict(
            schema=1, revision=self.candidate, profile_id='first', generation=2)))
        self.store.finish_activation(request, False, before['profile_id'], 'interrupted')
        restored = json.loads((self.store_root / 'current.json').read_text())
        self.assertEqual(restored['revision'], self.revision)
        self.assertEqual(restored['generation'], 3)
        self.assertIsNone(self.store.read_activation())

    async def test_old_validator_does_not_interrupt_working_connection(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(side_effect=ValueError('unsupported'))})()
        with patch.object(mole, '_full_renewal_owned', new_callable=AsyncMock) as renew, patch.object(
                mole, '_stop_validation', new_callable=AsyncMock) as stop:
            self.assertFalse(await mole._activate_profile_bundle(request))
        renew.assert_not_awaited()
        stop.assert_not_awaited()
        self.assertEqual(json.loads((self.store_root / 'current.json').read_text())['revision'], self.revision)

    async def test_budget_includes_rollback(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        started = asyncio.Event()
        async def trial(reason):
            if mole.provider._trial_revision is not None:
                started.set()
                await asyncio.Event().wait()
            return await self.install_evidence(mole)
        with patch.object(mole, '_full_renewal_owned', side_effect=trial), patch.object(
                mole, '_stop_validation', new_callable=AsyncMock):
            task = asyncio.create_task(mole._activate_profile_bundle(request))
            await asyncio.wait_for(started.wait(), 1)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 1)
        self.assertIsNone(mole.provider._trial_revision)
        self.assertEqual(json.loads((self.store_root / 'current.json').read_text())['revision'], self.revision)

    async def test_total_timeout_marks_failed_restore_blocked(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        async def hung(reason):
            await asyncio.Event().wait()
        with patch.object(type(mole.config), 'proton_recovery_cycle_timeout', new_callable=PropertyMock,
                          return_value=.1), patch.object(mole, '_full_renewal_owned', side_effect=hung), patch.object(
                          mole, '_stop_validation', new_callable=AsyncMock):
            self.assertFalse(await asyncio.wait_for(mole._activate_profile_bundle(request), 1))
        self.assertEqual(mole.state.activation_status, 'blocked')
        self.assertEqual(json.loads((self.store_root / 'activation-result.json').read_text())['status'], 'blocked')
