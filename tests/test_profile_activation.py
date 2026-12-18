import asyncio
import json
import os
import time
import unittest
from unittest.mock import AsyncMock, PropertyMock, patch
from pathlib import Path

from mole_pkg.mole import Mole
from mole_pkg.network import TrialScope
from mole_pkg.utils import _process_identity
from mole_pkg.validation import Attempt
from tests import test_profile_provider as fixtures


class ProfileActivation(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fixtures.ProfileProvider.setUp(self)
        self.candidate = self.store.stage(self.root / 'manifest.json', 1000)
        preflight = patch.object(Mole, '_activation_scope_for_config',
            return_value=TrialScope(Path('/sys/fs/cgroup/fixture.service'), (), ()))
        preflight.start()
        self.addCleanup(preflight.stop)
        async def quarantine(mole):
            await mole._stop_validation()

        quarantine = patch.object(Mole, '_quarantine_profile_relays', quarantine)
        quarantine.start()
        self.addCleanup(quarantine.stop)
        refresh = patch.object(Mole, '_validation_refresh_loop', new_callable=AsyncMock)
        refresh.start()
        self.addCleanup(refresh.stop)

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
        mole._validation_gate = type('Gate', (), {'verify_open': AsyncMock(return_value=False),
                                                 'verify_trial': AsyncMock(return_value=True),
                                                 'promote': AsyncMock(return_value=True),
                                                 'revoke': AsyncMock(return_value=None)})()
        mole.state.tunnel_ready = mole.state.authorization_ready = mole.state.activation_restricted = True
        mole.state.gate_open = False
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

    async def test_gate_promotion_occurs_only_after_readiness_and_persistence(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        events = []

        async def renew(reason):
            await self.install_evidence(mole)
            mole.state.connected = mole.state.gate_open = False

            async def promote(attempt, *, current_check):
                self.assertTrue(current_check())
                self.assertEqual(self.store._current_record()['revision'], self.candidate)
                self.assertEqual(self.store.read_activation().phase, 'trial')
                self.assertEqual(self.store._optional('activation-result.json')['status'], 'committed')
                events.append('promote')
                return True

            mole._validation_gate.verify_trial = AsyncMock(return_value=True)
            mole._validation_gate.promote = AsyncMock(side_effect=promote)
            return True

        async def ready():
            self.assertFalse(mole.state.gate_open)
            self.assertEqual(self.store._current_record()['revision'], self.revision)
            events.append('ready')
            return True

        permit = AsyncMock(side_effect=ready)
        with patch.object(mole, '_full_renewal_owned', side_effect=renew), patch.object(
                mole, '_profile_activation_ready', permit), patch.object(
                mole, '_validation_refresh_loop', new_callable=AsyncMock):
            self.assertTrue(await mole._activate_profile_bundle(request))
        self.assertEqual(events, ['ready', 'promote'])
        self.assertTrue(mole.state.gate_open)

    async def test_receipt_failure_cannot_open_candidate_workload(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        candidate_gate = None
        original = mole.provider.store.finish_activation

        async def renew(reason):
            nonlocal candidate_gate
            await self.install_evidence(mole)
            if reason == 'profile_activation':
                candidate_gate = mole._validation_gate
            return True

        def finish(request, accepted, profile_id, reason, **kwargs):
            if accepted:
                raise OSError('synthetic result write failed')
            return original(request, accepted, profile_id, reason, **kwargs)

        with patch.object(mole, '_full_renewal_owned', side_effect=renew), patch.object(
                mole, '_stop_validation', new_callable=AsyncMock), patch.object(
                mole.provider.store, 'finish_activation', side_effect=finish):
            self.assertFalse(await mole._activate_profile_bundle(request))
        candidate_gate.promote.assert_not_awaited()
        self.assertEqual(mole.state.activation_status, 'rolled_back')

    async def test_failed_promotion_keeps_workload_closed_until_prior_passes(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        events = []

        async def renew(reason):
            self.assertFalse(mole.state.gate_open)
            await self.install_evidence(mole)
            if reason == 'profile_activation':
                mole._validation_gate.promote.return_value = False
            else:
                self.assertEqual(events, ['revoke', 'revoke'])
                self.assertEqual(self.store._current_record()['revision'], self.revision)
                self.assertIsNotNone(self.store.read_activation())
            return True

        async def revoke():
            events.append('revoke')
            self.assertFalse(mole.state.gate_open)

        with patch.object(mole, '_full_renewal_owned', side_effect=renew), patch.object(
                mole, '_stop_validation', side_effect=revoke):
            self.assertFalse(await mole._activate_profile_bundle(request))
        self.assertEqual(mole.state.activation_status, 'rolled_back')
        self.assertIsNone(self.store.read_activation())

    async def test_postcommit_unlink_error_is_retried_not_treated_as_failed_activation(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()

        async def renew(reason):
            self.assertEqual(reason, 'profile_activation')
            return await self.install_evidence(mole)

        with patch.object(mole, '_full_renewal_owned', side_effect=renew), patch.object(
                mole.provider.store, 'clear_activation_journal', side_effect=OSError('synthetic unlink failure')):
            self.assertTrue(await mole._activate_profile_bundle(request))
        self.assertTrue(mole.state.gate_open)
        self.assertEqual(mole.state.activation_status, 'committed')
        self.assertIsNotNone(self.store.read_activation())
        self.assertTrue(mole._clear_committed_profile_journal())
        self.assertIsNone(self.store.read_activation())

    async def test_cancel_after_acknowledged_commit_does_not_undo_activation(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()

        async def renew(reason):
            self.assertEqual(reason, 'profile_activation')
            return await self.install_evidence(mole)

        async def cancel_after_commit(operation, deadline):
            self.assertTrue(await operation)
            raise asyncio.CancelledError

        with patch.object(mole, '_full_renewal_owned', side_effect=renew), patch.object(
                mole, '_profile_phase_until', side_effect=cancel_after_commit):
            with self.assertRaises(asyncio.CancelledError):
                await mole._activate_profile_bundle(request)
        self.assertTrue(mole.state.gate_open)
        self.assertEqual(mole.state.activation_status, 'committed')
        self.assertEqual(self.store._current_record()['revision'], self.candidate)

    async def test_live_daemon_recovers_partial_begin_without_restart(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        original = mole.provider.store.begin_activation

        def interrupted(request):
            original(request)
            raise OSError('synthetic failure after journal rename')

        async def restore(reason):
            self.assertEqual(reason, 'profile_rollback')
            return await self.install_evidence(mole)

        with patch.object(mole.provider.store, 'begin_activation', side_effect=interrupted), patch.object(
                mole, '_full_renewal_owned', side_effect=restore), patch.object(
                mole, '_stop_validation', new_callable=AsyncMock):
            self.assertFalse(await mole._activate_profile_bundle(request))
        self.assertEqual(mole.state.activation_status, 'rolled_back')
        self.assertIsNone(self.store.read_activation())

    async def test_cannot_promote_when_required_proofs_expire_during_commit_budget(self):
        mole = Mole(str(self.path))
        await self.install_evidence(mole)
        mole.state.dns_deadline = time.monotonic() + 1
        self.assertFalse(await mole._promote_profile_activation(time.monotonic() + 90))
        mole._validation_gate.promote.assert_not_awaited()

    async def test_rollback_does_not_promote_a_different_member_of_previous_bundle(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()

        async def renew(reason):
            if reason == 'profile_activation':
                return False
            await self.install_evidence(mole)
            mole.provider._selected_server = dict(mole.provider._selected_server, profile_id='second')
            return True

        with patch.object(mole, '_full_renewal_owned', side_effect=renew), patch.object(
                mole, '_stop_validation', new_callable=AsyncMock), patch.object(
                mole, '_profile_activation_ready', new_callable=AsyncMock, return_value=True):
            self.assertFalse(await mole._activate_profile_bundle(request))
        self.assertEqual(mole.state.activation_status, 'blocked')
        self.assertEqual(self.store._current_record()['profile_id'], request.previous_profile_id)
        mole._validation_gate.promote.assert_not_awaited()

    async def test_restart_revalidates_prior_under_restriction_before_reopening(self):
        request = self.store.begin_activation(self.request())
        self.store.persist_activation(request, 'first')
        mole = Mole(str(self.path))

        async def renew(reason):
            self.assertEqual(reason, 'profile_rollback')
            self.assertEqual(self.store._current_record()['revision'], self.revision)
            self.assertIsNotNone(mole._profile_trial_scope)
            self.assertIsNotNone(self.store.read_activation())
            self.assertFalse(mole.state.gate_open)
            return await self.install_evidence(mole)

        with patch.object(mole, '_full_renewal_owned', side_effect=renew), patch.object(
                mole, '_stop_validation', new_callable=AsyncMock):
            self.assertTrue(await mole._recover_interrupted_activation(request))
        self.assertIsNone(self.store.read_activation())
        self.assertEqual(mole.state.activation_status, 'rolled_back')

    async def test_rollback_waits_for_delayed_client_sync(self):
        request = self.request()
        mole = Mole(str(self.path))
        mole._validator = type('Validator', (), {'describe_profiles': AsyncMock(return_value='b' * 64)})()
        attempts = []
        sync = [False, True]

        async def renew(reason):
            attempts.append(reason)
            if reason == 'profile_activation':
                return False
            await self.install_evidence(mole)
            mole.state.connected = mole.state.gate_open = False
            mole._validation_gate.verify_trial = AsyncMock(return_value=True)
            mole._validation_gate.promote = AsyncMock(return_value=True)
            return True

        async def ready():
            self.assertFalse(mole.state.gate_open)
            return sync.pop(0)

        with patch.object(mole, '_full_renewal_owned', side_effect=renew), patch.object(
                mole, '_profile_activation_ready', side_effect=ready), patch.object(
                mole, '_stop_validation', new_callable=AsyncMock), patch.object(
                mole, '_validation_refresh_loop', new_callable=AsyncMock):
            self.assertFalse(await mole._activate_profile_bundle(request))
        self.assertEqual(attempts, ['profile_activation', 'profile_rollback'])
        self.assertEqual(sync, [])
        self.assertEqual(mole.state.activation_status, 'rolled_back')
        self.assertTrue(mole.state.gate_open)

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
        with patch.object(mole, '_full_renewal_owned', new_callable=AsyncMock) as ordinary:
            self.assertFalse(await mole._full_renewal())
            ordinary.assert_not_awaited()
