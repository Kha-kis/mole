import asyncio
from dataclasses import FrozenInstanceError, replace
from ipaddress import IPv4Address
from pathlib import Path
import unittest
import subprocess
import time
from unittest.mock import AsyncMock, patch

from mole_pkg import network
from mole_pkg.network import ValidationGate
from mole_pkg.validation import ValidationRound
from test_validation import attempt


class ValidationGateTests(unittest.IsolatedAsyncioTestCase):
    def gate(self):
        return ValidationGate('qa-fixture', '10.200.200.1/32')

    async def test_closed_rules_cover_all_hooks_before_established_and_no_uid_bypass(self):
        gate = self.gate()
        script = gate.closed_rules()
        self.assertIn('hook output priority -150; policy drop', script)
        self.assertIn('hook input priority -150; policy drop', script)
        self.assertIn('hook forward priority -150; policy drop', script)
        self.assertNotIn('skuid', script)
        self.assertNotIn('ct state established accept', script)
        self.assertIn('meta nfproto ipv6 counter drop', script)
        self.assertNotIn('flush ruleset', script)

    async def test_round_fence_is_separate_and_grant_never_renews_it(self):
        gate = self.gate()
        value = attempt()
        round_ = ValidationRound('c' * 64, value, 10, 90)
        fence = gate.round_rules(round_)
        grant = gate.grant_rules(round_)
        self.assertIn('timeout 90s', fence)
        self.assertIn('f_' + round_.id[:24], fence)
        self.assertNotIn('add element inet mole_validation f_', grant)
        self.assertIn('@f_' + round_.id[:24], grant)
        self.assertIn('@g_' + round_.id[:24], grant)
        next_ = ValidationRound('d' * 64, value, 40, 90)
        self.assertNotEqual(gate.grant_rules(next_), grant)

    async def test_outer_transport_requires_exact_endpoint_udp_port_and_mark(self):
        script = self.gate().peer_rules(attempt())
        self.assertIn('ip daddr 8.8.8.8 udp dport 51820 meta mark 51820', script)
        self.assertNotIn('ip daddr 8.8.8.8 accept', script)

    async def test_stale_owner_is_rejected_before_a_command(self):
        gate = self.gate()
        with self.assertRaises(RuntimeError):
            await gate.authorize(attempt(), None, {})

    async def test_closed_readback_requires_empty_workload_and_probe_chains(self):
        gate = self.gate()
        gate.attempt = value = attempt()
        gate._verify_base = AsyncMock(return_value=[])
        self.assertTrue(await gate.verify_closed(value))
        for chain in ('workload', 'probes_out', 'probes_in'):
            gate._verify_base.return_value = [{'rule': dict(chain=chain)}]
            self.assertFalse(await gate.verify_closed(value))
        gate._verify_base.return_value = []
        gate.deadline = time.monotonic()+60
        self.assertFalse(await gate.verify_closed(value))

    async def test_closed_readback_rejects_stale_owner_and_unknown_kernel_state(self):
        gate = self.gate()
        with self.assertRaises(RuntimeError):
            await gate.verify_closed(attempt())
        gate.attempt = value = attempt()
        gate._verify_base = AsyncMock(side_effect=RuntimeError('private-kernel'))
        with self.assertRaises(RuntimeError):
            await gate.verify_closed(value)

    async def test_pending_round_does_not_hide_the_previous_current_permission(self):
        gate = self.gate()
        value = attempt()
        active = ValidationRound('c' * 64, value, time.monotonic(), 90)
        gate.attempt, gate.round, gate.active_round = value, active, active
        gate.deadline = time.monotonic() + 80
        entries = [{'set': dict(name=name, elem=[0])} for name in gate._names(active)]
        gate._table = AsyncMock(return_value=entries)
        gate._verify_base = AsyncMock(return_value=entries)
        gate._command = AsyncMock()
        pending = await gate.prepare_round(value)
        self.assertNotEqual(pending.id, active.id)
        self.assertTrue(await gate.verify_open(value))

    async def test_replacement_waits_for_cancelled_mutation_cleanup(self):
        gate = self.gate()
        value = attempt()
        gate.attempt = value
        gate.round = round_ = ValidationRound('c' * 64, value, time.monotonic(), 90)
        started, cleanup_allowed = asyncio.Event(), asyncio.Event()
        events = []
        async def mutate(script):
            if script.startswith('add element'):
                started.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    await cleanup_allowed.wait()
                    events.append('old_drained')
            else:
                events.append('closed')
        gate._command = AsyncMock(side_effect=mutate)
        gate._verify_base = AsyncMock(return_value=[])
        evidence = dict(attempt=value.to_dict(), round_id=round_.id, allowed=True,
                        authorization_deadline=time.monotonic() + 200, transport_deadline=time.monotonic() + 200)
        with patch('mole_pkg.network.async_run_in_netns', new=AsyncMock(
                    return_value=subprocess.CompletedProcess([], 1, '', ''))):
            mutation = asyncio.create_task(gate.authorize(value, round_, evidence))
            await started.wait()
            mutation.cancel()
            replacement = asyncio.create_task(gate.quarantine(None))
            await asyncio.sleep(.01)
            self.assertEqual(events, [])
            cleanup_allowed.set()
            await asyncio.gather(mutation, return_exceptions=True)
            await replacement
        self.assertEqual(events, ['old_drained', 'closed'])


class TrialGateTests(unittest.IsolatedAsyncioTestCase):
    def scope(self, path='/sys/fs/cgroup/system.slice/mole.service'):
        self.assertTrue(hasattr(network, 'TrialScope'), 'the gate needs a distinct trial scope')
        return network.TrialScope(Path(path), ((IPv4Address('192.0.2.2'), 53),),
                                  ((IPv4Address('192.0.2.3'), 853),), 53, 8888)

    async def test_scope_is_immutable_and_refuses_root_and_injected_paths(self):
        scope = self.scope()
        with self.assertRaises(FrozenInstanceError):
            scope.dns_port = 4000
        for path in ('/sys/fs/cgroup', '/sys/fs/cgroup/a/../b',
                     '/sys/fs/cgroup/a"\naccept', '/tmp/system.slice/mole.service'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                ValidationGate('qa-fixture', '10.200.200.1/32').closed_rules(self.scope(path))

    async def test_trial_is_never_reported_as_workload_open(self):
        gate, value = ValidationGate('qa-fixture', '10.200.200.1/32'), attempt()
        gate.trial = self.scope()
        gate.attempt = value
        gate.round = gate.active_round = ValidationRound('c' * 64, value, time.monotonic(), 90)
        gate.deadline = time.monotonic() + 60
        gate._verify_base = AsyncMock(return_value=[
            {'set': dict(name=name, elem=[0])} for name in gate._names(gate.active_round)])
        self.assertFalse(await gate.verify_open(value))

    async def test_stale_promotion_does_not_mutate_the_replacement(self):
        gate = ValidationGate('qa-fixture', '10.200.200.1/32')
        gate._command = AsyncMock()
        self.assertTrue(hasattr(gate, 'promote'), 'promotion must be a gate operation')
        with self.assertRaises(RuntimeError):
            await gate.promote(attempt(), current_check=lambda: True)
        gate._command.assert_not_awaited()

    async def test_trial_fence_reserves_mutation_time_against_phase_deadline(self):
        gate, value = ValidationGate('qa-fixture', '10.200.200.1/32'), attempt()
        candidate = {key: value.candidate[key] for key in
                     ('name', 'hostname', 'country', 'entry_ip', 'port', 'public_key')}
        candidate.update(source='provisioned', profile_id='fixture', profile_revision='a' * 32,
                         profile_digest='b' * 64, credential_public_key=candidate['public_key'],
                         expires_at=time.time() + 120)
        value = replace(value, candidate=candidate, credential_deadline=time.monotonic() + 120)
        gate.attempt = value
        gate.trial = replace(self.scope(), deadline=120.9)
        gate._command = AsyncMock()
        gate._verify_base = AsyncMock(return_value=[])
        with patch('mole_pkg.network.time.monotonic', return_value=100):
            capped = await gate.prepare_round(value)
            self.assertEqual(capped.fence_max_ttl, 15)
            self.assertIn('timeout 15s', gate._command.call_args.args[0])
            gate.trial = replace(gate.trial, deadline=105.9)
            with self.assertRaises(RuntimeError):
                await gate.prepare_round(value)
        self.assertEqual(gate._command.await_count, 1)

    async def test_promotion_checks_exact_transaction_before_final_commit(self):
        gate, value = ValidationGate('qa-fixture', '10.200.200.1/32'), attempt()
        gate.attempt, gate.trial = value, self.scope()
        gate.round = gate.active_round = ValidationRound('c' * 64, value, time.monotonic(), 90)
        gate.deadline = time.monotonic() + 60
        events = []
        scripts = []

        async def check(script, *, check):
            self.assertTrue(check)
            scripts.append(script)
            events.append('dry_run')

        async def proof(round_):
            events.append('readback')
            return gate.deadline

        async def commit(script):
            scripts.append(script)
            events.append('commit')

        gate._command = check
        gate._trial_proof = proof
        gate._mutate_policy = commit
        gate._close_trial = AsyncMock()
        # Readiness may change after the acknowledged commit. It must not
        # turn the already committed promotion into a failed precondition.
        self.assertTrue(await gate.promote(value, current_check=lambda: 'commit' not in events))
        self.assertEqual(events, ['dry_run', 'readback', 'commit'])
        self.assertEqual(scripts[0], scripts[1])

    async def test_trial_proof_rejects_duplicate_chain_readback(self):
        gate, value = ValidationGate('qa-fixture', '10.200.200.1/32'), attempt()
        gate.attempt, gate.trial = value, self.scope()
        gate.round = gate.active_round = ValidationRound('c' * 64, value, time.monotonic(), 90)
        gate.deadline = time.monotonic() + 60
        gate._policy = {'trial_in': ()}
        timers = [{'set': dict(name=name, type='mark', flags=['timeout'], timeout=90,
                               elem=[{'elem': dict(val=0, expires=60)}])}
                  for name in gate._names(gate.active_round)]
        gate._verify_base = AsyncMock(return_value=[{'chain': {'name': 'trial_in'}}] * 2 + timers)
        gate._close_trial = AsyncMock()
        self.assertFalse(await gate.verify_trial(value))
        gate._close_trial.assert_awaited_once_with(value)
