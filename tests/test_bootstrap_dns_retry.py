import asyncio
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from mole_pkg import validation


WORKER = """
import socket, sys, time
from unittest.mock import patch
from mole_pkg import validation_worker

outcome = sys.argv[1]
sys.argv[1:] = ['resolve']
def resolve(*args):
    if outcome == 'hang' or (outcome == 'invalid-then-hang' and args[0] == 'checkip.amazonaws.com'):
        time.sleep(30)
    if outcome == 'temporary':
        raise socket.gaierror(socket.EAI_AGAIN, 'fixture interrupted DNS')
    if outcome == 'permanent':
        raise socket.gaierror(socket.EAI_NONAME, 'fixture unknown name')
    address = '127.0.0.1' if outcome.startswith('invalid') else '8.8.8.8'
    return [(socket.AF_INET, socket.SOCK_STREAM, 0, '', (address, 443))]
with patch.object(socket, 'getaddrinfo', side_effect=resolve):
    sys.exit(validation_worker.main())
"""


class BootstrapDNSRetry(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.gate = SimpleNamespace(deadline=0)
        self.validator = validation.ExitValidator({}, self.gate)
        self.validator._create_cgroup = Mock(side_effect=RuntimeError('stop before network'))
        self.bounded = validation.bounded_json_command
        self.calls = []

    async def run_fixture(self, outcomes, *, deadline=None):
        async def helper(command, request, timeout):
            index = len(self.calls)
            self.calls.append((time.monotonic(), timeout))
            self.assertEqual(command[1:], ['-m', 'mole_pkg.validation_worker', 'resolve'])
            return await self.bounded([sys.executable, '-c', WORKER, outcomes[index]], request, timeout)

        with patch.object(validation, 'bounded_json_command', helper), \
                self.assertRaises(validation.ValidationStageError) as error:
            await self.validator.observe(Mock(), Mock(), deadline or time.monotonic() + 10)
        self.assertFalse(error.exception.retryable)
        return error.exception

    async def test_temporary_dns_loss_recovers_before_admission(self):
        failure = await self.run_fixture(['temporary', 'ok'])
        self.assertEqual(failure.stage, 'admission')
        self.assertEqual(len(self.calls), 2)
        self.validator._create_cgroup.assert_called_once()

    async def test_persistent_dns_loss_stays_closed_after_two_calls(self):
        failure = await self.run_fixture(['temporary', 'temporary'])
        self.assertEqual((failure.stage, failure.reason), ('bootstrap', 'dns_temporary_failure'))
        self.assertEqual(len(self.calls), 2)
        self.validator._create_cgroup.assert_not_called()

    async def test_permanent_and_invalid_addresses_are_not_retried(self):
        for outcome in ('permanent', 'invalid'):
            with self.subTest(outcome=outcome):
                self.calls.clear()
                failure = await self.run_fixture([outcome])
                self.assertEqual((failure.stage, failure.reason), ('bootstrap', None))
                self.assertEqual(len(self.calls), 1)
                self.validator._create_cgroup.assert_not_called()

    async def test_hung_worker_is_reaped_then_reresolved(self):
        with patch.object(validation, 'BOOTSTRAP_ATTEMPT_SECONDS', .4, create=True):
            failure = await self.run_fixture(['hang', 'ok'])
        self.assertEqual(failure.stage, 'admission')
        self.assertEqual(len(self.calls), 2)

    async def test_invalid_target_cannot_be_hidden_by_a_hanging_lookup(self):
        with patch.object(validation, 'BOOTSTRAP_ATTEMPT_SECONDS', .4):
            failure = await self.run_fixture(['invalid-then-hang', 'ok'])
        self.assertEqual((failure.stage, failure.reason), ('bootstrap', None))
        self.assertEqual(len(self.calls), 1)
        self.validator._create_cgroup.assert_not_called()

    async def test_reaping_timeout_does_not_hide_a_worker_rejection(self):
        drained = asyncio.Event()
        calls = 0

        async def wait():
            nonlocal calls
            calls += 1
            if calls == 2:
                await asyncio.sleep(.15)
                drained.set()
            return 1

        stdin = Mock(drain=AsyncMock())
        stdout = Mock(read=AsyncMock(return_value=b''),
                      readline=AsyncMock(return_value=b'{"error":"observation_unavailable"}\n'))
        proc = SimpleNamespace(pid=42, stdin=stdin, stdout=stdout, wait=wait)
        spawn = AsyncMock(side_effect=[proc, RuntimeError('must not retry a rejection')])
        with patch.object(validation, 'BOOTSTRAP_ATTEMPT_SECONDS', .05), \
                patch.object(validation.asyncio, 'create_subprocess_exec', spawn), \
                patch.object(validation.os, 'killpg'), \
                self.assertRaises(validation.ValidationStageError) as failure:
            await self.validator.observe(Mock(), Mock(), time.monotonic()+5)
        self.assertTrue(drained.is_set())
        self.assertEqual((failure.exception.stage, failure.exception.reason), ('bootstrap', None))
        spawn.assert_awaited_once()
        self.validator._create_cgroup.assert_not_called()

    async def test_existing_grant_caps_attempts_without_changing_deadline(self):
        self.gate.deadline = grant_deadline = time.monotonic() + .16
        failure = await self.run_fixture(['temporary', 'ok'], deadline=time.monotonic()+5)
        self.assertEqual(failure.stage, 'bootstrap')
        self.assertEqual(len(self.calls), 1)
        self.assertLessEqual(sum(self.calls[0]), grant_deadline + .02)
        self.assertEqual(self.gate.deadline, grant_deadline)
        self.validator._create_cgroup.assert_not_called()

    async def test_expired_round_does_not_spawn_a_child(self):
        failure = await self.run_fixture(['ok'], deadline=time.monotonic() - 1)
        self.assertEqual(failure.stage, 'bootstrap')
        self.assertEqual(self.calls, [])
        self.validator._create_cgroup.assert_not_called()

    async def test_second_call_uses_remaining_time_and_rejects_a_late_reply(self):
        now = 100.
        self.gate.deadline = 104.

        async def helper(command, request, timeout):
            nonlocal now
            self.calls.append(timeout)
            if len(self.calls) == 1:
                now += 3
                raise validation.ValidationHelperTimeout('fixture timed out')
            now = 104.01
            return {'targets': [{'host': 'api.ipify.org', 'ip': '8.8.8.8', 'path': '/?format=json'}]}

        async def sleep(duration):
            nonlocal now
            now += duration

        with patch.object(validation, 'time', SimpleNamespace(monotonic=lambda: now)), \
                patch.object(validation, 'bounded_json_command', helper), \
                patch.object(validation.asyncio, 'sleep', sleep), \
                self.assertRaises(validation.ValidationStageError) as failure:
            await self.validator.observe(Mock(), Mock(), 120.)

        self.assertEqual(self.calls, [3., .75])
        self.assertEqual(failure.exception.stage, 'bootstrap')
        self.assertEqual(self.gate.deadline, 104.)
        self.validator._create_cgroup.assert_not_called()

    async def test_target_validation_finishing_after_cutoff_cannot_enter_admission(self):
        now = 100.
        self.gate.deadline = 104.
        targets = [{'host': 'api.ipify.org', 'ip': '8.8.8.8', 'path': '/?format=json'}]
        validate = validation.validate_targets

        def validate_slowly(value):
            nonlocal now
            now = 104.01
            return validate(value)

        with patch.object(validation, 'time', SimpleNamespace(monotonic=lambda: now)), \
                patch.object(validation, 'bounded_json_command', AsyncMock(return_value={'targets': targets})), \
                patch.object(validation, 'validate_targets', validate_slowly), \
                self.assertRaises(validation.ValidationStageError) as failure:
            await self.validator.observe(Mock(), Mock(), 120.)
        self.assertEqual(failure.exception.stage, 'bootstrap')
        self.validator._create_cgroup.assert_not_called()

    async def test_cancellation_during_child_reaping_is_propagated_after_cleanup(self):
        reaping = asyncio.Event()
        release = asyncio.Event()
        reaped = asyncio.Event()

        async def reap():
            reaping.set()
            await release.wait()
            reaped.set()

        async def child():
            async with validation.owned_child(['synthetic-command']):
                pass

        fake_process = SimpleNamespace(pid=42, wait=reap)
        with patch.object(validation.asyncio, 'create_subprocess_exec', AsyncMock(return_value=fake_process)), \
                patch.object(validation.os, 'killpg') as kill:
            task = asyncio.create_task(child())
            await asyncio.wait_for(reaping.wait(), 1)
            task.cancel()
            await asyncio.sleep(0)
            self.assertFalse(task.done())
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertTrue(reaped.is_set())
        kill.assert_called_once()

    async def test_cancellation_does_not_retry_or_enter_admission(self):
        entered = asyncio.Event()
        cancelled = asyncio.Event()

        async def helper(*args):
            entered.set()
            try:
                await asyncio.sleep(30)
            finally:
                cancelled.set()

        with patch.object(validation, 'bounded_json_command', helper):
            task = asyncio.create_task(self.validator.observe(Mock(), Mock(), time.monotonic()+10))
            await asyncio.wait_for(entered.wait(), 1)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertTrue(cancelled.is_set())
        self.validator._create_cgroup.assert_not_called()
