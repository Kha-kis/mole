"""Real daemon orchestration with strictly simulated network/validator I/O.

This does not replace kernel packet tests or a supervised live-provider trial.
"""
import asyncio
import builtins
import contextlib
import secrets
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from mole_pkg.mole import Mole
from mole_pkg.validation import ValidationRound, parse_evidence
from tests import test_profile_provider as fixtures


class SimulatedGate:
    def __init__(self, namespace, subnet):
        self.attempt = None
        self.deadline = 0

    async def check_support(self, root):
        pass

    async def quarantine(self, attempt):
        self.attempt = attempt
        self.deadline = 0

    async def prepare_round(self, attempt):
        if self.attempt != attempt:
            raise AssertionError('stale simulated gate owner')
        return ValidationRound(secrets.token_hex(32), attempt, time.monotonic())

    async def authorize(self, attempt, round_, evidence, *, current_check):
        if self.attempt != attempt or round_.attempt != attempt or not current_check():
            raise AssertionError('stale simulated grant')
        self.deadline = min(evidence['authorization_deadline'], attempt.credential_deadline)

    async def verify_open(self, attempt):
        return self.attempt == attempt and time.monotonic() < self.deadline

    async def revoke(self, attempt):
        if self.attempt == attempt:
            self.deadline = 0


class SimulatedValidator:
    def __init__(self, config, gate):
        pass

    async def describe_profiles(self, digest, deadline):
        return 'b' * 64

    async def validate(self, attempt, round_, transport_probe, deadline):
        transport_deadline = await transport_probe(attempt)
        wall, mono = time.time(), time.monotonic()
        return parse_evidence(dict(attempt=attempt.to_dict(), round_id=round_.id,
            exit_ip='1.1.1.1', policy_revision=attempt.policy_revision,
            allowed=True, asns=[64512], observed_wall=wall, expires_wall=wall + 120,
            reason='authorized'), round_, '1.1.1.1', now_wall=wall, now_mono=mono,
            transport_deadline=transport_deadline)


class ProfileDaemon(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fixtures.ProfileProvider.setUp(self)
        self.path.write_text(self.path.read_text() +
            'NETNS_NAME=qa-profile-simulated\nDOT_ENABLED=false\n'
            'HTTP_API_ENABLED=false\nPROXY_ENABLED=false\n'
            'PROTON_EXIT_VALIDATOR=/usr/bin/true\n'
            'PROTON_VALIDATION_CGROUP_ROOT=/sys/fs/cgroup/qa-profile-simulated\n')
        self.mole = Mole(str(self.path))
        self.fail_first = False
        self.up_addresses = []

    async def netns_command(self, command, namespace, timeout):
        self.assertEqual(namespace, 'qa-profile-simulated')
        result = SimpleNamespace(returncode=0, stdout='', stderr='')
        candidate = self.mole.provider._selected_server
        if command == ['wg-quick', 'down', 'mole']:
            return result
        if command == ['wg-quick', 'up', str(self.root / 'mole.conf')]:
            address = candidate['entry_ip']
            self.up_addresses.append(address)
            result.returncode = int(self.fail_first and address == '8.8.8.8')
            return result
        if command[:2] == ['ip', 'route'] and command[2] in ('del', 'replace'):
            return result
        if command[:3] == ['wg', 'show', 'mole']:
            replies = dict(peers=candidate['public_key'],
                endpoints=candidate['public_key'] + '\t' + candidate['entry_ip'] + ':51820',
                fwmark='0xca6c',
                **{'latest-handshakes': candidate['public_key'] + '\t' + str(int(time.time()))})
            result.stdout = replies[command[3]]
            return result
        raise AssertionError('unexpected simulated namespace command')

    async def host_command(self, command, timeout):
        self.assertEqual(command, ['ip', 'netns', 'list'])
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    @contextlib.asynccontextmanager
    async def daemon(self):
        original_import = builtins.__import__
        def no_account_import(name, *args, **kwargs):
            if name == 'proton' or name.startswith('proton.') or name == 'mole_pkg.providers.proton':
                raise AssertionError('unexpected account dependency')
            return original_import(name, *args, **kwargs)
        loop = asyncio.get_running_loop()
        with contextlib.ExitStack() as stack:
            for target, replacement in (
                ('mole_pkg.mole.ValidationGate', SimulatedGate),
                ('mole_pkg.mole.ExitValidator', SimulatedValidator),
                ('mole_pkg.validation.validate_cgroup_root', lambda path: Path(path)),
                ('mole_pkg.mole.async_setup_namespace', AsyncMock()),
                ('mole_pkg.mole.async_allow_vpn_server_ip', AsyncMock()),
                ('mole_pkg.mole.async_disconnect_vpn', AsyncMock()),
                ('mole_pkg.mole.async_run_command', self.host_command),
                ('mole_pkg.mole.async_run_in_netns', self.netns_command),
                ('builtins.__import__', no_account_import),
            ):
                stack.enter_context(patch(target, replacement))
            stack.enter_context(patch.object(loop, 'add_signal_handler'))
            stack.enter_context(patch.object(self.mole, '_probe_dns', AsyncMock(return_value=True)))
            task = asyncio.create_task(self.mole.run())
            try:
                yield task
            finally:
                self.mole.shutdown_event.set()
                await asyncio.wait_for(task, 2)

    async def wait_until(self, task, condition):
        for _ in range(200):
            if task.done():
                await task
                self.fail('daemon stopped before expected state')
            if condition():
                return
            await asyncio.sleep(.005)
        self.fail('daemon did not reach expected state within one second')

    async def test_startup_approved_recovery_and_shutdown_without_account_access(self):
        async with self.daemon() as task:
            await self.wait_until(task, lambda: self.mole._watchdog_task is not None
                                  and self.mole.state.dns_ready is True)
            self.assertEqual(self.up_addresses, ['8.8.8.8'])
            self.assertTrue(self.mole.state.gate_open)
            first_generation = self.mole.state.generation
            self.fail_first = True
            self.assertTrue(await asyncio.wait_for(self.mole._full_renewal('transport'), 2))
            await self.wait_until(task, lambda: self.mole.state.dns_ready is True)
            self.assertEqual(self.up_addresses, ['8.8.8.8', '8.8.8.8', '8.8.4.4'])
            self.assertGreater(self.mole.state.generation, first_generation)
            self.assertEqual(self.mole.state.dns_generation, self.mole.state.generation)
            self.assertTrue(self.mole.state.gate_open)
        self.assertFalse(self.mole.state.gate_open)
        self.assertFalse(self.mole.state.tunnel_ready)
        self.assertTrue(self.mole._watchdog_task.done())
        self.assertTrue(self.mole._restart_watcher_task.done())

    async def test_expired_startup_remains_supervised_and_blocked(self):
        with patch('mole_pkg.providers.proton_profiles.time.time', return_value=2000):
            async with self.daemon() as task:
                await self.wait_until(task, lambda: self.mole._watchdog_task is not None)
                self.assertFalse(task.done())
                self.assertFalse(self.mole.state.gate_open)
                self.assertEqual(self.mole.state.last_error, 'profile_expired')
                self.assertGreater(self.mole._recovery_not_before, time.monotonic())
                self.assertEqual(self.up_addresses, [])
