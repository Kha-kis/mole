"""Disconnected first-boot simulations. No systemd or privileged commands."""
import asyncio
import time
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from mole_pkg.mole import Mole
from mole_pkg.profiles import ProfileError
from mole_pkg import provisioned_exit as helper, validation
from mole_pkg.providers.proton_profiles import ProvisionedProtonProvider
from mole_pkg.utils import VPNState
from test_discovery import KEY, OTHER_KEY
from test_exit_observations import BOTH, config
from test_provisioned_exit import route

NO = SimpleNamespace(returncode=0, stdout='no\n')
YES = SimpleNamespace(returncode=0, stdout='yes\n')


class BootClockWait(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.c = config()
        self.c._data.update(VPN_PROVIDER='proton', PROTON_PROFILE_DIR='/nonexistent',
                            PROTON_BOOT_CLOCK_WAIT_SECONDS='5')
        with patch('mole_pkg.providers.proton_profiles.ProfileStore'):
            self.provider = ProvisionedProtonProvider(self.c, VPNState())
        self.stop = asyncio.Event()

    async def test_new_boot_waits_for_positive_result_without_writing_anchor(self):
        p = self.provider
        p._lease_command = AsyncMock(side_effect=[NO, YES])
        with patch('mole_pkg.providers.proton_profiles.time') as clock:
            clock.monotonic.side_effect = lambda: 5
            with patch.object(self.stop, 'wait', AsyncMock(side_effect=asyncio.TimeoutError)):
                await p.wait_for_boot_clock(self.stop)
        self.assertEqual(p._lease_command.await_count, 2)
        p.store._clock.assert_not_called()
        p.store._clock_sync_target.assert_called_once()

    async def test_same_boot_or_disabled_skips_wait_but_not_clock_enforcement(self):
        p = self.provider
        p._lease_command = AsyncMock(return_value=NO)
        p.store._clock_sync_target.return_value = None
        await p.wait_for_boot_clock(self.stop)
        p.store._clock_sync_target.return_value = 'new'
        self.c._data['PROTON_BOOT_CLOCK_WAIT_SECONDS'] = '0'
        await p.wait_for_boot_clock(self.stop)
        p._lease_command.assert_not_awaited()
        p._current = Mock(return_value=dict(revision='e'*32))
        self.assertFalse(await p.prepare_recovery())
        self.assertEqual(p.state.recovery_reason, 'profile_clock_invalid')
        p.store._clock.assert_not_called()

    async def test_absolute_wait_and_command_budget(self):
        p = self.provider
        now = [10.]
        async def unavailable(command, timeout):
            self.assertLessEqual(timeout, 5)
            self.assertLessEqual(now[0]+timeout, 15)
            now[0] += timeout
            raise TimeoutError
        p._lease_command = AsyncMock(side_effect=unavailable)
        with patch('mole_pkg.providers.proton_profiles.time') as clock:
            clock.monotonic.side_effect = lambda: now[0]
            await asyncio.wait_for(p.wait_for_boot_clock(self.stop), .5)
        self.assertEqual(now[0], 15)
        p.store._clock.assert_not_called()

    async def test_shutdown_or_cancellation_prevents_further_checks(self):
        p = self.provider
        p._lease_command = AsyncMock(side_effect=asyncio.CancelledError)
        with self.assertRaises(asyncio.CancelledError):
            await p.wait_for_boot_clock(self.stop)
        self.stop.set()
        await p.wait_for_boot_clock(self.stop)
        p._lease_command.assert_awaited_once()

    async def test_sync_lost_after_wait_cannot_authorize_profile(self):
        p = self.provider
        p._current = Mock(return_value=dict(revision='e'*32))
        p._lease_command = AsyncMock(side_effect=[YES, NO])
        await p.wait_for_boot_clock(self.stop)
        self.assertFalse(await p.prepare_recovery())
        self.assertFalse(await p.get_server())
        self.assertEqual(p.state.recovery_reason, 'profile_clock_invalid')
        p.store._clock.assert_not_called()

    async def test_invalid_clock_record_defers_to_fail_closed_recovery(self):
        p = self.provider
        p._current = Mock(return_value=dict(revision='e'*32))
        p._lease_command = AsyncMock()
        for error in (ProfileError(), PermissionError(), ValueError()):
            p.store._clock_sync_target.side_effect = error
            await p.wait_for_boot_clock(self.stop)
            self.assertFalse(await p.prepare_recovery())
            self.assertFalse(await p.get_server())
        p._lease_command.assert_not_awaited()
        p.store._clock.assert_not_called()

    async def test_cancelled_wait_finishes_teardown_before_propagating(self):
        for instance in (None, object()):
            daemon = object.__new__(Mole)
            daemon.config = self.c
            daemon.provider = self.provider
            daemon.shutdown_event = asyncio.Event()
            daemon._profile_blocked = False
            daemon._cleanup = AsyncMock()
            self.provider.wait_for_boot_clock = AsyncMock(side_effect=asyncio.CancelledError)
            with patch('mole_pkg.mole.owner_for', return_value=None), \
                    patch('mole_pkg.mole.notify_network_ready'), self.assertRaises(asyncio.CancelledError):
                await daemon._serve(instance, AsyncMock(), 'root', None, None)
            daemon._cleanup.assert_awaited_once()
            self.assertTrue(daemon.shutdown_event.is_set())

    async def test_wrong_installed_local_key_prevents_transport_evidence(self):
        daemon = object.__new__(Mole)
        daemon.state = SimpleNamespace(generation=3)
        daemon._attempt_wall = time.time()-2
        daemon.config = self.c
        candidate = dict(source='provisioned', public_key=KEY, credential_public_key=OTHER_KEY,
                         entry_ip='9.9.9.9')
        attempt = daemon._validation_attempt = SimpleNamespace(candidate=candidate,
                              generation=3, process_identity='owner')
        outputs = {'peers': KEY, 'public-key': OTHER_KEY, 'endpoints': KEY+'\t9.9.9.9:51820',
                   'fwmark': '0xca6c', 'latest-handshakes': KEY+'\t'+str(int(time.time()))}
        async def command(argv, ns, timeout):
            return SimpleNamespace(returncode=0, stdout=outputs[argv[-1]])
        with patch('mole_pkg.mole.async_run_in_netns', new=command), \
                patch('mole_pkg.mole._process_identity', return_value='owner'):
            await daemon._validated_transport_evidence(attempt)
            outputs['public-key'] = KEY
            with self.assertRaises(RuntimeError):
                await daemon._validated_transport_evidence(attempt)

    async def test_failed_teardown_does_not_replace_cancellation(self):
        for error in (RuntimeError('sensitive'), asyncio.TimeoutError(), asyncio.CancelledError()):
            daemon = object.__new__(Mole)
            daemon.config = self.c
            daemon.provider = self.provider
            daemon.shutdown_event = asyncio.Event()
            daemon._profile_blocked = False
            daemon._cleanup = AsyncMock(side_effect=error)
            cancelled = asyncio.CancelledError()
            self.provider.wait_for_boot_clock = AsyncMock(side_effect=cancelled)
            with patch('mole_pkg.mole.owner_for', return_value=None), \
                    patch('mole_pkg.mole.log.warning') as log, self.assertRaises(asyncio.CancelledError) as caught:
                await daemon._serve(None, AsyncMock(), 'root', None, None)
            self.assertIs(caught.exception, cancelled)
            log.assert_called_once()
            self.assertNotIn('sensitive', str(log.call_args))

    async def test_delayed_clock_then_rotation_and_revoke_through_daemon(self):
        # Real candidate, daemon, policy and evidence parser; no filesystem/network grants.
        self.c._data.update(TORRENT_CLIENT='none', PROTON_SERVER='NL#1', PORT_FORWARD='false')
        p = self.provider
        with patch('mole_pkg.mole.Config', return_value=self.c), \
                patch('mole_pkg.mole.get_vpn_provider', return_value=p):
            daemon = Mole('/nonexistent')
        daemon._publish_readiness = Mock()
        p.state = daemon.state
        daemon._validated_transport_evidence = AsyncMock(return_value=time.monotonic()+120)
        gate = daemon._validation_gate = AsyncMock()
        gate.deadline = time.monotonic()+90
        gate.verify_open.return_value = True
        gate.prepare_round.side_effect = lambda att: validation.ValidationRound('c'*64, att, time.monotonic())
        validator = daemon._validator = validation.ExitValidator(self.c, gate)
        p._lease_command = AsyncMock(side_effect=[NO, YES, YES])
        p.store._clock_sync_target.return_value = 'new-boot'
        p.store._lock = Mock(return_value=nullcontext())
        p.store._optional.return_value = dict(schema=1, revision='e'*32, profile_id='only', generation=2)
        p.store._clock.return_value = {OTHER_KEY: time.monotonic()+3600}
        p.store.credential_bound.return_value = time.monotonic()+3600
        peer = SimpleNamespace(endpoint_ip='9.9.9.9', endpoint_port=51820, public_key=KEY)
        rec = SimpleNamespace(id='only', profile=peer, server_name='NL#1', hostname='host.example.com',
                              country='NL', sha256='1'*64, credential_public_key=OTHER_KEY,
                              expires_at=time.time()+3600)
        bundle = SimpleNamespace(revision='e'*32, profiles=[rec])
        with patch('mole_pkg.providers.proton_profiles.load_bundle', return_value=bundle), \
                patch.object(self.stop, 'wait', AsyncMock(side_effect=asyncio.TimeoutError)):
            await p.wait_for_boot_clock(self.stop)
            gate.authorize.assert_not_called()
            self.assertTrue(await p.prepare_recovery())
            self.assertTrue(await p.get_server())
            self.assertEqual(p._lease_command.await_count, 3)
            policy = helper.binding(validation.configuration_digest(self.c), p._selected_server)
            policy['approved_asns'] = [64496]
            async def command(argv, request, timeout):
                return helper.respond(request, policy)
            with patch.object(validation, 'bounded_json_command', command), \
                    patch.object(helper, 'lookup', return_value=route()) as lookup:
                await daemon._begin_validated_attempt()
                for address in ('1.1.1.1', '1.1.1.2'):
                    validator.observe = AsyncMock(return_value={host: address for host in BOTH})
                    self.assertTrue(await daemon._validate_current_attempt())
                    self.assertTrue(daemon.state.gate_open)
                self.assertEqual(gate.authorize.await_count, 2)
                lookup.side_effect = TimeoutError('private detail')
                self.assertFalse(await daemon._validate_current_attempt())
                self.assertFalse(daemon.state.gate_open)
                self.assertFalse(daemon.state.authorization_ready)
                self.assertEqual(gate.authorize.await_count, 2)
                gate.revoke.assert_awaited_once()

    def test_wait_is_bounded_and_validated(self):
        for value in ('-1', '46', 'yes', '0.5', '', True):
            self.c._data['PROTON_BOOT_CLOCK_WAIT_SECONDS'] = value
            with self.assertRaises(ValueError):
                _ = self.c.proton_boot_clock_wait_seconds

    async def test_quarantine_precedes_wait_and_all_connection_work(self):
        order = []
        daemon = object.__new__(Mole)
        daemon.config = self.c
        daemon.provider = self.provider
        daemon.shutdown_event = self.stop
        daemon._profile_blocked = False
        daemon._start_dns_server = Mock(side_effect=AssertionError('DNS started before clock wait'))
        daemon._keepalive_loop = Mock(side_effect=AssertionError('lease work started before clock wait'))
        gate = AsyncMock()
        gate.quarantine.side_effect = lambda *_: order.append('closed')
        class ReachedWait(Exception):
            pass
        async def wait(stop):
            order.append('wait')
            raise ReachedWait
        daemon.provider.wait_for_boot_clock = wait
        with patch('mole_pkg.mole.owner_for', return_value=None), self.assertRaises(ReachedWait):
            await daemon._serve(None, gate, 'root', None, None)
        self.assertEqual(order, ['closed', 'wait'])
        gate.authorize.assert_not_awaited()
