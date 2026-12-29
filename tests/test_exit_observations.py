"""Synthetic fixed-adapter and validator contract regression tests."""
import ssl
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

from mole_pkg import validation as policy, validation_worker as worker
from mole_pkg.config import Config
from test_validation import attempt

IPIFY = 'api.ipify.org'
AWS = 'checkip.amazonaws.com'
IP = '1.1.1.1'
BOTH = {IPIFY: IP, AWS: IP}
TARGETS = [dict(host=IPIFY, path='/?format=json', ip='8.8.8.8'),
           dict(host=AWS, path='/', ip='9.9.9.9')]


def config(required='2'):
    c = Config('/nonexistent')
    c._data = dict(PROTON_EXIT_OBSERVATIONS=required, PROTON_EXIT_VALIDATOR='/usr/bin/true',
                   PROTON_CONNECTION_MODE='provisioned')
    return c


class ObserverTests(unittest.TestCase):
    def observe(self, first, second, required=2, *, second_length=None):
        clients = []
        for outcome in (first, second):
            client = Mock()
            reply = client.getresponse.return_value
            if isinstance(outcome, Exception):
                client.request.side_effect = outcome
            else:
                reply.status = outcome if isinstance(outcome, int) else 200
                reply.read.return_value = outcome
                length = second_length if clients and second_length is not None else (
                    str(len(outcome)) if isinstance(outcome, bytes) else None)
                reply.getheader.side_effect = {'Content-Length':length}.get
            clients.append(client)
        with patch.object(worker, 'BoundHTTPS', side_effect=clients), \
                patch.object(worker.os, 'geteuid', return_value=65534), \
                patch.object(worker.ctypes, 'CDLL') as library:
            library.return_value.prctl.return_value = 0
            return worker.observe(TARGETS, required=required)

    def test_fixed_hosts_suitable_for_30_second_refresh(self):
        self.assertEqual(worker.ADAPTERS, {IPIFY: '/?format=json', AWS: '/'})
        self.assertEqual(self.observe(b'{"ip":"1.1.1.1"}', b'1.1.1.1\n'), BOTH)

    def test_single_success_is_still_allowed_by_default(self):
        self.assertEqual(self.observe(TimeoutError(), b'1.1.1.1\n', 1), IP)
        self.assertEqual(self.observe(b'{"ip":"1.1.1.1"}', 503, 1), IP)

    def test_incomplete_or_ambiguous_bodies_are_terminal(self):
        for length in ('8', '7, 7', '-1', 'no'):
            with self.subTest(length=length), self.assertRaises(worker.ObservationFailure):
                self.observe(b'{"ip":"1.1.1.1"}', b'1.1.1.1', second_length=length)
        for body in (b'{"ip":"1.1.1.2","ip":"1.1.1.1"}', b'{"ip":"1.1.1.1","n":NaN}'):
            with self.assertRaises(worker.ObservationFailure):
                self.observe(body, b'1.1.1.1')
        self.assertEqual(self.observe(b'{"ip":"1.1.1.1"}', b'1.1.1.1', second_length='7'), BOTH)

    def test_close_delimited_or_ambiguous_framing_cannot_prove_an_exit(self):
        body = b'1.1.1.1'
        for length, transfer, valid in ((None, None, False), ('7', 'chunked', False),
                                        (None, 'gzip', False), (None, 'chunked', True)):
            response = Mock(chunked=transfer=='chunked')
            response.read.return_value = body
            response.getheader.side_effect = {'Content-Length':length, 'Transfer-Encoding':transfer}.get
            if valid:
                self.assertEqual(worker.read_body(response), body)
            else:
                with self.assertRaises(ValueError):
                    worker.read_body(response)

    def test_required_both_cannot_downgrade(self):
        for missing in (TimeoutError(), ConnectionRefusedError(), 429, 503):
            with self.subTest(missing=type(missing)), self.assertRaises(worker.ObservationFailure):
                self.observe(missing, b'1.1.1.1\n')
            with self.assertRaises(worker.ObservationFailure):
                self.observe(b'{"ip":"1.1.1.1"}', missing)
        for targets in (TARGETS[:1], TARGETS[:1]*2, [TARGETS[0], dict(TARGETS[1], ip=TARGETS[0]['ip'])]):
            with self.assertRaises(ValueError):
                worker.validate_targets(targets, required=2)

    def test_bad_answers_always_terminal(self):
        for second in (b'8.8.8.8', b'127.0.0.1', b'{"ip":"1.1.1.1"}', b'\xff',
                       b'1.1.1.1\n1.1.1.1', ssl.SSLError()):
            for required in (1, 2):
                with self.assertRaises(worker.ObservationFailure) as caught:
                    self.observe(b'{"ip":"1.1.1.1"}', second, required)
                self.assertNotIn(caught.exception.reason, worker.TRANSIENT_OBSERVATION_REASONS)


class ContractTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.attempt = attempt()
        self.round = policy.ValidationRound('e' * 64, self.attempt, time.monotonic())

    def test_strict_identity_and_configuration(self):
        legacy = config('1')
        implicit = config()
        del implicit._data['PROTON_EXIT_OBSERVATIONS']
        # Calculated by the original v0.9.0 configuration_digest for this synthetic config.
        self.assertEqual(policy.configuration_digest(legacy),
                         '4c9b684d78cdfb19641ab340e49060bb' 'bd427178df8f817a66d76c424a7998f1')
        self.assertEqual(policy.configuration_digest(legacy), policy.configuration_digest(implicit))
        self.assertNotEqual(policy.configuration_digest(config()), policy.configuration_digest(legacy))
        for invalid in ('0', '3', 'auto', True, '02', ''):
            with self.assertRaises(ValueError):
                policy.configuration_digest(config(invalid))

    def test_strict_reply_is_round_bound_and_rejects_downgrade(self):
        reply = dict(nonce=self.attempt.nonce, round_id=self.round.id, observations=BOTH)
        def parse(value):
            return policy.parse_observation_reply(value, 0, self.attempt, self.round, required=2)

        self.assertEqual(parse(reply), BOTH)
        for bad in (dict(nonce=self.attempt.nonce, round_id=self.round.id, exit_ip=IP),
                    dict(reply, nonce='d'*64), dict(reply, round_id='e'*63),
                    dict(reply, observations={IPIFY: IP}), dict(reply, observations=dict(BOTH, third=IP)),
                    dict(reply, observations={IPIFY: IP, AWS: '8.8.8.8'})):
            with self.assertRaises(policy.ValidationStageError):
                parse(bad)

    async def test_strict_requires_capability_and_legacy_does_not(self):
        reply = dict(policy_revision='c'*64, capabilities=['provisioned_profiles_v1'])
        with patch.object(policy, 'bounded_json_command', new=AsyncMock(return_value=reply)):
            for method in ('describe', 'describe_profiles'):
                strict = getattr(policy.ExitValidator(config(), None), method)
                legacy = getattr(policy.ExitValidator(config('1'), None), method)
                with self.assertRaises(ValueError):
                    await strict('a'*64, time.monotonic()+3)
                self.assertEqual(await legacy('a'*64, time.monotonic()+3), 'c'*64)
            reply['capabilities'].append('exit_observations_v1')
            self.assertEqual(await strict('a'*64, time.monotonic()+3), 'c'*64)

    async def test_unchanged_legacy_message_and_strict_evidence(self):
        for required in ('1', '2'):
            c = config(required)
            validator = policy.ExitValidator(c, None)
            validator.observe = AsyncMock(return_value=IP if required == '1' else BOTH)
            async def validate(command, request, timeout):
                fields = {'operation', 'attempt', 'round_id', 'exit_ip', 'config_digest', 'policy_revision'}
                if required == '2':
                    fields.add('observations')
                    self.assertEqual(request['observations'], BOTH)
                self.assertEqual(set(request), fields)
                self.assertEqual(request['exit_ip'], IP)
                return {'error': 'route_unavailable'}
            with patch.object(policy, 'bounded_json_command', new=validate):
                with self.assertRaises(policy.ValidationStageError) as result:
                    await validator.validate(self.attempt, self.round, AsyncMock(return_value=time.monotonic()+120),
                                             time.monotonic()+3)
                self.assertEqual(result.exception.stage, 'authorizer')
                self.assertEqual(result.exception.reason, 'route_unavailable')
                self.assertFalse(result.exception.retryable)

    async def test_partial_resolution_never_opens_a_strict_probe(self):
        gate = Mock(deadline=0)
        validator = policy.ExitValidator(config(), gate)
        with patch.object(policy, 'bounded_json_command',
                          new=AsyncMock(return_value={'targets': TARGETS[:1]})) as resolve, \
                patch.object(validator, '_create_cgroup') as group:
            with self.assertRaises(policy.ValidationStageError) as error:
                await validator.observe(self.attempt, self.round, time.monotonic()+2)
            group.assert_not_called()
            self.assertEqual(error.exception.stage, 'bootstrap')
            self.assertEqual(error.exception.reason, 'insufficient_observers')
            self.assertLessEqual(resolve.await_count, 2)

    def test_authorizer_errors_cannot_leak_text(self):
        for value in ('private-detail', 'network_timeout', ['unknown']):
            error = policy.ValidationStageError('authorizer', value)
            self.assertIsNone(error.reason)
            self.assertFalse(error.retryable)
