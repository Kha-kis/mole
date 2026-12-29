"""Public-network examples only; no credentials, network access or grants."""
import copy
import datetime as dt
import json
import time
import unittest
from unittest.mock import patch

from mole_pkg.validation import Attempt, AuthorizationDenied, ValidationRound, parse_evidence
from test_discovery import KEY, OTHER_KEY
from test_exit_observations import BOTH, IP


def stamp(delta):
    return dt.datetime.fromtimestamp(time.time()+delta, dt.timezone.utc).isoformat()


def route():
    return dict(status='ok', status_code=200, data_call_name='network-info',
                time=stamp(-1), expiry=stamp(10), data=dict(prefix='1.1.1.0/24', asns=['64496']))


class ExitApproval(unittest.TestCase):
    def setUp(self):
        from mole_pkg import provisioned_exit as helper
        self.helper = helper
        self.candidate = dict(source='provisioned', name='NL#1', hostname='host.example.com',
                              country='NL', entry_ip='9.9.9.9', port=51820, public_key=KEY,
                              profile_id='first', profile_revision='2'*32, profile_digest='3'*64,
                              credential_public_key=OTHER_KEY, expires_at=time.time()+3600)
        self.policy = helper.binding('4'*64, self.candidate)
        self.assertEqual(self.policy['approved_asns'], [])
        self.policy['approved_asns'] = [64496]
        self.revision = helper.revision(self.policy)
        self.attempt = Attempt('boot:1', 1, 'a'*64, self.candidate, self.revision,
                               time.monotonic()+20, time.monotonic()+3600)
        self.round = ValidationRound('c'*64, self.attempt, time.monotonic())
        self.request = dict(operation='validate', attempt=self.attempt.to_dict(), observations=dict(BOTH),
                            exit_ip=IP, round_id=self.round.id, config_digest='4'*64,
                            policy_revision=self.revision)

    def evaluate(self, request=None, reply=None):
        request = self.request if request is None else request
        with patch.object(self.helper, 'lookup', return_value=route() if reply is None else reply):
            result = self.helper.authorize(request, self.policy)
        return parse_evidence(result, self.round, request['exit_ip'], now_wall=time.time(),
                              now_mono=time.monotonic(), transport_deadline=time.monotonic()+116)

    def test_both_addresses_on_approved_network_pass_the_actual_evidence_parser(self):
        result = self.helper.authorize(dict(operation='describe', config_digest='4'*64), self.policy)
        self.assertEqual(result['policy_revision'], self.revision)
        self.assertIn('exit_observations_v1', result['capabilities'])
        for address in (IP, '1.1.1.2'):
            request = dict(self.request, exit_ip=address, observations={h: address for h in BOTH})
            self.assertTrue(self.evaluate(request)['allowed'])

    def test_wrong_credential_candidate_or_policy_rejected_before_lookup(self):
        bad = [dict(self.request, **{k: v}) for k, v in (
            ('observations', {}), ('exit_ip', '1.1.1.2'), ('round_id', 'invalid'),
            ('config_digest', '6'*64), ('policy_revision', '5'*64))]
        for key, value in [('name', 'NL#2'), ('entry_ip', '8.8.8.8'), ('public_key', OTHER_KEY),
                           ('profile_revision', '7'*32), ('profile_digest', '8'*64),
                           ('credential_public_key', KEY), ('expires_at', time.time()-100)]:
            copy_ = copy.deepcopy(self.request)
            copy_['attempt']['candidate'][key] = value
            bad.append(copy_)
        bad.append(dict(self.request, attempt=dict(self.request['attempt'], credential_deadline=1.0)))
        with patch.object(self.helper, 'lookup') as service:
            for request in bad:
                with self.assertRaises(ValueError):
                    self.helper.authorize(request, self.policy)
            service.assert_not_called()

    def test_policy_schema_and_revision(self):
        for change in ({'approved_asns': []}, {'approved_asns': [True]}, {'approved_asns': [1, 1]},
                       {'approved_asns': [0]}, {'approved_asns': [2**32]}, {'config_digest': 'invalid'},
                       {'candidate_digest': []}, {'schema': True}, {'extra': True}):
            with self.assertRaises(ValueError):
                self.helper.revision(dict(self.policy, **change))
        self.assertNotEqual(self.revision, self.helper.revision(dict(self.policy, approved_asns=[64497])))

    def test_wrong_or_multiple_origins_never_authorize(self):
        for values in (['64497'], ['64496', '64497'], ['64496', '64496'], [], [False], [64496.0]):
            answer = route()
            answer['data']['asns'] = values
            with self.assertRaises(ValueError):
                self.evaluate(reply=answer)
        with self.assertRaises(AuthorizationDenied):
            self.evaluate(reply=dict(route(), data={'prefix':'1.1.1.0/24', 'asns':['64497']}))

    def test_stale_or_unrelated_response_rejected(self):
        for change in ({'status':'error'}, {'status_code':429}, {'data_call_name':'other'},
                       {'time':stamp(-80)}, {'time':stamp(60)}, {'expiry':stamp(-1)},
                       {'data':dict(prefix='0.0.0.0/0', asns=['64496'])},
                       {'data':dict(prefix='8.8.8.0/24', asns=['64496'])}):
            with self.assertRaises(ValueError):
                self.evaluate(reply=dict(route(), **change))

    def test_no_stale_fallback_and_no_raw_errors(self):
        with patch.object(self.helper, 'lookup', side_effect=TimeoutError('private-detail')) as lookup:
            response = self.helper.respond(self.request, self.policy)
        self.assertEqual(response, {'error':'route_unavailable'})
        lookup.assert_called_once_with(IP)
        self.assertNotIn('private-detail', json.dumps(response))

    def test_no_redirect_or_unbounded_response(self):
        for status, body in [(301, b''), (200, b'x'*65537)]:
            with patch.object(self.helper.http.client, 'HTTPSConnection') as http:
                client = http.return_value
                client.getresponse.return_value.status = status
                client.getresponse.return_value.read.return_value = body
                with self.assertRaises(ValueError):
                    self.helper.lookup(IP)
                self.assertEqual(http.call_count, 1)
                client.close.assert_called_once()
