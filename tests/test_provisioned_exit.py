"""Public-network examples only; no credentials, network access or grants."""
import copy
import datetime as dt
import io
import json
from pathlib import Path
import runpy
import stat
import time
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch
from urllib.parse import parse_qs, urlsplit

from mole_pkg.validation import Attempt, AuthorizationDenied, ValidationRound, parse_evidence
from test_discovery import KEY, OTHER_KEY
from test_exit_observations import BOTH, IP


def stamp(delta):
    return dt.datetime.fromtimestamp(time.time()+delta, dt.timezone.utc).isoformat()


def route():
    return dict(status='ok', status_code=200, data_call_name='prefix-overview',
                time=stamp(-1), expiry=stamp(240), cached=False,
                data=dict(resource='1.1.1.0/24', type='prefix', announced=True, num_filtered_out=0,
                          query_time=stamp(-3600), asns=[{'asn':64496}]))


class ExitApproval(unittest.TestCase):
    def test_wrapper_rejects_untrusted_import_tree_before_loading(self):
        path = Path(__file__).resolve().parents[1] / 'examples/validators/mole-provisioned-exit'
        trusted = runpy.run_path(str(path))['trusted_package']
        directory = Path('/example')
        package = directory / 'mole_pkg'
        init = package / '__init__.py'
        nested = package / 'providers'
        source = nested / 'proton_profiles.py'
        for uid, mode, expected in ((0, stat.S_IFREG | 0o644, True),
                                    (10, stat.S_IFREG | 0o644, False),
                                    (0, stat.S_IFREG | 0o664, False),
                                    (0, stat.S_IFLNK | 0o777, False)):
            def metadata(p):
                if p == source:
                    return SimpleNamespace(st_uid=uid, st_mode=mode)
                return SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644 if p == init
                                       else stat.S_IFDIR | 0o755)
            with patch.object(Path, 'lstat', new=metadata), \
                    patch.object(Path, 'rglob', return_value=[init, nested, source]):
                self.assertEqual(trusted(directory), expected)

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

    def test_binding_command_uses_exact_named_or_standalone_config(self):
        from mole_pkg.instance import ALLOCATION_POOLS, CONFIG_ROOT
        peer = SimpleNamespace(public_key=KEY, endpoint_ip=self.candidate['entry_ip'], endpoint_port=51820)
        record = SimpleNamespace(id='first', country='NL', hostname='host.example.com',
                                 server_name='NL#1', profile=peer, sha256='3'*64,
                                 credential_public_key=OTHER_KEY, expires_at=self.candidate['expires_at'])
        bundle = SimpleNamespace(profiles=[record], revision='2'*32)
        bindings = []
        for name in ('', 'alpha', 'beta'):
            config = str(CONFIG_ROOT / name / 'config') if name else '/example/config'
            fields = dict(VPN_PROVIDER='proton', PROTON_CONNECTION_MODE='provisioned',
                          PROTON_EXIT_OBSERVATIONS='2')
            if name:
                fields['VETH_SUBNET'] = str(next(ALLOCATION_POOLS[0].subnets(new_prefix=30)))
            with patch('mole_pkg.config.load_config', return_value=fields), \
                    patch.object(self.helper, 'ProfileStore') as store, \
                    patch.object(self.helper, 'load_bundle', return_value=bundle), \
                    patch.object(self.helper.os, 'geteuid', return_value=0), \
                    patch.object(self.helper.sys, 'argv', ['entry', '--binding', config]), \
                    patch.object(self.helper.sys, 'stdout', new_callable=io.StringIO) as stdout:
                store.return_value._current_record.return_value = dict(revision=bundle.revision,
                                                                       profile_id=record.id)
                self.assertEqual(self.helper.main('/example/entry'), 0)
                output = json.loads(stdout.getvalue())
                self.assertEqual(output, self.helper.binding_for_profile(config, bundle.revision, record.id))
                self.assertEqual(output['approved_asns'], [])
                self.assertEqual(output['candidate_digest'], self.policy['candidate_digest'])
                self.assertNotIn(KEY, stdout.getvalue())
                self.assertNotIn(OTHER_KEY, stdout.getvalue())
                bindings.append(output['config_digest'])
        self.assertEqual(len(set(bindings)), 3)

    def test_policy_change_during_lookup_cannot_authorize(self):
        raw = json.dumps(self.policy).encode()
        for changed in (False, True):
            stream = io.BytesIO(json.dumps(self.request).encode()+b'\n')
            with patch.object(self.helper, '_read', side_effect=[raw, raw+b' ' if changed else raw]), \
                    patch.object(self.helper, 'lookup', return_value=route()), \
                    patch.object(self.helper.os, 'geteuid', return_value=0), \
                    patch.object(self.helper.sys, 'argv', ['entry']), \
                    patch.object(self.helper.sys, 'stdin', SimpleNamespace(buffer=stream)), \
                    patch.object(self.helper.sys, 'stdout', new_callable=io.StringIO) as stdout:
                self.assertEqual(self.helper.main('/example/entry'), 0)
                output = json.loads(stdout.getvalue())
                if changed:
                    self.assertEqual(output, {'error':'policy_invalid'})
                else:
                    self.assertTrue(output['allowed'])

    def test_route_validity_must_cover_fence_and_bound_evidence(self):
        answer = dict(route(), expiry=stamp(102))
        with patch.object(self.helper, 'lookup', return_value=answer):
            result = self.helper.authorize(self.request, self.policy)
        self.assertEqual(result['expires_wall'], self.helper._timestamp(answer['expiry']))
        with self.assertRaises(ValueError):
            self.evaluate(reply=dict(route(), expiry=stamp(10)))

    def test_only_short_lived_valid_cached_routes_can_be_refreshed_once(self):
        short = dict(route(), expiry=stamp(19), cached=True)
        for second in [short, route()]:
            with patch.object(self.helper, 'lookup', side_effect=[short, second]) as lookups:
                result = self.helper.respond(self.request, self.policy)
                self.assertEqual(result.get('allowed', False), second is not short)
                self.assertEqual(lookups.call_count, 2)
                lookups.assert_called_with(IP, refresh=True)
        bad = dict(short, data=dict(short['data'], asns=[{'asn':64497}]))
        with patch.object(self.helper, 'lookup', return_value=bad) as lookups:
            self.assertFalse(self.helper.respond(self.request, self.policy).get('allowed'))
            lookups.assert_called_once_with(IP)

    def test_cache_hint_does_not_guarantee_a_fresh_response(self):
        now = int(time.time())
        short = dict(route(), expiry=stamp(6), cached=True)
        fresh = dict(short, expiry=stamp(106), cached=False)
        with patch.object(self.helper.time, 'time', return_value=now), \
                patch.object(self.helper.http.client, 'HTTPSConnection') as http:
            client = http.return_value
            response = client.getresponse.return_value
            response.status = 200
            queries = []

            def serve(method, path, headers):
                self.assertEqual(method, 'GET')
                self.assertEqual(urlsplit(path).path, '/data/prefix-overview/data.json')
                params = parse_qs(urlsplit(path).query)
                queries.append(params)
                reply = fresh if params.get('query_time') == [str(now)] else short
                body = json.dumps(reply).encode()
                response.getheader.side_effect = {'Content-Length': str(len(body))}.get
                response.read.return_value = body

            client.request.side_effect = serve
            result = self.helper.respond(self.request, self.policy)
        normal = dict(resource=[IP], min_peers_seeing=['1'])
        self.assertEqual(queries, [normal, dict(normal, query_time=[str(now)])])
        self.assertTrue(result['allowed'])
        self.assertEqual(result['expires_wall'], self.helper._timestamp(fresh['expiry']))
        self.assertEqual(client.close.call_count, 2)

    def test_refresh_rejects_a_changed_route_or_older_snapshot(self):
        short = dict(route(), expiry=stamp(6), cached=True)
        for changes in (dict(resource='1.1.0.0/16'), dict(query_time=stamp(-4000)),
                        dict(asns=[{'asn': 64497}])):
            fresh = dict(route(), data=dict(short['data'], **changes))
            with self.subTest(changes=changes), \
                    patch.object(self.helper, 'lookup', side_effect=[short, fresh]) as lookup:
                self.assertEqual(self.helper.respond(self.request, self.policy), {'error': 'route_invalid'})
                self.assertEqual(lookup.call_count, 2)

    def test_refresh_cannot_switch_between_two_approved_origins(self):
        policy = dict(self.policy, approved_asns=[64496, 64497])
        revision = self.helper.revision(policy)
        request = dict(self.request, policy_revision=revision,
                       attempt=dict(self.request['attempt'], policy_revision=revision))
        short = dict(route(), expiry=stamp(6), cached=True)
        changed = dict(route(), data=dict(short['data'], asns=[{'asn': 64497}]))
        with patch.object(self.helper, 'lookup', side_effect=[short, changed]) as lookup:
            self.assertEqual(self.helper.respond(request, policy), {'error': 'route_invalid'})
            self.assertEqual(lookup.call_args_list, [call(IP), call(IP, refresh=True)])

    def test_credential_validity_must_bound_evidence(self):
        request = dict(self.request, attempt=dict(self.request['attempt'],
                       credential_deadline=time.monotonic()+97))
        with patch.object(self.helper, 'lookup', return_value=dict(route(), expiry=stamp(240))):
            result = self.helper.authorize(request, self.policy)
        self.assertLessEqual(result['expires_wall']-result['observed_wall'], 97)
        request['attempt']['credential_deadline'] = time.monotonic()+5
        with patch.object(self.helper, 'lookup', return_value=dict(route(), expiry=stamp(240))), \
                self.assertRaises(ValueError):
            self.helper.authorize(request, self.policy)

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
            answer['data']['asns'] = [dict(asn=v) for v in values]
            with self.assertRaises(ValueError):
                self.evaluate(reply=answer)
        with self.assertRaises(AuthorizationDenied):
            self.evaluate(reply=dict(route(), data=dict(route()['data'], asns=[{'asn':64497}])))

    def test_stale_or_unrelated_response_rejected(self):
        for change in ({'status':'error'}, {'status_code':429}, {'data_call_name':'other'},
                       {'time':stamp(-80)}, {'time':stamp(60)}, {'expiry':stamp(-1)}):
            with self.assertRaises(ValueError):
                self.evaluate(reply=dict(route(), **change))
        for change in ({'resource':'0.0.0.0/0'}, {'resource':'8.8.8.0/24'}, {'resource':16843009},
                       {'announced':False}, {'num_filtered_out':1}, {'type':'asn'},
                       {'query_time':stamp(-86400)}, {'query_time':stamp(600)}):
            with self.assertRaises(ValueError):
                self.evaluate(reply=dict(route(), data=dict(route()['data'], **change)))

    def test_no_stale_fallback_and_no_raw_errors(self):
        with patch.object(self.helper, 'lookup', side_effect=TimeoutError('private-detail')) as lookup:
            response = self.helper.respond(self.request, self.policy)
        self.assertEqual(response, {'error':'route_unavailable'})
        self.assertEqual(lookup.call_count, 2)
        self.assertNotIn('private-detail', json.dumps(response))

    def test_timeout_and_short_cache_share_one_retry(self):
        with patch.object(self.helper, 'lookup', side_effect=[TimeoutError(), route()]) as lookup:
            self.assertTrue(self.helper.authorize(self.request, self.policy)['allowed'])
            self.assertEqual(lookup.call_args_list, [call(IP), call(IP)])
        short = dict(route(), expiry=stamp(19), cached=True)
        for outcomes in ([short, TimeoutError()], [TimeoutError(), short]):
            with patch.object(self.helper, 'lookup', side_effect=outcomes) as lookup:
                self.assertIn('error', self.helper.respond(self.request, self.policy))
                self.assertEqual(lookup.call_count, 2)

    def test_invalid_response_or_tls_error_never_retried(self):
        for failure in (self.helper.ssl.SSLError(), ValueError(), self.helper.RouteError('route_unavailable')):
            with patch.object(self.helper, 'lookup', side_effect=failure) as lookup:
                self.assertIn('error', self.helper.respond(self.request, self.policy))
                lookup.assert_called_once_with(IP)

    def test_no_redirect_or_unbounded_response(self):
        for status, body in [(301, b''), (200, b'x'*65537)]:
            with patch.object(self.helper.http.client, 'HTTPSConnection') as http:
                client = http.return_value
                client.getresponse.return_value.status = status
                client.getresponse.return_value.getheader.return_value = None
                client.getresponse.return_value.read.return_value = body
                with self.assertRaises(ValueError):
                    self.helper.lookup(IP)
                self.assertEqual(http.call_count, 1)
                client.close.assert_called_once()
