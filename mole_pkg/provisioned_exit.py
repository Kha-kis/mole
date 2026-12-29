"""Optional external policy for one bound provisioned peer and approved origins."""
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import time
from typing import NamedTuple

from .config import Config, exit_observation_count
from .discovery import HEX, public_ipv4
from .profiles import ProfileStore, _decode, _read, canonical_profile_candidate, load_bundle
from .providers.proton_profiles import ProvisionedProtonProvider
from .validation import Attempt, configuration_digest
from .validation_worker import agreed_address, LIMIT, read_body

FENCE_SECONDS = 90
MAX_SNAPSHOT_AGE = 16 * 3600


class RouteError(ValueError):
    """Only a fixed route failure code may reach the daemon."""


class _Route(NamedTuple):
    origin: int
    prefix: ipaddress.IPv4Network
    snapshot: float
    expiry: float
    cached: bool


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


def binding(config_digest, candidate):
    """A template cannot approve an origin without a separate operator decision."""
    return dict(schema=1, config_digest=config_digest,
                candidate_digest=_digest(canonical_profile_candidate(candidate)), approved_asns=[])


def binding_for_profile(config_path, revision_id=None, profile_id=None):
    config = Config(config_path)
    if (config.vpn_provider.lower() not in ('proton', 'protonvpn') or
            config.proton_connection_mode != 'provisioned' or exit_observation_count(config) != 2):
        raise ValueError('strict provisioned configuration required')
    directory = Path(config.proton_profile_dir)
    if revision_id is None and profile_id is None:
        current = ProfileStore(directory, os.geteuid())._current_record()
        if current is None:
            raise ValueError('select a staged profile')
        revision_id, profile_id = current['revision'], current['profile_id']
    bundle = load_bundle(directory, revision_id, time.time())
    record, = [item for item in bundle.profiles if item.id == profile_id]
    if record.expires_at <= time.time():
        raise ValueError('profile expired')
    candidate = ProvisionedProtonProvider._candidate(bundle, record)
    return binding(configuration_digest(config), candidate)


def revision(policy):
    fields = {'schema', 'config_digest', 'candidate_digest', 'approved_asns'}
    if (not isinstance(policy, dict) or set(policy) != fields or
            type(policy['schema']) is not int or policy['schema'] != 1 or
            any(not isinstance(policy[k], str) or not HEX.fullmatch(policy[k])
                for k in ('candidate_digest', 'config_digest'))):
        raise ValueError('invalid policy')
    origins = policy['approved_asns']
    if (not isinstance(origins, list) or not 1 <= len(origins) <= 8 or
            any(type(n) is not int or not 1 <= n <= 4294967295 for n in origins) or
            origins != sorted(set(origins))):
        raise ValueError('invalid origins')
    implementation = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    return _digest([policy, implementation])


def lookup(address, *, refresh=False):
    """One bounded HTTPS response; no redirects, proxy environment or saved proofs."""
    client = http.client.HTTPSConnection('stat.ripe.net', timeout=5, context=ssl.create_default_context())
    try:
        path = '/data/prefix-overview/data.json?resource=' + public_ipv4(address) + '&min_peers_seeing=1'
        if refresh:
            # A cache bypass hint can still return the same expiring entry.
            # Request the route as of now; validate the actual snapshot below.
            path += '&query_time=' + str(int(time.time()))
        client.request('GET', path,
                       headers={'Accept': 'application/json', 'Cache-Control': 'no-cache',
                                'Connection': 'close', 'User-Agent': 'Mole-exit-validation/1'})
        response = client.getresponse()
        if response.status != 200:
            raise RouteError('route_unavailable')
        return _decode(read_body(response))
    finally:
        client.close()


def _timestamp(value):
    parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.timestamp()


def _origin(ip, *, refresh=False):
    try:
        result = lookup(ip, refresh=True) if refresh else lookup(ip)
        now = time.time()
        expiry = _timestamp(result['expiry'])
        if (result['status'] != 'ok' or result['status_code'] != 200 or
                result['data_call_name'] != 'prefix-overview' or type(result['cached']) is not bool or
                not -2 <= now - _timestamp(result['time']) <= 30 or
                expiry <= now):
            raise ValueError
        data = result['data']
        snapshot = _timestamp(data['query_time'])
        if (data['type'] != 'prefix' or data['announced'] is not True or
                type(data['num_filtered_out']) is not int or data['num_filtered_out'] != 0 or
                not -2 <= now - snapshot <= MAX_SNAPSHOT_AGE or not isinstance(data['resource'], str)):
            raise ValueError
        network = ipaddress.IPv4Network(data['resource'], strict=True)
        if not network.prefixlen or str(network) != data['resource'] or ipaddress.IPv4Address(ip) not in network:
            raise ValueError
        origins = data['asns']
        if not isinstance(origins, list) or len(origins) != 1:
            raise ValueError
        number = origins[0]['asn']
        if type(number) is not int or not 1 <= number <= 4294967295:
            raise ValueError
        return _Route(number, network, snapshot, min(expiry, snapshot + MAX_SNAPSHOT_AGE), result['cached'])
    except RouteError:
        raise
    except (TimeoutError, socket.timeout):
        raise
    except (OSError, http.client.HTTPException):
        raise RouteError('route_unavailable') from None
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
        raise RouteError('route_invalid') from None


def _check_credential(attempt):
    if (attempt.credential_deadline is None or time.monotonic() >= attempt.credential_deadline or
            time.time() >= attempt.candidate['expires_at']):
        raise ValueError('invalid credential')


def _route_for_attempt(ip, attempt, origins):
    # The caller supervises this whole helper with the original round deadline.
    # One second request at most, shared between timeout and short cache cases.
    prior = None
    for index in range(2):
        _check_credential(attempt)
        try:
            route = _origin(ip, refresh=prior is not None)
        except (TimeoutError, socket.timeout):
            if index:
                raise RouteError('route_unavailable') from None
            continue
        if prior is not None and (route.origin != prior.origin or route.prefix != prior.prefix or
                                  route.snapshot < prior.snapshot):
            raise RouteError('route_invalid')
        if (not index and route.origin in origins and route.cached and
                0 < route.expiry - time.time() < FENCE_SECONDS):
            prior = route
            continue
        return route.origin, route.expiry
    raise RouteError('route_unavailable')


def authorize(request, policy):
    rev = revision(policy)
    if request['config_digest'] != policy['config_digest']:
        raise ValueError('invalid configuration')
    if request['operation'] == 'describe' and set(request) == {'operation', 'config_digest'}:
        return dict(policy_revision=rev, capabilities=['provisioned_profiles_v1', 'exit_observations_v1'])
    fields = {'operation', 'attempt', 'config_digest', 'policy_revision', 'round_id', 'exit_ip', 'observations'}
    if (request['operation'] != 'validate' or set(request) != fields or
            request['policy_revision'] != rev or not HEX.fullmatch(request['round_id'])):
        raise ValueError('invalid request')
    attempt = Attempt(**request['attempt'])
    if (attempt.policy_revision != rev or attempt.candidate.get('source') != 'provisioned' or
            _digest(attempt.to_dict()) != _digest(request['attempt']) or
            _digest(dict(attempt.candidate)) != policy['candidate_digest']):
        raise ValueError('invalid profile binding')
    ip = agreed_address(request['observations'])
    if ip != public_ipv4(request['exit_ip']):
        raise ValueError('invalid exit')
    origin, expiry = _route_for_attempt(ip, attempt, policy['approved_asns'])
    _check_credential(attempt)
    now = time.time()
    allowed = origin in policy['approved_asns']
    expires = min(now + 120, expiry, attempt.candidate['expires_at'],
                  now + (attempt.credential_deadline - time.monotonic()))
    if allowed and expires < now + FENCE_SECONDS:
        raise RouteError('route_invalid')
    return dict(attempt=request['attempt'], round_id=request['round_id'], exit_ip=ip,
                policy_revision=rev, asns=[origin], allowed=allowed,
                reason='authorized' if allowed else 'denied', observed_wall=now, expires_wall=expires)


def respond(request, policy):
    try:
        return authorize(request, policy)
    except RouteError as error:
        return {'error': str(error)}
    except (KeyError, TypeError, ValueError, OSError):
        return {'error': 'binding_mismatch'}


def main(executable):
    """One executable path per policy. The CLI never auto-writes a binding."""
    if os.geteuid() != 0:
        return 1
    try:
        if sys.argv[1:]:
            if sys.argv[1] != '--binding' or len(sys.argv) not in (3, 5):
                return 1
            print(json.dumps(binding_for_profile(*sys.argv[2:]), sort_keys=True))
            return 0
        path = Path(str(executable) + '.json')
        raw = _read(path, 0)
        policy = _decode(raw)
        revision(policy)
        line = sys.stdin.buffer.readline(LIMIT + 1)
        if len(line) > LIMIT:
            return 1
        result = respond(_decode(line), policy)
        if _read(path, 0) != raw:
            raise ValueError('policy changed')
    except Exception:
        if sys.argv[1:]:
            print('Could not bind the configured profile.', file=sys.stderr)
            return 1
        result = {'error': 'policy_invalid'}
    print(json.dumps(result, allow_nan=False), flush=True)
    return 0
