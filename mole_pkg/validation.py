"""Immutable connection identities and bounded authorization evidence."""

import math
import hashlib
import asyncio
import contextlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, Optional

from .config import exit_observation_count
from .discovery import HEX, canonical_candidate, public_ipv4
from .utils import log
from .validation_worker import (OBSERVATION_REASONS, TRANSIENT_OBSERVATION_REASONS,
                                agreed_address, validate_targets)


class AuthorizationDenied(ValueError):
    """A well-formed, identity-bound explicit policy denial."""


VALIDATION_STAGES = frozenset(('identity', 'policy', 'round', 'validation', 'bootstrap',
    'admission', 'observation', 'cleanup', 'transport', 'authorizer', 'evidence', 'grant', 'readback'))
BOOTSTRAP_REASONS = frozenset(('dns_temporary_failure', 'dns_timeout', 'insufficient_observers'))
AUTHORIZER_REASONS = frozenset(('policy_invalid', 'binding_mismatch', 'route_unavailable', 'route_invalid'))
BOOTSTRAP_ATTEMPT_SECONDS = 3
BOOTSTRAP_RETRY_DELAY = .25


class ValidationStageError(RuntimeError):
    """Only fixed identifiers, never inner errors or helper output, are public."""
    def __init__(self, stage, reason=None):
        self.stage = stage if stage in VALIDATION_STAGES else 'validation'
        reasons = {'observation': OBSERVATION_REASONS, 'bootstrap': BOOTSTRAP_REASONS,
                   'authorizer': AUTHORIZER_REASONS}
        self.reason = reason if isinstance(reason, str) and reason in reasons.get(self.stage, ()) else None
        self.retryable = self.stage == 'observation' and self.reason in TRANSIENT_OBSERVATION_REASONS
        super().__init__('validation failed at ' + self.stage)


def parse_observation_reply(reply, returncode, attempt, round_, *, required=1):
    if (not isinstance(reply, dict) or reply.get('nonce') != attempt.nonce or
            reply.get('round_id') != round_.id):
        raise ValidationStageError('observation')
    if returncode != 0:
        if (set(reply) == {'error', 'reason', 'nonce', 'round_id'} and
                reply.get('error') == 'observation_unavailable' and
                isinstance(reply.get('reason'), str) and reply['reason'] in OBSERVATION_REASONS):
            raise ValidationStageError('observation', reply['reason'])
        raise ValidationStageError('observation')
    try:
        if required == 2 and set(reply) == {'observations', 'nonce', 'round_id'}:
            agreed_address(reply['observations'])
            return reply['observations']
        if required == 1 and set(reply) == {'exit_ip', 'nonce', 'round_id'}:
            return public_ipv4(reply['exit_ip'])
        raise ValidationStageError('observation')
    except (ValueError, TypeError):
        raise ValidationStageError('observation', 'response_invalid') from None


@contextlib.contextmanager
def validation_stage(stage):
    try:
        yield
    except asyncio.CancelledError as error:
        # Preserve cancellation itself; wait_for retains it as the timeout cause.
        if not hasattr(error, '_mole_validation_stage'):
            error._mole_validation_stage = stage if stage in VALIDATION_STAGES else 'validation'
        raise
    except (AuthorizationDenied, ValidationStageError):
        raise
    except Exception:
        raise ValidationStageError(stage) from None


def configuration_digest(config):
    values = {key: config.get(key, '') for key in (
        'VPN_PROVIDER', 'PROTON_FAILOVER_SERVERS', 'PROTON_SERVER', 'PROTON_TIER',
        'PROTON_PREFER_P2P', 'PORT_FORWARD', 'NETNS_NAME', 'PROTON_RECOVERY_MODE')}
    # Preserve the exact pre-extension digest for existing external policies.
    if exit_observation_count(config) == 2:
        values['PROTON_EXIT_OBSERVATIONS'] = '2'
    if config.get('PROTON_CONNECTION_MODE', 'api') == 'provisioned':
        values.update(PROTON_CONNECTION_MODE='provisioned',
                      PROTON_PROFILE_DIR=config.get('PROTON_PROFILE_DIR', ''))
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def trusted_executable(path):
    value = Path(path)
    if not value.is_absolute() or '..' in value.parts:
        raise ValueError('validator must be absolute')
    for component in [*reversed(value.parents), value]:
        info = component.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('validator path is not trusted')
    info = value.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
        raise ValueError('validator is not executable')
    return str(value)


def validate_cgroup_root(path):
    root, mount = Path(path), Path('/sys/fs/cgroup')
    if (not root.is_absolute() or root == mount or mount not in root.parents or
            root.resolve() != root or not (mount / 'cgroup.controllers').is_file() or
            not (root / 'cgroup.procs').is_file()):
        raise RuntimeError('delegated cgroup v2 root unavailable')
    for component in [root, *list(root.parents)[:len(root.relative_to(mount).parts)]]:
        info = component.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise RuntimeError('unsafe cgroup root')
    return root


async def _drain(task):
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            continue
    return task.result()


async def _finish_cleanup(task):
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        await _drain(task)
        raise


async def _reap_child(spawn, process):
    if process is None:
        process = await spawn
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    await process.wait()


@contextlib.asynccontextmanager
async def owned_child(command):
    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, start_new_session=True, limit=65537,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
             'PYTHONPATH': str(Path(__file__).resolve().parents[1]),
             'PYTHONDONTWRITEBYTECODE': '1'}))
    process = None
    try:
        process = await asyncio.shield(spawn)
        yield process
    finally:
        await _finish_cleanup(asyncio.create_task(_reap_child(spawn, process)))


async def _json_line(process):
    if process.stdout is None:
        raise ValueError('helper output pipe unavailable')
    line = await process.stdout.readline()
    if not line or len(line) > 65536:
        raise ValueError('invalid helper reply')
    reply = json.loads(line)
    if not isinstance(reply, dict):
        raise ValueError('invalid helper reply')
    return reply


class ValidationHelperTimeout(RuntimeError):
    """The subprocess deadline expired and its cleanup completed."""


async def bounded_json_command(command, request, timeout):
    encoded = json.dumps(request, allow_nan=False).encode() + b'\n'
    if len(encoded) > 65536 or timeout <= 0:
        raise RuntimeError('validation helper unavailable')

    response_finished = False

    async def execute():
        nonlocal response_finished
        async with owned_child(command) as process:
            try:
                if process.stdin is None or process.stdout is None:
                    raise RuntimeError('helper pipes unavailable')
                process.stdin.write(encoded)
                await process.stdin.drain()
                process.stdin.close()
                result = await _json_line(process)
                # A second byte/line is not part of the bounded JSON contract.
                extra = await process.stdout.read(1)
                if extra or await process.wait() != 0:
                    raise ValueError
                return result
            finally:
                response_finished = True

    task = asyncio.create_task(execute())
    try:
        done, _ = await asyncio.wait((task,), timeout=timeout)
        if not done:
            # A cleanup timeout must not turn a rejected reply into a retry.
            if response_finished:
                raise RuntimeError('validation helper unavailable')
            raise ValidationHelperTimeout('validation helper unavailable')
        return task.result()
    except (OSError, ValueError, TypeError):
        raise RuntimeError('validation helper unavailable') from None
    finally:
        if not task.done():
            task.cancel()
        await _finish_cleanup(asyncio.gather(task, return_exceptions=True))


class ExitValidator:
    """Only the observer's cgroup receives temporary namespace connectivity."""
    def __init__(self, config, gate, *, _observer_command=None, _resolve_targets=None):
        self.config, self.gate = config, gate
        # Constructor-only test seams; no config, environment or CLI can set them.
        self._observer_command = _observer_command
        self._resolve_targets = _resolve_targets

    async def _describe(self, config_digest, deadline, *, provisioned):
        executable = trusted_executable(self.config.get('PROTON_EXIT_VALIDATOR', ''))
        reply = await bounded_json_command([executable],
                    dict(operation='describe', config_digest=config_digest), deadline - time.monotonic())
        revision = reply.get('policy_revision')
        if not isinstance(revision, str) or not HEX.fullmatch(revision):
            raise ValueError('invalid validator policy revision')
        capabilities = reply.get('capabilities')
        if provisioned and (not isinstance(capabilities, list) or 'provisioned_profiles_v1' not in capabilities):
            raise ValueError('validator does not support provisioned profiles')
        if exit_observation_count(self.config) == 2 and (
                not isinstance(capabilities, list) or 'exit_observations_v1' not in capabilities):
            raise ValueError('validator does not support strict exit observations')
        return revision

    async def describe(self, config_digest, deadline):
        return await self._describe(config_digest, deadline, provisioned=False)

    async def describe_profiles(self, config_digest: str, deadline: float) -> str:
        return await self._describe(config_digest, deadline, provisioned=True)

    def _create_cgroup(self, attempt, round_):
        root = validate_cgroup_root(self.config.get('PROTON_VALIDATION_CGROUP_ROOT', ''))
        group = root / ('mole-probe-' + round_.id[:24])
        group.mkdir(mode=0o700)
        return group

    async def _bootstrap_targets(self, deadline):
        # A retry uses this round and can never outlive a grant already in effect.
        grant_deadline = self.gate.deadline
        cutoff = min(deadline, grant_deadline) if grant_deadline > 0 else deadline
        reason = None
        for index in range(2):
            remaining = cutoff - time.monotonic()
            if remaining <= 0:
                break
            try:
                reply = await bounded_json_command(
                    [sys.executable, '-m', 'mole_pkg.validation_worker', 'resolve'], {},
                    min(BOOTSTRAP_ATTEMPT_SECONDS, remaining))
            except ValidationHelperTimeout:
                reason = 'dns_timeout'
            else:
                if reply == {'error': 'dns_temporary_failure'}:
                    reason = 'dns_temporary_failure'
                else:
                    if set(reply) != {'targets'}:
                        raise ValidationStageError('bootstrap')
                    targets = validate_targets(reply['targets'])
                    if time.monotonic() >= cutoff:
                        raise ValidationStageError('bootstrap')
                    if len(targets) >= exit_observation_count(self.config):
                        return targets
                    reason = 'insufficient_observers'
            if index or cutoff - time.monotonic() <= BOOTSTRAP_RETRY_DELAY:
                break
            await asyncio.sleep(BOOTSTRAP_RETRY_DELAY)
        raise ValidationStageError('bootstrap', reason)

    async def observe(self, attempt, round_, deadline):
        with validation_stage('bootstrap'):
            if self._resolve_targets is None:
                targets = await self._bootstrap_targets(deadline)
            else:
                targets = await self._resolve_targets(deadline)
            required = exit_observation_count(self.config)
            validate_targets(targets, required=required)
        with validation_stage('admission'):
            group = self._create_cgroup(attempt, round_)
        cancellation = None
        try:
            command = self._observer_command or [sys.executable, '-m', 'mole_pkg.validation_worker']
            with validation_stage('admission'):
                from .instance import namespace_prefix
                async with owned_child(namespace_prefix(self.config.netns) + list(command)) as process:
                    ready = await asyncio.wait_for(_json_line(process), 2)
                    if ready != {'ready': True, 'pid': process.pid}:
                        raise RuntimeError('observer barrier failed')
                    (group / 'cgroup.procs').write_text(str(process.pid))
                    expected = '0::/' + str(group.relative_to('/sys/fs/cgroup'))
                    if Path('/proc/{}/cgroup'.format(process.pid)).read_text().strip() != expected:
                        raise RuntimeError('observer cgroup membership failed')
                    await self.gate.prepare_probe(attempt, round_, group, targets)
                    with validation_stage('observation'):
                        request = dict(targets=targets, nonce=attempt.nonce, round_id=round_.id)
                        if required == 2:
                            request['required'] = required
                        if process.stdin is None:
                            raise RuntimeError('observer input pipe unavailable')
                        process.stdin.write(json.dumps(request).encode() + b'\n')
                        await process.stdin.drain()
                        process.stdin.close()
                        reply = await asyncio.wait_for(_json_line(process), min(10, deadline - time.monotonic()))
                        return parse_observation_reply(reply, await process.wait(), attempt, round_, required=required)
        except asyncio.CancelledError as error:
            cancellation = error
            raise
        finally:
            # Remove identity permissions before allowing inode/cgroup reuse.
            try:
                with validation_stage('cleanup'):
                    await self.gate.remove_probe(attempt, round_)
                    group.rmdir()
            except (Exception, asyncio.CancelledError):
                if cancellation is None:
                    raise
                log.warning('Validation cleanup failed during cancellation')
                cancellation._mole_validation_stage = 'cleanup'
                raise cancellation from None

    async def validate(self, attempt, round_, transport_probe, deadline):
        stage = 'observation'
        async def execute():
            nonlocal stage
            observed = await self.observe(attempt, round_, deadline)
            with validation_stage('observation'):
                strict = exit_observation_count(self.config) == 2
                exit_ip = agreed_address(observed) if strict else public_ipv4(observed)
            stage = 'transport'
            with validation_stage(stage):
                transport_deadline = await transport_probe(attempt)
            stage = 'authorizer'
            with validation_stage(stage):
                executable = trusted_executable(self.config.get('PROTON_EXIT_VALIDATOR', ''))
                request = dict(operation='validate', attempt=attempt.to_dict(), round_id=round_.id,
                               exit_ip=exit_ip, policy_revision=attempt.policy_revision,
                               config_digest=configuration_digest(self.config))
                if strict:
                    request['observations'] = observed
                response = await bounded_json_command([executable], request, deadline - time.monotonic())
                if set(response) == {'error'}:
                    raise ValidationStageError('authorizer', response['error'])
            stage = 'evidence'
            with validation_stage(stage):
                return parse_evidence(response, round_, exit_ip, now_wall=time.time(), now_mono=time.monotonic(),
                                      transport_deadline=transport_deadline)
        try:
            return await asyncio.wait_for(execute(), deadline - time.monotonic())
        except asyncio.TimeoutError as error:
            interrupted = getattr(error.__cause__, '_mole_validation_stage', stage)
            raise ValidationStageError(interrupted) from None


def _finite(value: Any, minimum=0) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value < minimum:
        raise ValueError('invalid evidence time')
    return value


@dataclass(frozen=True)
class Attempt:
    process_identity: str
    generation: int
    nonce: str
    candidate: Mapping[str, Any]
    policy_revision: str
    deadline: float
    credential_deadline: Optional[float] = None

    def __post_init__(self):
        if (not isinstance(self.process_identity, str) or not 1 <= len(self.process_identity) <= 256 or
                not self.process_identity.isascii() or
                any(ord(c) < 33 for c in self.process_identity) or
                type(self.generation) is not int or self.generation < 0 or
                not isinstance(self.nonce, str) or not HEX.fullmatch(self.nonce) or
                not isinstance(self.policy_revision, str) or not HEX.fullmatch(self.policy_revision)):
            raise ValueError('invalid attempt identity')
        _finite(self.deadline)
        if not isinstance(self.candidate, Mapping):
            raise ValueError('invalid candidate mapping')
        if self.candidate.get('source') == 'provisioned':
            from .profiles import canonical_profile_candidate
            _finite(self.credential_deadline, 1)
            candidate = canonical_profile_candidate(dict(self.candidate))
        else:
            if self.credential_deadline is not None:
                raise ValueError('unexpected credential deadline')
            candidate = canonical_candidate(dict(self.candidate))
        object.__setattr__(self, 'candidate', MappingProxyType(candidate))

    def to_dict(self):
        value = dict(process_identity=self.process_identity, generation=self.generation,
                    nonce=self.nonce, candidate=dict(self.candidate),
                    policy_revision=self.policy_revision, deadline=self.deadline)
        if self.credential_deadline is not None:
            value['credential_deadline'] = self.credential_deadline
        return value


@dataclass(frozen=True)
class ValidationRound:
    id: str
    attempt: Attempt
    acknowledged_mono: float
    fence_max_ttl: int = 90

    def __post_init__(self):
        if (not isinstance(self.id, str) or not HEX.fullmatch(self.id) or
                not isinstance(self.attempt, Attempt) or type(self.fence_max_ttl) is not int or
                not 1 <= self.fence_max_ttl <= 90 or
                (self.attempt.credential_deadline is None and self.fence_max_ttl != 90)):
            raise ValueError('invalid validation round')
        _finite(self.acknowledged_mono)


def parse_evidence(data, round_, exit_ip, *, now_wall, now_mono, transport_deadline):
    """Convert wall proof once; require coverage of the pre-existing fence."""
    fields = {'attempt', 'round_id', 'exit_ip', 'policy_revision', 'allowed', 'asns',
              'observed_wall', 'expires_wall', 'reason'}
    if (not isinstance(data, dict) or set(data) != fields or
            json.dumps(data.get('attempt'), sort_keys=True, allow_nan=False) !=
            json.dumps(round_.attempt.to_dict(), sort_keys=True, allow_nan=False) or
            data.get('round_id') != round_.id or data.get('exit_ip') != public_ipv4(exit_ip) or
            data.get('policy_revision') != round_.attempt.policy_revision or
            type(data.get('allowed')) is not bool):
        raise ValueError('evidence identity mismatch')
    observed = _finite(data.get('observed_wall'), 1)
    expires = _finite(data.get('expires_wall'), 1)
    if not 0 <= now_wall - observed <= 20 or not observed < expires <= observed + 120:
        raise ValueError('evidence expired or future')
    asns = data.get('asns')
    if (not isinstance(asns, list) or len(asns) > 8 or
            any(type(asn) is not int or not 1 <= asn <= 2**32 - 1 for asn in asns) or
            asns != sorted(set(asns)) or (data['allowed'] and not asns)):
        raise ValueError('invalid authorization ASNs')
    if data.get('reason') not in ('authorized', 'denied', 'unavailable', 'invalid_evidence'):
        raise ValueError('invalid authorization reason')
    if data['allowed'] != (data['reason'] == 'authorized'):
        raise ValueError('inconsistent authorization')
    deadline = now_mono + expires - now_wall
    if not data['allowed']:
        if data['reason'] == 'denied':
            raise AuthorizationDenied('exit policy denied')
        raise ValueError('authorization unavailable')
    if (min(deadline, _finite(transport_deadline)) <
            round_.acknowledged_mono + round_.fence_max_ttl):
        raise ValueError('proof does not cover fence')
    return dict(data, authorization_deadline=deadline, transport_deadline=transport_deadline)
