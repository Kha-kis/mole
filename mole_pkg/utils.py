"""
MOLE Utilities - Logging, state management, and helper functions
"""

import asyncio
import configparser
import json
import logging
import math
import os
import re
import signal
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional, TYPE_CHECKING
from .instance import namespace_prefix

if TYPE_CHECKING:
    from .config import Config


def setup_logging(quiet: bool = False) -> logging.Logger:
    """Setup logging configuration"""
    level = logging.WARNING if quiet else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s [%(levelname)s] %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    return logging.getLogger("mole")


# Global logger instance
log = logging.getLogger("mole")


@dataclass
class VPNState:
    """Current VPN connection state"""
    token: Optional[str] = None
    token_expires: Optional[datetime] = None
    server_ip: Optional[str] = None
    server_hostname: Optional[str] = None
    server_country: Optional[str] = None
    server_vip: Optional[str] = None
    peer_ip: Optional[str] = None
    port: Optional[int] = None
    port_payload: Optional[str] = None
    port_signature: Optional[str] = None
    port_expires: Optional[datetime] = None
    connected: bool = False
    generation: int = 0
    forwarding_ready: bool = False
    port_deadline: float = 0.0
    tunnel_ready: bool = False
    tunnel_deadline: float = 0.0
    client_ready: bool = False
    hook_ready: Optional[bool] = None
    last_error: str = ''
    recovery_mode: str = 'legacy'
    authorization_ready: Optional[bool] = None
    gate_open: Optional[bool] = None
    authorization_deadline: float = 0.0
    gate_verification_deadline: float = 0.0
    dns_ready: Optional[bool] = None
    dns_deadline: float = 0.0
    dns_generation: Optional[int] = None
    discovery_source: str = 'none'
    cache_age_seconds: Optional[float] = None
    cache_age_recorded_mono: float = 0.0
    next_retry_deadline: float = 0.0
    recovery_reason: str = 'none'
    forwarding_required: bool = True
    client_required: bool = True
    connection_mode: str = 'api'
    profile_id: Optional[str] = None
    profile_revision: Optional[str] = None
    credential_expires_at: Optional[float] = None
    credential_deadline: float = 0.0
    credential_status: Optional[str] = None
    activation_status: Optional[str] = None
    activation_restricted: bool = False


def read_wg_peer_key(config_path: str) -> str:
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        with open(config_path) as handle:
            parser.read_file(handle)
        if parser.sections().count('Peer') != 1:
            raise ValueError
        key = parser.get('Peer', 'PublicKey').strip()
        if not key or any(c.isspace() for c in key):
            raise ValueError
        return key
    except (OSError, ValueError, configparser.Error):
        raise ValueError('WireGuard config must contain exactly one intended peer') from None


def handshake_timestamp(output: str, peer_key: str, now: float, not_before: float = 0):
    rows = [row.split() for row in output.strip().splitlines()]
    if len(rows) != 1 or len(rows[0]) != 2 or rows[0][0] != peer_key:
        return None
    try:
        timestamp = int(rows[0][1])
    except ValueError:
        return None
    if timestamp <= 0 or not 0 <= now - timestamp <= 180 or timestamp < not_before:
        return None
    return timestamp


def _process_identity(pid: int) -> str:
    # PID alone can be reused. Bind evidence to this boot and process start tick.
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    start = Path(f'/proc/{pid}/stat').read_text().rpartition(')')[2].split()[19]
    return boot + ':' + start


def write_runtime_readiness(directory: Path, state: VPNState) -> None:
    evidence = {
        'pid': os.getpid(), 'process_identity': _process_identity(os.getpid()),
        'generation': state.generation, 'tunnel_ready': state.tunnel_ready,
        'tunnel_deadline': state.tunnel_deadline, 'forwarding_ready': state.forwarding_ready,
        'port_deadline': state.port_deadline, 'port': state.port,
        'client_ready': state.client_ready, 'hook_ready': state.hook_ready,
        'last_error': state.last_error,
    }
    for name in ('recovery_mode', 'authorization_ready', 'gate_open', 'authorization_deadline',
                 'gate_verification_deadline', 'dns_ready', 'dns_deadline', 'discovery_source',
                 'next_retry_deadline', 'recovery_reason', 'forwarding_required', 'client_required'):
        evidence[name] = getattr(state, name)
    for name in ('connection_mode', 'profile_id', 'profile_revision', 'credential_expires_at',
                 'credential_deadline', 'credential_status', 'activation_status', 'dns_generation'):
        evidence[name] = getattr(state, name)
    age = state.cache_age_seconds
    if age is not None and state.cache_age_recorded_mono:
        age += max(0, time.monotonic() - state.cache_age_recorded_mono)
    evidence.update(cache_age_seconds=age, observed_mono=time.monotonic())
    for name, content in [('runtime_generation', str(state.generation)),
                          ('runtime_readiness.json', json.dumps(evidence))]:
        temporary = directory / (name + '.tmp')
        secure_write_file(temporary, content)
        os.replace(temporary, directory / name)


def _validate_readiness_fields(evidence: dict) -> None:
    """Check evidence before boolean short-circuits can hide malformed fields."""
    if evidence['connection_mode'] != 'provisioned' or evidence['recovery_mode'] != 'validated':
        raise ValueError
    for key in ('tunnel_ready', 'forwarding_ready', 'client_ready', 'forwarding_required', 'client_required'):
        if type(evidence[key]) is not bool:
            raise ValueError
    for key in ('authorization_ready', 'gate_open', 'dns_ready', 'hook_ready'):
        if evidence[key] is not None and type(evidence[key]) is not bool:
            raise ValueError
    for key in ('tunnel_deadline', 'port_deadline', 'authorization_deadline',
                'gate_verification_deadline', 'dns_deadline', 'credential_deadline', 'credential_expires_at'):
        value = evidence[key]
        if key == 'credential_expires_at' and value is None:
            continue
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError
    if evidence['dns_generation'] is not None and type(evidence['dns_generation']) is not int:
        raise ValueError
    if evidence['credential_status'] not in (None, 'valid', 'expiring', 'expired', 'invalid'):
        raise ValueError
    port = evidence['port']
    if port is not None or evidence['forwarding_ready']:
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError


def read_runtime_readiness(directory: Path, *, strict: bool = False) -> dict:
    """Strict named status distinguishes unreadable or malformed evidence from offline state."""
    blocked = dict(connected=False, tunnel_ready=False, forwarding_ready=False,
                   client_ready=False, hook_ready=None, last_error='no_current_evidence', generation=None, port=None)
    blocked.update(authorization_ready=None, gate_open=None, dns_ready=None,
                   discovery_source='none', cache_age_seconds=None, next_retry_in_seconds=None,
                   recovery_reason='none', workload_ready=None)
    try:
        evidence = json.loads((directory / 'runtime_readiness.json').read_text())
        if type(evidence['pid']) is not int or type(evidence['generation']) is not int:
            raise ValueError
        generation = int((directory / 'runtime_generation').read_text())
        if strict and (evidence['pid'] <= 0 or evidence['generation'] < 0 or generation < 0 or
                       not isinstance(evidence['process_identity'], str) or not evidence['process_identity']):
            raise ValueError
        if evidence['generation'] != generation or evidence['process_identity'] != _process_identity(evidence['pid']):
            return blocked
        if strict:
            _validate_readiness_fields(evidence)
        now = time.monotonic()
        tunnel = evidence['tunnel_ready'] is True and now < float(evidence['tunnel_deadline']) <= now + 3600
        forwarding = (tunnel and evidence['forwarding_ready'] is True and
                      type(evidence['port']) is int and 1 <= evidence['port'] <= 65535 and
                      now < float(evidence['port_deadline']) <= now + 86400)
        result = dict(connected=tunnel, tunnel_ready=tunnel, forwarding_ready=forwarding,
                    client_ready=tunnel and evidence['client_ready'] is True,
                    hook_ready=evidence.get('hook_ready'), last_error=evidence.get('last_error', ''),
                    generation=generation, port=evidence['port'] if forwarding else None)
        result.update({key: blocked[key] for key in ('authorization_ready', 'gate_open', 'dns_ready',
                      'discovery_source', 'cache_age_seconds', 'next_retry_in_seconds',
                      'recovery_reason', 'workload_ready')})
        if evidence.get('recovery_mode', 'legacy') == 'validated':
            def current_deadline(name, maximum):
                value = evidence.get(name)
                return type(value) in (int, float) and math.isfinite(value) and now < value <= now + maximum
            auth = tunnel and evidence.get('authorization_ready') is True and current_deadline('authorization_deadline', 90)
            gate = auth and evidence.get('gate_open') is True and current_deadline('gate_verification_deadline', 60)
            dns = evidence.get('dns_ready')
            dns = (dns is True and current_deadline('dns_deadline', 65)) if type(dns) is bool else None
            result.update(authorization_ready=bool(auth), gate_open=bool(gate), dns_ready=dns,
                          workload_ready=bool(tunnel and auth and gate and dns is True and
                          (evidence.get('forwarding_required') is False or forwarding) and
                          (evidence.get('client_required') is False or result['client_ready'])))
            source = evidence.get('discovery_source')
            result['discovery_source'] = source if source in ('live', 'cache', 'none', 'provisioned') else 'none'
            age, observed = evidence.get('cache_age_seconds'), evidence.get('observed_mono')
            if (source == 'cache' and type(age) in (int, float) and math.isfinite(age) and age >= 0 and
                    type(observed) in (int, float) and math.isfinite(observed) and 0 <= observed <= now):
                result['cache_age_seconds'] = age + now - observed
            retry = evidence.get('next_retry_deadline')
            if type(retry) in (int, float) and math.isfinite(retry) and 0 < retry <= now + 86400:
                result['next_retry_in_seconds'] = max(0, retry - now)
            reasons = ('none', 'connecting', 'transient_discovery', 'no_eligible_candidates', 'pool_cooldown',
                       'transport_failed', 'authorization_denied', 'authorization_unknown', 'enforcement_unavailable',
                       'dns_failed', 'forwarding_failed', 'client_sync_failed', 'credentials_rejected', 'compatibility_rejected',
                       'profile_invalid', 'profile_expired', 'profile_clock_invalid', 'profile_activation_failed')
            reason = evidence.get('recovery_reason')
            result['recovery_reason'] = reason if reason in reasons else 'authorization_unknown'
        if evidence.get('connection_mode') == 'provisioned':
            expiry, expiry_mono = evidence.get('credential_expires_at'), evidence.get('credential_deadline')
            credential_valid = (type(expiry) in (int, float) and math.isfinite(expiry) and time.time() < expiry and
                type(expiry_mono) in (int, float) and math.isfinite(expiry_mono) and now < expiry_mono and
                evidence.get('credential_status') in ('valid', 'expiring'))
            result.update(connection_mode='provisioned', credential_expires_at=expiry,
                          credential_status=evidence.get('credential_status') if credential_valid else 'invalid')
            for name in ('profile_id', 'profile_revision', 'activation_status'):
                value = evidence.get(name)
                result[name] = value if isinstance(value, str) and re.fullmatch(r'[a-z0-9_-]{1,64}', value) else None
                if strict and value is not None and result[name] is None:
                    raise ValueError
            if not credential_valid:
                result.update(workload_ready=False, authorization_ready=False, gate_open=False, client_ready=False)
            if type(evidence.get('dns_generation')) is not int or evidence['dns_generation'] != generation:
                result.update(dns_ready=False, workload_ready=False)
        return result
    except (FileNotFoundError, ProcessLookupError):
        return blocked
    except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError):
        if strict:
            raise ValueError('Runtime readiness unavailable') from None
        return blocked


async def async_run_command(cmd: list, timeout: float, env=None,
                            input_data=None) -> subprocess.CompletedProcess:
    """Own the command's process group until completion, timeout or cancellation."""
    if timeout <= 0:
        raise ValueError('command timeout must be positive')
    deadline = asyncio.get_running_loop().time() + timeout
    cancelled_during_cleanup = False

    async def drain(task):
        nonlocal cancelled_during_cleanup
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled_during_cleanup = True
                continue
        return task.result()

    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
        *cmd, stdin=asyncio.subprocess.PIPE if input_data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        start_new_session=True, env=env))
    try:
        process = await asyncio.wait_for(asyncio.shield(spawn), timeout=timeout)
    except (asyncio.TimeoutError, asyncio.CancelledError):
        process = await drain(spawn)
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await drain(asyncio.create_task(process.communicate()))
        if cancelled_during_cleanup:
            raise asyncio.CancelledError
        raise

    output = asyncio.create_task(process.communicate(input_data))
    try:
        stdout, stderr = await asyncio.wait_for(
            asyncio.shield(output), timeout=max(0, deadline - asyncio.get_running_loop().time()))
        return subprocess.CompletedProcess(cmd, process.returncode,
                                           stdout.decode(errors='replace'),
                                           stderr.decode(errors='replace'))
    except (asyncio.TimeoutError, asyncio.CancelledError):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await drain(output)
        if cancelled_during_cleanup:
            raise asyncio.CancelledError
        raise


async def async_run_in_netns(cmd: list, netns: str, timeout: float,
                             env=None) -> subprocess.CompletedProcess:
    return await async_run_command(namespace_prefix(netns) + cmd,
                                   timeout, env=env)


def run_cmd(cmd: list, check: bool = True, env: dict = None) -> subprocess.CompletedProcess:
    """Run a shell command"""
    return subprocess.run(cmd, capture_output=True, text=True, check=check, env=env)


def secure_write_file(path: Path, content: str, mode: int = 0o600) -> None:
    """Write a file with restricted permissions (secure for sensitive data)"""
    # Convert Path to string if needed
    path_str = str(path)
    # Open with O_CREAT|O_WRONLY|O_TRUNC and explicit mode
    fd = os.open(path_str, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, mode)
    try:
        os.write(fd, content.encode('utf-8'))
    finally:
        os.close(fd)


def atomic_write_state(state_dir: Path, name: str, content: str) -> None:
    """Atomically write a small state file (rename-after-write).

    Used for plain-text state files like counters and timestamps that the
    api_main subprocess polls. The temp-file + os.replace pattern means a
    reader never sees a partially-written value.
    """
    tmp = state_dir / (name + '.tmp')
    final = state_dir / name
    tmp.write_text(content)
    os.replace(tmp, final)


def increment_counter(state_dir: Path, name: str) -> int:
    """Atomically increment a state-file counter and return the new value.

    Counters are persisted as plain integer text files so they survive a
    mole.service restart. Concurrent writers are not expected — mole has
    a single owner per counter — so a simple read-increment-rename is
    sufficient.
    """
    path = state_dir / name
    try:
        current = int(path.read_text().strip())
    except (FileNotFoundError, ValueError):
        current = 0
    new_value = current + 1
    atomic_write_state(state_dir, name, str(new_value))
    return new_value


def increment_dict_counter(state_dir: Path, name: str, dict_key: str, field: str) -> int:
    """Atomically increment a nested-dict counter persisted as JSON.

    Used for labelled Prometheus counters that need per-(dict_key, field)
    accumulators — e.g. NAT-PMP success/failure counts per VPN country.
    Schema on disk:
        {"NL": {"success": 21184, "failure": 49}, "US": {...}}

    Same single-owner assumption as `increment_counter`: mole increments
    these from one task, so read-modify-write is safe without locking.
    Empty/missing dict_key falls back to "unknown" so we never silently
    drop attempted writes (a connected-but-unlabelled state still counts).
    """
    import json
    if not dict_key:
        dict_key = "unknown"
    path = state_dir / name
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            data = {}
    except (FileNotFoundError, ValueError):
        data = {}
    bucket = data.setdefault(dict_key, {})
    if not isinstance(bucket, dict):
        bucket = {}
        data[dict_key] = bucket
    new_value = int(bucket.get(field, 0)) + 1
    bucket[field] = new_value
    atomic_write_state(state_dir, name, json.dumps(data))
    return new_value


def read_dict_counter(state_dir: Path, name: str) -> dict:
    """Read a JSON dict-counter file back as a plain dict.

    Returns an empty dict on any read/parse failure — readers should treat
    "no file" and "malformed file" identically (i.e. no labelled samples
    to emit) rather than raise into the scrape path.
    """
    import json
    try:
        data = json.loads((state_dir / name).read_text())
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def append_ring_buffer(state_dir: Path, name: str, entry: dict, max_entries: int = 20) -> int:
    """Atomically append `entry` to a JSON-list ring buffer, capped at
    `max_entries`. Returns the new length after truncation.

    Used for per-event state (e.g. recent VPN renewals) where dashboards
    want a "last N" view rather than a counter aggregate. Same single-
    owner assumption as `increment_counter`. Malformed/missing files are
    treated as empty so a corrupted state file can't crash the writer.
    """
    import json
    path = state_dir / name
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, list):
            data = []
    except (FileNotFoundError, ValueError):
        data = []
    data.append(entry)
    if len(data) > max_entries:
        # Drop oldest entries — preserves the newest at the tail.
        data = data[-max_entries:]
    atomic_write_state(state_dir, name, json.dumps(data))
    return len(data)


def read_ring_buffer(state_dir: Path, name: str) -> list:
    """Read a ring-buffer JSON list back; empty list on any failure."""
    import json
    try:
        data = json.loads((state_dir / name).read_text())
        return data if isinstance(data, list) else []
    except (FileNotFoundError, ValueError):
        return []


def sanitize_for_log(text: str, max_length: int = 200) -> str:
    """Sanitize text for logging by removing sensitive patterns and truncating"""
    if not text:
        return text
    # Mask patterns that look like tokens, API keys, or base64 secrets
    # Token pattern: alphanumeric strings of 20+ chars
    text = re.sub(r'\b[A-Za-z0-9_-]{32,}\b', '[REDACTED]', text)
    # Base64 patterns (long sequences ending in = or ==)
    text = re.sub(r'\b[A-Za-z0-9+/]{20,}={0,2}\b', '[REDACTED]', text)
    # Password/token in JSON
    text = re.sub(r'"(password|token|secret|key|auth)"\s*:\s*"[^"]*"', r'"\1": "[REDACTED]"', text, flags=re.IGNORECASE)
    # Truncate if too long
    if len(text) > max_length:
        text = text[:max_length] + "...[truncated]"
    return text


def run_in_netns(cmd: list, netns: str, check: bool = True, env: dict = None) -> subprocess.CompletedProcess:
    """Run a command inside a network namespace"""
    return run_cmd(namespace_prefix(netns) + cmd, check=check, env=env)


class VPNProvider(ABC):
    """Abstract base class for VPN providers"""

    def __init__(self, config: "Config", state: VPNState):
        self.config = config
        self.state = state

    @abstractmethod
    async def authenticate(self) -> bool:
        """Authenticate with the VPN provider and get a token"""
        pass

    @abstractmethod
    async def get_server(self) -> bool:
        """Get server information for connection"""
        pass

    @abstractmethod
    async def register_wireguard(self) -> bool:
        """Register WireGuard keys and get connection config"""
        pass

    @abstractmethod
    async def setup_port_forward(self) -> bool:
        """Setup port forwarding"""
        pass

    @abstractmethod
    async def refresh_port_forward(self) -> bool:
        """Refresh/keepalive port forwarding"""
        pass

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider name"""
        pass
