"""Strict provisioned credentials and an immutable, private local store."""
import base64
import configparser
import contextlib
from dataclasses import dataclass, field
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
from typing import Any, Dict, Optional, Tuple
import time


MAX_BYTES = 65536
ID = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}\Z', re.ASCII)
REVISION = re.compile(r'[0-9a-f]{32}\Z', re.ASCII)
SERVER = re.compile(r'[A-Z]{2}(?:-[A-Z0-9]+)*#[0-9]+\Z', re.ASCII)
CLOCK_SYNC_COMMAND = ('timedatectl', 'show', '--property=NTPSynchronized', '--value')


def boot_identity():
    value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', value):
        raise ProfileError('profile_clock_invalid')
    return value


class ProfileError(ValueError):
    def __init__(self, code='profile_invalid'):
        super().__init__(code)


def _require_clock_sync(result):
    if result.returncode != 0 or not isinstance(result.stdout, str) or result.stdout.strip() != 'yes':
        raise ProfileError('profile_clock_invalid')


def _sync_clock():
    try:
        result = subprocess.run(list(CLOCK_SYNC_COMMAND), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, timeout=5)
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise ProfileError('profile_clock_invalid') from None
    _require_clock_sync(result)


def _fixed_errors(function):
    def checked(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except ProfileError:
            raise
        except (OSError, ValueError, TypeError, KeyError, UnicodeError,
                configparser.Error, subprocess.SubprocessError):
            raise ProfileError() from None
    return checked


def _number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        raise ProfileError()
    return float(value)


def _key(value):
    if not isinstance(value, str):
        raise ProfileError()
    decoded = base64.b64decode(value, validate=True)
    if len(decoded) != 32 or base64.b64encode(decoded).decode('ascii') != value:
        raise ProfileError()
    return value


def _public_ip(value):
    address = ipaddress.ip_address(value)
    if address.version != 4 or not address.is_global or str(address) != value:
        raise ProfileError()
    return value


def _hostname(value):
    if (not isinstance(value, str) or len(value) > 253 or
            any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', part,
                                 re.ASCII) for part in value.split('.'))):
        raise ProfileError()
    return value.lower()


@dataclass(frozen=True)
class WireGuardProfile:
    private_key: str = field(repr=False)
    address: str
    public_key: str
    endpoint_ip: str
    endpoint_port: int = 51820


@_fixed_errors
def parse_profile(text: str) -> WireGuardProfile:
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BYTES or '\x00' in text:
        raise ProfileError()
    parser = configparser.ConfigParser(interpolation=None, strict=True,
                                       empty_lines_in_values=False)
    parser.optionxform = str
    parser.read_string(text)
    if set(parser.sections()) != {'Interface', 'Peer'} or parser.defaults():
        raise ProfileError()
    interface, peer = dict(parser['Interface']), dict(parser['Peer'])
    if (not {'PrivateKey', 'Address'} <= interface.keys() or
            interface.keys() - {'PrivateKey', 'Address', 'DNS', 'MTU'} or
            not {'PublicKey', 'Endpoint', 'AllowedIPs'} <= peer.keys() or
            peer.keys() - {'PublicKey', 'Endpoint', 'AllowedIPs', 'PersistentKeepalive'} or
            any('\n' in value or '\r' in value for value in list(interface.values()) + list(peer.values()))):
        raise ProfileError()
    address = ipaddress.ip_interface(interface['Address'])
    if address.version != 4 or address.network.prefixlen != 32 or address.ip.is_unspecified or address.ip.is_multicast:
        raise ProfileError()
    endpoint, port = peer['Endpoint'].rsplit(':', 1)
    if port != '51820' or peer['AllowedIPs'] != '0.0.0.0/0':
        raise ProfileError()
    if 'DNS' in interface:
        addresses = interface['DNS'].split(',')
        if not 1 <= len(addresses) <= 8:
            raise ProfileError()
        for value in addresses:
            ipaddress.ip_address(value.strip())
    for values, name, low, high in ((interface, 'MTU', 576, 9000),
                                     (peer, 'PersistentKeepalive', 0, 65535)):
        if name in values and (not re.fullmatch(r'[0-9]+', values[name]) or
                               not low <= int(values[name]) <= high):
            raise ProfileError()
    return WireGuardProfile(_key(interface['PrivateKey']), str(address),
                            _key(peer['PublicKey']), _public_ip(endpoint))


@_fixed_errors
def credential_deadline(expires_at: float, now_wall: float, now_mono: float,
                        previous_deadline: Optional[float]) -> float:
    expiry, wall = _number(expires_at), _number(now_wall)
    if type(now_mono) not in (int, float) or not math.isfinite(now_mono) or now_mono < 0:
        raise ProfileError()
    result = now_mono + max(0, expiry - wall)
    return min(result, _number(previous_deadline)) if previous_deadline is not None else result


@_fixed_errors
def canonical_profile_candidate(record: Dict[str, Any]) -> Dict[str, Any]:
    fields = {'source', 'name', 'hostname', 'country', 'entry_ip', 'port', 'public_key',
              'profile_id', 'profile_revision', 'profile_digest', 'credential_public_key', 'expires_at'}
    if (not isinstance(record, dict) or set(record) != fields or record['source'] != 'provisioned' or
            not isinstance(record['name'], str) or not SERVER.fullmatch(record['name']) or
            not isinstance(record['country'], str) or not re.fullmatch(r'[A-Z]{2}', record['country']) or
            type(record['port']) is not int or record['port'] != 51820 or
            not isinstance(record['profile_id'], str) or not ID.fullmatch(record['profile_id']) or
            not isinstance(record['profile_revision'], str) or not REVISION.fullmatch(record['profile_revision']) or
            not isinstance(record['profile_digest'], str) or not re.fullmatch(r'[0-9a-f]{64}', record['profile_digest'])):
        raise ProfileError()
    result = dict(record)
    result.update(hostname=_hostname(record['hostname']), entry_ip=_public_ip(record['entry_ip']),
                  public_key=_key(record['public_key']), credential_public_key=_key(record['credential_public_key']),
                  expires_at=_number(record['expires_at']))
    return result


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ProfileError()
        result[key] = value
    return result


def _decode(raw):
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
                       parse_constant=lambda value: (_ for _ in ()).throw(ProfileError()))
    if not isinstance(value, dict):
        raise ProfileError()
    return value


def _directory(path, owner):
    """Walk verified descriptors so ancestor swaps cannot redirect private I/O."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ProfileError()
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid not in (0, owner) or info.st_mode & 0o022:
                raise ProfileError()
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read(path, owner):
    parent = _directory(Path(path).parent, owner)
    try:
        fd = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid not in (0, owner) or
                    before.st_mode & 0o077 or before.st_nlink != 1 or before.st_size > MAX_BYTES):
                raise ProfileError()
            with os.fdopen(fd, 'rb', closefd=False) as handle:
                raw = handle.read(MAX_BYTES + 1)
            after = os.fstat(fd)
            if (len(raw) > MAX_BYTES or
                    (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                raise ProfileError()
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _private_directory(path, owner):
    fd = _directory(path, owner)
    try:
        info = os.fstat(fd)
        if info.st_uid != owner or info.st_mode & 0o077:
            raise ProfileError()
    finally:
        os.close(fd)


def _atomic(path, value, owner):
    raw = value if isinstance(value, bytes) else json.dumps(value, allow_nan=False).encode('utf-8')
    if len(raw) > MAX_BYTES:
        raise ProfileError()
    parent = _directory(path.parent, owner)
    temporary = '.write-' + secrets.token_hex(16)
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, 'wb', closefd=False) as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass
        os.close(parent)


@dataclass(frozen=True)
class ProfileRecord:
    id: str
    server_name: str
    hostname: str
    country: str
    sha256: str
    credential_public_key: str
    expires_at: float
    p2p: bool
    natpmp: bool
    profile: WireGuardProfile = field(repr=False)


@dataclass(frozen=True)
class ProfileBundle:
    revision: str
    preferred_id: str
    profiles: Tuple[ProfileRecord, ...]


@dataclass(frozen=True)
class ActivationRequest:
    nonce: str
    revision: str
    expected_generation: int
    previous_revision: Optional[str]
    previous_profile_id: Optional[str]
    phase: str = 'requested'

    def to_dict(self):
        return dict(schema=1, nonce=self.nonce, revision=self.revision,
            expected_generation=self.expected_generation, previous_revision=self.previous_revision,
            previous_profile_id=self.previous_profile_id, phase=self.phase)


@_fixed_errors
def credential_public_key(private_key):
    result = subprocess.run(['wg', 'pubkey'], input=(_key(private_key) + '\n').encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True)
    return _key(result.stdout.decode('ascii').strip())


def source_owner():
    if os.geteuid() == 0 and os.environ.get('SUDO_UID', '').isdigit():
        return int(os.environ['SUDO_UID'])
    return os.getuid()


def _record(row, raw, now, importing):
    required = {'id', 'server_name', 'hostname', 'country', 'file', 'endpoint_ip',
                'endpoint_port', 'peer_public_key', 'expires_at', 'expiry_evidence', 'p2p', 'natpmp'}
    derived = {'sha256', 'credential_public_key'}
    if not isinstance(row, dict) or set(row) != required | (set() if importing else derived):
        raise ProfileError()
    if (not isinstance(row['id'], str) or not ID.fullmatch(row['id']) or
            row['file'] != row['id'] + '.conf' or not isinstance(row['server_name'], str) or
            not SERVER.fullmatch(row['server_name']) or not isinstance(row['country'], str) or
            not re.fullmatch(r'[A-Z]{2}', row['country'], re.ASCII) or
            type(row['p2p']) is not bool or type(row['natpmp']) is not bool):
        raise ProfileError()
    expiry = _number(row['expires_at'])
    if importing and expiry <= now:
        raise ProfileError('profile_expired')
    evidence = row['expiry_evidence']
    if (not isinstance(evidence, dict) or set(evidence) != {'kind', 'observed_at', 'reference'} or
            evidence['kind'] not in ('provider_record', 'operator_attested') or
            not isinstance(evidence['reference'], str) or not 1 <= len(evidence['reference']) <= 128 or
            any(ord(c) < 32 for c in evidence['reference']) or
            _number(evidence['observed_at']) > now):
        raise ProfileError()
    profile = parse_profile(raw.decode('utf-8'))
    if (profile.endpoint_ip != row['endpoint_ip'] or type(row['endpoint_port']) is not int or
            profile.endpoint_port != row['endpoint_port'] or profile.public_key != row['peer_public_key']):
        raise ProfileError()
    digest = hashlib.sha256(raw).hexdigest()
    if importing:
        public = credential_public_key(profile.private_key)
    else:
        if digest != row['sha256']:
            raise ProfileError()
        public = _key(row['credential_public_key'])
    record = ProfileRecord(row['id'], row['server_name'], _hostname(row['hostname']), row['country'],
                           digest, public, expiry, row['p2p'], row['natpmp'], profile)
    return record


def _bundle(directory, revision, now, owner):
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        raise ProfileError()
    root = Path(directory) / 'bundles' / revision
    for path in (Path(directory), root.parent, root):
        _private_directory(path, owner)
    data = _decode(_read(root / 'manifest.json', owner))
    if (set(data) != {'schema', 'revision', 'created_at', 'preferred_id', 'profiles'} or
            type(data['schema']) is not int or data['schema'] != 1 or data['revision'] != revision or
            _number(data['created_at']) > now or not isinstance(data['profiles'], list) or
            not 1 <= len(data['profiles']) <= 32):
        raise ProfileError()
    records = []
    for row in data['profiles']:
        if not isinstance(row, dict) or not isinstance(row.get('file'), str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}\.conf', row['file']):
            raise ProfileError()
        records.append(_record(row, _read(root / row['file'], owner), now, False))
    if len({r.id for r in records}) != len(records) or data['preferred_id'] not in {r.id for r in records}:
        raise ProfileError()
    keys = {}
    for record in records:
        address = record.profile.endpoint_ip
        key = record.profile.public_key
        if address in keys and keys[address] != key:
            raise ProfileError()
        keys[address] = key
    return ProfileBundle(revision, data['preferred_id'], tuple(records))


@_fixed_errors
def load_bundle(directory: Path, revision: str, now_wall: float) -> ProfileBundle:
    return _bundle(directory, revision, _number(now_wall), os.geteuid())


class ProfileStore:
    @_fixed_errors
    def __init__(self, root: Path, owner_uid: int):
        self.root, self.owner_uid = Path(root), owner_uid
        _private_directory(self.root, owner_uid)

    @contextlib.contextmanager
    def _lock(self):
        directory = _directory(self.root, self.owner_uid)
        fd = None
        try:
            fd = os.open('.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=directory)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner_uid or
                    info.st_mode & 0o077 or info.st_nlink != 1):
                raise ProfileError()
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ProfileError('profile_store_conflict') from None
            yield
        finally:
            if fd is not None:
                os.close(fd)
            os.close(directory)

    def _optional(self, name):
        try:
            return _decode(_read(self.root / name, self.owner_uid))
        except FileNotFoundError:
            return None

    def _clock_sync_target(self):
        clock = self._optional('clock.json')
        boot = boot_identity()
        return boot if clock is None or clock.get('boot_id') != boot else None

    def _checked_clock(self, now, mono, synchronized_boot=None):
        clock = self._optional('clock.json')
        boot = boot_identity()
        fields = {'wall', 'expiries', 'boot_id', 'observed_mono', 'deadlines'}
        if clock is None or set(clock) == {'wall', 'expiries'}:
            if synchronized_boot != boot:
                raise ProfileError('profile_clock_invalid')
            clock = dict(wall=now, expiries=(clock or {}).get('expiries', {}),
                         boot_id=boot, observed_mono=mono, deadlines={})
        if (set(clock) != fields or not isinstance(clock['expiries'], dict) or
                not isinstance(clock['deadlines'], dict) or
                type(clock['observed_mono']) not in (int, float) or
                not math.isfinite(clock['observed_mono']) or clock['observed_mono'] < 0):
            raise ProfileError('profile_clock_invalid')
        if clock['boot_id'] != boot:
            if synchronized_boot != boot:
                raise ProfileError('profile_clock_invalid')
            clock.update(boot_id=boot, wall=now, observed_mono=mono, deadlines={})
        if _number(clock['wall']) > now or mono < clock['observed_mono']:
            raise ProfileError('profile_clock_invalid')
        return clock

    def _clock(self, now, records=(), synchronized_boot=None, now_mono=None):
        mono = time.monotonic() if now_mono is None else now_mono
        clock = self._checked_clock(now, mono, synchronized_boot)
        for record in records:
            previous = clock['expiries'].get(record.credential_public_key)
            if previous is not None and _number(previous) != record.expires_at:
                raise ProfileError()
            clock['expiries'][record.credential_public_key] = record.expires_at
            clock['deadlines'][record.credential_public_key] = credential_deadline(
                record.expires_at, now, mono, clock['deadlines'].get(record.credential_public_key))
        clock['wall'] = now
        clock['observed_mono'] = mono
        _atomic(self.root / 'clock.json', clock, self.owner_uid)
        return dict(clock['deadlines'])

    def credential_bound(self, identity):
        # Atomic clock records can be read while an unrelated static import
        # owns the writer lock. Reading authorization must not mutate the store.
        clock = self._optional('clock.json')
        now, mono = time.time(), time.monotonic()
        if (clock is None or clock.get('boot_id') != boot_identity() or
                _number(clock.get('wall')) > now or
                type(clock.get('observed_mono')) not in (int, float) or
                not math.isfinite(clock['observed_mono']) or mono < clock['observed_mono'] or
                not isinstance(clock.get('deadlines'), dict)):
            raise ProfileError('profile_clock_invalid')
        return _number(clock['deadlines'].get(identity))

    @_fixed_errors
    def stage(self, manifest_path: Path, now_wall: float, *, resolve_expiry=None) -> str:
        now = _number(now_wall)
        observed_mono = time.monotonic()
        owner = source_owner()
        source = Path(manifest_path)
        data = _decode(_read(source, owner))
        if (set(data) != {'schema', 'preferred_id', 'profiles'} or type(data['schema']) is not int or
                data['schema'] != 1 or not isinstance(data['profiles'], list) or
                not 1 <= len(data['profiles']) <= 32):
            raise ProfileError()
        records, payloads, rows = [], [], []
        for row in data['profiles']:
            if not isinstance(row, dict) or not isinstance(row.get('file'), str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}\.conf', row['file']):
                raise ProfileError()
            raw = _read(source.parent / row['file'], owner)
            if resolve_expiry is not None:
                if 'expires_at' in row or 'expiry_evidence' in row:
                    raise ProfileError()
                profile = parse_profile(raw.decode('utf-8'))
                evidence = resolve_expiry(credential_public_key(profile.private_key))
                if not isinstance(evidence, dict) or set(evidence) != {'expires_at', 'expiry_evidence'}:
                    raise ProfileError()
                row = dict(row, **evidence)
            record = _record(row, raw, now, True)
            records.append(record)
            payloads.append(raw)
            normalized = dict(row, sha256=record.sha256, credential_public_key=record.credential_public_key)
            rows.append(normalized)
        if len({r.id for r in records}) != len(records) or data['preferred_id'] not in {r.id for r in records}:
            raise ProfileError()
        revision = secrets.token_hex(16)
        with self._lock():
            synchronized_boot = self._clock_sync_target()
            anchor_wall = now
            if synchronized_boot is not None:
                _sync_clock()
                # A clock correction or slow import must not add credential lifetime.
                anchor_wall = max(now, time.time())
            self._clock(anchor_wall, records, synchronized_boot=synchronized_boot, now_mono=observed_mono)
            bundles = self.root / 'bundles'
            bundles.mkdir(mode=0o700, exist_ok=True)
            _private_directory(bundles, self.owner_uid)
            staging = bundles / ('.stage-' + revision)
            staging.mkdir(mode=0o700)
            try:
                for row, raw in zip(rows, payloads):
                    _atomic(staging / row['file'], raw, self.owner_uid)
                _atomic(staging / 'manifest.json', dict(schema=1, revision=revision, created_at=now,
                    preferred_id=data['preferred_id'], profiles=rows), self.owner_uid)
                # Validate the exact persisted representation before publication.
                os.replace(staging, bundles / revision)
                try:
                    _bundle(self.root, revision, now, self.owner_uid)
                    fd = _directory(bundles, self.owner_uid)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                except BaseException:
                    shutil.rmtree(bundles / revision)
                    raise
            finally:
                if staging.exists():
                    shutil.rmtree(staging)
        return revision

    @_fixed_errors
    def inspect(self, revision: Optional[str], now_wall: float) -> Dict[str, Any]:
        now = _number(now_wall)
        current = self._current_record()
        pending = self.read_activation()
        receipt = self._optional('activation-result.json') or {}
        activation_status = pending.phase if pending is not None else receipt.get('status', 'unconfigured')
        if activation_status not in ('requested', 'trial', 'unconfigured', 'committed', 'rolled_back', 'blocked'):
            raise ProfileError()
        selected = revision or (current or {}).get('revision')
        if selected is None:
            return {'revision': None, 'profiles': [], 'activation_status': activation_status}
        bundle = _bundle(self.root, selected, now, self.owner_uid)
        return dict(revision=bundle.revision, preferred_id=bundle.preferred_id,
                    active_profile_id=current['profile_id'] if current is not None and current['revision'] == selected else None,
                    activation_status=activation_status, profiles=[
            dict(id=r.id, expires_at=r.expires_at, status='expired' if now >= r.expires_at else 'valid')
            for r in bundle.profiles])

    def _current_record(self):
        value = self._optional('current.json')
        if value is None:
            return None
        if (set(value) != {'schema', 'revision', 'profile_id', 'generation'} or
                type(value['schema']) is not int or value['schema'] != 1 or
                not isinstance(value['revision'], str) or not REVISION.fullmatch(value['revision']) or
                not isinstance(value['profile_id'], str) or not ID.fullmatch(value['profile_id']) or
                type(value['generation']) is not int or not 1 <= value['generation'] < 2**63):
            raise ProfileError()
        return value

    @_fixed_errors
    def request_activation(self, revision: str, expected_generation: int) -> str:
        if type(expected_generation) is not int or expected_generation < 0:
            raise ProfileError()
        with self._lock():
            current = self._current_record()
            if self._optional('activation.json') is not None or (current or {}).get('generation', 0) != expected_generation:
                raise ProfileError('profile_store_conflict')
            synchronized_boot = self._clock_sync_target()
            if synchronized_boot is not None:
                _sync_clock()
            now, mono = time.time(), time.monotonic()
            bundle = _bundle(self.root, revision, now, self.owner_uid)
            if not any(r.expires_at > now for r in bundle.profiles):
                raise ProfileError('profile_expired')
            self._clock(now, bundle.profiles, synchronized_boot=synchronized_boot, now_mono=mono)
            request = ActivationRequest(secrets.token_hex(16), revision, expected_generation,
                (current or {}).get('revision'), (current or {}).get('profile_id'))
            _atomic(self.root / 'activation.json', request.to_dict(), self.owner_uid)
        return request.nonce

    @_fixed_errors
    def read_activation(self) -> Optional[ActivationRequest]:
        return self._activation_journal()[0]

    def _activation_journal(self):
        data = self._optional('activation.json')
        if data is None:
            return None, False
        restoring = 'restoring' in data
        if restoring and (data.pop('restoring') is not True or data.get('phase') != 'trial'):
            raise ProfileError()
        fields = {'schema', 'nonce', 'revision', 'expected_generation', 'previous_revision', 'previous_profile_id', 'phase'}
        if (set(data) != fields or type(data['schema']) is not int or data['schema'] != 1 or
                type(data['expected_generation']) is not int or not 0 <= data['expected_generation'] < 2**63 or
                not isinstance(data['nonce'], str) or not REVISION.fullmatch(data['nonce']) or
                not isinstance(data['revision'], str) or not REVISION.fullmatch(data['revision']) or
                data['phase'] not in ('requested', 'trial')):
            raise ProfileError()
        if data['expected_generation'] == 0:
            if data['previous_revision'] is not None or data['previous_profile_id'] is not None:
                raise ProfileError()
        elif (not isinstance(data['previous_revision'], str) or not REVISION.fullmatch(data['previous_revision']) or
              not isinstance(data['previous_profile_id'], str) or not ID.fullmatch(data['previous_profile_id'])):
            raise ProfileError()
        return ActivationRequest(**{key: value for key, value in data.items() if key != 'schema'}), restoring

    def _check_activation_owner(self, request):
        stored, restoring = self._activation_journal()
        if stored is None or stored != request:
            raise ProfileError('profile_store_conflict')
        return self._current_record(), restoring

    @staticmethod
    def _previous_selection(request):
        if request.previous_revision is not None:
            return dict(schema=1, revision=request.previous_revision, profile_id=request.previous_profile_id,
                        generation=request.expected_generation)
        return None

    @staticmethod
    def _trial_selection(request, profile_id):
        return dict(schema=1, revision=request.revision, profile_id=profile_id,
                    generation=request.expected_generation + 1)

    def _check_trial_profile(self, request, profile_id):
        # Leave a generation for rollback before recording a new selection.
        if (request.expected_generation + 2 >= 2**63 or
                not isinstance(profile_id, str) or not ID.fullmatch(profile_id)):
            raise ProfileError()
        bundle = _bundle(self.root, request.revision, time.time(), self.owner_uid)
        now = time.time()
        if not any(r.id == profile_id and r.expires_at > now for r in bundle.profiles):
            raise ProfileError()

    def _persist_trial(self, request, profile_id):
        self._check_trial_profile(request, profile_id)
        _atomic(self.root / 'current.json', self._trial_selection(request, profile_id), self.owner_uid)

    @_fixed_errors
    def persist_activation(self, request: ActivationRequest, profile_id: str) -> None:
        """Persist the checked trial selection without completing its journal."""
        with self._lock():
            current, restoring = self._check_activation_owner(request)
            if request.phase != 'trial' or restoring or current != self._previous_selection(request):
                raise ProfileError('profile_store_conflict')
            self._persist_trial(request, profile_id)

    def _sync_directory(self):
        fd = _directory(self.root, self.owner_uid)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _restore_selection(self, request, current, restoring):
        previous = self._previous_selection(request)
        if request.phase != 'trial':
            if current != previous:
                raise ProfileError('profile_store_conflict')
            return
        restored = dict(previous, generation=request.expected_generation + 2) if previous is not None else None
        if (current not in (previous, restored) and
                (current is None or current != self._trial_selection(request, current['profile_id']))):
            raise ProfileError('profile_store_conflict')
        if not restoring:
            # In particular, a missing first-activation pointer must not look like a fresh trial.
            _atomic(self.root / 'activation.json', dict(request.to_dict(), restoring=True), self.owner_uid)
        if current in (previous, restored):
            if restoring:
                self._sync_directory()
            return
        if restored is None:
            (self.root / 'current.json').unlink()
            self._sync_directory()
        else:
            _atomic(self.root / 'current.json', restored, self.owner_uid)

    @_fixed_errors
    def restore_activation(self, request: ActivationRequest) -> None:
        """Restore the prior pointer (or its absence) and leave the trial pending."""
        with self._lock():
            current, restoring = self._check_activation_owner(request)
            if request.phase != 'trial':
                raise ProfileError('profile_store_conflict')
            self._restore_selection(request, current, restoring)

    @_fixed_errors
    def begin_activation(self, request: ActivationRequest) -> ActivationRequest:
        with self._lock():
            current, _ = self._check_activation_owner(request)
            if request.phase != 'requested' or current != self._previous_selection(request):
                raise ProfileError('profile_store_conflict')
            trial = ActivationRequest(request.nonce, request.revision, request.expected_generation,
                                      request.previous_revision, request.previous_profile_id, 'trial')
            _atomic(self.root / 'activation.json', trial.to_dict(), self.owner_uid)
            return trial

    @_fixed_errors
    def finish_activation(self, request: ActivationRequest, accepted: bool,
                          profile_id: Optional[str], reason: str, *, blocked: bool = False,
                          retain_journal: bool = False) -> None:
        if (type(accepted) is not bool or type(blocked) is not bool or (accepted and blocked) or
                reason not in ('accepted', 'profile_activation_failed', 'cancelled', 'interrupted')):
            raise ProfileError()
        with self._lock():
            current, restoring = self._check_activation_owner(request)
            if accepted:
                if request.phase != 'trial':
                    raise ProfileError()
                if restoring:
                    raise ProfileError('profile_store_conflict')
                if current == self._trial_selection(request, profile_id):
                    self._check_trial_profile(request, profile_id)
                elif current == self._previous_selection(request):
                    # Compatibility for callers that do not split persistence and finalization.
                    self._persist_trial(request, profile_id)
                else:
                    raise ProfileError('profile_store_conflict')
                outcome = 'committed'
            else:
                self._restore_selection(request, current, restoring)
                outcome = 'blocked' if blocked or request.previous_revision is None else 'rolled_back'
            _atomic(self.root / 'activation-result.json', dict(schema=1, nonce=request.nonce,
                status=outcome, reason=reason), self.owner_uid)
            if not retain_journal:
                self._remove_activation_journal(request, restoring=not accepted and request.phase == 'trial')

    def _remove_activation_journal(self, request, *, restoring):
        (self.root / 'activation.json').unlink()
        try:
            self._sync_directory()
        except OSError:
            journal = request.to_dict()
            if restoring:
                journal['restoring'] = True
            _atomic(self.root / 'activation.json', journal, self.owner_uid)
            raise

    @_fixed_errors
    def clear_activation_journal(self, request: ActivationRequest) -> None:
        """Clear a journal after the daemon acknowledged the final kernel commit."""
        with self._lock():
            pending, restoring = self._activation_journal()
            result = self._optional('activation-result.json') or {}
            if (result.get('nonce') != request.nonce or
                    result.get('status') not in ('committed', 'rolled_back') or
                    (pending is not None and pending != request)):
                raise ProfileError('profile_store_conflict')
            if pending is not None:
                self._remove_activation_journal(request, restoring=restoring)

    @_fixed_errors
    def mark_activation_blocked(self, nonce: str) -> None:
        with self._lock():
            result = self._optional('activation-result.json')
            if result is None or result.get('nonce') != nonce:
                raise ProfileError('profile_store_conflict')
            result['status'] = 'blocked'
            _atomic(self.root / 'activation-result.json', result, self.owner_uid)
