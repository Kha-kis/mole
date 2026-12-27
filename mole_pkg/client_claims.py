"""Boot-local reservations for provisioned WireGuard clients."""

import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import stat
import time

from .instance import Instance, NETNS_PREFIX, RUNTIME_ROOT, named_lock
from .profiles import ProfileStore, _atomic, _decode, _read, load_bundle
from .utils import async_run_command


def _fingerprint(public_key):
    return hashlib.sha256(public_key.encode('ascii')).hexdigest()


@dataclass(frozen=True)
class _Standalone:
    netns: str
    profile_dir: Path

    @property
    def name(self):
        # Disjoint from all instance names, even a named pair called "vpn".
        return 'standalone:' + hashlib.sha256(self.netns.encode()).hexdigest()


@contextmanager
def standalone_client(config):
    """One owner for the full daemon lifetime, not just while a link is up."""
    if (not config.netns or config.netns in ('.', '..') or '/' in config.netns
            or config.netns.startswith(NETNS_PREFIX)):
        raise ValueError('invalid standalone namespace')
    owner = _Standalone(config.netns, Path(config.proton_profile_dir))
    RUNTIME_ROOT.mkdir(mode=0o700, exist_ok=True)
    with named_lock(RUNTIME_ROOT, owner.name + '.lock'):
        config._client_owner = owner
        try:
            yield
        finally:
            del config._client_owner


def owner_for(config):
    instance = getattr(config, 'instance', None)
    if isinstance(instance, Instance):
        return instance
    owner = getattr(config, '_client_owner', None)
    return owner if isinstance(owner, _Standalone) else None


def _owners(path):
    try:
        claims = _decode(_read(path, 0))
    except FileNotFoundError:
        return {}
    for key, owner in claims.items():
        if (not re.fullmatch('[a-f0-9]{64}', key) or not isinstance(owner, str)
                or not re.fullmatch(r'(?:[a-z0-9-]{1,12}|standalone:[a-f0-9]{64})', owner)):
            raise ValueError('invalid client reservation')
    return claims


def _publication_placeholder(path):
    """A worker killed before mount can leave just its empty target on /run."""
    if not path.name.startswith(NETNS_PREFIX):
        return False
    entry = path.lstat()
    return (entry.st_mode == stat.S_IFREG | 0o600 and entry.st_uid == 0 and
            entry.st_nlink == 1 and entry.st_size == 0 and
            entry.st_dev == path.parent.stat().st_dev)


async def _check_existing(instance, public_key):
    # Also protect already-running tunnels which predate the reservation file.
    root = Path('/run/netns')
    # Allow one in-flight bind (10s timeout), separately from inventory.
    deadline = time.monotonic() + 12
    # Don't inspect a half-published mount. Setup holds this lock while
    # creating a name. Never block lease supervision waiting for it.
    while True:
        try:
            with named_lock(RUNTIME_ROOT, 'publish.lock'):
                # The legacy service supports an arbitrary NETNS_NAME.
                others = [p for p in root.iterdir() if p.name != instance.netns and
                          not _publication_placeholder(p)]
            break
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            await asyncio.sleep(0.05)
    deadline = time.monotonic() + 5
    for namespace in [None, *others]:
        prefix = ['nsenter', '--net=' + str(namespace), '--'] if namespace else []
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('client identity check timed out')
        result = await async_run_command(prefix + ['wg', 'show', 'all', 'public-key'],
                                         min(2, remaining))
        if result.returncode:
            raise RuntimeError('cannot check active client identities')
        for row in result.stdout.splitlines():
            fields = row.split()
            if len(fields) != 2 or fields[1] == public_key:
                raise RuntimeError('client identity unavailable')


async def reserve(instance, public_key):
    """Retain both old and pending identities until the old tunnel is proven down."""
    await _check_existing(instance, public_key)
    root = RUNTIME_ROOT
    path = root / 'client-owners.json'
    key = _fingerprint(public_key)
    # No await under this lock. Atomic replacement survives daemon termination,
    # unlike an advisory lock alone when the interface outlives the process.
    with named_lock(root, 'client-owners.lock', timeout=0.2):
        claims = _owners(path)
        if key in claims:
            if claims[key] != instance.name:
                raise RuntimeError('client identity already reserved')
            return
        claims[key] = instance.name
        _atomic(path, claims, 0)


async def reserve_rollback(instance, store, request):
    """Reacquire a cold-start rollback identity before installing a trial."""
    if request.previous_revision is None:
        return
    now = time.time()
    previous = load_bundle(store.root, request.previous_revision, now)
    for record in previous.profiles:
        if record.id == request.previous_profile_id:
            if record.expires_at > now:
                # A reservation never authorizes traffic or extends a deadline.
                await reserve(instance, record.credential_public_key)
            return
    raise ValueError('prior client identity unavailable')


def release_after_down(instance, keep=None):
    """Retire verified-down identities once no trial can roll back to them."""
    root = RUNTIME_ROOT
    path = root / 'client-owners.json'
    retained = _fingerprint(keep) if keep is not None else None
    with named_lock(root, 'client-owners.lock', timeout=0.2):
        claims = _owners(path)
        if retained is not None and claims.get(retained) != instance.name:
            raise RuntimeError('pending client identity not reserved')
        remaining = {key: owner for key, owner in claims.items()
                     if owner != instance.name or key == retained}
        if remaining != claims:
            # The durable trial, not just the running daemon, owns rollback
            # state. This also covers interrupted trials and emergency downs.
            directory = (instance.profile_dir if isinstance(instance, _Standalone)
                         else instance.state_dir / 'profiles')
            pending = ProfileStore(directory, 0).read_activation()
            if pending is not None and pending.phase == 'trial':
                return
            _atomic(path, remaining, 0)
