"""Names, paths and ownership for opt-in native Mole instances."""

from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import io
import ipaddress
import os
from pathlib import Path
import re
import socket
import stat
import time


CONFIG_ROOT = Path('/etc/mole/instances')
STATE_ROOT = Path('/var/lib/mole-instances')
RUNTIME_ROOT = Path('/run/mole-instances')
NETNS_PREFIX = 'mole-i-'
_pinned_namespace = ContextVar('mole_namespace', default=None)
LEGACY_SUBNET = ipaddress.IPv4Network('10.200.200.0/24')
ALLOCATION_POOLS = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12')))


class Instance:
    def __init__(self, name, subnet):
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,10}[a-z0-9])?', name):
            raise ValueError('instance must have 1-12 lowercase letters, digits or internal hyphens')
        try:
            subnet = ipaddress.IPv4Network(subnet)
        except (ValueError, TypeError):
            raise ValueError('VETH_SUBNET must be an IPv4 /30 network') from None
        if (subnet.prefixlen != 30 or subnet.overlaps(LEGACY_SUBNET) or
                not any(subnet.subnet_of(pool) for pool in ALLOCATION_POOLS)):
            raise ValueError('VETH_SUBNET must be a dedicated non-legacy /30 in 10/8 or 172.16/12')
        self.name = name
        self.subnet = subnet
        self.netns = NETNS_PREFIX + name
        self.host_link = 'ml-' + name
        self.link_alias = 'mole-instance:' + name
        self.handoff = RUNTIME_ROOT / (name + '.net')
        self.host_ip, self.vpn_ip = map(str, subnet.hosts())
        self.config_dir = CONFIG_ROOT / name
        self.state_dir = STATE_ROOT / name
        self.resolver = Path('/etc/netns') / self.netns / 'resolv.conf'

    def configure(self, data):
        """Refuse an override rather than silently borrowing shared resources."""
        if (data.get('VPN_PROVIDER', '').lower() not in ('proton', 'protonvpn') or
                data.get('PROTON_CONNECTION_MODE') != 'provisioned'):
            raise ValueError('named instances require provisioned Proton')
        uplink = data.get('HOST_INTERFACE', 'eth0')
        if (not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', uplink) or uplink.startswith(('-', 'ml-')) or
                uplink in ('.', '..', 'lo', 'veth-host', 'veth-vpn')):
            raise ValueError('HOST_INTERFACE must be an upstream link, not a Mole link')
        try:
            if ipaddress.IPv4Address(data.get('PROTON_NATPMP_GATEWAY', '10.2.0.1')) in self.subnet:
                raise ValueError()
        except ValueError:
            raise ValueError('Proton NAT-PMP gateway must be IPv4 and outside the transit subnet') from None
        canonical = {
            'NETNS_NAME': self.netns,
            'VETH_HOST_IP': self.host_ip,
            'VETH_VPN_IP': self.vpn_ip,
            'CONFIG_DIR': str(self.config_dir),
            'STATE_DIR': str(self.state_dir),
            'WG_CONF': str(self.state_dir / 'mole.conf'),
            'PROTON_PROFILE_DIR': str(self.state_dir / 'profiles'),
            'PROTON_VALIDATION_CGROUP_ROOT': (
                '/sys/fs/cgroup/system.slice/mole@{}.service/mole-probes'.format(self.name)),
            'QB_PORT': '8080',
            'QB_USER': 'mole-qb-' + self.name,
            'QB_API_AUTH_FILE': str(self.config_dir / 'qbittorrent.auth'),
            'TORRENT_CLIENT': 'qbittorrent',
        }
        for key, expected in canonical.items():
            if data.get(key, expected) != expected:
                raise ValueError(key + ' must use the instance-specific value')
        if data.get('QB_DNS_RESOLV_CONF', 'auto') not in ('auto', str(self.resolver)):
            raise ValueError('QB_DNS_RESOLV_CONF must select the named resolver')
        for key in ('QB_API_URL', 'QB_PASSTHROUGH_UPSTREAM_AUTH_FILE', 'POST_CONNECT_HOOK', 'POST_DISCONNECT_HOOK'):
            if data.get(key):
                raise ValueError(key + ' is not supported for named instances')
        for key in ('PROXY_ENABLED', 'HTTP_API_ENABLED', 'WG_DNS_IN_CONF'):
            if data.get(key, 'false').lower() not in ('0', 'no', 'false', 'off'):
                raise ValueError(key + ' is not supported for named instances')
        return dict(data, **canonical, QB_DNS_RESOLV_CONF='auto')


def configure_instance(config_path, data):
    path = Path(config_path).absolute()
    if CONFIG_ROOT not in path.parents:
        if ('VETH_SUBNET' in data or data.get('NETNS_NAME', '').startswith(NETNS_PREFIX) or
                STATE_ROOT in Path(data.get('STATE_DIR', '/var/lib/mole')).parents):
            raise ValueError('named instance settings require an instance configuration path')
        return None, data
    parts = path.relative_to(CONFIG_ROOT).parts
    if len(parts) != 2 or parts[-1] != 'config':
        raise ValueError('expected /etc/mole/instances/<name>/config')
    instance = Instance(parts[0], data.get('VETH_SUBNET', ''))
    return instance, instance.configure(data)


def trusted_path(path, *, regular=False, private=False):
    """Check each component; do not inherit an untrusted symlink or owner."""
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('unsafe named instance path')
    info = path.lstat()
    kind = stat.S_ISREG if regular else stat.S_ISDIR
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022):
        raise RuntimeError('unsafe named instance path')


def read_private(path):
    path = Path(path)
    try:
        trusted_path(path.parent)
    except RuntimeError:
        raise ValueError('unsafe private instance path') from None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
                or info.st_nlink != 1 or info.st_size > 65536):
            raise ValueError('invalid private instance file')
        value = stream.read(65537)
        if len(value) > 65536:
            raise ValueError('private instance file exceeds limit')
    return io.StringIO(value.decode('utf-8'))


@contextmanager
def use_namespace_fd(netns, fd):
    # Child commands close non-inherited FDs. Refer to the supervising process,
    # whose descriptor stays open until all work (including teardown) is done.
    token = _pinned_namespace.set((netns, f'/proc/{os.getpid()}/fd/{fd}'))
    try:
        yield
    finally:
        _pinned_namespace.reset(token)


def namespace_path(netns):
    if netns.startswith(NETNS_PREFIX):
        name = netns[len(NETNS_PREFIX):]
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,10}[a-z0-9])?', name):
            raise ValueError('invalid named namespace')
        pinned = _pinned_namespace.get()
        if pinned is not None:
            if pinned[0] != netns:
                raise RuntimeError('wrong named namespace in this operation')
            return pinned[1]
        return str(RUNTIME_ROOT / (name + '.net'))
    return '/run/netns/' + netns


def namespace_prefix(netns):
    if netns.startswith(NETNS_PREFIX):
        return ['nsenter', '--net=' + namespace_path(netns), '--']
    return ['ip', 'netns', 'exec', netns]


@contextmanager
def named_lock(directory, name, *, timeout=0):
    trusted_path(directory, private=True)
    fd = os.open(directory / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode != stat.S_IFREG | 0o600:
            raise RuntimeError('unsafe named instance lock')
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError('another named instance operation holds the lock') from None
                time.sleep(.1)
        yield
    finally:
        os.close(fd)


def notify_network_ready():
    address = os.environ.get('NOTIFY_SOCKET', '')
    if not address:
        return
    if address.startswith('@'):
        address = '\0' + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(b'READY=1\nSTATUS=Named namespace fenced; VPN startup in progress', address)
