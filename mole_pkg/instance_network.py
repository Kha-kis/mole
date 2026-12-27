"""Provision and reuse only verified named-instance Linux network objects."""

import fcntl
from contextlib import contextmanager, ExitStack
import ipaddress
import json
import os
from pathlib import Path
import subprocess

from .instance import (RUNTIME_ROOT, named_lock, namespace_path, read_private,
                       trusted_path, use_namespace_fd)


def check_routes(instance, routes, owned):
    for row in routes:
        dest = row.get('dst', 'default')
        if dest in ('default', '0.0.0.0/0'):
            continue
        route = ipaddress.IPv4Network(dest, strict=False)
        if not route.overlaps(instance.subnet):
            continue
        if (owned and row.get('dev') == instance.host_link and row.get('protocol') == 'kernel'
                and route.subnet_of(instance.subnet)):
            continue
        raise RuntimeError('named transit subnet overlaps an existing host route')


def verify_ownership(instance, uplink, claim, identity, host, peer):
    if not all((claim, identity, host, peer)):
        raise RuntimeError('refusing to adopt an existing or incomplete named network')
    if (claim.get('namespace') != list(identity) or claim.get('subnet') != str(instance.subnet)
            or claim.get('uplink') != uplink or not isinstance(host.get('ifindex'), int)
            or not isinstance(peer.get('ifindex'), int) or host.get('ifname') != instance.host_link
            or peer.get('ifname') != 'veth-vpn' or host.get('ifalias') != instance.link_alias
            or host.get('linkinfo', {}).get('info_kind') != 'veth'
            or peer.get('linkinfo', {}).get('info_kind') != 'veth'
            or claim.get('host_index') != host['ifindex'] or claim.get('peer_index') != peer['ifindex']
            or host.get('link_index') != peer['ifindex'] or peer.get('link_index') != host['ifindex']):
        raise RuntimeError('named network ownership or configuration changed')


def _find(rows, name):
    return next((row for row in rows if row.get('ifname') == name), None)


def _open_namespace(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    try:
        # NS_GET_NSTYPE must report CLONE_NEWNET for an actual namespace handle.
        if fcntl.ioctl(fd, 0xb703) != 0x40000000:
            raise RuntimeError('untrusted named network namespace')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def _namespace_identity(path):
    fd = _open_namespace(path)
    if fd is None:
        return None
    try:
        return _identity(fd)
    finally:
        os.close(fd)


@contextmanager
def _pin_namespace(instance, expected):
    fd = _open_namespace(instance.handoff)
    if fd is None:
        raise RuntimeError('owned namespace handoff is missing')
    try:
        if _identity(fd) != expected or _namespace_identity(Path('/run/netns') / instance.netns) != expected:
            raise RuntimeError('namespace ownership changed')
        with use_namespace_fd(instance.netns, fd):
            yield fd
    finally:
        os.close(fd)


@contextmanager
def pin_owned_namespace(instance):
    """Reacquire the worker's verified namespace, not just its mutable name."""
    with read_private(RUNTIME_ROOT / (instance.name + '.json')) as stream:
        claim = json.load(stream)
    with _pin_namespace(instance, tuple(claim['namespace'])):
        yield


@contextmanager
def _mount_target(path):
    # A failed mount must not leave a regular file in the namespace inventory.
    # Do not remove a mounted handle, a competing name, or an earlier fixture.
    target = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        yield
    except BaseException:
        try:
            current = path.lstat()
            if _identity(target) == (current.st_dev, current.st_ino):
                path.unlink()
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(target)


def _create_handoff(instance):
    with _mount_target(instance.handoff):
        subprocess.run(['unshare', '--net=' + str(instance.handoff), '--', '/usr/bin/true'],
                       capture_output=True, timeout=10, check=True)


def _publish_namespace(instance, namespace):
    namespace.parent.mkdir(mode=0o755, exist_ok=True)
    trusted_path(namespace.parent)
    fd = _open_namespace(instance.handoff)
    if fd is None:
        raise RuntimeError('private named namespace did not appear')
    try:
        with _mount_target(namespace):
            subprocess.run(['mount', '--bind', '/proc/self/fd/' + str(fd), str(namespace)],
                           pass_fds=(fd,), capture_output=True, timeout=10, check=True)
            if _namespace_identity(namespace) != _identity(fd):
                raise RuntimeError('published name does not match the private namespace')
    finally:
        os.close(fd)


def _close_gate(network, instance, fd):
    gate = network.ValidationGate(instance.netns, instance.host_ip + '/32')
    prefix = ['nsenter', '--net=/proc/self/fd/' + str(fd), '--']
    # Fence even a surviving tunnel whose nft table or grant has been lost.
    for chain, direction in (('OUTPUT','-o'), ('INPUT','-i')):
        subprocess.run(prefix + ['iptables','-w','5','-I',chain,direction,'mole','-j','DROP'],
                       pass_fds=(fd,), capture_output=True, timeout=10, check=True)
    command = prefix + ['nft']
    script = f'add table {gate.TABLE}\ndelete table {gate.TABLE}\n' + gate.closed_rules()
    subprocess.run(command + ['-f', '-'], pass_fds=(fd,), input=script, text=True,
                   capture_output=True, timeout=5, check=True)
    result = subprocess.run(command + ['-j', 'list', 'table', 'inet', 'mole_validation'],
                            pass_fds=(fd,), text=True, capture_output=True, timeout=5, check=True)
    entries = json.loads(result.stdout)['nftables']
    gate.verify_hooks(entries)
    if any(item.get('rule', {}).get('chain') in gate.PERMIT_CHAINS for item in entries):
        raise RuntimeError('named startup gate is not closed')


def _address(rows, device, expected):
    info = _find(rows, device)
    if not info or {(a.get('local'), a.get('prefixlen')) for a in info.get('addr_info', ())} != {
            (expected, 30)}:
        raise RuntimeError('named network address or prefix changed')


def _verify_peer_namespace(instance, network, host, identity):
    ids = json.loads(network.run_cmd(['ip','-j','netns','list']).stdout)
    other = host.get('link_netnsid')
    if (not isinstance(other, int) or not any(
            row.get('name') == instance.netns and row.get('id', row.get('nsid')) == other for row in ids)
            or _namespace_identity(Path('/run/netns') / instance.netns) != identity):
        raise RuntimeError('named host link points to another namespace')


def setup_named(config, instance, network):
    """Called by the bounded worker. An interrupted create is never adopted."""
    from .profile_resolver import require_named_resolver

    resolver = instance.resolver
    trusted_path(resolver, regular=True)
    require_named_resolver(resolver.lstat())
    RUNTIME_ROOT.mkdir(mode=0o700, exist_ok=True)
    with named_lock(RUNTIME_ROOT, 'network.lock', timeout=20):
        _setup_locked(config, instance, network)


def _setup_locked(config, instance, network):
    with ExitStack() as resources:
        _provision(config, instance, network, resources)


def _provision(config, instance, network, resources):
    ns = instance.netns
    namespace = Path('/run/netns') / ns
    receipt = RUNTIME_ROOT / (instance.name + '.json')

    def host_json(*args):
        return json.loads(network.run_cmd(['ip', '-j', *args]).stdout)

    def peer_json(*args):
        return json.loads(network.run_in_netns(['ip', '-j', *args], ns).stdout)

    host = _find(host_json('-d', 'link', 'show'), instance.host_link)
    identity = _namespace_identity(namespace)
    owned = os.path.lexists(receipt)
    if owned:
        trusted_path(receipt, regular=True, private=True)
        claim = json.loads(receipt.read_text())
        if identity is None or claim.get('namespace') != list(identity):
            raise RuntimeError('named namespace and private handoff do not match')
        fd = resources.enter_context(_pin_namespace(instance, identity))
        peer = _find(peer_json('-d', 'link', 'show'), 'veth-vpn')
        verify_ownership(instance, config.host_interface, claim, identity, host, peer)
        _verify_peer_namespace(instance, network, host, identity)
        _address(host_json('-4', 'address', 'show'), instance.host_link, instance.host_ip)
        _address(peer_json('-4', 'address', 'show'), 'veth-vpn', instance.vpn_ip)
    elif host or identity or os.path.lexists(instance.handoff):
        raise RuntimeError('refusing to adopt an unowned link or namespace')

    check_routes(instance, host_json('-4', 'route', 'show', 'table', 'all'), owned)
    if not _find(host_json('link', 'show'), config.host_interface):
        raise RuntimeError('named instance uplink is unavailable')
    if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
        raise RuntimeError('host IPv4 forwarding must already be enabled')

    if not owned:
        _create_handoff(instance)
        # Readers need to wait only for publication, not link setup,
        # firewall checks, address assignment or completion of another boot.
        with named_lock(RUNTIME_ROOT, 'publish.lock', timeout=2):
            _publish_namespace(instance, namespace)
        identity = _namespace_identity(namespace)
        fd = resources.enter_context(_pin_namespace(instance, identity))
    _close_gate(network, instance, fd)
    network.setup_killswitch(config)
    network.disable_ipv6_in_namespace(ns)
    if not owned:
        network.run_cmd(['ip', 'link', 'add', instance.host_link, 'type', 'veth',
                         'peer', 'name', 'veth-vpn', 'netns', namespace_path(ns)])
        network.run_cmd(['ip', 'link', 'set', 'dev', instance.host_link, 'alias', instance.link_alias])
        network.run_cmd(['ip', 'address', 'add', instance.host_ip + '/30', 'dev', instance.host_link])
        network.run_in_netns(['ip', 'address', 'add', instance.vpn_ip + '/30', 'dev', 'veth-vpn'], ns)

    nat = ['-s', str(instance.subnet), '-o', config.host_interface,
           '-m', 'comment', '--comment', instance.link_alias, '-j', 'MASQUERADE']
    iptables = ['iptables', '-w', '5', '-t', 'nat']
    probe = network.run_cmd(iptables + ['-C', 'POSTROUTING'] + nat, check=False)
    if probe.returncode == 1:
        network.run_cmd(iptables + ['-A', 'POSTROUTING'] + nat)
    elif probe.returncode != 0:
        raise RuntimeError('could not verify named NAT rule')

    if not owned:
        host = _find(host_json('-d', 'link', 'show'), instance.host_link)
        peer = _find(peer_json('-d', 'link', 'show'), 'veth-vpn')
        claim = dict(namespace=list(identity), host_index=host['ifindex'], peer_index=peer['ifindex'],
                     subnet=str(instance.subnet), uplink=config.host_interface)
        verify_ownership(instance, config.host_interface, claim, identity, host, peer)
        _verify_peer_namespace(instance, network, host, identity)
        fd = os.open(receipt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(claim, stream)

    if _namespace_identity(instance.handoff) != identity or _namespace_identity(namespace) != identity:
        raise RuntimeError('named namespace changed during setup')

    # Link creation may leave loopback and the veth down after an interrupted start.
    network.run_cmd(['ip', 'link', 'set', 'dev', instance.host_link, 'up'])
    network.run_in_netns(['ip', 'link', 'set', 'dev', 'veth-vpn', 'up'], ns)
    network.run_in_netns(['ip', 'link', 'set', 'dev', 'lo', 'up'], ns)

    # Only this non-secret identity is mounted into the unprivileged service.
    # The full receipt, reservations and namespace directory remain root-only.
    from .profiles import _atomic
    client = RUNTIME_ROOT / (instance.name + '.client')
    _atomic(client, {'namespace': list(identity)}, 0)
    client.chmod(0o444)
