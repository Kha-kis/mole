"""Run actual units and packet paths in the disposable, disconnected test host."""

import asyncio
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, '/qa')
PAIRS = ('alpha', 'beta')
TRANSIT = {'alpha': '10.231.4.0/30', 'beta': '10.231.4.4/30'}
TUNNEL = {'alpha': ('192.0.2.1', '192.0.2.2'), 'beta': ('192.0.2.5', '192.0.2.6')}
PORT = 41789
FORWARDED = 41790
TRANSFER_PORT = 41795
BYPASS = '198.51.100.19'


def call(*args, data=None, timeout=10, check=True, cwd=None):
    r = subprocess.run(args, input=data, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    if check and r.returncode:
        # Never return service output that might contain credentials.
        raise RuntimeError(f'{args[0]} {args[1]} failed ({r.returncode})')
    return r


def safe():
    assert Path('/proc/1/comm').read_text().strip() == 'systemd'
    assert (Path('/proc/self/uid_map').read_text().split())[1] != '0'
    assert Path('/etc/systemd/system/mole-qa.target').is_file()
    assert not Path('/home').exists() and not Path('/run/docker.sock').exists()
    assert not call('ip', 'route', 'show', 'default').stdout.strip()
    assert not call('ip', '-6', 'route', 'show', 'default').stdout.strip()
    assert call('findmnt', '-T', '/tmp', '-n', '-o', 'FSTYPE').stdout.strip() == 'tmpfs'
    info = os.statvfs('/tmp')
    assert info.f_blocks * info.f_frsize <= 256 * 1024 * 1024
    assert call('findmnt', '-T', '/qa', '-n', '-o', 'OPTIONS').stdout.startswith('ro,')


def local(name, *args):
    return ('nsenter', '--net=/run/netns/mole-i-' + name, '--', *args)


def fixture_daemon(config_path):
    safe()
    from mole_pkg import mole as module
    from mole_pkg import network
    from mole_pkg.config import validate_config
    from mole_pkg.utils import _process_identity
    from mole_pkg.validation import Attempt

    class Validator:
        def __init__(self, *args):
            pass

        async def describe_profiles(self, *args):
            return 'b' * 64

    async def idle(self):
        await self.shutdown_event.wait()

    async def no_disconnect(config):
        # Keep the synthetic wire present at stop so the test proves firewall denial.
        pass

    setup = module.async_setup_namespace

    async def setup_fixture(config):
        await setup(config)
        name = config.instance.name
        address, peer = TUNNEL[name]
        outer = 'test-' + name
        if call('ip','link','show',outer,check=False).returncode:
            call('ip','link','add',outer,'type','veth','peer','name','mole','netns',config.netns)
            call('ip','address','add',address+'/30','dev',outer)
            call('ip','link','set',outer,'up')
            call(*local(name,'ip','address','add',peer+'/30','dev','mole'))
            call(*local(name,'ip','link','set','mole','up'))
            call(*local(name,'ip','route','add',BYPASS+'/32','via',config.veth_host_ip))

    async def renew(self, reason='scheduled'):
        name = self.config.instance.name
        _, peer = TUNNEL[name]
        await asyncio.sleep(.45)
        gate = self._validation_gate
        now = time.monotonic()
        # Keep the real profile store and lease client behind fixture transport.
        assert await self.provider.prepare_recovery()
        assert await self.provider.get_server()
        assert await self.provider.register_wireguard()
        state = self.state
        state.generation += 1
        candidate = self.provider._selected_server
        deadline = self.provider.store.credential_bound(candidate['credential_public_key'])
        attempt = Attempt(_process_identity(os.getpid()), state.generation, secrets.token_hex(32),
                          candidate, 'b'*64, now+90, credential_deadline=deadline)
        scope = self._profile_trial_scope
        await gate.quarantine(attempt, trial=scope)
        self._validation_attempt = attempt
        round_ = await gate.prepare_round(attempt)
        await gate.authorize(attempt, round_, dict(attempt=attempt.to_dict(), round_id=round_.id, allowed=True,
            authorization_deadline=now+300, transport_deadline=now+300))
        state.tunnel_ready = state.authorization_ready = True
        state.activation_restricted = scope is not None
        state.gate_open = state.connected = scope is None
        state.tunnel_deadline = state.authorization_deadline = gate.deadline
        state.gate_verification_deadline = min(gate.deadline, time.monotonic()+60)
        state.profile_id, state.profile_revision = candidate['profile_id'], candidate['profile_revision']
        state.credential_expires_at, state.credential_deadline = candidate['expires_at'], deadline
        state.credential_status = 'valid'
        state.peer_ip, state.server_ip = peer, candidate['entry_ip']
        self._installed_peer_key = candidate['public_key']
        self._installed_generation, self._installed_server_ip = state.generation, state.server_ip
        if scope is not None:
            assert await gate.verify_trial(attempt) and not await gate.verify_open(attempt)
        else:
            assert await gate.verify_open(attempt)
        assert await self.provider.setup_port_forward(), 'synthetic NAT-PMP pair missing'
        assert state.port == FORWARDED
        for _ in range(30):
            if all(any(f':{state.port} ' in line and peer in line and 'qbittorrent-nox' in line
                       for line in call(*local(name,'ss','-H',flag)).stdout.splitlines())
                   for flag in ('-ltpn','-lunp')):
                break
            await asyncio.sleep(.1)
        else:
            raise RuntimeError('test qBittorrent did not bind mapped sockets')
        # The peer sockets can precede Web UI startup. Exercise the same
        # bounded client retry used for real activation; never restart it.
        assert await asyncio.wait_for(self._update_torrent_client(
            max_retries=10, retry_delay=.3, allow_restart=False), 6), 'test qBittorrent API synchronization failed'
        state.dns_ready = True
        state.dns_generation = state.generation
        state.dns_deadline = min(gate.deadline, time.monotonic()+65)
        self._publish_readiness()
        return True

    async def report_renew(self, reason):
        if reason == 'mapping':
            # Keep the lab tunnel stable when the fake gateway refuses a lease.
            # Verify recovery over the normal keepalive path, without reconnecting.
            return False
        try:
            return await renew(self, reason)
        except Exception as error:
            print('synthetic transport assertion: '+str(error), file=sys.stderr, flush=True)
            raise

    module.ExitValidator = Validator
    module.async_setup_namespace = setup_fixture
    module.Mole._full_renewal_owned = report_renew
    for hook in ('_watchdog_loop','_restart_watcher_loop',
                 '_profile_validity_loop','_validation_refresh_loop'):
        setattr(module.Mole, hook, idle)
    module.async_disconnect_vpn = no_disconnect
    execute = network.async_run_command

    async def report_worker(command, *args, **kwargs):
        result = await execute(command, *args, **kwargs)
        if command[-1:] == ['mole_pkg.network_worker'] and result.returncode:
            print(result.stderr.strip(), file=sys.stderr, flush=True)
        return result

    network.async_run_command = report_worker
    valid, issues = validate_config(config_path)
    if not valid:
        raise RuntimeError('test fixture config failed validation: ' + '; '.join(issues))
    asyncio.run(module.Mole(config_path).run())


def lease_rules():
    table = 'ip qa_gateway'
    lines = [f'add table {table}', f'add chain {table} edge '
             '{ type filter hook output priority 0; policy accept; }']
    for name, (_, peer) in TUNNEL.items():
        for protocol in ('udp','tcp'):
            key = f'{name}_{protocol}'
            lines.append(f'add set {table} {key} {{ type inet_service; flags timeout; }}')
            # The modeled public lease applies to inbound flows, not replies
            # to test clients that happen to use a mapped port as a source.
            match = f'add rule {table} edge ct direction original ip daddr {peer} {protocol} dport'
            lines.extend([f'{match} @{key} accept', f'{match} {FORWARDED}-{FORWARDED+2} drop'])
    call('nft','-f','-',data='\n'.join(lines)+'\n')


def gateway_lease(name, protocol):
    path = Path('/run') / f'qa-lease-{name}.json'
    policy = json.loads(path.read_text()) if path.is_file() else dict(port=FORWARDED,lifetime=60,denied=False)
    if policy['denied']:
        return 2, 0, 0
    port, lifetime = policy['port'], policy.get(protocol+'_lifetime', policy['lifetime'])
    key=f'{name}_{protocol}'
    # Swap only this pair's provider-side reachability. On lease expiry the
    # timed element clears without another command from the controller.
    call('nft','-f','-',data=f'flush set ip qa_gateway {key}\n'
         f'add element ip qa_gateway {key} {{ {port} timeout {lifetime}s }}\n')
    return 0, port, lifetime


def echo():
    safe()
    lease_rules()
    with selectors.DefaultSelector() as select:
        tcp = socket.socket()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        pmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for sock in (tcp, udp):
            sock.bind(('', PORT))
            select.register(sock, selectors.EVENT_READ)
        pmp.bind(('', 5351))
        select.register(pmp, selectors.EVENT_READ)
        tcp.listen()
        while True:
            for key, _ in select.select():
                sock = key.fileobj
                if sock == tcp:
                    peer, _ = tcp.accept()
                    select.register(peer, selectors.EVENT_READ)
                elif sock == udp:
                    packet, addr = udp.recvfrom(32)
                    udp.sendto(packet, addr)
                elif sock == pmp:
                    packet, addr = pmp.recvfrom(32)
                    name=next((name for name, pair in TUNNEL.items() if pair[1]==addr[0]),None)
                    if name is None:
                        continue
                    if packet == bytes(2):
                        # natpmpc rejects documentation addresses in this field.
                        pmp.sendto(struct.pack('!BBHI4s',0,128,0,1,socket.inet_aton('8.8.4.4')),addr)
                    elif len(packet) == 12:
                        version,op,reserved,internal,external,lifetime = struct.unpack('!BBHHHI',packet)
                        if version==reserved==internal==0 and op in (1,2) and external==1 and lifetime==60:
                            status, mapped, lease = gateway_lease(name,'udp' if op==1 else 'tcp')
                            pmp.sendto(struct.pack('!BBHIHHI',0,128+op,status,1,0,mapped,lease),addr)
                else:
                    packet = sock.recv(32)
                    if packet:
                        sock.sendall(packet)
                    else:
                        select.unregister(sock)
                        sock.close()


def probe(address, continuous):
    safe()
    with socket.create_connection((address, PORT), timeout=.65) as tcp, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(.65)
        udp.connect((address, PORT))
        while True:
            for sock in (tcp, udp):
                sock.sendall(b'packet')
                assert sock.recv(32) == b'packet'
            if not continuous:
                return
            print('OK', flush=True)
            time.sleep(.08)


def probe_one(address, kind):
    safe()
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(.65)
        sock.connect((address, PORT))
        sock.sendall(b'packet')
        assert sock.recv(32) == b'packet'


def forwarded_probe(address, port, protocol):
    if protocol=='tcp':
        with socket.create_connection((address,port),timeout=.6):
            return
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        udp.settimeout(.6)
        udp.connect((address,port))
        conn,seq=secrets.randbits(16),secrets.randbits(16)
        stamp=(time.monotonic_ns()//1000)&0xffffffff
        udp.send(struct.pack('!BBHIIIHH',0x41,0,conn,stamp,0,65535,seq,0))
        for _ in range(4):
            first,_,received,_,_,_,_,ack=struct.unpack_from('!BBHIIIHH',udp.recv(256))
            if first==0x21 and received==conn and ack==seq:
                return
        raise RuntimeError('inbound uTP exchange did not acknowledge its SYN')


def forwarded(address, monitor=False, port=FORWARDED):
    safe()
    while True:
        for proto in ('tcp','udp'):
            forwarded_probe(address,port,proto)
        if not monitor:
            return
        print('OK',flush=True)
        time.sleep(.14)


def ctl(*args):
    return call('systemctl','--system',*args,timeout=28).stdout.strip()


def pid(unit):
    value = ctl('show',unit,'-p','MainPID','--value')
    return int(value or '0')


def units(name):
    return 'mole@'+name+'.service', 'qbittorrent-mole@'+name+'.service'


def identity(name):
    daemon, client = map(pid, units(name))
    assert min(daemon, client) > 1
    root = Path('/proc') / str(client)
    target = Path('/run/netns/mole-i-'+name).stat()
    handoff = (Path('/run/mole-instances')/(name+'.net')).stat()
    attached = (root/'ns/net').stat()
    assert (target.st_dev, target.st_ino) == (attached.st_dev, attached.st_ino)
    assert (handoff.st_dev, handoff.st_ino) == (attached.st_dev, attached.st_ino)
    resolver = Path('/etc/netns/mole-i-'+name+'/resolv.conf')
    assert (root/'root/etc/resolv.conf').samefile(resolver)
    assert (root/'root/etc/resolv.conf').read_bytes() == resolver.read_bytes()
    assert (root/'root/etc/nsswitch.conf').samefile('/etc/mole/nsswitch-qbittorrent.conf')
    uid = (root/'status').read_text().split('Uid:')[1].split()[1]
    assert uid == {'alpha': '65533', 'beta': '65534'}[name]
    for path in ('/etc/resolv.conf', '/etc/nsswitch.conf'):
        call('nsenter', '-t', str(client), '-m', '-n', '--', 'setpriv', '--clear-groups',
             '--reuid='+uid, '--regid='+uid, '--no-new-privs', 'test', '-r', path)
    assert not (root/'root/run/systemd/resolve').exists()
    assert not (root/'root/run/nscd').exists()
    assert not (root/'root/run/mole-instances').exists()
    client_receipt = root/'root/run/mole-owner.json'
    assert json.loads(client_receipt.read_text()) == {'namespace': [attached.st_dev, attached.st_ino]}
    return daemon, client, attached.st_ino, os.readlink(root/'ns/mnt')


def queue_synthetic_profile(name, directory):
    from unittest.mock import patch
    from mole_pkg import profiles

    source = directory.parent / 'issuance'
    source.mkdir(mode=0o700)
    private = call('wg','genkey').stdout.strip()
    peer_private = call('wg','genkey').stdout
    peer = call('wg','pubkey',data=peer_private).stdout.strip()
    endpoint = '8.8.8.8' if name == 'alpha' else '9.9.9.9'
    profile = source / 'fixture.conf'
    profile.touch(mode=0o600)
    profile.write_text('[Interface]\nPrivateKey = '+private+'\nAddress = '+TUNNEL[name][1]+'/32\n'
        '[Peer]\nPublicKey = '+peer+'\nEndpoint = '+endpoint+':51820\nAllowedIPs = 0.0.0.0/0\n')
    now = time.time()
    row = dict(id='fixture',server_name='NL#1',hostname='peer.example.org',country='NL',file=profile.name,
               endpoint_ip=endpoint,endpoint_port=51820,peer_public_key=peer,expires_at=now+600,
               expiry_evidence=dict(kind='operator_attested', observed_at=now,reference='fixture-issuance'),
               p2p=True,natpmp=True)
    manifest=source/'manifest.json'
    manifest.touch(mode=0o600)
    manifest.write_text(json.dumps(dict(schema=1,preferred_id='fixture',profiles=[row])))
    store=profiles.ProfileStore(directory,0)
    # The disconnected nested host has no time-sync service.
    with patch.object(profiles,'_sync_clock',return_value=None):
        revision=store.stage(manifest,now)
        store.request_activation(revision,0)
    assert store.read_activation().revision==revision


def stage_test_torrent(name, uid, client_settings=''):
    from mole_pkg.instance import Instance

    directory=Path('/var/lib/mole-qbit-'+name)
    directory.mkdir(mode=0o700)
    fixture=directory/'fixture'
    fixture.mkdir()
    payload=name.encode()*1024
    media=fixture/'fixture.bin'
    media.write_bytes(payload)
    metainfo=fixture/'fixture.torrent'
    metainfo.write_bytes(b'd4:infod6:lengthi'+str(len(payload)).encode()+b'e4:name11:fixture.bin'
                        b'12:piece lengthi16384e6:pieces20:'+hashlib.sha1(payload).digest()+b'7:privatei1eee')
    config=directory/'qBittorrent'/'config'
    config.mkdir(parents=True)
    config_file=config/'qBittorrent.conf'
    config_file.write_text(client_settings + '[Preferences]\nWebUI\\AuthSubnetWhitelistEnabled=true\n'
        f'WebUI\\AuthSubnetWhitelist={Instance(name,TRANSIT[name]).host_ip}/32\n')
    for path in (directory,fixture,media,metainfo,config.parent,config,config_file):
        os.chown(path,uid,uid)


def configure(profile_writer=queue_synthetic_profile, client_settings=''):
    from live_transport_probe import client_resolver

    Path('/etc/passwd').write_text('root:x:0:0:root:/root:/bin/bash\n'
        'mole-qb-alpha:x:65533:65533:fixture:/nonexistent:/bin/false\n'
        'mole-qb-beta:x:65534:65534:fixture:/nonexistent:/bin/false\n')
    Path('/etc/group').write_text('root:x:0:\nmole-qb-alpha:x:65533:\nmole-qb-beta:x:65534:\n')
    Path('/etc/nsswitch.conf').write_text('passwd: files\ngroup: files\nhosts: files resolve dns\n')
    Path('/etc/resolv.conf').write_text('# no host resolver\n')
    Path('/run/systemd/resolve').mkdir()
    Path('/run/nscd').mkdir()
    Path('/etc/mole').mkdir()
    Path('/etc/mole/nsswitch-qbittorrent.conf').write_bytes(
        Path('/qa/examples/systemd/nsswitch-qbittorrent.conf').read_bytes())
    call('ip','link','set','lo','up')
    call('ip','link','add','qa-uplink','type','dummy')
    call('ip','link','set','qa-uplink','up')
    call('ip','address','add',BYPASS+'/32','dev','lo')
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n')
    for name, uid in zip(PAIRS, (65533,65534)):
        config = Path('/etc/mole/instances')/name
        config.mkdir(mode=0o700, parents=True)
        config.joinpath('config').write_text('VPN_PROVIDER=proton\nPROTON_CONNECTION_MODE=provisioned\n'
            f'VETH_SUBNET={TRANSIT[name]}\nHOST_INTERFACE=qa-uplink\nDOT_ENABLED=false\nPORT_FORWARD=true\n'
            f'PROTON_NATPMP_GATEWAY={TUNNEL[name][0]}\nKEEPALIVE_INTERVAL=2\n'
            'PROTON_EXIT_VALIDATOR=/usr/local/bin/mole-fixture-validator\n')
        config.joinpath('config').chmod(0o600)
        config.joinpath('qbittorrent.auth').touch(mode=0o600)
        config.joinpath('qbittorrent.auth').write_text('fixture:unused\n')
        state = Path('/var/lib/mole-instances')/name
        state.mkdir(mode=0o700, parents=True)
        state.joinpath('profiles').mkdir(mode=0o700)
        profile_writer(name,state/'profiles')
        stage_test_torrent(name,uid,client_settings)
        resolv = Path('/etc/netns/mole-i-'+name+'/resolv.conf')
        resolv.parent.mkdir(parents=True)
        resolv.write_text(client_resolver(TUNNEL[name][0]))
        resolv.chmod(0o644)
    for unit in ('mole@.service', 'qbittorrent-mole@.service'):
        directory = Path('/etc/systemd/system')/(unit+'.d')
        directory.mkdir()
        directory.joinpath('test.conf').write_text('[Unit]\nDefaultDependencies=no\n[Service]\n'
            + ('StandardOutput=append:/run/qa-mole-%i.log\nStandardError=inherit\n' if unit=='mole@.service'
               else 'StandardOutput=null\nStandardError=append:/run/qa-client-%i.log\nExecStart=\n'
                    'ExecStart=/usr/bin/python3 -I -B /usr/local/libexec/mole-qbittorrent.py '
                    '/run/mole-owner.json --profile=/var/lib/mole-qbit-%i '
                    f'--webui-port=8080 --torrenting-port={FORWARDED} --add-stopped=false '
                    '--save-path=/var/lib/mole-qbit-%i/fixture /var/lib/mole-qbit-%i/fixture/fixture.torrent\n')
                    + 'RestartSec=1\n')
    ctl('daemon-reload')


def packet(name, address, expected):
    for proto in ('probe-tcp', 'probe-udp'):
        result = call(*local(name, sys.executable, '-B', __file__, proto, address), check=False)
        assert (result.returncode == 0) == expected


def wait_healthy(name):
    from mole_pkg.instance import Instance
    address = Instance(name, TRANSIT[name]).vpn_ip
    end = time.monotonic() + 12
    failed = 'no sample'
    while time.monotonic() < end:
        try:
            stage = 'unit identity'
            current = identity(name)
            stage = 'established packet path'
            packet(name, TUNNEL[name][0], True)
            stage = 'qBittorrent Web UI'
            with urllib.request.urlopen(f'http://{address}:8080/', timeout=1) as r:
                assert r.status == 200
            stage = 'committed profile and mapping'
            store = Path('/var/lib/mole-instances') / name / 'profiles'
            receipt = store / 'activation-result.json'
            if not receipt.is_file():
                raise RuntimeError('missing committed activation receipt')
            assert json.loads(receipt.read_text())['status'] == 'committed'
            assert not (store / 'activation.json').exists()
            assert (store.parent/'port').read_text().strip()==str(FORWARDED)
            stage = 'forwarded sockets'
            forwarded(TUNNEL[name][1])
            return current
        except (AssertionError, OSError, RuntimeError) as error:
            failed = f'{stage}: {type(error).__name__}: {error}'
            time.sleep(.2)
    sockets = call(*local(name,'ss','-H','-ltunp'),check=False).stdout
    rendered = ', '.join(line.strip() for line in sockets.splitlines() if f':{FORWARDED}' in line)
    for unit in units(name):
        result = ctl('show', unit, '-p', 'Result,ExecMainStatus,ExecMainCode,SubState,NRestarts')
        print('Unit outcome:', unit, ' '.join(result.splitlines()), flush=True)
    log = Path('/run/qa-client-' + name + '.log')
    if log.exists():
        for line in log.read_text(errors='replace').splitlines()[-8:]:
            if re.fullmatch(r'MOLE: cannot verify client (ownership receipt|network namespace) '
                            r'\((errno \d+|invalid)\); refusing startup\.', line):
                print(line, flush=True)
    raise RuntimeError(f'named pair {name} not ready ({failed}); mapped listeners: {rendered}')


def lifecycle(victim, observer):
    original = wait_healthy(observer)
    current_file=Path('/var/lib/mole-instances')/victim/'profiles/current.json'
    original_selection=current_file.read_bytes()
    monitor = subprocess.Popen(local(observer,sys.executable,'-B',__file__,'monitor',TUNNEL[observer][0]),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    inbound = subprocess.Popen([sys.executable,'-B',__file__,'monitor-inbound',TUNNEL[observer][1]],
                               stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        with selectors.DefaultSelector() as select:
            select.register(monitor.stdout, selectors.EVENT_READ)
            assert select.select(4) and monitor.stdout.readline() == b'OK\n'
            select.unregister(monitor.stdout)
            select.register(inbound.stdout,selectors.EVENT_READ)
            assert select.select(4) and inbound.stdout.readline()==b'OK\n'
            # Simulate a replaced name only in this disconnected OS. The
            # original daemon must fence its own link, not the observer's.
            safe()
            handoff = Path('/run/mole-instances') / (victim + '.net')
            original_handle = Path('/run/netns') / ('mole-i-' + victim)
            other_handle = Path('/run/netns') / ('mole-i-' + observer)
            assert handoff.samefile(original_handle) and not handoff.samefile(other_handle)
            call('mount', '--bind', str(other_handle), str(handoff))
            try:
                assert handoff.samefile(other_handle)
                client = units(victim)[1]
                ctl('restart', client)
                wait_until('wrong client namespace rejected',
                           lambda: ctl('show', client, '-p', 'ExecMainStatus', '--value') == '78')
                assert not pid(client) and wait_healthy(observer) == original
                ctl('stop', units(victim)[0])
            finally:
                call('umount', '--no-canonicalize', str(handoff))
            assert handoff.samefile(original_handle)
            assert all(pid(unit) == 0 for unit in units(victim))
            packet(victim, TUNNEL[victim][0], False)
            packet(victim, BYPASS, False)
            ctl('start', units(victim)[0])
            started = wait_healthy(victim)
            unit = units(victim)[0]
            ctl('restart', unit)
            restarted = wait_healthy(victim)
            assert restarted[:2] != started[:2]
            # Exercise the template's real unattended Restart=on-failure.
            restarts = int(ctl('show', unit, '-p', 'NRestarts', '--value'))
            ctl('kill', '--kill-whom=main', '--signal=SIGKILL', unit)
            wait_until('automatic daemon restart',
                       lambda: pid(unit) not in (0, restarted[0]), seconds=10)
            recovered = wait_healthy(victim)
            assert recovered[0] != restarted[0] and recovered[2] == restarted[2]
            assert int(ctl('show', unit, '-p', 'NRestarts', '--value')) == restarts + 1
            packet(victim, BYPASS, False)
            assert current_file.read_bytes()==original_selection
            assert wait_healthy(observer)==original and monitor.poll() is None and inbound.poll() is None
            samples={}
            for label,proc in (('established',monitor),('inbound',inbound)):
                os.set_blocking(proc.stdout.fileno(),False)
                samples[label]=(proc.stdout.read() or b'').count(b'OK\n')
                assert samples[label]>=3
            return samples
    finally:
        for proc in (monitor,inbound):
            proc.terminate()
            proc.wait(timeout=3)


def web(endpoint, path, data=None, content_type=None):
    headers = {'Content-Type': content_type} if content_type else {}
    request = urllib.request.Request(f'http://{endpoint}/api/v2/{path}', data=data, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=2) as response:
        return response.read()


def form(**values):
    return urllib.parse.urlencode(values).encode()


def wait_until(label, predicate, seconds=12):
    end=time.monotonic()+seconds
    last='condition false'
    while time.monotonic()<end:
        try:
            value=predicate()
            if value:
                return value
        except (AssertionError,OSError,RuntimeError) as error:
            last=f'{type(error).__name__}: {error}'
        time.sleep(.15)
    raise RuntimeError(f'{label} not verified ({last})')


def prepare_transfer(observer):
    from mole_pkg.instance import Instance

    uid=65533 if observer=='alpha' else 65534
    root=Path('/tmp')/f'qa-seeder-{observer}'
    settings=root/'qBittorrent/config'
    settings.mkdir(parents=True)
    config=settings/'qBittorrent.conf'
    config.write_text('[Preferences]\nWebUI\\Address=127.0.0.1\nWebUI\\LocalHostAuth=false\n')
    # Keep the observer transferring for 64s without a second full copy in RAM.
    rate=256*1024
    size=64*rate
    piece=64*1024
    big=root/'transfer.bin'
    pieces=bytearray()
    with big.open('xb') as stream:
        for _ in range(size//piece):
            block=secrets.token_bytes(piece)
            stream.write(block)
            pieces.extend(hashlib.sha1(block).digest())
    info=(b'd6:lengthi'+str(size).encode()+b'e4:name12:transfer.bin12:piece lengthi65536e6:pieces'
          +str(len(pieces)).encode()+b':'+bytes(pieces)+b'7:privatei1ee')
    digest=hashlib.sha1(info).hexdigest()
    metadata=b'd4:info'+info+b'e'
    torrent=root/'transfer.torrent'
    torrent.write_bytes(metadata)
    for path in (root,settings.parent,settings,config,big,torrent):
        os.chown(path,uid,uid)
    seeder=subprocess.Popen(['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups',
        '--no-new-privs','--pdeathsig','KILL','qbittorrent-nox','--confirm-legal-notice',
        f'--profile={root}','--webui-port=8081',f'--torrenting-port={TRANSFER_PORT}',
        f'--save-path={root}','--add-stopped=false',str(torrent)],
        env=dict(os.environ,HOME=str(root)),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        source='127.0.0.1:8081'
        endpoint=f'{Instance(observer,TRANSIT[observer]).vpn_ip}:8080'

        def info_row(location):
            rows=json.loads(web(location,'torrents/info?'+urllib.parse.urlencode(dict(hashes=digest))))
            return rows[0] if rows else {}

        def preferences(location, **values):
            web(location,'app/setPreferences',form(json=json.dumps(values)))
            observed=json.loads(web(location,'app/preferences'))
            if any(observed.get(field)!=value for field,value in values.items()):
                raise RuntimeError('fixture transfer preferences not applied')

        wait_until('fixture seed checked',lambda: info_row(source).get('progress')==1)
        preferences(source,upnp=False,dht=False,pex=False,lsd=False,up_limit=rate,limit_lan_peers=True)
        preferences(endpoint,upnp=False,dht=False,pex=False,lsd=False,dl_limit=rate,limit_lan_peers=True)
        tag=secrets.token_hex(12)
        target=f'/var/lib/mole-qbit-{observer}/fixture'
        upload=(f'--{tag}\r\nContent-Disposition: form-data; name="savepath"\r\n\r\n{target}\r\n'
                f'--{tag}\r\nContent-Disposition: form-data; name="torrents"; filename="transfer.torrent"\r\n'
                'Content-Type: application/x-bittorrent\r\n\r\n').encode()+metadata+f'\r\n--{tag}--\r\n'.encode()
        web(endpoint,'torrents/add',upload,f'multipart/form-data; boundary={tag}')
        wait_until('observer torrent added',lambda: info_row(endpoint))
        web(endpoint,'torrents/addPeers',form(hashes=digest,peers=f'{TUNNEL[observer][0]}:{TRANSFER_PORT}'))
        wait_until('observer BitTorrent transfer started',lambda: info_row(endpoint).get('downloaded',0)>0)
        return seeder,lambda: info_row(endpoint)['downloaded']
    except BaseException:
        seeder.terminate()
        seeder.wait(timeout=4)
        raise


def lease_lifecycle(victim, observer):
    from mole_pkg.utils import read_runtime_readiness
    from mole_pkg.instance import Instance

    safe()
    victim_id, observer_id=identity(victim),identity(observer)
    directory=Path('/var/lib/mole-instances')/victim
    endpoint=f'{Instance(victim,TRANSIT[victim]).vpn_ip}:8080'
    address=TUNNEL[victim][1]
    gate=Path('/run')/f'qa-lease-{victim}.json'

    def policy(port,lifetime,denied=False,**lifetimes):
        pending=gate.with_suffix('.tmp')
        pending.write_text(json.dumps(dict(port=port,lifetime=lifetime,denied=denied,**lifetimes)))
        pending.replace(gate)

    def raw():
        return json.loads((directory/'runtime_readiness.json').read_text())

    def live_port(port):
        check=read_runtime_readiness(directory)
        if not (check['forwarding_ready'] and check['client_ready'] and check['port']==port):
            return False
        if json.loads(web(endpoint,'app/preferences')).get('listen_port')!=port:
            return False
        forwarded(address,port=port)
        return True

    def denied(port):
        for proto in ('tcp','udp'):
            try:
                forwarded_probe(address,port,proto)
            except (TimeoutError,ConnectionRefusedError):
                continue
            except PermissionError as error:
                if error.errno==errno.EPERM:
                    continue  # nft output filtering can reject send() locally.
                raise
            raise AssertionError(f'expired or retired {proto} port still reachable')

    def retired(port):
        sockets=call(*local(victim,'ss','-H','-ltunp')).stdout
        assert not any(f':{port} ' in line and 'qbittorrent-nox' in line
                       for line in sockets.splitlines()), 'obsolete qBittorrent socket still bound'
        denied(port)

    def gateway_open(protocol):
        entries=json.loads(call('nft','-j','list','set','ip','qa_gateway',
                                victim+'_'+protocol).stdout)['nftables']
        return bool(entries[-1]['set'].get('elem'))

    seeder, downloaded=prepare_transfer(observer)
    inbound=subprocess.Popen([sys.executable,'-B',__file__,'monitor-inbound',TUNNEL[observer][1]],
                             stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    intervals={}
    try:
        previous=downloaded()
        def transfer_continues(label):
            nonlocal previous
            advanced=wait_until('observer payload during '+label,
                                lambda: (n if (n:=downloaded())>previous else False),seconds=4)
            intervals[label]=advanced-previous
            previous=advanced
            assert identity(observer)==observer_id and inbound.poll() is None

        import activation_ownership
        activation_ownership.run(call, queue_synthetic_profile)
        transfer_continues('activation_rollback')
        deadline=raw()['port_deadline']
        wait_until('same-port lease renewal',
                   lambda: raw()['port_deadline']>deadline+.5 and live_port(FORWARDED))
        transfer_continues('renewed')
        print('same-port renewal passed',flush=True)

        rotated=FORWARDED+1
        policy(rotated,12,tcp_lifetime=16)
        wait_until('changed port and inbound TCP/UDP',lambda:live_port(rotated))
        retired(FORWARDED)
        transfer_continues('changed')
        print('port rotation and retirement passed',flush=True)

        policy(rotated,12,denied=True)
        def lease_expired():
            observed = read_runtime_readiness(directory)
            return (observed['tunnel_ready'] and observed['authorization_ready']
                    and not observed['forwarding_ready'] and not observed['workload_ready'])
        wait_until('expired lease no longer ready',lease_expired,seconds=15)
        # The paired readiness deadline is conservative. A remote TCP grant
        # can outlive it, so verify its kernel timer separately before probing.
        assert gateway_open('tcp'), 'staggered TCP grant did not outlive paired readiness'
        assert lease_expired()
        transfer_continues('readiness_withdrawn')
        wait_until('gateway TCP and UDP grants cleared',
                   lambda: not any(gateway_open(proto) for proto in ('tcp','udp')),seconds=6)
        denied(rotated)
        assert lease_expired()
        packet(victim,BYPASS,False)
        transfer_continues('expired')
        print('expired inbound TCP and UDP unavailable; tunnel authorization retained',flush=True)

        recovered=FORWARDED+2
        policy(recovered,60)
        wait_until('replacement port after expiry',lambda:live_port(recovered))
        retired(rotated)
        transfer_continues('recovered')
        assert identity(victim)==victim_id and wait_healthy(observer)==observer_id
        os.set_blocking(inbound.stdout.fileno(),False)
        samples=(inbound.stdout.read() or b'').count(b'OK\n')
        assert samples>=10
        print(json.dumps(dict(lease_test='pass',same_port_renewal=True,rotation=True,expiry=True,
            inbound_tcp_udp_on_recovery=True,old_ports_retired=True,observer_inbound_samples=samples,
            observer_payload_bytes_per_phase=intervals,both_qbittorrent_pids_unchanged=True)),flush=True)
    finally:
        for proc in (inbound,seeder):
            proc.terminate()
            proc.wait(timeout=4)


def verify_publication_collision():
    from types import SimpleNamespace
    from unittest.mock import patch
    from mole_pkg import instance_network, network
    from mole_pkg.instance import Instance

    instance = Instance('late', '10.231.4.12/30')
    instance.resolver.parent.mkdir()
    instance.resolver.write_text('nameserver 127.0.0.1\n')
    publish = instance_network._publish_namespace

    def competing_name(named, path):
        call('ip', 'netns', 'add', named.netns)
        assert not path.samefile(named.handoff)
        publish(named, path)

    with patch.object(instance_network, '_publish_namespace', competing_name):
        try:
            instance_network.setup_named(SimpleNamespace(host_interface='qa-uplink'), instance, network)
        except FileExistsError:
            pass
        else:
            raise AssertionError('a competing public name was allowed to take over the private handle')
    for path in ('/run/netns/mole-i-late', str(instance.handoff)):
        assert not call('nsenter', '--net='+path, '--', 'nft', 'list', 'tables').stdout.strip()
    assert call('ip', 'link', 'show', instance.host_link, check=False).returncode != 0


def verify_client_dns(name):
    """Check the real resolver's first reply, single loss and sustained loss."""
    from concurrent.futures import ThreadPoolExecutor
    from live_named import tracker_dns, TRACKER

    current = identity(name)
    gateway, peer = TUNNEL[name]
    labels = [label.encode('ascii') for label in TRACKER.split('.')]
    question = b''.join(bytes([len(label)]) + label for label in labels) + b'\0\0\1\0\1'
    # The public-looking address is answer data only. No outbound connection,
    # resolver forwarding or tracker announce is possible in the fixture.
    answer = b'\xc0\x0c' + struct.pack('!HHIH4s', 1, 1, 0, 4, socket.inet_aton('8.8.4.4'))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns, ThreadPoolExecutor(1) as worker:
        dns.bind((gateway, 53))
        for drops in (0, 1, 2):
            deadline = time.monotonic() + 3.5
            lookup = worker.submit(tracker_dns, current)
            for attempt in range(min(drops + 1, 2)):
                dns.settimeout(max(.01, deadline - time.monotonic()))
                packet, sender = dns.recvfrom(1024)
                assert sender[0] == peer and packet[12:].lower().startswith(question)
                if attempt == drops:
                    header = packet[:2] + struct.pack('!HHHHH', 0x8180, 1, 1, 0, 0)
                    dns.sendto(header + packet[12:12 + len(question)] + answer, sender)
            resolved = lookup.result(timeout=max(.01, deadline - time.monotonic()))
            assert resolved == (drops < 2)
            assert time.monotonic() < deadline
    assert identity(name) == current
    print(name + ': client DNS healthy, dropped reply recovered, outage rejected', flush=True)


def reject_private_dns():
    from mole_pkg.config import Config
    from mole_pkg.profile_resolver import read_namespace_resolvers
    cfg = Config('/etc/mole/instances/alpha/config')
    inst = cfg.instance
    spec = dict(netns=inst.netns, veth_host_ip=inst.host_ip, veth_vpn_ip=inst.vpn_ip,
                host_interface=cfg.host_interface, instance_name=inst.name, instance_subnet=TRANSIT['alpha'])
    inst.resolver.chmod(0o600)
    try:
        try:
            read_namespace_resolvers(cfg)
        except ValueError:
            pass
        else:
            raise AssertionError('activation accepted a root-only resolver')
        worker = call(sys.executable, '-B', '-m', 'mole_pkg.network_worker',
                      data=json.dumps(spec), check=False, cwd='/qa')
        assert worker.returncode and not inst.handoff.exists()
        assert not Path('/run/netns', inst.netns).exists()
        assert call('ip', 'link', 'show', inst.host_link, check=False).returncode
    finally:
        inst.resolver.chmod(0o644)
    print('Private client DNS rejected before namespace creation', flush=True)


def orchestrate():
    safe()
    print('Private tmpfs, pid, network and cgroup guard passed', flush=True)
    configure()
    reject_private_dns()
    import identity_lifecycle
    identity_lifecycle.run()
    probe_server = subprocess.Popen([sys.executable,'-B',__file__,'echo'])
    try:
        ctl('start', *(units(name)[0] for name in PAIRS))
        baseline = {name: wait_healthy(name) for name in PAIRS}
        assert baseline['alpha'][2:] != baseline['beta'][2:]
        print('Both real qBittorrent units are ready in distinct namespaces', flush=True)
        for name in PAIRS:
            packet(name,BYPASS,False)
            verify_client_dns(name)
        # A third name cannot claim the first pair's transit route.
        resolver = Path('/etc/netns/mole-i-conflict/resolv.conf')
        resolver.parent.mkdir()
        resolver.write_text('nameserver 127.0.0.1\n')
        data = dict(netns='mole-i-conflict',veth_host_ip='10.231.4.1',veth_vpn_ip='10.231.4.2',
                    host_interface='qa-uplink', instance_name='conflict',instance_subnet=TRANSIT['alpha'])
        worker = call(sys.executable,'-B','-m','mole_pkg.network_worker',
                      data=json.dumps(data),check=False,cwd='/qa')
        assert worker.returncode != 0 and not Path('/run/netns/mole-i-conflict').exists()
        call('ip','netns','add','mole-i-conflict')
        foreign = Path('/run/netns/mole-i-conflict').stat().st_ino
        data.update(veth_host_ip='10.231.4.9',veth_vpn_ip='10.231.4.10',instance_subnet='10.231.4.8/30')
        worker = call(sys.executable,'-B','-m','mole_pkg.network_worker',
                      data=json.dumps(data),check=False,cwd='/qa')
        assert worker.returncode != 0 and Path('/run/netns/mole-i-conflict').stat().st_ino == foreign
        peer_links = json.loads(call('nsenter','--net=/run/netns/mole-i-conflict','--',
                                     'ip','-j','link','show').stdout)
        assert [row['ifname'] for row in peer_links] == ['lo']
        verify_publication_collision()
        assert {name: identity(name) for name in PAIRS} == baseline

        counts = {name: lifecycle(name, other) for name, other in (PAIRS, PAIRS[::-1])}
        for name in PAIRS:
            verify_client_dns(name)
        print('Resolver queries passed as each client before and after restarts', flush=True)
        print(json.dumps(dict(passed=True, collision_rejected=True, unowned_namespace_preserved=True, real_qbittorrent=True,
            late_publication_collision_rejected=True, host_resolver_hidden=True, client_dns_readable=True,
            blocked_direct_egress=True, automatic_restart=True, pinned_stop_isolated=True,
            misplaced_client_rejected=True,
            profile_activation_committed=True, paired_nat_pmp_verified=True, both_stop_start_restart=True,
            untouched_tcp_udp_samples=counts,
            scope='synthetic tunnels, DNS readiness and NAT-PMP server; no WAN/provider credentials')), flush=True)
        lease_lifecycle('alpha','beta')
        if Path('/run/check-unit-baseline').is_file():
            # Release the clients before the independent unit suite in this RAM lab.
            ctl('stop', *(units(name)[0] for name in PAIRS))
            assert all(pid(unit) == 0 for name in PAIRS for unit in units(name))
            result = call('unshare', '--mount', '--net', '--propagation', 'private',
                          sys.executable, '-B', __file__, 'unit-suite', timeout=160, check=False)
            print(result.stdout, flush=True)
            if result.returncode:
                for line in result.stderr.splitlines():
                    if line.startswith('  File "/qa/tests/acceptance/'):
                        print(line, flush=True)
                raise RuntimeError('disconnected unit gate failed')
    finally:
        probe_server.terminate()
        probe_server.wait(timeout=4)


def verify_unit_suite():
    def suite(source, directory):
        unit_tmp = Path('/run/unit-test-' + source[1:] + '-' + Path(directory).name)
        unit_tmp.mkdir(mode=0o700)
        os.chown(unit_tmp, 65533, 65533)
        result = call('setpriv','--reuid=65533','--regid=65533','--clear-groups','env',
                      'TMPDIR='+str(unit_tmp),'HOME='+str(unit_tmp),
                      sys.executable,'-B','-m','unittest','discover','-s',source+'/'+directory,
                      check=False, timeout=60, cwd=source)
        lines = result.stderr.strip().splitlines()
        counts = [s for s in lines if re.fullmatch(r'Ran [1-9][0-9]* tests? in [0-9.]+s', s)]
        for line in lines:
            if line.startswith(('FAIL: test_', 'ERROR: test_')):
                print(line.split(' (')[0], flush=True)
        passed = result.returncode == 0 and len(counts) == 1 and lines[-1] == 'OK'
        print('Unit tests:', source+'/'+directory, counts, 'OK' if passed else 'FAILED', flush=True)
        return passed

    results = [suite('/baseline', 'tests'), suite('/qa', 'tests'), suite('/qa', 'tests/acceptance')]
    if not all(results):
        raise RuntimeError('unit suite failed, incomplete, or skipped')


if __name__ == '__main__':
    if sys.argv[1:] == ['select-scenario'] and Path('/run/qa-named-live').is_file():
        from live_named import orchestrate_live
        orchestrate_live()
    elif sys.argv[1:] in (['orchestrate'], ['select-scenario']):
        orchestrate()
    elif sys.argv[1:] == ['unit-suite']:
        safe()
        from unit_fixtures import prepare, verify_provisioning
        prepare(call)
        verify_provisioning(call, queue_synthetic_profile)
        verify_unit_suite()
    elif sys.argv[1:] == ['echo']:
        echo()
    elif len(sys.argv) == 3 and sys.argv[1] == 'monitor':
        probe(sys.argv[2], True)
    elif len(sys.argv) == 3 and sys.argv[1] == 'monitor-inbound':
        forwarded(sys.argv[2], True)
    elif len(sys.argv) == 3 and sys.argv[1] in ('probe-tcp', 'probe-udp'):
        probe_one(sys.argv[2], socket.SOCK_STREAM if sys.argv[1]=='probe-tcp' else socket.SOCK_DGRAM)
    elif sys.argv[1:3] == ['run', '--config'] and len(sys.argv) == 4:
        fixture_daemon(sys.argv[3])
    else:
        raise SystemExit(2)
