"""Actual named-unit trial; host relays only to the two approved Proton peers."""

from contextlib import ExitStack, suppress
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_transport_probe import (GATEWAY, PRIVATE_SESSION, TRACKER, check_expiry,
                                  check_pair, client_resolver, expiry_receipt, inbound, parse_profile, profile,
                                  root_snapshot, tracker_command, validate_labels)
from multi_instance import PAIRS, TRANSIT, call, configure, ctl, identity, local, safe, units, wait_until, web

INPUT = Path('/input')
LIMIT = 16384
NAMED_WINDOW = 180
SOAK_WINDOW = 1340


def runtime_socket(root, name):
    return str(root / (name + '.sock'))


def put(sock, data):
    sock.sendall(json.dumps(data, separators=(',', ':')).encode())


def receive(sock):
    return json.loads(sock.recv(LIMIT))


def request(data, timeout=8):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel:
        channel.settimeout(timeout)
        channel.connect(runtime_socket(INPUT, 'proof'))
        put(channel, data)
        return receive(channel)


def pump(listener, peer):
    with listener.accept()[0] as channel:
        while True:
            for source in select.select([channel, peer], [], [], 1)[0]:
                data = source.recv(65536)
                if not data:
                    return
                (peer if source is channel else channel).send(data)


def punch(endpoint, name, instance):
    # A route for this exact peer terminates here without a default route.
    # Only encrypted WireGuard UDP datagrams cross the UNIX socket.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
            socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as relay:
        udp.bind((endpoint, 51820))
        relay.connect(runtime_socket(INPUT, name))
        remote = None
        while True:
            for source in select.select([udp, relay], [], [], 1)[0]:
                data, sender = source.recvfrom(65536)
                if not data:
                    return
                if source is udp:
                    if sender[0] == instance.vpn_ip:
                        remote = sender
                        relay.send(data)
                elif remote:
                    udp.sendto(data, remote)


def validate_request():
    safe()
    data = json.loads(sys.stdin.buffer.readline(LIMIT))
    policy = (INPUT/'policy.json').read_bytes()
    revision = hashlib.sha256(policy).hexdigest()
    if data.get('operation') == 'describe':
        print(json.dumps(dict(policy_revision=revision, capabilities=['provisioned_profiles_v1'])))
        return
    if data.get('operation') != 'validate' or data.get('policy_revision') != revision:
        raise ValueError('unexpected policy request')
    attempt = data['attempt']
    candidate = attempt['candidate']
    def matches(row):
        return all(candidate.get(key) == value for key, value in row['candidate'].items())
    name, = [name for name, row in json.loads(policy).items() if matches(row)]
    reply = request(dict(operation='authorize', pair=name, exit_ip=data['exit_ip']))
    allowed = bool(reply.get('asns'))
    now = time.time()
    print(json.dumps(dict(attempt=attempt, round_id=data['round_id'], exit_ip=data['exit_ip'],
                          policy_revision=revision, allowed=allowed, asns=reply.get('asns', []),
                          observed_wall=now, expires_wall=now+115, reason='authorized' if allowed else 'denied')))


def queue_live_profile(name, directory):
    from mole_pkg import profiles
    row = json.loads((INPUT/'policy.json').read_text())[name]
    values = row['candidate']
    endpoint, address, private, key, identity = profile(INPUT/(name+'.conf'))
    if (endpoint, key, identity) != (values['entry_ip'], values['public_key'], values['credential_public_key']):
        raise ValueError('imported credential disagrees with its test authorizer')
    source = directory.parent/'issuance'
    source.mkdir(mode=0o700)
    raw = (f'[Interface]\nPrivateKey = {private}\nAddress = {address}\n[Peer]\nPublicKey = {key}\n'
           f'Endpoint = {endpoint}:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n').encode()
    profiles._atomic(source/'profile.conf', raw, 0)
    receipt = dict(id='profile', server_name=values['name'], hostname=name+'.qa.invalid',
                   country=values['country'], file='profile.conf', endpoint_ip=endpoint, endpoint_port=51820,
                   peer_public_key=key, p2p=True, natpmp=True, expires_at=values['expires_at'],
                   expiry_evidence=dict(kind='provider_record', observed_at=row['observed_at'],
                                        reference='proton-certificate-list'))
    profiles._atomic(source/'manifest.json', dict(schema=1, preferred_id='profile', profiles=[receipt]), 0)
    store = profiles.ProfileStore(directory, 0)
    if time.time()-row['clock_verified_at'] > 180:
        raise RuntimeError('outer synchronized clock evidence expired')
    # The private PID 1 is not running a time service. Its wall clock is the
    # already-checked host clock. The actual Mole daemon is not patched.
    with patch.object(profiles, '_sync_clock', return_value=None):
        revision = store.stage(source/'manifest.json', time.time())
        store.request_activation(revision, 0)


def verify_test_client(prefs, port):
    if (prefs.get('listen_port') != port or
            any(prefs.get(k) is not False for k in ('upnp', 'dht', 'pex', 'lsd'))):
        raise RuntimeError('test client did not retain its private session and lease settings')


def live_health(name):
    from mole_pkg.instance import Instance
    from mole_pkg.utils import read_runtime_readiness
    current = identity(name)
    directory = Path('/var/lib/mole-instances')/name
    ready = read_runtime_readiness(directory)
    assert ready['workload_ready'] and ready['forwarding_ready'] and ready['client_ready']
    port = ready['port']
    assert type(port) is int and 0 < port < 65536
    assert json.loads((directory/'profiles/activation-result.json').read_text())['status'] == 'committed'
    assert not (directory/'profiles/activation.json').exists()
    address = Instance(name, TRANSIT[name]).vpn_ip
    verify_test_client(json.loads(web(f'{address}:8080', 'app/preferences')), port)
    for flags in ('-ltpn','-lunp'):
        sockets = call(*local(name,'ss','-H',flags)).stdout
        assert any(f':{port} ' in line and f'pid={current[1]},' in line for line in sockets.splitlines())
    return current, port


def forward_proof(name, port):
    metadata = (Path('/var/lib')/('mole-qbit-'+name)/'fixture/fixture.torrent').read_bytes()
    digest = hashlib.sha1(metadata[7:-1]).hexdigest()
    result = request(dict(operation='probe', pair=name, port=port, hash=digest), 10)
    return result.get('tcp') is True, result.get('udp') is True


def tracker_dns(current):
    pid = str(current[1])
    status = Path(f'/proc/{pid}/status').read_text()
    lookup = call('nsenter', '--target', pid, '--mount', '--net', '--',
                  *tracker_command(status), timeout=6, check=False)
    if lookup.returncode == 2:  # getent: the requested key was not found.
        return False
    if lookup.returncode:
        raise RuntimeError('client resolver command failed')
    return any(ipaddress.IPv4Address(line.split()[0]).is_global for line in lookup.stdout.splitlines())


def check_live(name):
    current, port = wait_until('named runtime workload ready', lambda:live_health(name), seconds=18)
    assert tracker_dns(current)
    tcp, udp = forward_proof(name, port)
    assert tcp and udp, f'independent WAN forwarding failed: pair={name} tcp={tcp} udp={udp}'
    return current


def restart_live(victim, observer):
    initial, _ = live_health(observer)
    before, _ = live_health(victim)
    stop = threading.Event()
    seen = threading.Event()
    samples = []

    def continuous():
        while not stop.is_set():
            try:
                current, port = live_health(observer)
                tcp, udp = forward_proof(observer, port)
                ok = current == initial and tcp and udp
            except (RuntimeError, OSError, ValueError, AssertionError):
                tcp = udp = False
                ok = False
            samples.append((time.monotonic(), ok, tcp, udp))
            seen.set()
            stop.wait(.45)

    monitor = threading.Thread(target=continuous, daemon=True)
    monitor.start()
    try:
        assert seen.wait(12) and samples[-1][1]
        started = time.monotonic()
        ctl('restart', units(victim)[0])
        after = check_live(victim)
        assert all(old != new for old, new in zip(before[:2], after[:2]))
        restarted = time.monotonic()
    finally:
        stop.set()
        monitor.join(11)
    assert not monitor.is_alive()
    assert check_live(observer) == initial
    failures = [(tcp, udp) for _, ok, tcp, udp in samples if not ok]
    assert not failures, f'observer {observer} missed {len(failures)} probe(s): {failures[:3]}'
    during = sum(started <= observed <= restarted for observed, _, _, _ in samples)
    assert during >= 2, 'insufficient independent WAN samples before workload became ready'
    return during


def lease_soak(identities):
    from renewal_soak import SOAK_SECONDS, run

    def sample(name):
        failures = []
        lease = None
        try:
            current, port = live_health(name)
            if current != identities[name]:
                failures.append('identity')
        except (AssertionError,OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            return None, ('readiness',)
        try:
            if not tracker_dns(current):
                failures.append('dns')
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            failures.append('dns')
        try:
            tcp, udp = forward_proof(name, port)
        except (OSError,ValueError,RuntimeError):
            tcp = udp = False
        if not tcp:
            failures.append('tcp')
        if not udp:
            failures.append('udp')
        try:
            directory = Path('/var/lib/mole-instances')/name
            ready = json.loads((directory/'runtime_readiness.json').read_text())
            def counter(metric):
                item = directory/('port_forward_renewals_'+metric+'_total')
                return int(item.read_text()) if item.is_file() else 0
            deadline = float(ready['port_deadline'])
            if (ready['port'] != port or not ready['forwarding_ready']
                    or not time.monotonic()<deadline<=time.monotonic()+90):
                failures.append('lease_transition')
            else:
                lease = (counter('success'),counter('failure'),deadline,port)
        except (OSError,ValueError,KeyError):
            failures.append('lease_evidence')
        return lease, failures

    def progress(elapsed, rows):
        request(dict(operation='soak_progress', elapsed=elapsed, pairs=rows))

    result = run(PAIRS, sample, progress)
    print('soak_result='+json.dumps(result,sort_keys=True),flush=True)
    assert result['elapsed'] >= SOAK_SECONDS
    assert all(row['rounds'] >= 120 and row['renewals'] >= 10 and row['probed_extensions'] >= 10
               and not row['failed_rounds'] and not row['renewal_failures']
               for row in result['pairs'].values()), 'soak continuity or renewal evidence did not pass'


def check_policy_expiry(policy, window):
    now = time.time()
    for name in PAIRS:
        row = policy[name]
        check_expiry(row['candidate']['expires_at'], row['observed_at'], now, window)


def orchestrate_live():
    from mole_pkg.instance import Instance
    safe()
    print('Private named live lab verified', flush=True)
    policy = json.loads((INPUT/'policy.json').read_text())
    configure(queue_live_profile, PRIVATE_SESSION)
    Path('/etc/mole/nsswitch-qbittorrent.conf').chmod(0o644)
    Path('/etc/hosts').write_bytes((INPUT/'hosts').read_bytes())
    for name, row in policy.items():
        conf = Path('/etc/mole/instances')/name/'config'
        fields = conf.read_text().splitlines()
        conf.write_text('\n'.join(line for line in fields if not line.startswith((
            'PROTON_NATPMP_GATEWAY=', 'PROTON_EXIT_VALIDATOR=', 'KEEPALIVE_INTERVAL=')))+
            '\nPROTON_NATPMP_GATEWAY='+GATEWAY+'\nKEEPALIVE_INTERVAL=25\n'
            'PROTON_EXIT_VALIDATOR=/usr/local/bin/mole-live-validator\n'
            'PROTON_RECOVERY_CYCLE_TIMEOUT=120\n')
        resolver = Path('/etc/netns/mole-i-'+name)/'resolv.conf'
        resolver.write_text(client_resolver(GATEWAY))
        resolver.chmod(0o644)
        peer = row['candidate']['entry_ip']
        call('ip','address','add',peer+'/32','dev','lo')
        threading.Thread(target=punch,args=(peer,name,Instance(name,TRANSIT[name])),daemon=True).start()
    safe()
    soak = Path('/run/qa-live-soak').is_file()
    check_policy_expiry(policy, SOAK_WINDOW if soak else NAMED_WINDOW)
    try:
        ctl('start',*(units(name)[0] for name in PAIRS))
        identities = {name:check_live(name) for name in PAIRS}
        assert identities['alpha'][2:] != identities['beta'][2:]
        print('Both real named units started with live DNS, TCP and UDP', flush=True)
        if soak:
            lease_soak(identities)
        else:
            for victim, observer in (PAIRS, PAIRS[::-1]):
                count = restart_live(victim, observer)
                print(f'{victim}_restarted=true {observer}_unchanged=true live_wan_samples_during_restart={count}',
                      flush=True)
    except BaseException:
        for name in PAIRS:
            prefix = local(name,'wg','show','mole')
            handshake = call(*prefix,'latest-handshakes',check=False).stdout.split()
            transfer = call(*prefix,'transfer',check=False).stdout.split()
            values = [int(value) for value in transfer[1:] if value.isdigit()]
            print(f'{name}_diagnostic='+json.dumps(dict(
                handshake=any(value.isdigit() and int(value)>0 for value in handshake[1:]),
                received=values[0] if len(values)==2 else 0, sent=values[1] if len(values)==2 else 0)),
                flush=True)
        raise
    finally:
        ctl('stop',*(units(name)[0] for name in PAIRS))
        assert all(ctl('show',unit,'-p','MainPID','--value')=='0'
                   for name in PAIRS for unit in units(name))
        print('Both named test pairs stopped', flush=True)


def supervise(receipt, args, *, soak=False):
    import requests
    from live_transport_probe import command

    qa = Path(__file__).resolve().parent
    runtime = Path('/run/user')/str(os.getuid())
    if (os.geteuid()==0 or runtime.stat().st_uid!=os.getuid()
            or command('stat','-f','-c','%T',str(runtime)).strip()!='tmpfs'):
        raise RuntimeError('caller must own the private RAM staging parent')
    clock = time.time()
    if command('timedatectl','show','--property=NTPSynchronized','--value').strip() != 'yes':
        raise RuntimeError('synchronized clock required')
    before = root_snapshot()
    entries = (args[:3], args[3:])
    validate_labels(entries)
    window = SOAK_WINDOW if soak else NAMED_WINDOW
    observed = expiry_receipt(receipt, [row[2] for row in entries], window=window)
    privileged = ('sudo', '-n')
    inputs, profiles, staging = [], [], []
    for server, country, path in entries:
        expiry, issued, digest = observed[path]
        metadata = (*privileged, 'stat', '-c', '%Y %Z %s %f %d %i', '--', path)
        before_read = command(*metadata).split()
        mtime, ctime, size, mode, _, _ = before_read
        if (not stat.S_ISREG(int(mode, 16)) or int(mode, 16) & 0o002
                or max(int(mtime), int(ctime)) > issued or not 0 < int(size) <= LIMIT):
            raise RuntimeError('unsafe test profile')
        raw = command(*privileged, 'dd', 'if='+path, 'iflag=fullblock,nofollow,nonblock',
                      'bs='+str(LIMIT+1), 'count=1', 'status=none', binary=True)
        if len(raw) != int(size) or before_read != command(*metadata).split():
            raise RuntimeError('test profile changed during read')
        inputs.append(raw)
        profiles.append(parse_profile(raw))
        staging.append((server, country, expiry, issued, digest))
    check_pair(profiles, staging, privileged, window=window)
    with tempfile.TemporaryDirectory(prefix='mole-named-live.',dir=runtime) as temporary, ExitStack() as stack:
        scratch = Path(temporary)
        policy, egress = {}, {}
        for name, raw, prof, metadata in zip(PAIRS, inputs, profiles, staging):
            server, country, expiry, issued, _ = metadata
            endpoint, _, _, key, client = prof
            stage = scratch/(name+'.conf')
            stage.touch(mode=0o600)
            stage.write_bytes(raw)
            peer = stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            peer.connect((endpoint,51820))
            policy[name]=dict(candidate=dict(source='provisioned', entry_ip=endpoint,
                country=country, name=server, public_key=key, credential_public_key=client,
                expires_at=expiry), observed_at=issued, clock_verified_at=clock)
            listener = stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET))
            listener.bind(runtime_socket(scratch,name))
            listener.listen(1)
            threading.Thread(target=pump,args=(listener,peer),daemon=True).start()
        (scratch/'policy.json').write_text(json.dumps(policy, sort_keys=True))
        # Both private roots lack host DNS; stage the same two fixed TLS observers.
        names = ('api.ipify.org', 'checkip.amazonaws.com')
        output = '127.0.0.1 localhost\n'
        for name in names:
            addr = socket.getaddrinfo(name,443,socket.AF_INET,socket.SOCK_STREAM)[0][4][0]
            assert ipaddress.IPv4Address(addr).is_global
            output += addr+' '+name+'\n'
        (scratch/'hosts').write_text(output)
        source = command('curl','--noproxy','*','--ipv4','--fail','--silent','--max-time','5',
                         'https://api.ipify.org',timeout=7).strip()
        assert ipaddress.IPv4Address(source).is_global
        listener = stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET))
        listener.bind(runtime_socket(scratch,'proof'))
        listener.listen(8)
        asns = {}

        def check(channel):
            with channel:
                channel.settimeout(9)
                try:
                    data = receive(channel)
                    if soak and data.get('operation') == 'soak_progress':
                        fields = ('rounds','failed_rounds','renewals','renewal_failures','probed_extensions','port_changes')
                        reasons = ('readiness','identity','dns','tcp','udp','lease_transition','lease_evidence')
                        elapsed = data['elapsed']
                        if type(elapsed) is not int or not 0<=elapsed<=1320:
                            return
                        rows = {}
                        for role in PAIRS:
                            row = data['pairs'][role]
                            values = {field:row[field] for field in fields}
                            counts = {label:row['failures'][label] for label in reasons if label in row['failures']}
                            if any(type(value) is not int or not 0<=value<=10000
                                   for value in [*values.values(),*counts.values()]):
                                return
                            rows[role] = dict(values, failures=counts)
                        print('soak_progress='+json.dumps(dict(elapsed=elapsed,pairs=rows),sort_keys=True),flush=True)
                        put(channel, {'ok':True})
                        return
                    name = data['pair']
                    if name not in policy:
                        return
                    if data['operation'] == 'authorize':
                        ip = str(ipaddress.IPv4Address(data['exit_ip']))
                        if ip == source or not ipaddress.IPv4Address(ip).is_global or ip in {
                                address for role,address in egress.items() if role!=name}:
                            put(channel, {'asns':[]})
                            return
                        if ip not in asns:
                            with requests.Session() as session:
                                session.trust_env=False
                                result=session.get('https://stat.ripe.net/data/network-info/data.json',
                                                   params={'resource':ip},timeout=4)
                                result.raise_for_status()
                            asns[ip]=sorted({int(value) for value in result.json()['data']['asns']})
                        if asns[ip]:
                            egress[name]=ip
                        put(channel, {'asns':asns[ip]})
                    elif data['operation'] == 'probe':
                        port = data['port']
                        assert type(port) is int and 0<port<65536
                        detail = {}
                        tcp, udp = inbound(dict(public_ip=egress[name],port=port), data['hash'],
                                           evidence=detail)
                        if (not tcp or not udp or detail['udp_attempts'] > 1 or
                                not detail['tcp_closed'] or not detail['udp_closed']):
                            print('probe_detail='+json.dumps(dict(pair=name, **detail)), flush=True)
                        put(channel, {'tcp':tcp,'udp':udp})
                except (KeyError,ValueError,AssertionError,OSError,requests.RequestException):
                    with suppress(OSError):
                        put(channel, {})

        def proofs():
            while True:
                try:
                    channel,_ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=check,args=(channel,),daemon=True).start()

        threading.Thread(target=proofs,daemon=True).start()
        try:
            check_policy_expiry(policy, window)
            subprocess.run(['bash',str(qa/'run-isolated.sh'),'--approved-local-tmpfs',
                            '--live-soak' if soak else '--live-named',str(scratch)],
                           check=True,timeout=1330 if soak else 170)
        finally:
            same = root_snapshot()==before
            print('production_snapshot_unchanged='+str(same).lower(),flush=True)
            if not same:
                raise RuntimeError('production snapshot changed during the test')


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:] == ['validator']:
        validate_request()
    elif len(sys.argv)==9 and sys.argv[1] in ('--authorized-live-named','--authorized-live-soak'):
        try:
            supervise(Path(sys.argv[2]),sys.argv[3:],soak=sys.argv[1]=='--authorized-live-soak')
        except (KeyError,ValueError,AssertionError,RuntimeError,OSError,subprocess.SubprocessError) as error:
            print('live_named_stopped='+type(error).__name__,file=sys.stderr)
            raise SystemExit(1) from None
    else:
        raise SystemExit('requires an explicit live named trial with two test profiles and a verified receipt')
