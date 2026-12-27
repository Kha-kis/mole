"""Bounded live checks with optional RAM-only Mole staging and private routing."""

import base64
import asyncio
import configparser
from contextlib import suppress
import ctypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import requests


GATEWAY = '10.2.0.1'
# Apply before startup: only the test controller may request a port mapping.
PRIVATE_SESSION = ('[BitTorrent]\nSession\\DHTEnabled=false\nSession\\PeXEnabled=false\n'
                   'Session\\LSDEnabled=false\n[Network]\nPortForwardingEnabled=false\n')
DEVICE = 'qa-wg'
TRACKER = 'tracker.opentrackr.org'
TMP = Path('/tmp/mole-live-pair')
PAYLOAD = 1024 * 1024
PIECE = 32 * 1024
UID = 65533
PORT = 18580
TRANSPORT_WINDOW = 120  # Retain the stricter floor for the 105-second staged trial.


def client_resolver(gateway):
    # Retry a lost packet at the same gateway within the original two-second budget.
    return f'nameserver {gateway}\noptions timeout:1 attempts:2\n'


def command(*args, user_input=None, timeout=4, fds=(), binary=False):
    result = subprocess.run(args, input=user_input, text=not binary, capture_output=True,
                            check=False, timeout=timeout, pass_fds=fds)
    if result.returncode:
        raise RuntimeError(f'{Path(args[0]).name}:{result.returncode}')
    return result.stdout


def root_snapshot():
    units = command('systemctl', 'show', 'mole*.service', 'qbittorrent-mole*.service',
                    '-p', 'Id', '-p', 'ActiveState', '-p', 'MainPID', '-p', 'InvocationID', '-p', 'NRestarts')
    links = json.loads(command('ip', '-j', 'link', 'show'))
    return (units, tuple(sorted((x['ifname'], x['ifindex']) for x in links)),
            command('ip', 'netns', 'list'),
            command('ip', '-4', 'route', 'show', 'table', 'main'))


def _bounded_read(path, meta):
    with path.open('rb') as source:
        raw = source.read(meta.st_size + 1)
    after = path.lstat()
    if len(raw) != meta.st_size or any(getattr(meta, attr) != getattr(after, attr)
                                      for attr in ('st_dev', 'st_ino', 'st_mtime_ns', 'st_ctime_ns')):
        raise RuntimeError('input changed during read')
    return raw


def profile(path, observed_at=None):
    meta = path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o002 or not 0 < meta.st_size <= 65536
            or (observed_at is not None and max(meta.st_mtime, meta.st_ctime) > observed_at)):
        raise ValueError('unsafe profile')
    return parse_profile(_bounded_read(path, meta))


def _key_bytes(value):
    decoded = base64.b64decode(value, validate=True)
    if len(decoded) != 32 or base64.b64encode(decoded).decode() != value:
        raise ValueError('invalid key encoding')
    return decoded


def parse_profile(raw):
    reader = configparser.ConfigParser(interpolation=None, empty_lines_in_values=False)
    try:
        reader.read_string(raw.decode('utf-8-sig'))
    except configparser.Error:
        raise ValueError('invalid profile') from None
    if (set(reader.sections()) != {'Interface', 'Peer'} or reader.defaults()
            or set(reader['Interface']) - {'address','privatekey','dns','mtu'}
            or set(reader['Peer']) - {'publickey','endpoint','allowedips','persistentkeepalive'}):
        raise ValueError('unsupported profile fields')
    addresses = list(map(ipaddress.ip_interface, map(str.strip, reader['Interface']['Address'].split(','))))
    address, = [str(a.ip) + '/32' for a in addresses if a.version == 4 and a.ip.is_private]
    endpoint, port = reader['Peer']['Endpoint'].rsplit(':', 1)
    if port != '51820' or not ipaddress.IPv4Address(endpoint).is_global:
        raise ValueError('invalid endpoint')
    private, peer = reader['Interface']['PrivateKey'], reader['Peer']['PublicKey']
    _key_bytes(private)
    _key_bytes(peer)
    identity = command('wg', 'pubkey', user_input=private+'\n').strip()
    _key_bytes(identity)
    return endpoint, address, private, peer, identity


def _namespace_handles(run):
    # Named handles can outlive their processes. Conversely, an external VPN
    # can have a resident process but no handle under /run/netns.
    named = run('ip', 'netns', 'list').splitlines()
    processes = run('lsns', '--type', 'net', '--noheadings', '--raw', '--output', 'NS,PID').splitlines()
    if not processes or len(named) + len(processes) > 512:
        raise RuntimeError('missing or excessive network namespace inventory')

    def inodes(paths):
        values = run('stat', '-Lc', '%i', '--', *paths).split()
        if len(values) != len(paths) or not all(re.fullmatch('[1-9][0-9]*', v) for v in values):
            raise RuntimeError('invalid network namespace handles')
        return values

    paths = ['/proc/self/ns/net']
    for row in named:
        match = re.fullmatch(r'([a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254})(?: \(id: [0-9]+\))?', row)
        if not match:
            raise RuntimeError('invalid named network namespace')
        paths.append('/run/netns/' + match[1])
    known = inodes(paths)
    handles = dict(zip(known, paths))
    handles[known[0]] = None  # Probe the caller's namespace directly.
    seen, foreign = set(), {}
    for row in processes:
        fields = row.split()
        if (len(fields) not in (1, 2) or not all(re.fullmatch('[0-9]{1,20}', v) for v in fields)
                or fields[0] in seen):
            raise RuntimeError('invalid network namespace inventory')
        inode = fields[0]
        seen.add(inode)
        if inode not in handles:
            if len(fields) != 2 or int(fields[1]) <= 0:
                raise RuntimeError('unreachable network namespace')
            foreign[inode] = '/proc/' + fields[1] + '/ns/net'
    if known[0] not in seen or (foreign and inodes(foreign.values()) != list(foreign)):
        raise RuntimeError('network namespace identity changed')
    handles.update(foreign)
    return handles


def active_peers(prefix=()):
    deadline = time.monotonic() + 30

    def run(*args):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('network namespace scan timed out')
        return command(*prefix, *args, timeout=min(4, remaining))

    handles = _namespace_handles(run)
    keys = set()
    for path in handles.values():
        enter = ('nsenter', '--net='+path, '--') if path else ()
        for row in run(*enter, 'wg', 'show', 'all', 'public-key').splitlines():
            fields = row.split()
            if len(fields) != 2:
                raise RuntimeError('invalid WireGuard identity inventory')
            if fields[1] != '(none)':
                try:
                    _key_bytes(fields[1])
                except ValueError:
                    raise RuntimeError('invalid WireGuard public key') from None
                keys.add(fields[1])
    if handles != _namespace_handles(run):
        raise RuntimeError('network namespace inventory changed')
    return keys


def check_expiry(expiry, observed, now, window):
    if (type(expiry) is not int or not now + window < expiry < 253402300800
            or type(observed) not in (int, float) or not now - 86400 < observed <= now):
        raise RuntimeError('unverified or short-lived profile expiry')


def check_staging_expiry(staging, window):
    now = time.time()
    for _, _, expiry, observed, _ in staging:
        check_expiry(expiry, observed, now, window)


def check_pair(profiles, staging=None, prefix=(), *, window=TRANSPORT_WINDOW):
    clients = {p[4] for p in profiles}
    if len(profiles) != 2 or len({p[0] for p in profiles}) != 2 or len(clients) != 2:
        raise RuntimeError('profiles not independent')
    if staging is not None:
        if len(staging) != 2:
            raise RuntimeError('missing credential evidence')
        if staging[0][0] == staging[1][0]:
            raise RuntimeError('duplicate server name')
        for prof, (_, _, _, _, digest) in zip(profiles, staging):
            if hashlib.sha256(_key_bytes(prof[4])).hexdigest() != digest:
                raise RuntimeError('expiry receipt credential mismatch')
    if active_peers(prefix) & clients:
        raise RuntimeError('test key is used by a running VPN')
    if staging is not None:
        check_staging_expiry(staging, window)


def unshare(flags):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(flags):
        raise OSError(ctypes.get_errno(), 'namespace setup failed')


def private_ram():
    before = os.stat('/proc/self/ns/mnt').st_ino
    unshare(0x20000)
    if os.stat('/proc/self/ns/mnt').st_ino == before:
        raise RuntimeError('host mount namespace still active')
    command('mount','--make-rprivate','/')
    command('mount','-t','tmpfs','-o','size=256m,mode=0755,nosuid,nodev,noexec','tmpfs','/tmp')
    meta = os.statvfs('/tmp')
    if (command('stat','-f','-c','%T','/tmp').strip() != 'tmpfs'
            or meta.f_blocks * meta.f_frsize > 256 * 1024 * 1024):
        raise RuntimeError('private RAM limit not verified')
    TMP.mkdir(mode=0o755)
    TMP.chmod(0o755)


def expiry_receipt(path, sources, *, window=TRANSPORT_WINDOW):
    # proton-expiry emits the original basename, not the server label.
    by_name = {Path(source).name: source for source in sources}
    if len(by_name) != len(sources) or not all(by_name):
        raise RuntimeError('missing or duplicate profile basename')
    info = path.lstat()
    uid = int(os.environ.get('SUDO_UID', os.getuid()))
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077
            or info.st_nlink != 1 or not 0 < info.st_size <= 16384):
        raise RuntimeError('invalid private Proton expiry receipt')
    rows = json.loads(_bounded_read(path, info))
    now = time.time()
    if not isinstance(rows, list) or len(rows) != len(sources):
        raise RuntimeError('wrong profile count in expiry receipt')
    checked = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('expiry_evidence'), dict):
            raise RuntimeError('invalid expiry receipt entry')
        name = row.get('profile')
        evidence = row['expiry_evidence']
        expiry = row.get('expires_at')
        observed = evidence.get('observed_at')
        digest = row.get('credential_public_key_sha256')
        if (not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)
                or not isinstance(name, str) or name not in by_name or by_name[name] in checked
                or row.get('status') != 'valid'
                or evidence.get('kind') != 'provider_record'
                or evidence.get('reference') != 'proton-certificate-list'):
            raise RuntimeError('unverified profile expiry')
        check_expiry(expiry, observed, now, window)
        checked[by_name[name]] = (expiry, observed, digest)
    return checked


def stage_profile(index, prof, server, country, expiry, observed):
    # Imported modules and all writable profile state remain in the test boundary.
    from mole_pkg.profiles import ProfileStore, _atomic, load_bundle
    from mole_pkg.providers.proton_profiles import ProvisionedProtonProvider
    from mole_pkg.utils import VPNState

    endpoint, address, private, peer, identity = prof
    root = TMP / f'staged-{index}'
    source, store_root = root / 'input', root / 'profiles'
    root.mkdir(mode=0o700)
    source.mkdir(mode=0o700)
    store_root.mkdir(mode=0o700)
    tag = server.lower().replace('#', '-')
    filename = tag + '.conf'
    normalized = (f'[Interface]\nPrivateKey = {private}\nAddress = {address}\n'
                  f'[Peer]\nPublicKey = {peer}\nEndpoint = {endpoint}:51820\n'
                  'AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n')
    _atomic(source / filename, normalized.encode(), 0)
    _atomic(source / 'manifest.json', dict(schema=1, preferred_id=tag, profiles=[dict(
        id=tag, server_name=server, hostname=tag+'.qa.invalid', country=country, file=filename,
        endpoint_ip=endpoint, endpoint_port=51820, peer_public_key=peer, p2p=True, natpmp=True,
        expires_at=expiry, expiry_evidence=dict(kind='provider_record', observed_at=observed,
                                               reference='proton-certificate-list'))]), 0)
    store = ProfileStore(store_root, os.geteuid())
    revision = store.stage(source / 'manifest.json', time.time())
    record, = load_bundle(store_root, revision, time.time()).profiles
    if (record.credential_public_key != identity or record.expires_at != expiry
            or store.read_activation() is not None or (store_root / 'current.json').exists()):
        raise RuntimeError('staged profile did not retain verified credential metadata')
    conf = SimpleNamespace(proton_profile_dir=str(store_root), proton_failover_enabled=False,
                           proton_failover_cooldown=900, port_forward=True, wg_dns_in_conf=False,
                           wg_conf=str(root / 'mole.conf'), get=lambda key, default: default)
    provider = ProvisionedProtonProvider(conf, VPNState())
    provider._trial_revision = revision

    async def materialize():
        return (await provider.prepare_recovery() and await provider.get_server()
                and await provider.register_wireguard())

    staged = profile(Path(conf.wg_conf)) if asyncio.run(materialize()) else None
    if staged != prof:
        raise RuntimeError('provisioned runtime could not select and materialize staged credential')
    deadline = store.credential_bound(identity)
    if deadline <= time.monotonic() + TRANSPORT_WINDOW:
        raise RuntimeError('staged credential deadline cannot cover the test')
    print(f'pair_{index+1}_staged_verified_expiry=true', flush=True)
    return staged, deadline


def bencode(value):
    if isinstance(value, bytes):
        return str(len(value)).encode()+b':'+value
    if isinstance(value, int):
        return b'i'+str(value).encode()+b'e'
    if isinstance(value, dict):
        return b'd'+b''.join(bencode(k)+bencode(v) for k,v in sorted(value.items()))+b'e'
    raise TypeError('unexpected torrent metadata type')


def specimens():
    fixtures = []
    for n in range(2):
        name = f'mole-test-{n}.bin'
        payload = os.urandom(PAYLOAD)
        pieces = b''.join(hashlib.sha1(payload[i:i+PIECE]).digest() for i in range(0,PAYLOAD,PIECE))
        info = {b'name':name.encode(), b'length':len(payload), b'piece length':PIECE,
                b'pieces':pieces, b'private':1}
        digest = hashlib.sha1(bencode(info)).hexdigest()
        fixtures.append((name, payload, digest, bencode({b'info':info})))
    return fixtures


def packet_relay(first, second):
    try:
        while True:
            for source in select.select([first,second],[],[],1)[0]:
                packet = source.recv(65536)
                if packet:
                    (second if source is first else first).send(packet)
    except OSError:
        return


def begin_tunnel(prof, transport, original_net, parent):
    libc = ctypes.CDLL(None,use_errno=True)
    if libc.prctl(1,int(signal.SIGKILL),0,0,0) or os.getppid() != parent:
        raise RuntimeError('test supervisor lost')
    # These flags isolate the child's routes and resolver mounts.
    unshare(0x40020000)
    if (os.stat('/proc/self/ns/net').st_ino == original_net
            or [x['ifname'] for x in json.loads(command('ip','-j','link','show'))] != ['lo']
            or any(command('ip',f,'route','show','table','all').strip() for f in ('-4','-6'))):
        raise RuntimeError('private network not empty')
    _, address, private, peer, _ = prof
    loop = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    loop.bind(('127.0.0.1',0))
    command('ip','link','set','lo','up')
    command('ip','link','add',DEVICE,'type','wireguard')
    fd=os.memfd_create('mole-live-peer',os.MFD_CLOEXEC)
    try:
        config=(f'[Interface]\nPrivateKey = {private}\n[Peer]\nPublicKey = {peer}\n'
                f'Endpoint = 127.0.0.1:{loop.getsockname()[1]}\nAllowedIPs = 0.0.0.0/0\n')
        os.write(fd,config.encode())
        os.lseek(fd,0,os.SEEK_SET)
        command('wg','setconf',DEVICE,f'/proc/self/fd/{fd}',fds=(fd,))
    finally:
        os.close(fd)
    command('ip','address','add',address,'dev',DEVICE)
    command('ip','link','set',DEVICE,'mtu','1380','up')
    command('ip','route','add','default','dev',DEVICE)
    if command('ip','-6','route','show','default').strip():
        raise RuntimeError('unexpected IPv6 default route')
    loop.connect(('127.0.0.1',int(command('wg','show',DEVICE,'listen-port'))))
    threading.Thread(target=packet_relay,args=(loop,transport),daemon=True).start()
    return loop


def mappings():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((GATEWAY,5351))

        def request(op, data, length):
            for _ in range(3 if op==0 else 1):
                sock.send(data)
                try:
                    result = sock.recv(64)
                    break
                except TimeoutError:
                    continue
            else:
                hs=command('wg','show',DEVICE,'latest-handshakes').split()
                present=len(hs)==2 and int(hs[1])>0
                raise RuntimeError(f'NAT-PMP op {op} timed out; handshake={present}')
            if len(result)<8 or struct.unpack_from('!BB',result)!=(0,128+op):
                raise RuntimeError(f'NAT-PMP op {op} unexpected response')
            code=struct.unpack_from('!H',result,2)[0]
            if code or len(result)!=length:
                raise RuntimeError(f'NAT-PMP op {op} not granted: status={code}')
            return result

        ip = str(ipaddress.IPv4Address(request(0,b'\0\0',12)[8:]))
        if not ipaddress.IPv4Address(ip).is_global:
            raise RuntimeError('nonpublic NAT-PMP exit')
        leases=[]
        for op in (1,2):
            result = request(op,struct.pack('!BBHHHI',0,op,0,0,1,60),16)
            local, port, life = struct.unpack_from('!HHI',result,8)
            if local or not port or life < 30:
                raise RuntimeError('invalid NAT-PMP lease')
            leases.append((port,life))
        if leases[0][0]!=leases[1][0]:
            raise RuntimeError('TCP and UDP assigned different ports')
        handshake = command('wg','show',DEVICE,'latest-handshakes').split()
        if len(handshake)!=2 or not 0 <= time.time()-int(handshake[1]) < 20:
            raise RuntimeError('fresh WireGuard handshake not observed')
        return ip, leases[0][0], min(leases[0][1],leases[1][1])


def resolver_layout():
    if not stat.S_ISREG(Path('/etc/nsswitch.conf').lstat().st_mode):
        raise RuntimeError('unsupported nsswitch layout')
    mode = Path('/etc/resolv.conf').lstat().st_mode
    if stat.S_ISREG(mode):
        return None
    if stat.S_ISLNK(mode):
        link = os.readlink('/etc/resolv.conf')
        for suffix in ('resolvconf/resolv.conf', 'systemd/resolve/resolv.conf',
                       'systemd/resolve/stub-resolv.conf'):
            if link in ('/run/'+suffix, '../run/'+suffix):
                return suffix
    raise RuntimeError('unsupported resolver layout')


def configure_mounts(root):
    suffix = resolver_layout()
    runtime = root/'runtime'
    runtime.mkdir()
    runtime.chmod(0o755)
    # Replace /run even for a regular resolv.conf to hide host resolver sockets.
    resolver = root/'resolv.conf' if suffix is None else runtime/suffix
    if suffix is not None:
        parent = runtime
        for part in Path(suffix).parts[:-1]:
            parent = parent/part
            parent.mkdir()
            parent.chmod(0o755)
    resolver.write_text(client_resolver(GATEWAY))
    resolver.chmod(0o644)
    nss = root/'nsswitch.conf'
    nss.write_text('passwd: files\ngroup: files\nhosts: files dns\n')
    nss.chmod(0o644)
    command('mount','--bind',str(runtime),'/run')
    if suffix is None:
        command('mount','--bind',str(resolver),'/etc/resolv.conf')
    command('mount','--bind',str(nss),'/etc/nsswitch.conf')
    empty=root/'empty'
    empty.mkdir()
    # Keep site-specific data trees hidden without requiring any particular one.
    masks = {'/home', '/var/lib', '/root'}
    system = {'bin', 'boot', 'dev', 'etc', 'lib', 'lib32', 'lib64', 'libx32', 'media', 'mnt',
              'opt', 'proc', 'run', 'sbin', 'srv', 'sys', 'tmp', 'usr', 'var'}
    with os.scandir('/') as entries:
        masks.update(entry.path for entry in entries
                     if entry.name not in system and entry.is_dir(follow_symlinks=False))
    for path in sorted(masks):
        command('mount','--bind',str(empty),path)


def tracker_command(status):
    # /proc lists real, effective, saved and filesystem IDs in that order.
    ids = {}
    for line in status.splitlines():
        fields = line.split()
        if fields and fields[0] in ('Uid:', 'Gid:'):
            if (fields[0] in ids or len(fields) != 5 or not re.fullmatch('[0-9]{1,10}', fields[2])
                    or not 0 < int(fields[2]) < 2**32-1):
                raise RuntimeError('invalid qBittorrent effective identity')
            ids[fields[0]] = fields[2]
    if len(ids) != 2:
        raise RuntimeError('missing qBittorrent effective identity')
    return ('setpriv', '--reuid='+ids['Uid:'], '--regid='+ids['Gid:'], '--clear-groups',
            '--no-new-privs', '--bounding-set=-all', 'getent', 'ahostsv4', TRACKER)


def qbit_session(root, port, items, side):
    conf = root/'qBittorrent/config'
    conf.mkdir(parents=True)
    conf.joinpath('qBittorrent.conf').write_text(
        PRIVATE_SESSION + '[Preferences]\nWebUI\\Address=127.0.0.1\nWebUI\\LocalHostAuth=false\n')
    xdg = root/'xdg'
    xdg.mkdir(mode=0o700)
    dest = root/'data'
    dest.mkdir()
    name,payload,_,_=items[side]
    dest.joinpath(name).write_bytes(payload)
    for path in (conf.parent,conf,conf/'qBittorrent.conf',dest,dest/name,xdg):
        os.chown(path,UID,UID)
    env = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':str(root),'TMPDIR':str(root),
           'XDG_RUNTIME_DIR':str(xdg),'LANG':'C','QT_QPA_PLATFORM':'offscreen'}
    launcher = ('setpriv','--reuid='+str(UID),'--regid='+str(UID),'--clear-groups','--no-new-privs',
                '--bounding-set=-all','--pdeathsig','KILL','qbittorrent-nox',
                '--confirm-legal-notice',f'--profile={root}',f'--webui-port={PORT}',f'--torrenting-port={port}')
    proc = subprocess.Popen(launcher,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return proc,dest


def put_json(sock,value):
    sock.sendall(json.dumps(value,separators=(',',':')).encode())


def recv_json(sock):
    return json.loads(sock.recv(65536))


def worker(control, transport, prof, side, items, root_net, parent):
    stage='resolver'
    proc=None
    try:
        resolver_layout()
        stage='isolated-tunnel'
        loop=begin_tunnel(prof,transport,root_net,parent)
        stage='forward-lease'
        ip,port,lifetime=mappings()
        lease_deadline=time.monotonic()+lifetime
        stage='resolver'
        root=TMP/str(side)
        root.mkdir(mode=0o755)
        root.chmod(0o755)
        configure_mounts(root)
        stage='disposable-qbittorrent'
        proc,dest=qbit_session(root,port,items,side)
        base=f'http://127.0.0.1:{PORT}/api/v2/'
        session=requests.Session()
        session.trust_env=False

        def api(method,path,**kwargs):
            reply=session.request(method,base+path,timeout=2,**kwargs)
            if not reply.ok:
                raise RuntimeError(f'qBittorrent HTTP {reply.status_code}')
            return reply

        end=time.monotonic()+8
        while time.monotonic()<end and proc.poll() is None:
            try:
                api('GET','app/version')
                break
            except requests.ConnectionError:
                time.sleep(.15)
        else:
            raise RuntimeError('test qBittorrent did not become ready')
        stage='qbittorrent-resolver'
        for ns in ('net','mnt'):
            if os.stat(f'/proc/{proc.pid}/ns/{ns}').st_ino != os.stat(f'/proc/self/ns/{ns}').st_ino:
                raise RuntimeError('test qBittorrent namespace mismatch')
        status = Path(f'/proc/{proc.pid}/status').read_text()
        answers = command(*tracker_command(status), timeout=5)
        if not any(ipaddress.IPv4Address(line.split()[0]).is_global for line in answers.splitlines()):
            raise RuntimeError('tracker has no IPv4 answer')
        stage='disposable-qbittorrent'
        prefs={'listen_port':port,'upnp':False,'random_port':False,'dht':False,'pex':False,
               'lsd':False,'up_limit':524288,'dl_limit':524288,'bittorrent_protocol':0}
        api('POST','app/setPreferences',data={'json':json.dumps(prefs)})
        actual=api('GET','app/preferences').json()
        if any(actual.get(k)!=v for k,v in prefs.items() if k!='random_port'):
            raise RuntimeError('test qBittorrent settings not confirmed')
        for name,_,_,torrent in items:
            api('POST','torrents/add',data={'savepath':str(dest),'stopped':'false'},
                files={'torrents':(name+'.torrent',torrent,'application/x-bittorrent')})
        own,other=items[side],items[1-side]
        while time.monotonic()<end+3:
            table={r['hash']:r for r in api('GET','torrents/info').json()}
            if own[2] in table and other[2] in table and table[own[2]]['progress']==1:
                break
            time.sleep(.15)
        else:
            raise RuntimeError('synthetic torrent seed did not become ready')
        for flag in ('-ltpn','-lunp'):
            found=command('ss','-H',flag)
            if not any(f':{port} ' in line and f'pid={proc.pid},' in line for line in found.splitlines()):
                raise RuntimeError('leased listener not owned by the test qBittorrent')
        put_json(control,{'ready':True,'public_ip':ip,'port':port,'dns':True})
        stage='synthetic-transfer'
        remote=recv_json(control)
        if remote.get('stop'):
            return 0
        peer_ip=str(ipaddress.IPv4Address(remote['ip']))
        peer_port=int(remote['port'])
        if not 1<=peer_port<=65535 or ip==peer_ip:
            raise RuntimeError('peer egress not distinct')
        api('POST','torrents/addPeers',data={'hashes':other[2],'peers':f'{peer_ip}:{peer_port}'})
        seen={}
        while time.monotonic()<min(lease_deadline-6,end+32):
            seen={r['hash']:r for r in api('GET','torrents/info').json()}
            if (seen[other[2]]['progress']==1 and seen[other[2]]['downloaded']>=PAYLOAD
                    and seen[own[2]]['uploaded']>=PAYLOAD):
                break
            time.sleep(.25)
        down=seen.get(other[2],{}).get('downloaded',0)
        up=seen.get(own[2],{}).get('uploaded',0)
        received=dest/other[0]
        matches=(received.is_file() and received.stat().st_size==PAYLOAD
                 and hashlib.sha256(received.read_bytes()).digest()==hashlib.sha256(other[1]).digest())
        put_json(control,{'downloaded':down,'uploaded':up,'verified_file':matches})
        recv_json(control)
        loop.close()
        return 0
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError,requests.RequestException) as exc:
        detail=str(exc) if type(exc) is RuntimeError else type(exc).__name__
        with suppress(OSError):
            put_json(control,{'error':stage,'detail':detail})
        return 2
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise socket.timeout()
    return remaining


def _tcp_proof(endpoint, header, evidence):
    deadline = time.monotonic() + 4
    evidence['tcp'] = 'connect'
    with socket.create_connection(endpoint, timeout=4) as probe:
        evidence['tcp'] = 'send'
        probe.settimeout(_remaining(deadline))
        probe.sendall(header + os.urandom(20))
        evidence['tcp'] = 'wait_reply'
        reply = b''
        while len(reply) < 68:
            probe.settimeout(_remaining(deadline))
            chunk = probe.recv(68 - len(reply))
            if not chunk:
                evidence['tcp'] = 'partial_reply' if reply else 'peer_closed'
                return
            reply += chunk
        if reply[:20] != header[:20] or reply[28:48] != header[28:48]:
            evidence['tcp'] = 'wrong_handshake'
            return
        evidence['tcp'] = 'matched'
        # Drain the fixture's bitfield on half-close instead of resetting a
        # connection with unread data. Closing must not extend the proof budget.
        probe.shutdown(socket.SHUT_WR)
        end = min(deadline, time.monotonic() + 1)
        for _ in range(4):
            probe.settimeout(_remaining(end))
            if not probe.recv(4096):
                evidence['tcp_closed'] = True
                break


_UTP = struct.Struct('!BBHIIIHH')


def _utp_packet(kind, conn, seq, ack=0, peer_ts=None):
    stamp = (time.monotonic_ns() // 1000) & 0xffffffff
    delay = 0 if peer_ts is None else (stamp - peer_ts) & 0xffffffff
    return _UTP.pack(kind, 0, conn & 0xffff, stamp, delay, 65535, seq & 0xffff, ack)


def _udp_proof(endpoint, evidence):
    start = time.monotonic()
    deadline = start + 3
    conn, seq = secrets.randbits(16), secrets.randbits(16)
    syn = _utp_packet(0x41, conn, seq)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(endpoint)
        # BEP 29: resend the same SYN after one second, then wait two.
        for attempt, end in enumerate((start + 1, deadline), 1):
            evidence.update(udp_attempts=attempt, udp='send')
            probe.settimeout(_remaining(end))
            probe.send(syn)
            evidence['udp'] = 'wait_ack'
            try:
                probe.settimeout(_remaining(end))
                response = probe.recv(256)
            except socket.timeout:
                continue
            if len(response) < _UTP.size:
                evidence['udp'] = 'short_ack'
                return
            kind, _, tag, ts, _, _, remote_seq, ack = _UTP.unpack_from(response)
            if (kind, tag, ack) != (0x21, conn, seq):
                evidence['udp'] = 'wrong_ack'
                return
            evidence['udp'] = 'matched'
            # Close this test stream on its send ID; a FIN isn't a SYN proof.
            probe.settimeout(_remaining(deadline))
            probe.send(_utp_packet(0x11, conn+1, seq+1, (remote_seq-1) & 0xffff, ts))
            close_deadline = min(deadline, time.monotonic() + .6)
            while True:
                probe.settimeout(_remaining(close_deadline))
                close = probe.recv(256)
                if len(close) < _UTP.size:
                    return
                kind, _, tag, ts, _, _, remote_seq, ack = _UTP.unpack_from(close)
                if (kind, tag, ack) == (0x21, conn, seq):
                    # A retransmitted SYN may have elicited a second ACK.
                    continue
                if (kind, tag, ack) == (0x11, conn, (seq+1) & 0xffff):
                    probe.settimeout(_remaining(close_deadline))
                    probe.send(_utp_packet(0x21, conn+1, seq+2, remote_seq, ts))
                    evidence['udp_closed'] = True
                return


def inbound(public, torrent_hash, *, evidence=None):
    endpoint = public['public_ip'], public['port']
    header = b'\x13BitTorrent protocol' + bytes(8) + bytes.fromhex(torrent_hash)
    result = dict(tcp='connect', udp='connect', udp_attempts=0,
                  tcp_closed=False, udp_closed=False)
    with suppress(OSError):
        _tcp_proof(endpoint, header, result)
    with suppress(OSError):
        _udp_proof(endpoint, result)
    if evidence is not None:
        evidence.update(result)
    return result['tcp'] == 'matched', result['udp'] == 'matched'


def validate_labels(entries):
    # Keep the offline preflight usable under -I, before loading Mole.
    if any(not re.fullmatch(r'[A-Z]{2}(?:-[A-Z0-9]+)*#[0-9]+', name)
           or not re.fullmatch(r'[A-Z]{2}', country) for name, country, _ in entries):
        raise RuntimeError('invalid profile labels')


def run_staged(receipt, args):
    entries = (args[:3], args[3:])
    validate_labels(entries)
    checked = expiry_receipt(receipt, [path for _, _, path in entries])
    profiles = [profile(Path(path), checked[path][1]) for _, _, path in entries]
    staging = [(name, country, *checked[path]) for name, country, path in entries]
    return run_pair(profiles, staging)


def run_pair(profiles, staging=None):
    resolver_layout()
    before=root_snapshot()
    check_pair(profiles, staging)
    original_net=os.stat('/proc/self/ns/net').st_ino
    private_ram()
    if staging is not None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        staged = [stage_profile(i, prof, *metadata[:-1])
                  for i, (prof, metadata) in enumerate(zip(profiles, staging))]
        profiles, deadlines = zip(*staged)
    fixtures=specimens()
    if staging is not None:
        check_staging_expiry(staging, TRANSPORT_WINDOW)
        if min(deadlines) <= time.monotonic() + TRANSPORT_WINDOW:
            raise RuntimeError('staged credential deadline cannot cover the test')
    outer=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in profiles]
    buses=[socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM) for _ in profiles]
    controls=[socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET) for _ in profiles]
    pids=[]
    result=False
    try:
        for n,prof in enumerate(profiles):
            outer[n].connect((prof[0],51820))
        parent=os.getpid()
        for i,prof in enumerate(profiles):
            pid=os.fork()
            if pid==0:
                for n in range(len(profiles)):
                    outer[n].close()
                    for pair in (buses[n],controls[n]):
                        pair[0].close()
                        if n!=i:
                            pair[1].close()
                os._exit(worker(controls[i][1],buses[i][1],prof,i,fixtures,original_net,parent))
            pids.append(pid)
        for i,peer in enumerate(outer):
            buses[i][1].close()
            controls[i][1].close()
            controls[i][0].settimeout(48)
            threading.Thread(target=packet_relay,args=(peer,buses[i][0]),daemon=True).start()
        peers=[recv_json(control[0]) for control in controls]
        for i,peer in enumerate(peers):
            if not peer.get('ready'):
                print(f'pair_{i+1}_stopped={peer.get("error","unknown")} {peer.get("detail","")}',flush=True)
        if not all(p.get('ready') for p in peers):
            return False
        print('both_pairs_tracker_dns_and_qbittorrent_leased_listeners=pass',flush=True)
        local=command('curl','--noproxy','*','--ipv4','--fail','--silent',
                      '--max-time','5','https://api.ipify.org',timeout=7).strip()
        if not ipaddress.IPv4Address(local).is_global or len({local,peers[0]['public_ip'],peers[1]['public_ip']})!=3:
            raise RuntimeError('WAN probe and tunnel egresses not distinct')
        for i,control in enumerate(controls):
            peer=peers[1-i]
            put_json(control[0],{'ip':peer['public_ip'],'port':peer['port']})
        wire=[inbound(p,fixtures[i][2]) for i,p in enumerate(peers)]
        movement=[recv_json(c[0]) for c in controls]
        result=True
        for i,(p,(tcp,udp),move) in enumerate(zip(peers,wire,movement)):
            movement_ok=(move.get('uploaded',0)>=PAYLOAD and move.get('downloaded',0)>=PAYLOAD
                         and move.get('verified_file') is True)
            summary={'tracker_dns':p['dns'],'inbound_tcp':tcp,'inbound_udp':udp,
                     'upload_bytes':move.get('uploaded',0),'download_bytes':move.get('downloaded',0),
                     'sha256_verified':move.get('verified_file',False)}
            if 'error' in move:
                summary['error']=move['error']
                summary['detail']=move.get('detail')
            print(f'pair_{i+1}='+json.dumps(summary,sort_keys=True),flush=True)
            result &= tcp and udp and movement_ok
        return result
    finally:
        for ctrl in controls:
            with suppress(OSError):
                put_json(ctrl[0],{'stop':True})
        deadline=time.monotonic()+5
        for pid in pids:
            while time.monotonic()<deadline:
                if os.waitpid(pid,os.WNOHANG)[0]:
                    break
                time.sleep(.1)
            else:
                with suppress(ProcessLookupError):
                    os.kill(pid,signal.SIGKILL)
                os.waitpid(pid,0)
        for sock in outer+[s for pair in buses+controls for s in pair]:
            sock.close()
        same=root_snapshot()==before
        print('production_units_links_routes_and_named_namespaces_unchanged='+str(same).lower(),flush=True)
        print('temporary_pair_processes_reaped=true',flush=True)
        if not same:
            raise RuntimeError('production snapshot changed during test')


if __name__=='__main__':
    if os.geteuid()!=0:
        raise SystemExit('requires explicitly authorized root live test')
    try:
        if len(sys.argv)==4 and sys.argv[1]=='--authorized-bounded-live':
            ok=run_pair([profile(Path(x)) for x in sys.argv[2:]])
        elif len(sys.argv)==9 and sys.argv[1]=='--authorized-staged-live':
            ok=run_staged(Path(sys.argv[2]), sys.argv[3:])
        else:
            raise RuntimeError('two explicitly authorized profiles required')
    except (OSError,ValueError,KeyError,RuntimeError,configparser.Error,subprocess.SubprocessError) as err:
        msg=str(err) if type(err) is RuntimeError else type(err).__name__
        print('test_stopped='+msg,flush=True)
        ok=False
    raise SystemExit(0 if ok else 1)
