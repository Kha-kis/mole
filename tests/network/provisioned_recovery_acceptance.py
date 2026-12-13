"""Explicit synthetic profile/gate acceptance; never uses production profiles."""
import argparse
import asyncio
import importlib.abc
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def provider_fixture():
    raw = sys.stdin.read(65537)
    if len(raw) > 65536:
        raise ValueError('invalid synthetic request')
    request = json.loads(raw)
    run = Path(request['run_dir'])
    if not (run / 'LIFECYCLE.md').is_file() or run.stat().st_uid != os.geteuid():
        raise ValueError('owned QA lifecycle required')

    class NoAccounts(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, *args):
            if fullname == 'proton' or fullname.startswith('proton.') or fullname == 'mole_pkg.providers.proton':
                raise AssertionError('account dependency attempted')
    sys.meta_path.insert(0, NoAccounts())

    def audit(event, values):
        if event == 'socket.connect' and isinstance(values[1], tuple):
            raise AssertionError('network call attempted in local preparation')
        if event == 'open' and isinstance(values[0], str) and Path(values[0]).name in (
                'proton_session.json', 'proton_certificate.json'):
            raise AssertionError('account state read attempted')
    sys.addaudithook(audit)
    from mole_pkg.config import Config
    from mole_pkg.mole import get_vpn_provider
    from mole_pkg.profiles import ProfileStore
    from mole_pkg.utils import VPNState

    def private(path, content):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as handle:
            handle.write(content)

    with tempfile.TemporaryDirectory(prefix='profile-component-', dir=str(run / 'tmp')) as directory:
        base = Path(directory)
        store_root = base / 'store'
        store_root.mkdir(mode=0o700)
        expiry = time.time() + 600
        rows = []
        for index, address in enumerate(('8.8.8.8', '8.8.4.4'), 1):
            name = 'record' + str(index)
            private(base / (name + '.conf'), '[Interface]\nPrivateKey = ' + request['private_key'] +
                '\nAddress = 192.0.2.1/32\n[Peer]\nPublicKey = ' + request['peer_key'] +
                '\nEndpoint = ' + address + ':51820\nAllowedIPs = 0.0.0.0/0\n')
            rows.append(dict(id=name, server_name='US#' + str(index), hostname='fixture.example.org',
                country='US', file=name + '.conf', endpoint_ip=address, endpoint_port=51820,
                peer_public_key=request['peer_key'], expires_at=expiry, p2p=True, natpmp=True,
                expiry_evidence=dict(kind='operator_attested', observed_at=time.time(), reference='synthetic')))
        path = base / 'manifest.json'
        private(path, json.dumps(dict(schema=1, preferred_id='record1', profiles=rows)))
        store = ProfileStore(store_root, os.geteuid())
        revision = store.stage(path, time.time())
        store.request_activation(revision, 0)
        pending = store.begin_activation(store.read_activation())
        store.finish_activation(pending, True, 'record1', 'accepted')
        config = Config('/nonexistent')
        config._data.update(VPN_PROVIDER='proton', PROTON_CONNECTION_MODE='provisioned',
            PROTON_PROFILE_DIR=str(store_root), STATE_DIR=str(base), WG_CONF=str(base / 'mole.conf'),
            PROTON_FAILOVER_ENABLED='true', PROTON_FAILOVER_SERVERS='US#1,US#2', PORT_FORWARD='false')
        async def exercise():
            provider = get_vpn_provider(config, VPNState())
            assert await provider.prepare_recovery()
            assert await provider.get_server()
            first = dict(provider._selected_server)
            assert await provider.register_wireguard()
            provider.record_server_failure('transport')
            assert await provider.get_server()
            assert provider._selected_server['name'] == 'US#2'
            assert await provider.restore_server(first)
            return dict(candidate=first, account_independent_preparation=True,
                        approved_alternative=True, lease_and_client_acceptance='separate_tests')
        print(json.dumps(asyncio.run(exercise()), allow_nan=False))


def profile_factory(private_key, peer_key, run):
    from mole_pkg.validation import Attempt
    from mole_pkg.utils import _process_identity
    owner = run.stat()
    def drop_owner():
        if os.geteuid() == 0:
            os.setgroups([])
            os.setgid(owner.st_gid)
            os.setuid(owner.st_uid)
    result = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--provider-fixture'],
        input=json.dumps(dict(run_dir=str(run), private_key=private_key, peer_key=peer_key)),
        capture_output=True, text=True, timeout=15, preexec_fn=drop_owner,
        env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', PYTHONDONTWRITEBYTECODE='1'))
    if result.returncode:
        raise RuntimeError('synthetic local provider preparation failed')
    proof = json.loads(result.stdout)
    if proof.get('account_independent_preparation') is not True or proof.get('approved_alternative') is not True:
        raise RuntimeError('synthetic preparation proof missing')
    return Attempt(_process_identity(os.getpid()), 1, secrets.token_hex(32),
                   proof['candidate'], 'a' * 64, time.monotonic() + 300,
                   credential_deadline=time.monotonic() + 600)


def main():
    if sys.argv[1:] == ['--provider-fixture']:
        provider_fixture()
        return
    parser = argparse.ArgumentParser(description='Synthetic local-provider and profile-grant packet checks')
    parser.add_argument('--run-dir', type=Path, required=True)
    parser.add_argument('--synthetic-only', action='store_true', required=True)
    parser.add_argument('--preflight-only', action='store_true')
    args = parser.parse_args()
    from mole_pkg.profiles import _private_directory
    owner = args.run_dir.stat().st_uid
    for path in (args.run_dir, args.run_dir / 'tmp', args.run_dir / 'evidence'):
        _private_directory(path, owner)
    import validated_recovery_acceptance as common
    common.preflight(args.run_dir)
    if args.preflight_only:
        print(json.dumps(dict(preflight='passed', mutations=False)))
        return
    # Reuse topology/negative controls, but exercise profile candidates and the
    # credential-capped kernel timer. This is not full daemon/live acceptance.
    common.main(profile_factory=profile_factory)


if __name__ == '__main__':
    main()
