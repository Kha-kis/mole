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


async def trial_packets(common, name, peer, group, value, processes):
    from dataclasses import replace
    from mole_pkg.network import TrialScope, ValidationGate

    gate = ValidationGate(name, '198.51.100.10/32')
    scope = TrialScope(group, (('192.0.2.2', 13001),), (('192.0.2.2', 13002),), 53, 443)
    child = group / 'trial-child'
    child.mkdir(mode=0o700)
    children = []

    def client(namespace, uid, kind, port, *, cgroup=None, connects=True, **request):
        process = common.spawn(namespace, common.CLIENT, uid)
        processes.append(process)
        if common.line(process) != 'waiting':
            raise RuntimeError('trial client did not reach its socket barrier')
        if cgroup is not None:
            (cgroup / 'cgroup.procs').write_text(str(process.pid))
        if cgroup == child:
            children.append(process)
        expected = 'ready' if connects else 'connect_failed'
        if common.release(process, kind=kind, port=port, **request) != expected:
            raise RuntimeError('unexpected trial connection result')
        return process

    def evidence(round_):
        return dict(attempt=value.to_dict(), round_id=round_.id, allowed=True,
                    authorization_deadline=time.monotonic() + 120,
                    transport_deadline=time.monotonic() + 120)

    def packets(clients, expected):
        for process in clients:
            common.send(process, expected)

    async def authorize():
        round_ = await gate.prepare_round(value)
        await gate.authorize(value, round_, evidence(round_))
        if await gate.verify_open(value) or not await gate.verify_trial(value):
            raise RuntimeError('restricted authorization read back as workload-open')
        return round_

    try:
        # Establish both original directions before the trial guard exists.
        await gate.quarantine(value)
        ordinary = await gate.prepare_round(value)
        await gate.authorize(value, ordinary, evidence(ordinary))
        workloads = [client(name, uid, proto, port) for uid in (0, 65534)
                     for proto, port in (('tcp', 13002), ('udp', 13001))]
        workloads += [client(name + '-c', 0, 'udp', 13001),
                      client(peer, 0, 'tcp', 13002, address='192.0.2.1')]
        loop_dns = client(name, 65534, 'udp', 53, address='127.0.0.1')
        host_dns = client(peer, 0, 'udp', 53, address='198.51.100.1', source='198.51.100.10')
        loop_proxy = client(name, 65534, 'tcp', 443, address='127.0.0.1')
        host_proxy = client(peer, 0, 'tcp', 443, address='198.51.100.1', source='198.51.100.10')
        management = client(peer, 0, 'tcp', 13002, address='198.51.100.1', source='198.51.100.10')
        relays = [loop_dns, host_dns, loop_proxy, host_proxy]
        packets(workloads + relays + [management], True)

        await gate.quarantine(None, trial=scope)
        packets([workloads[1]] + relays, False)
        packets([management], True)
        await gate.quarantine(value, trial=scope)
        await authorize()
        service = [client(name, 0, 'tcp', 13002, cgroup=group),
                   client(name, 0, 'udp', 13001, cgroup=group)]
        service_dns = client(name, 0, 'udp', 53, cgroup=group, address='127.0.0.1')
        sibling_target = client(name, 0, 'udp', 53, cgroup=group)
        descendant = client(name, 65534, 'udp', 13001, cgroup=child)
        descendant_dns = client(name, 65534, 'udp', 53, cgroup=child, address='127.0.0.1')
        packets(service + [service_dns, management], True)
        packets(workloads + relays + [sibling_target, descendant, descendant_dns], False)
        client(name, 65534, 'tcp', 443, address='127.0.0.1', connects=False)
        client(peer, 0, 'tcp', 443, address='198.51.100.1', source='198.51.100.10', connects=False)

        # A successful promotion must change only rules, not grant/fence sets.
        original_command = gate._command
        mutations = []
        dry_runs = []
        async def observe(script, **kwargs):
            (dry_runs if kwargs.get('check') else mutations).append(script)
            return await original_command(script, **kwargs)
        gate._command = observe
        if await gate.promote(value, current_check=lambda: False):
            raise RuntimeError('stale trial promoted')
        packets([service[1], loop_dns, host_dns], False)
        if not await gate.verify_closed(value):
            raise RuntimeError('stale promotion did not leave quarantine closed')
        await authorize()
        table = gate._table
        async def truncated_readback():
            gate._table = table
            return [entry for entry in await table() if entry.get('chain', {}).get('name') != 'trial_in']
        gate._table = truncated_readback
        if await gate.verify_trial(value) or not await gate.verify_closed(value):
            raise RuntimeError('malformed trial readback did not close the gate')

        await authorize()
        async def reject_promotion(script, **kwargs):
            if not kwargs.get('check') and f'add rule {gate.TABLE} workload' in script:
                script += f'add rule {gate.TABLE} missing_chain accept\n'
            return await original_command(script, **kwargs)
        gate._command = reject_promotion
        try:
            await gate.promote(value, current_check=lambda: True)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('invalid promotion unexpectedly committed')
        if not await gate.verify_closed(value):
            raise RuntimeError('failed promotion did not close the gate')
        packets([service[1], loop_dns], False)

        gate._command = observe
        await authorize()
        mutations.clear()
        dry_runs.clear()
        if not await gate.promote(value, current_check=lambda: True):
            raise RuntimeError('current trial did not promote')
        if (len(mutations) != 1 or dry_runs != mutations or any(' set ' in line or ' element ' in line
                                      for line in mutations[0].splitlines()) or
                await gate.verify_trial(value) or not await gate.verify_open(value)):
            raise RuntimeError('promotion did not reuse the existing timer pair')
        # Established TCP may have backed off while blocked; fresh connections
        # prove the promoted rule, and UDP proves the same existing sockets work.
        opened = [client(name, 0, 'tcp', 13002), client(name, 65534, 'tcp', 13002)]
        packets(opened + [workloads[1], workloads[3], workloads[4], loop_dns, host_dns], True)
        await gate.revoke(value)
        packets([workloads[1], service[1], loop_dns, host_dns], False)
        if not await gate.verify_closed(value):
            raise RuntimeError('revoke did not restore the trial guard')

        # An out-of-process controller installs the grant, then dies without
        # cleanup. The deliberately short phase fence governs both grant lanes.
        phase = time.monotonic() + 14
        await gate.quarantine(value, trial=replace(scope, deadline=phase))
        timed = await gate.prepare_round(value)
        if timed.acknowledged_mono + timed.fence_max_ttl >= phase:
            raise RuntimeError('phase did not cap the kernel fence')
        await gate.prepare_probe(value, timed, child, [{'ip': '192.0.2.2'}])
        probe = client(name, 65534, 'tcp', 443, cgroup=child)
        controller_code = ('import json,subprocess,sys,time; '
            'subprocess.run(["nsenter","--net=/run/netns/"+sys.argv[1],"--","nft","-f","-"],'
            'input=json.loads(sys.stdin.readline()).encode(),check=True); '
            'print("OPEN",flush=True); time.sleep(300)')
        controller = subprocess.Popen([sys.executable, '-B', '-c', controller_code, name],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=True)
        processes.append(controller)
        controller.stdin.write(json.dumps(gate.grant_rules(timed)) + '\n')
        controller.stdin.flush()
        if common.line(controller) != 'OPEN':
            raise RuntimeError('trial controller did not grant')
        packets([probe, service[1], management], True)
        common.stop(controller)
        processes.remove(controller)
        await asyncio.sleep(max(0, timed.acknowledged_mono + timed.fence_max_ttl + .2 - time.monotonic()))
        packets([probe, service[1], workloads[1], workloads[4], loop_dns, host_dns], False)
        packets([management], True)
        if await gate.promote(value, current_check=lambda: True):
            raise RuntimeError('expired fence promoted')
        return dict(scoped_tcp_udp='passed', root_nobody_forward_ingress='denied',
                    established_dns_proxy='denied', host_management='passed',
                    promote_and_revoke='passed', malformed_readback_and_mutation='closed',
                    controller_death_phase_expiry='kernel_enforced')
    finally:
        for process in children:
            common.stop(process)
            processes.remove(process)
        child.rmdir()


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
    original_observer = common.observer_matrix
    async def observer_with_trial(name, peer, group, gate, attempt, processes, run, echo):
        trial = await trial_packets(common, name, peer, group, attempt, processes)
        await gate.quarantine(attempt)
        results = await original_observer(name, peer, group, gate, attempt, processes, run, echo)
        results['restricted_activation'] = trial
        return results
    common.observer_matrix = observer_with_trial
    common.main(profile_factory=profile_factory)


if __name__ == '__main__':
    main()
