"""Use only inside the disconnected tmpfs fixture, before either unit starts."""
import asyncio
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace


def _preflight():
    """Test both named handles and a process-only namespace without an uplink."""
    from live_transport_probe import command, check_pair

    keys = [command('wg', 'genkey') for _ in range(2)]
    identities = [command('wg', 'pubkey', user_input=key).strip() for key in keys]
    candidates = [(addr, None, None, None, identity)
                  for addr, identity in zip(('192.0.2.2', '192.0.2.6'), identities)]
    check_pair(candidates)
    command('ip', 'netns', 'add', 'mole-i-probe')
    process = subprocess.Popen(['unshare', '--net', '--', 'sh', '-c', 'echo OK; exec sleep 45'],
                               text=True, stdout=subprocess.PIPE)
    try:
        assert process.stdout.readline().strip() == 'OK'
        for path, key in zip(('/run/netns/mole-i-probe', f'/proc/{process.pid}/ns/net'), keys):
            enter = ('nsenter', '--net=' + path, '--')
            command(*enter, 'ip', 'link', 'add', 'qa-wg', 'type', 'wireguard')
            command(*enter, 'wg', 'set', 'qa-wg', 'private-key', '/dev/fd/0', user_input=key)
            try:
                check_pair(candidates)
            except RuntimeError as error:
                assert str(error) == 'test key is used by a running VPN'
            else:
                raise AssertionError('preflight allowed a duplicate client')
            command(*enter, 'ip', 'link', 'del', 'qa-wg')
            check_pair(candidates)
    finally:
        process.terminate()
        process.wait(timeout=4)
        process.stdout.close()
        command('ip', 'netns', 'del', 'mole-i-probe')
    print('Preflight rejected both named and process-only active clients', flush=True)


def run():
    from mole_pkg.config import Config
    from mole_pkg.instance import named_lock
    from mole_pkg.network import async_disconnect_vpn
    from mole_pkg.providers.proton_profiles import ProvisionedProtonProvider
    from mole_pkg.utils import VPNState

    assert Path('/proc/self/uid_map').read_text().split()[1] != '0'
    assert not Path('/home').exists() and not Path('/run/docker.sock').exists()
    assert Path('/etc/systemd/system/mole-qa.target').is_file()
    assert not subprocess.check_output(['ip', 'route', 'show', 'default'], timeout=3)
    assert os.geteuid() == 0
    _preflight()
    root = Path('/run/mole-instances')
    root.mkdir(mode=0o700, exist_ok=True)
    # Distinct state and locks, same synthetic input bundle. No key leaves this lab.
    def fixture(name):
        directory = Path('/etc/mole/instances') / ('claim-' + name)
        directory.mkdir(mode=0o700)
        config = directory / 'config'
        shutil.copy2(directory.parent / name / 'config', config)
        scoped = Config(str(config))
        scoped.instance.state_dir.mkdir(mode=0o700)
        shutil.copytree('/var/lib/mole-instances/alpha/profiles', scoped.proton_profile_dir)
        return scoped

    one, two = fixture('alpha'), fixture('beta')
    first = ProvisionedProtonProvider(one, VPNState())
    second = ProvisionedProtonProvider(two, VPNState())
    for provider in (first, second):
        provider._trial_revision = first.store.read_activation().revision

    async def select(provider):
        assert await provider.prepare_recovery()
        assert await provider.get_server()
        return await provider.register_wireguard()

    async def verify():
        from mole_pkg.client_claims import _check_existing, standalone_client
        from live_transport_probe import command

        custom = 'custom-legacy'
        key = command('wg', 'genkey')
        public = command('wg', 'pubkey', user_input=key).strip()
        command('ip', 'netns', 'add', custom)
        try:
            enter = ('nsenter', '--net=/run/netns/' + custom, '--')
            command(*enter, 'ip', 'link', 'add', 'mole', 'type', 'wireguard')
            command(*enter, 'wg', 'set', 'mole', 'private-key', '/dev/fd/0', user_input=key)
            try:
                await _check_existing(one.instance, public)
            except RuntimeError as error:
                assert str(error) == 'client identity unavailable'
            else:
                raise AssertionError('missed an active custom legacy client')
        finally:
            command('ip', 'netns', 'del', custom)
        placeholder = Path('/run/netns/mole-i-unfinished')
        placeholder.touch(mode=0o600)
        try:
            await _check_existing(one.instance, public)
        finally:
            placeholder.unlink()
        # Exercise the real boot-local ledger while the standalone link is
        # absent between down and up. Keep the unnamed store independent.
        legacy_file = root / 'standalone-config'
        legacy_file.write_text('VPN_PROVIDER=proton\nPROTON_CONNECTION_MODE=provisioned\n'
                               f'NETNS_NAME={custom}\nWG_CONF={root}/mole.conf\n'
                               f'PROTON_PROFILE_DIR={root}/standalone-profiles\n')
        legacy = Config(str(legacy_file))
        shutil.copytree(one.proton_profile_dir, legacy.proton_profile_dir)
        legacy_provider = ProvisionedProtonProvider(legacy, VPNState())
        legacy_provider._trial_revision = first._trial_revision
        command('ip', 'netns', 'add', custom)
        try:
            with standalone_client(legacy):
                assert await select(legacy_provider)
                selected_key = legacy_provider._selected_server['credential_public_key']
                await async_disconnect_vpn(legacy, keep=selected_key)
                assert not await select(first), 'named pair took a renewing standalone identity'
                await async_disconnect_vpn(legacy)
                print('Standalone reservation held through renewal and released after down', flush=True)
        finally:
            command('ip', 'netns', 'del', custom)
        # Slow unrelated link setup must not exhaust the admission budget.
        with named_lock(root, 'network.lock'):
            await asyncio.wait_for(_check_existing(one.instance, 'unused'), timeout=2)
        selected = await asyncio.gather(select(first), select(second))
        assert sum(selected) == 1, 'both stores accepted the same client identity'
        winner, loser = (first, second) if selected[0] else (second, first)
        assert not Path(loser.config.wg_conf).exists()
        assert await winner.register_wireguard()
        assert not await loser.register_wireguard()
        # This namespace has no uplink or keys. The real wg-quick command must
        # report its failure and cannot free the reservation while the link exists.
        handle = winner.config.instance.handoff
        handle.touch(mode=0o600)
        subprocess.run(['unshare', '--net=' + str(handle), '--', 'true'], check=True, timeout=4)
        prefix = ['nsenter', '--net=' + str(handle), '--']
        subprocess.run(prefix + ['ip', 'link', 'add', 'mole', 'type', 'wireguard'],
                       check=True, timeout=4)
        missing = SimpleNamespace(netns=winner.config.netns, instance=winner.config.instance,
                                  wg_conf='/run/no-such-config/mole.conf')
        try:
            await async_disconnect_vpn(missing)
        except RuntimeError:
            pass
        else:
            raise AssertionError('failed teardown reported success')
        assert not await loser.register_wireguard()
        await async_disconnect_vpn(winner.config)
        await async_disconnect_vpn(winner.config)  # Verified absence is idempotent.
        assert await loser.register_wireguard()
        assert not await winner.register_wireguard()
        # The losing process took over the claim but never started a tunnel.
        other = loser.config.instance.handoff
        other.touch(mode=0o600)
        subprocess.run(['unshare', '--net=' + str(other), '--', 'true'], check=True, timeout=4)
        await async_disconnect_vpn(loser.config)

    with named_lock(one.instance.state_dir, 'daemon.lock'), named_lock(two.instance.state_dir, 'daemon.lock'):
        asyncio.run(verify())
    print('Concurrent duplicate rejected; failed down retained identity; verified down freed it', flush=True)
