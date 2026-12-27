"""Exercise the real activation journal, client ledger, controller and wg-quick.

Only run in the disposable lab. No uplink, relay or real validator. A second
test name tries to claim a key while the controller may still need it.
"""
import asyncio
from pathlib import Path
import shutil
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch


def run(call, issue):
    from mole_pkg.instance import Instance, named_lock
    from mole_pkg.mole import Mole
    from mole_pkg.network import async_disconnect_vpn, TrialScope

    assert not Path('/home').exists() and not Path('/input').exists()
    assert Path('/proc/self/uid_map').read_text().split()[1] != '0'
    assert not call('ip', 'route', 'show', 'default').stdout.strip()
    source = Path('/etc/mole/instances/alpha/config')
    instance = Instance('journal', '10.231.4.0/30')
    instance.config_dir.mkdir(mode=0o700)
    config = instance.config_dir / 'config'
    shutil.copy2(source, config)
    instance.state_dir.mkdir(mode=0o700)
    (instance.state_dir / 'profiles').mkdir(mode=0o700)
    instance.handoff.touch(mode=0o600)
    call('unshare', '--net=' + str(instance.handoff), '--', 'true')
    enter = ('nsenter', '--net=' + str(instance.handoff), '--')
    call(*enter, 'ip', 'link', 'add', 'veth-vpn', 'type', 'dummy')
    call(*enter, 'ip', 'address', 'add', instance.vpn_ip + '/30', 'dev', 'veth-vpn')
    call(*enter, 'ip', 'link', 'set', 'veth-vpn', 'up')
    other = Instance('contender', '10.231.4.4/30')
    other.state_dir.mkdir(mode=0o700)
    (other.state_dir / 'profiles').mkdir(mode=0o700)
    store = Mole(str(config)).provider.store
    revisions = []
    for role in ('alpha', 'beta'):
        directory = Path('/run') / ('issue-' + role)
        directory.mkdir(mode=0o700)
        (directory / 'profiles').mkdir(mode=0o700)
        issue(role, directory / 'profiles')
        with patch('mole_pkg.profiles._sync_clock'):
            revisions.append(store.stage(directory / 'issuance/manifest.json', time.time()))

    def request(revision):
        generation = (store._current_record() or {}).get('generation', 0)
        store.request_activation(revision, generation)
        return store.read_activation()

    def controller():
        mole = Mole(str(config))
        mole._validator = SimpleNamespace(describe_profiles=AsyncMock(return_value='b' * 64))
        mole._validation_gate = AsyncMock()
        mole._activation_scope_for_config = lambda: TrialScope(Path('/sys/fs/cgroup/lab'), (), ())
        mole._wait_for_validated_readiness = AsyncMock(return_value=True)
        mole._validation_refresh_loop = AsyncMock()
        mole._promote_profile_activation = AsyncMock(return_value=True)

        async def begin():
            mole._validation_attempt = SimpleNamespace(candidate=mole.provider._selected_server)

        mole._begin_validated_attempt = begin
        return mole

    async def install(mole):
        assert await mole.provider.prepare_recovery()
        assert await mole.provider.get_server()
        assert await mole.provider.register_wireguard()
        key = mole.provider._selected_server['credential_public_key']
        assert await mole._connect_vpn(mole._installed_server_ip)
        assert call(*enter, 'wg', 'show', 'mole', 'public-key').stdout.strip() == key
        return key

    async def verify():
        from mole_pkg.client_claims import reserve, release_after_down

        async def reserved(key):
            try:
                await reserve(other, key)
            except RuntimeError as error:
                assert str(error) == 'client identity already reserved'
                return True
            release_after_down(other)
            return False

        mole = controller()
        old, new = revisions
        keys, checks = {}, []

        async def reject_first(reason, deadline):
            keys[old] = await install(mole)
            return False

        mole._wait_profile_activation = reject_first
        assert not await mole._activate_profile_bundle(request(old))
        assert mole.state.activation_status == 'blocked' and store.read_activation() is None
        assert 'mole' not in call(*enter, 'wg', 'show', 'interfaces').stdout.split(), 'blocked link left behind'
        assert not await reserved(keys[old]), 'failed first activation stranded a reservation'
        print('Controller: failed first activation released the verified-down client', flush=True)
        mole = controller()

        async def activate(reason, deadline):
            key = await install(mole)
            keys[mole.provider._selected_server['profile_revision']] = key
            if key == keys.get(new):
                checks.append(await reserved(keys[old]))
                return False
            return True

        mole._wait_profile_activation = activate
        assert await mole._activate_profile_bundle(request(old))
        assert not await mole._activate_profile_bundle(request(new))
        assert mole.state.activation_status == 'rolled_back'
        assert await reserved(keys[old]) and not await reserved(keys[new])
        assert checks == [True], 'rollback key became available during activation'

        # A clean stop released the key. A queued replacement on cold start
        # must re-acquire the rollback identity before connecting the trial.
        await async_disconnect_vpn(mole.config)
        assert not await reserved(keys[old])
        mole = controller()
        mole._wait_profile_activation = activate
        assert not await mole._activate_profile_bundle(request(new))
        assert mole.state.activation_status == 'rolled_back'
        assert checks == [True, True], 'cold-start rollback client was not reserved'

        # Crash after connection, before durable promotion: a new controller
        # sees the trial journal and must restore the exact original identity.
        pending = store.begin_activation(request(new))
        mole.provider._trial_revision = new
        mole._profile_trial_scope = mole._activation_scope_for_config()
        assert await install(mole) == keys[new]
        assert await reserved(keys[old])
        mole = controller()
        mole._wait_profile_activation = activate
        assert await mole._activate_profile_bundle(pending)
        assert mole.state.activation_status == 'rolled_back'
        assert await reserved(keys[old]) and not await reserved(keys[new])

        async def accept_new(reason, deadline):
            assert await install(mole) == keys[new]
            assert await reserved(keys[old])
            return True

        mole._wait_profile_activation = accept_new
        assert await mole._activate_profile_bundle(request(new))
        assert await reserved(keys[new]) and not await reserved(keys[old])
        await async_disconnect_vpn(mole.config)
        assert not await reserved(keys[new])
        print('Controller: rollback, interrupted trial and committed replacement passed', flush=True)

    with named_lock(instance.state_dir, 'daemon.lock'), patch('mole_pkg.profiles._sync_clock'), patch(
            'mole_pkg.mole.async_allow_vpn_server_ip', new_callable=AsyncMock):
        asyncio.run(verify())
