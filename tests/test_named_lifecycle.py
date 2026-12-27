"""Offline regression tests for identity ownership and confirmed link removal."""
import asyncio
from contextlib import nullcontext
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from mole_pkg import network
from mole_pkg.instance import Instance


def config():
    instance = Instance('alpha', '10.231.4.0/30')
    return SimpleNamespace(instance=instance, netns=instance.netns, wg_conf='/private/mole.conf')


def result(links=None, rc=0):
    return SimpleNamespace(returncode=rc, stdout=json.dumps(links) if links is not None else '')


LO = {'ifname': 'lo'}
WIRE = {'ifname': 'mole', 'linkinfo': {'info_kind': 'wireguard'}}


class NamedIsolation(unittest.IsolatedAsyncioTestCase):
    async def test_standalone_link_inventory_needs_no_filesystem_remount(self):
        cfg = SimpleNamespace(netns='custom', wg_conf='/private/mole.conf')
        with patch.object(network, 'async_run_command', AsyncMock(return_value=result([LO]))) as run, \
                patch.object(network, 'async_run_in_netns', AsyncMock(return_value=result(rc=255))) as remount:
            self.assertFalse(await network._wireguard_present(cfg))
        run.assert_awaited_once_with(['nsenter', '--net=/run/netns/custom', '--',
                                     'ip', '-j', '-d', 'link', 'show'], timeout=4)
        remount.assert_not_awaited()

    async def test_unnamed_reservation_bridges_the_interface_down_window(self):
        from mole_pkg import client_claims as claims
        from tempfile import TemporaryDirectory

        cfg = SimpleNamespace(netns='custom', wg_conf='/private/mole.conf',
                              proton_profile_dir='/private/profiles')
        ledger = {}

        def persist(path, contents, uid):
            ledger.clear()
            ledger.update(contents)

        with TemporaryDirectory() as directory, \
                patch.object(claims, 'RUNTIME_ROOT', Path(directory)), \
                patch.object(claims, 'named_lock', side_effect=lambda *a, **kw: nullcontext()), \
                patch.object(claims, '_check_existing', AsyncMock()), \
                patch.object(claims, '_owners', side_effect=lambda path: dict(ledger)), \
                patch.object(claims, '_atomic', side_effect=persist), \
                patch.object(claims, 'ProfileStore') as store, \
                patch.object(network, '_wireguard_present', AsyncMock(return_value=False)):
            store.return_value.read_activation.return_value = None
            with claims.standalone_client(cfg):
                owner = claims.owner_for(cfg)
                await claims.reserve(owner, 'same')
                await network.async_disconnect_vpn(cfg, keep='same')
                with self.assertRaisesRegex(RuntimeError, 'already reserved'):
                    await claims.reserve(config().instance, 'same')
                await network.async_disconnect_vpn(cfg)
                self.assertFalse(ledger)
                store.assert_called_with(Path('/private/profiles'), 0)
            self.assertIsNone(claims.owner_for(cfg))
            await claims.reserve(config().instance, 'same')
            with claims.standalone_client(cfg), self.assertRaisesRegex(RuntimeError, 'already reserved'):
                await claims.reserve(claims.owner_for(cfg), 'same')

    async def test_shutdown_uses_original_pinned_namespace_for_all_commands(self):
        from mole_pkg import instance_network as ns
        from mole_pkg.instance import namespace_path

        cfg = config()
        commands = AsyncMock(side_effect=[result([LO, WIRE]), result(), result([LO])])
        with patch.object(ns, 'read_private') as receipt, \
                patch.object(ns, '_open_namespace', return_value=73) as opened, \
                patch.object(ns, '_identity', return_value=(2, 19)), \
                patch.object(ns, '_namespace_identity', return_value=(2, 19)), \
                patch.object(os, 'close') as close, \
                patch('mole_pkg.utils.async_run_command', commands), \
                patch('mole_pkg.client_claims.release_after_down'):
            receipt.return_value.__enter__.return_value.read.return_value = '{"namespace":[2,19]}'
            with ns.pin_owned_namespace(cfg.instance):
                opened.return_value = 81  # A later path lookup would select a different handle.
                await asyncio.create_task(network.async_disconnect_vpn(cfg))
                close.assert_not_called()
            close.assert_called_once_with(73)
            self.assertEqual(opened.call_count, 1)
        self.assertEqual(commands.await_count, 3)
        for call in commands.await_args_list:
            self.assertEqual(call.args[0][:3], ['nsenter', f'--net=/proc/{os.getpid()}/fd/73', '--'])
        self.assertEqual(namespace_path(cfg.netns), str(cfg.instance.handoff))

    async def test_mismatched_receipt_never_pins_handoff(self):
        from mole_pkg import instance_network as ns
        with patch.object(ns, 'read_private') as receipt, \
                patch.object(ns, '_open_namespace', return_value=73), \
                patch.object(ns, '_identity', return_value=(2, 21)), \
                patch.object(ns, '_namespace_identity', return_value=(2, 21)), \
                patch.object(os, 'close') as close:
            receipt.return_value.__enter__.return_value.read.return_value = '{"namespace":[2,19]}'
            with self.assertRaises(RuntimeError), ns.pin_owned_namespace(config().instance):
                self.fail('borrowed another namespace')
            close.assert_called_once_with(73)

    async def test_custom_legacy_namespace_blocks_duplicate(self):
        from mole_pkg import client_claims as claims
        run = AsyncMock(side_effect=[result(), SimpleNamespace(returncode=0, stdout='mole duplicate\n')])
        with patch.object(claims, 'named_lock', return_value=nullcontext()), \
                patch.object(Path, 'iterdir', return_value=[Path('/run/netns/custom-vpn')]), \
                patch.object(claims, 'async_run_command', run), self.assertRaises(RuntimeError):
            await claims._check_existing(config().instance, 'duplicate')
        self.assertIn('--net=/run/netns/custom-vpn', run.await_args_list[-1].args[0])

    async def test_only_unmounted_own_publication_placeholder_may_be_skipped(self):
        from mole_pkg import client_claims as claims
        for dev, uid, ignored in ((3, 0, True), (4, 0, False), (3, 1, False)):
            record = SimpleNamespace(st_uid=uid, st_dev=dev, st_size=0, st_nlink=1,
                                     st_mode=stat.S_IFREG | 0o600)
            run = AsyncMock(side_effect=[result(), result(rc=1)])
            with self.subTest(dev=dev, uid=uid), \
                    patch.object(claims, 'named_lock', return_value=nullcontext()), \
                    patch.object(Path, 'iterdir', return_value=[Path('/run/netns/mole-i-beta')]), \
                    patch.object(Path, 'stat', return_value=SimpleNamespace(st_dev=3)), \
                    patch.object(Path, 'lstat', return_value=record), \
                    patch.object(claims, 'async_run_command', run), \
                    (nullcontext() if ignored else self.assertRaises(RuntimeError)):
                await claims._check_existing(config().instance, 'unused')
            self.assertEqual(run.await_count, 1 if ignored else 2)

    async def test_endpoint_lock_failure_is_not_a_missing_rule(self):
        for previous in (None, '192.0.2.2'):
            run = AsyncMock(side_effect=[result(rc=4), result(rc=1), result(), result()])
            with self.subTest(previous=previous), patch.object(network, 'async_run_in_netns', run), \
                    self.assertRaises(RuntimeError):
                await network.async_allow_vpn_server_ip(config(), '192.0.2.1', previous)
            self.assertEqual(run.await_count, 1)
            self.assertEqual(run.await_args.args[0][:4], ['iptables', '-w', '5', '-C'])

    async def test_named_killswitch_waits_for_xtables_lock(self):
        with patch.object(network, 'run_in_netns') as run:
            network.setup_killswitch(config())
        self.assertTrue(run.called)
        for call in run.call_args_list:
            self.assertEqual(call.args[0][:3], ['iptables', '-w', '5'])


class Disconnect(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.config = config()
        self.calls = []
        self.down_result = 0
        self.links = [[LO, WIRE], [LO, WIRE]]

    async def run_cmd(self, cmd, netns, timeout):
        self.assertEqual(netns, self.config.netns)
        self.assertGreater(timeout, 0)
        self.calls.append(cmd)
        if cmd[0] == 'wg-quick':
            self.assertEqual(cmd, ['wg-quick', 'down', self.config.wg_conf])
            return result(rc=self.down_result)
        self.assertEqual(cmd, ['ip', '-j', '-d', 'link', 'show'])
        return result(self.links.pop(0))

    async def test_down_failure_cannot_leave_live_link_and_report_success(self):
        self.down_result = 1
        with patch.object(network, 'async_run_in_netns', self.run_cmd):
            with self.assertRaises(RuntimeError):
                await network.async_disconnect_vpn(self.config)

    async def test_legacy_stop_does_not_require_interface_inventory(self):
        self.config.instance = None
        run = AsyncMock(return_value=result())
        with patch.object(network, 'async_run_in_netns', run):
            await network.async_disconnect_vpn(self.config)
        run.assert_awaited_once_with(['wg-quick', 'down', self.config.wg_conf],
                                    self.config.netns, timeout=30)

    async def test_failed_publication_preserves_only_foreign_handles(self):
        from mole_pkg import instance_network as ns
        from pathlib import Path
        from contextlib import ExitStack
        import os
        import subprocess

        name = Path('/run/netns/mole-i-alpha')
        for replaced in (False, True):
            with self.subTest(replaced=replaced), ExitStack() as stack:
                stack.enter_context(patch.object(Path, 'mkdir'))
                stack.enter_context(patch.object(ns, 'trusted_path'))
                stack.enter_context(patch.object(ns, '_open_namespace', return_value=3))
                stack.enter_context(patch.object(os, 'open', return_value=4))
                stack.enter_context(patch.object(os, 'close'))
                stack.enter_context(patch.object(os, 'fstat', return_value=SimpleNamespace(st_dev=2, st_ino=3)))
                stack.enter_context(patch.object(Path, 'lstat',
                    return_value=SimpleNamespace(st_dev=2, st_ino=4 if replaced else 3)))
                remove = stack.enter_context(patch.object(Path, 'unlink', autospec=True))
                stack.enter_context(patch.object(subprocess, 'run', side_effect=OSError('mount failed')))
                with self.assertRaises(OSError):
                    ns._publish_namespace(self.config.instance, name)
                if replaced:
                    remove.assert_not_called()
                else:
                    remove.assert_called_once_with(name)

    async def test_success_code_is_not_proof_of_interface_removal(self):
        with patch.object(network, 'async_run_in_netns', self.run_cmd):
            with self.assertRaises(RuntimeError):
                await network.async_disconnect_vpn(self.config)

    async def test_never_remove_non_wireguard_link(self):
        self.links = [[LO, {'ifname': 'mole', 'linkinfo': {'info_kind': 'veth'}}]]
        with patch.object(network, 'async_run_in_netns', self.run_cmd):
            with self.assertRaises(RuntimeError):
                await network.async_disconnect_vpn(self.config)
        self.assertFalse(any(cmd[0] == 'wg-quick' for cmd in self.calls))

    async def test_interface_query_failure_is_not_absence(self):
        for reply in (result([], 1), result([]), result(), result([LO, {}])):
            with self.subTest(reply=reply), patch.object(network, 'async_run_in_netns',
                                                        AsyncMock(return_value=reply)):
                with self.assertRaises(RuntimeError):
                    await network.async_disconnect_vpn(self.config)
