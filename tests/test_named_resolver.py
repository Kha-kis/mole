"""Synthetic resolver metadata only; never enter the network setup worker."""

import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, mock_open, patch

from mole_pkg import instance, instance_network, profile_resolver


def metadata(mode, uid=0):
    return SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=uid)


class NamedResolverTests(unittest.TestCase):
    def setUp(self):
        self.path = Path('/etc/netns/mole-i-blue/resolv.conf')
        self.instance = Mock(spec=instance.Instance, resolver=self.path,
                             netns=self.path.parent.name)
        self.config = SimpleNamespace(instance=self.instance, netns=self.instance.netns,
                                      dot_enabled=False)
        self.network = Mock()
        self.root = self.replace(instance_network, 'RUNTIME_ROOT')
        self.lock = self.replace(instance_network, 'named_lock')
        self.worker = self.replace(instance_network, '_setup_locked')
        self.trust = self.replace(instance, 'trusted_path')
        self.replace(instance_network, 'trusted_path', new=self.trust)
        self.lstat = self.replace(Path, 'lstat', return_value=metadata(0o644))
        self.open = self.replace(profile_resolver, 'open', create=True,
                                 new=mock_open(read_data=b'nameserver 192.0.2.1\n'))
        self.fstat = self.replace(profile_resolver.os, 'fstat', return_value=metadata(0o644))

    def replace(self, target, name, **kwargs):
        replacement = patch.object(target, name, **kwargs)
        self.addCleanup(replacement.stop)
        return replacement.start()

    def test_provisioning_rejects_unreadable_or_unsafe_modes_before_changes(self):
        for mode in (0o600, 0o640, 0o604, 0o664, 0o646, 0o744, 0o654, 0o645, 0o4644):
            with self.subTest(mode=oct(mode)):
                self.lstat.return_value = metadata(mode)
                with self.assertRaisesRegex(ValueError, '0644.*0444'):
                    instance_network.setup_named(self.config, self.instance, self.network)
        self.root.mkdir.assert_not_called()
        self.lock.assert_not_called()
        self.worker.assert_not_called()

    def test_provisioning_accepts_both_documented_modes_after_path_check(self):
        for mode in (0o644, 0o444):
            with self.subTest(mode=oct(mode)):
                self.lstat.return_value = metadata(mode)
                instance_network.setup_named(self.config, self.instance, self.network)
                self.trust.assert_called_with(self.path, regular=True)
                self.worker.assert_called_with(self.config, self.instance, self.network)

    def test_provisioning_rejects_non_root_owner_before_changes(self):
        self.lstat.return_value = metadata(0o644, uid=1000)
        with self.assertRaisesRegex(ValueError, 'root'):
            instance_network.setup_named(self.config, self.instance, self.network)
        self.root.mkdir.assert_not_called()

    def test_named_read_rechecks_opened_file_on_every_call(self):
        for mode in (0o644, 0o444):
            self.fstat.return_value = metadata(mode)
            self.assertEqual(profile_resolver.read_namespace_resolvers(self.config), ['192.0.2.1'])
        for info in (metadata(0o600), metadata(0o664), metadata(0o755), metadata(0o644, uid=1000)):
            with self.subTest(info=info):
                self.fstat.return_value = info
                with self.assertRaisesRegex(ValueError, 'root.*0644.*0444'):
                    profile_resolver.read_namespace_resolvers(self.config)

    def test_named_read_rechecks_path_trust_before_open(self):
        self.trust.side_effect = RuntimeError('untrusted resolver path')
        with self.assertRaises(ValueError):
            profile_resolver.read_namespace_resolvers(self.config)
        self.trust.assert_called_once_with(self.path, regular=True)
        self.open.assert_not_called()

    def test_only_named_opener_refuses_final_symlink(self):
        for identity, flags in ((self.instance, os.O_NOFOLLOW), (None, 0)):
            with self.subTest(named=identity is not None):
                self.config.instance = identity
                profile_resolver.read_namespace_resolvers(self.config)
                opener = self.open.call_args.kwargs['opener']
                with patch.object(os, 'open') as open_fd:
                    opener(self.path, os.O_RDONLY)
                open_fd.assert_called_once_with(self.path, os.O_RDONLY | os.O_NONBLOCK | flags)

    def test_legacy_namespace_prefix_does_not_enable_named_policy(self):
        self.fstat.return_value = metadata(0o600, uid=1000)
        del self.config.instance
        self.assertEqual(profile_resolver.read_namespace_resolvers(self.config), ['192.0.2.1'])
        self.config.instance = Mock()
        self.assertEqual(profile_resolver.read_namespace_resolvers(self.config), ['192.0.2.1'])
        self.trust.assert_not_called()

    def test_named_dot_must_listen_on_the_actual_client_port(self):
        self.config.dot_enabled = True
        self.config.dot_bind = '192.0.2.1'
        self.config.dot_port = 5053
        self.config.get = lambda key, default: default
        with self.assertRaisesRegex(ValueError, '53'):
            profile_resolver.read_namespace_resolvers(self.config)
        self.config.instance = None
        self.assertEqual(profile_resolver.read_namespace_resolvers(self.config), ['192.0.2.1'])
        self.config.instance = self.instance
        self.config.dot_port = 53
        self.assertEqual(profile_resolver.read_namespace_resolvers(self.config), ['192.0.2.1'])
