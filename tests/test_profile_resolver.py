import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mole_pkg import profile_resolver
from mole_pkg.config import Config


class ProfileResolvers(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        root = Path(fixture.name)
        self.cache_dir = root / 'blocklists'
        self.config_path = root / 'config'
        self.resolv_conf = root / 'synthetic-vpn' / 'resolv.conf'
        self.resolv_conf.parent.mkdir()
        resolver_root = patch.object(profile_resolver, 'NETNS_CONFIG_ROOT', root)
        resolver_root.start()
        self.addCleanup(resolver_root.stop)

    def config(self, **settings):
        settings.setdefault('NETNS_NAME', 'synthetic-vpn')
        settings.setdefault('VETH_VPN_IP', '198.51.100.2')
        settings.setdefault('STATE_DIR', str(self.cache_dir.parent))
        settings.setdefault('DOT_BLOCK_ADS', 'false')
        settings.setdefault('DOT_BLOCK_MALWARE', 'false')
        self.config_path.write_text(''.join(f'{key}={value}\n' for key, value in settings.items()))
        return Config(str(self.config_path))

    def test_order_comments_literal_ipv4_and_first_three_nameservers(self):
        self.resolv_conf.write_text('# namespace file\nsearch example.test\n'
                                    ' nameserver 192.0.2.53 # primary\n'
                                    '\tnameserver\t198.51.100.53 ; secondary\n'
                                    'nameserver 203.0.113.53\nnameserver 10.2.0.53\n')
        self.assertEqual(profile_resolver.read_namespace_resolvers(self.config()),
                         ['192.0.2.53', '198.51.100.53', '203.0.113.53'])

    def test_missing_empty_oversized_and_nonregular_files_are_rejected(self):
        config = self.config()
        with self.assertRaises((OSError, ValueError)):
            profile_resolver.read_namespace_resolvers(config)
        for content in ('# missing resolver\n', 'nameserver 192.0.2.53\n#' + 'x' * 65536):
            with self.subTest(length=len(content)):
                self.resolv_conf.write_text(content)
                with self.assertRaises(ValueError):
                    profile_resolver.read_namespace_resolvers(config)
        self.resolv_conf.unlink()
        os.mkfifo(self.resolv_conf)
        with self.assertRaises(ValueError):
            profile_resolver.read_namespace_resolvers(config)

    def test_invalid_and_unowned_nameservers_are_rejected(self):
        config = self.config()
        for nameserver in ('dns.example', '::1', '127.0.0.53', '0.0.0.0', '0.0.0.1',
                           '224.0.0.1', '255.255.255.255', '192.0.2.53 extra'):
            with self.subTest(nameserver=nameserver):
                self.resolv_conf.write_text(f'nameserver {nameserver}\nnameserver 192.0.2.53\n')
                with self.assertRaises(ValueError):
                    profile_resolver.read_namespace_resolvers(config)
        self.resolv_conf.write_text('nameserver 127.0.0.53\n')
        for bind in ('127.0.0.1', '0.0.0.0'):
            with self.subTest(bind=bind), self.assertRaises(ValueError):
                profile_resolver.read_namespace_resolvers(self.config(DOT_ENABLED='true', DOT_BIND=bind))

    def test_namespaces_must_be_single_path_components(self):
        for name in ('.', '..', '../synthetic-vpn', '/synthetic-vpn'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                profile_resolver.read_namespace_resolvers(self.config(NETNS_NAME=name))

    def test_only_local_listener_endpoints_use_dot_port(self):
        servers = ['127.0.0.1', '198.51.100.2', '192.0.2.53']
        self.resolv_conf.write_text(''.join(f'nameserver {server}\n' for server in servers))
        config = self.config(DOT_ENABLED='true', DOT_BIND='0.0.0.0', DOT_PORT=5353)
        self.assertEqual(profile_resolver.read_namespace_resolvers(config), servers)
        self.assertEqual(profile_resolver.resolver_endpoints(config, servers),
                         [('127.0.0.1', 5353), ('198.51.100.2', 5353), ('192.0.2.53', 53)])
        config = self.config(DOT_ENABLED='true', DOT_BIND='127.0.0.53', DOT_PORT=5353)
        self.assertEqual(profile_resolver.resolver_endpoints(config, ['127.0.0.53', servers[-1]]),
                         [('127.0.0.53', 5353), ('192.0.2.53', 53)])

    def test_trial_targets_follow_owned_listener_and_upstream_order(self):
        self.resolv_conf.write_text('nameserver 192.0.2.53\n')
        config = self.config(DOT_ENABLED='true', DOT_UPSTREAM='quad9,custom,quad9',
                             DOT_CUSTOM_SERVER='198.51.100.53:8853', DOT_CUSTOM_SNI='dot.example')
        self.assertEqual(profile_resolver.dot_trial_endpoints(config), [])
        self.resolv_conf.write_text('nameserver 127.0.0.1\nnameserver 192.0.2.53\n')
        self.assertEqual(profile_resolver.dot_trial_endpoints(config),
                         [('9.9.9.9', 853), ('198.51.100.53', 8853)])

    def test_reachable_dot_rejects_nonliteral_upstreams_and_invalid_ports(self):
        self.resolv_conf.write_text('nameserver 127.0.0.1\n')
        for upstream in ('', 'dot.example:853', '::1', '127.0.0.1:853', '192.0.2.53:not-a-port',
                         '192.0.2.53:0', '192.0.2.53:65536'):
            with self.subTest(upstream=upstream), self.assertRaises(ValueError):
                profile_resolver.dot_trial_endpoints(self.config(
                    DOT_ENABLED='true', DOT_UPSTREAM='quad9,custom', DOT_CUSTOM_SERVER=upstream))
        for port in (0, -1, 65536, 'not-a-port'):
            with self.subTest(port=port), self.assertRaises(ValueError):
                profile_resolver.read_namespace_resolvers(self.config(DOT_ENABLED='true', DOT_PORT=port))

    def test_selected_dot_requires_each_enabled_cache_and_checks_only_metadata(self):
        config = self.config(DOT_ENABLED='true', DOT_BLOCK_ADS='true',
                             DOT_BLOCK_MALWARE='true', DOT_BLOCK_TRACKING='true')
        self.cache_dir.mkdir()
        for name in ('ads', 'malware', 'tracking'):
            with self.subTest(missing=name), self.assertRaises(ValueError):
                profile_resolver.dot_trial_endpoints(config, servers=['127.0.0.1'])
            (self.cache_dir / (name + '.txt')).write_text('0.0.0.0 blocked.example\n')
        with patch('builtins.open', side_effect=AssertionError('preflight must not read cache data')):
            self.assertEqual(profile_resolver.dot_trial_endpoints(config, servers=['127.0.0.1']),
                             [('1.1.1.1', 853)])

    def test_selected_dot_rejects_empty_oversized_symlink_and_nonregular_caches(self):
        config = self.config(DOT_ENABLED='true', DOT_BLOCK_TRACKING='true')
        self.resolv_conf.write_text('nameserver 127.0.0.1\n')
        self.cache_dir.mkdir()
        cache = self.cache_dir / 'tracking.txt'
        cache.touch()
        with self.assertRaises(ValueError):
            profile_resolver.dot_trial_endpoints(config)
        with cache.open('r+b') as stream:
            stream.truncate(32 * 1024 * 1024)
        self.assertEqual(profile_resolver.dot_trial_endpoints(config), [('1.1.1.1', 853)])
        with cache.open('r+b') as stream:
            stream.truncate(32 * 1024 * 1024 + 1)
        with self.assertRaises(ValueError):
            profile_resolver.dot_trial_endpoints(config)
        target = self.cache_dir / 'other.txt'
        cache.rename(target)
        target.write_text('0.0.0.0 blocked.example\n')
        cache.symlink_to(target)
        with self.assertRaises(ValueError):
            profile_resolver.dot_trial_endpoints(config)
        cache.unlink()
        cache.mkdir()
        with self.assertRaises(ValueError):
            profile_resolver.dot_trial_endpoints(config)

    def test_remote_nameservers_do_not_check_unused_dot_caches(self):
        self.resolv_conf.write_text('nameserver 192.0.2.53\n')
        config = self.config(DOT_ENABLED='true', DOT_BLOCK_ADS='true', DOT_BLOCK_MALWARE='true')
        with patch.object(Path, 'lstat', side_effect=AssertionError('unused caches must not be inspected')):
            self.assertEqual(profile_resolver.dot_trial_endpoints(config), [])
