import unittest
from pathlib import Path
from unittest.mock import patch

from mole_pkg.config import Config
from mole_pkg.instance import Instance
from mole_pkg.instance_network import check_routes, verify_ownership


def settings(**overrides):
    return dict({'VPN_PROVIDER': 'proton', 'PROTON_CONNECTION_MODE': 'provisioned',
                 'VETH_SUBNET': '10.230.12.0/30'}, **overrides)


class InstanceConfigTests(unittest.TestCase):
    def load(self, values, name='alpha'):
        with patch('mole_pkg.config.load_config', return_value=values):
            return Config('/etc/mole/instances/{}/config'.format(name))

    def test_named_paths_interfaces_and_client_are_derived(self):
        config = self.load(settings())
        self.assertEqual(config.netns, 'mole-i-alpha')
        self.assertEqual(config.instance.host_link, 'ml-alpha')
        self.assertEqual(config.wg_conf, '/var/lib/mole-instances/alpha/mole.conf')
        self.assertEqual(config.proton_profile_dir, '/var/lib/mole-instances/alpha/profiles')
        self.assertEqual(config.qb_dns_resolv_conf, '/etc/netns/mole-i-alpha/resolv.conf')
        self.assertEqual(config.qb_api_url, 'http://10.230.12.2:8080/api/v2/app')
        self.assertEqual(config.get('PROTON_VALIDATION_CGROUP_ROOT'),
                         '/sys/fs/cgroup/system.slice/mole@alpha.service/mole-probes')

    def test_named_config_cannot_select_legacy_paths_or_hooks(self):
        for values in (
            {'NETNS_NAME': 'vpn'}, {'STATE_DIR': '/var/lib/mole'},
            {'WG_CONF': '/etc/wireguard/mole.conf'}, {'QB_API_URL': 'http://localhost:8080/api/v2/app'},
            {'PROTON_PROFILE_DIR': '/etc/mole/profiles'}, {'POST_DISCONNECT_HOOK': '/bin/false'},
            {'VETH_SUBNET': '10.200.200.0/30'}, {'VETH_SUBNET': '192.168.0.0/30'},
            {'VETH_SUBNET': '10.2.0.0/30'}, {'PROTON_NATPMP_GATEWAY': '10.230.12.1'},
            {'PROTON_CONNECTION_MODE': 'api'}, {'QB_DNS_RESOLV_CONF': '/etc/resolv.conf'},
            {'HOST_INTERFACE': 'ml-beta'}, {'HOST_INTERFACE': 'veth-host'},
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.load(settings(**values))

    def test_invalid_id_and_legacy_namespace_claim_are_rejected(self):
        for name in ('../../x', 'a.service', 'name-too-long-1', '@default'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.load(settings(), name)
        with patch('mole_pkg.config.load_config', return_value={'NETNS_NAME': 'mole-i-alpha'}):
            with self.assertRaises(ValueError):
                Config()
        with patch('mole_pkg.config.load_config', return_value=settings()):
            with self.assertRaises(ValueError):
                Config('/etc/mole/misplaced-named-config')


class InstanceTopologyTests(unittest.TestCase):
    def setUp(self):
        self.instance = Instance('alpha', '10.230.12.0/30')
        self.identity = (17, 42)
        self.host = {'ifname': 'ml-alpha', 'ifalias': self.instance.link_alias,
                     'ifindex': 8, 'link_index': 4, 'linkinfo': {'info_kind': 'veth'}}
        self.peer = {'ifname': 'veth-vpn', 'ifindex': 4, 'link_index': 8,
                     'linkinfo': {'info_kind': 'veth'}}
        self.claim = {'namespace': [17,42], 'host_index': 8, 'peer_index': 4,
                      'subnet': str(self.instance.subnet), 'uplink': 'eth0'}

    def test_reuse_requires_kernel_identity_and_symmetric_peer(self):
        verify_ownership(self.instance, 'eth0', self.claim, self.identity, self.host, self.peer)
        for case in ((None, self.identity, self.host, self.peer),
                     (self.claim, (17, 43), self.host, self.peer),
                     (self.claim, self.identity, self.host, dict(self.peer, link_index=10)),
                     (self.claim, self.identity, dict(self.host, ifalias='foreign'), self.peer)):
            with self.subTest(case=case), self.assertRaises(RuntimeError):
                verify_ownership(self.instance, 'eth0', *case)

    def test_route_conflict_includes_another_instance_and_broader_lan(self):
        check_routes(self.instance, [{'dst':'default'}, {'dst':'10.230.13.0/30', 'dev':'ml-beta'}], False)
        for route in ('10.230.12.0/30','10.230.12.0/24','10.230.12.2'):
            with self.subTest(route=route), self.assertRaises(RuntimeError):
                check_routes(self.instance, [{'dst': route, 'dev':'ml-beta'}], False)
        check_routes(self.instance, [{'dst':'10.230.12.0/30', 'dev':'ml-alpha', 'scope':'link', 'protocol':'kernel'},
                  {'dst':'10.230.12.1', 'dev':'ml-alpha', 'type':'local', 'protocol':'kernel'}], True)

    def test_legacy_cleanup_can_never_delete_a_named_pair(self):
        from mole_pkg.network import cleanup_namespace
        with patch('mole_pkg.network.run_cmd') as command, self.assertRaises(ValueError):
            cleanup_namespace(self.instance.netns)
        command.assert_not_called()

    def test_systemd_instance_cgroup_passes_quoted_socket_scope(self):
        from mole_pkg.network import TrialScope
        root = '/sys/fs/cgroup/system.slice/mole@alpha.service'
        self.assertIn('"system.slice/mole@alpha.service"', TrialScope(Path(root), (), ()).socket_scope()[1])
        with self.assertRaises(ValueError):
            TrialScope(Path(root + '\"/bad'), (), ()).socket_scope()
