"""Reconnect must tear down using the same config file used to create a tunnel."""
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock,patch

from mole_pkg.config import Config
from mole_pkg.mole import Mole
from mole_pkg.network import connect_vpn
from mole_pkg.utils import VPNState


def config(path,mode='legacy',profile=False):
    value=Config.__new__(Config)
    value._data=dict(WG_CONF=path,NETNS_NAME='qa-config-path',VPN_PROVIDER='proton',
        PROTON_RECOVERY_MODE=mode,PROTON_CONNECTION_MODE='provisioned' if profile else 'api')
    return value


class WireGuardCommands:
    def __init__(self,path):
        self.path=path
        self.exists=True
        self.commands=[]

    def run(self,argv,*args,**kwargs):
        self.commands.append(argv)
        code=0
        if argv[:2]==['wg-quick','down']:
            resolved=argv[2] if '/' in argv[2] else '/etc/wireguard/'+argv[2]+'.conf'
            code=int(resolved!=self.path)
            if not code:
                self.exists=False
        elif argv[:2]==['wg-quick','up']:
            code=int(self.exists or argv[2]!=self.path)
            if not code:
                self.exists=True
        return SimpleNamespace(returncode=code,stdout='',stderr='synthetic failure' if code else '')

    async def async_run(self,*args,**kwargs):
        return self.run(*args,**kwargs)


class SyncConfigPath(unittest.TestCase):
    def reconnect(self,path):
        commands=WireGuardCommands(path)
        with patch('mole_pkg.network.run_in_netns',commands.run),patch(
                'mole_pkg.network.allow_vpn_server_ip'):
            self.assertTrue(connect_vpn(config(path),'192.0.2.1','192.0.2.2'))
        self.assertTrue(commands.exists)

    def test_custom_path_replaces_existing_interface(self):
        self.reconnect('/run/example/mole.conf')

    def test_standard_path_remains_supported(self):
        self.reconnect('/etc/wireguard/mole.conf')


class DaemonConfigPath(unittest.IsolatedAsyncioTestCase):
    async def reconnect(self,path,mode='legacy',profile=False):
        mole=Mole.__new__(Mole)
        mole.config=config(path,mode,profile)
        mole.state=VPNState(server_ip='192.0.2.1')
        mole._publish_readiness=lambda:None
        mole._begin_validated_attempt=AsyncMock()
        mole._validation_attempt=SimpleNamespace(candidate={'public_key':'synthetic-peer'})
        mole._wait_for_readiness=AsyncMock(return_value=True)
        mole._wait_for_validated_readiness=AsyncMock(return_value=True)
        mole._validation_refresh_loop=AsyncMock()
        commands=WireGuardCommands(path)
        with patch('mole_pkg.mole.async_run_in_netns',commands.async_run),patch(
                'mole_pkg.mole.async_allow_vpn_server_ip',AsyncMock()),patch(
                'mole_pkg.mole.read_wg_peer_key',return_value='synthetic-peer'):
            self.assertTrue(await mole._connect_vpn('192.0.2.2'))
        task=getattr(mole,'_validation_task',None)
        if task is not None:
            await task
        self.assertTrue(commands.exists)

    async def test_legacy_custom_path_replaces_existing_interface(self):
        await self.reconnect('/run/example/mole.conf')

    async def test_validated_custom_path_replaces_existing_interface(self):
        await self.reconnect('/run/example/mole.conf','validated')

    async def test_provisioned_custom_path_replaces_existing_interface(self):
        await self.reconnect('/run/example/mole.conf',profile=True)

    async def test_standard_path_remains_supported(self):
        await self.reconnect('/etc/wireguard/mole.conf')
