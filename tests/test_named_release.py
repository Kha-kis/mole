"""Packaging and opt-in operator contracts. Nothing here runs a service."""
import shlex
import runpy
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from mole_pkg.services.qbittorrent import QBittorrentClient


class ReleaseContracts(unittest.IsolatedAsyncioTestCase):
    def test_client_verifies_its_own_namespace_before_exec(self):
        directory = Path(__file__).resolve().parents[1] / 'examples/systemd'
        unit = (directory / 'qbittorrent-mole@.service').read_text()
        self.assertIn('BindReadOnlyPaths=/run/mole-instances/%i.client:/run/mole-owner.json', unit)
        self.assertIn('mole-qbittorrent.py /run/mole-owner.json', unit)
        launch = runpy.run_path(str(directory / 'mole-qbittorrent.py'))['main']
        identity = SimpleNamespace(st_dev=2, st_ino=42)
        for receipt, allowed in (('{"namespace":[2,42]}', True), ('{"namespace":[2,73]}', False),
                                 ('{"namespace":[2.0,42]}', False), ('{}', False), ('bad', False)):
            with self.subTest(receipt=receipt), patch('builtins.open', return_value=StringIO(receipt)), \
                    patch('os.stat', return_value=identity) as info, patch('os.execv') as execute:
                status = launch(['/private/owner.json', '--webui-port=8080'])
                if allowed:
                    info.assert_called_once_with('/proc/self/ns/net')
                    execute.assert_called_once_with('/usr/bin/qbittorrent-nox',
                                                    ['/usr/bin/qbittorrent-nox', '--webui-port=8080'])
                else:
                    self.assertEqual(status, 78)
                    execute.assert_not_called()

    async def test_status_endpoint_works_with_python38_strings(self):
        class Legacy(str):
            def __getattribute__(self, name):
                if name == 'removesuffix':
                    raise AttributeError(name)
                return super().__getattribute__(name)

        for suffix in ('/app', ''):
            url = 'http://example.invalid/api/v2'
            cfg = SimpleNamespace(qb_api_url=Legacy(url + suffix), qb_api_timeout=3)
            client = QBittorrentClient(cfg)
            with patch.object(client, '_fetch', AsyncMock(return_value=b'{"connection_status":"connected"}')) as fetch:
                self.assertEqual(await client.get_connection_status(), 'connected')
                self.assertEqual(fetch.call_args.args[0].full_url, url + '/transfer/info')

    def test_provisioning_examples_never_target_default(self):
        guide = (Path(__file__).resolve().parents[1] / 'examples/systemd/README.md').read_text()
        commands = [shlex.split(line) for line in guide.splitlines()
                    if line.startswith(('install -d ', 'mole profiles '))]
        store = '/var/lib/mole-instances/alpha/profiles'
        self.assertTrue(any(args[-1] == store and '0700' in args for args in commands))
        for action in ('import', 'inspect', 'activate'):
            rows = [args for args in commands if args[:3] == ['mole', 'profiles', action]]
            self.assertTrue(rows, action)
            for args in rows:
                self.assertIn('--config', args)
                self.assertEqual(args[args.index('--config') + 1], '/etc/mole/instances/alpha/config')

    def test_unit_gate_rejects_failed_and_empty_runs_even_if_baseline_matches(self):
        from tests.acceptance import multi_instance
        for report in ('Ran 1 test in 0.01s\nFAILED (failures=1)', 'Ran 0 tests in 0.01s\nOK'):
            with self.subTest(report=report), patch.object(Path, 'mkdir'), patch('os.chown'), patch.object(
                    multi_instance, 'call', return_value=SimpleNamespace(
                        stderr=report, returncode=int('FAILED' in report))):
                with self.assertRaises((AssertionError, RuntimeError)):
                    multi_instance.verify_unit_suite()
