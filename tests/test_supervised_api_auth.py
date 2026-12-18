import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from mole_pkg.mole import Mole
from mole_pkg.services import api_main


class SupervisedApiAuthTest(unittest.TestCase):
    key = 'synthetic-test-api-key'

    def test_supervised_key_is_not_in_process_arguments(self):
        config = SimpleNamespace(http_api_bind='127.0.0.1', http_api_port=8080,
            http_api_key=self.key, http_api_auth_required=lambda: True, http_api_require_auth='true',
            netns='fixture', state_dir='/run/fixture/state')
        daemon = SimpleNamespace(config=config, config_path='/run/fixture/config',
                                 _get_subprocess_env=dict)
        with patch('mole_pkg.mole.subprocess.Popen', return_value=Mock(pid=123)) as popen:
            Mole._start_api_server(daemon)
        argv = popen.call_args.args[0]
        self.assertNotIn(self.key, argv)
        self.assertNotIn('--api-key', argv)
        self.assertIn('--require-api-key', argv)
        self.assertEqual(popen.call_args.kwargs['env']['MOLE_HTTP_API_KEY'], self.key)

    def test_supervised_worker_fails_closed_if_required_key_is_missing(self):
        for env, code, expected in (({'MOLE_HTTP_API_KEY': self.key}, 0, [self.key]), ({}, 1, [])):
            seen = []

            async def serve(args):
                seen.append(args.api_key)

            with self.subTest(code=code), patch.dict('os.environ', env, clear=True), \
                    patch.object(sys, 'argv', ['api', '--require-api-key']), patch.object(api_main, 'main_async', serve):
                self.assertEqual(api_main.main(), code)
                self.assertEqual(seen, expected)
