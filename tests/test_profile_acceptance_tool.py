import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.test_profiles import PRIVATE, PEER


class ProfileAcceptanceTool(unittest.TestCase):
    def test_explicit_help_has_preflight_only(self):
        result = subprocess.run([sys.executable, '-B', 'tests/network/provisioned_recovery_acceptance.py', '--help'],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--preflight-only', result.stdout)

    def test_synthetic_provider_without_sdk_or_network(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            (run / 'tmp').mkdir(mode=0o700)
            (run / 'LIFECYCLE.md').write_text('Owner: automated synthetic unittest\n')
            value = dict(run_dir=str(run), private_key=PRIVATE, peer_key=PEER)
            result = subprocess.run([sys.executable, '-B', 'tests/network/provisioned_recovery_acceptance.py',
                                     '--provider-fixture'], input=json.dumps(value), capture_output=True,
                                    text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(PRIVATE, result.stdout + result.stderr)
            proof = json.loads(result.stdout)
            self.assertTrue(proof['account_independent_preparation'])
            self.assertTrue(proof['approved_alternative'])
            self.assertEqual(proof['candidate']['source'], 'provisioned')
            self.assertEqual(list((run / 'tmp').iterdir()), [])
