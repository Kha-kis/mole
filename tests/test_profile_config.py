"""Provisioned configuration never requires the account SDK or credentials."""
import builtins
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from mole_pkg.config import Config, validate_config


class ProfileConfiguration(unittest.TestCase):
    def test_explicit_mode_without_credentials(self):
        config = Config('/nonexistent')
        self.assertEqual(getattr(config, 'proton_connection_mode', None), 'api')
        config._data.update(VPN_PROVIDER='proton', PROTON_CONNECTION_MODE='provisioned',
                            PROTON_EXIT_VALIDATOR='/usr/bin/true',
                            PROTON_VALIDATION_CGROUP_ROOT='/sys/fs/cgroup/mole-probes')
        self.assertEqual(config.proton_connection_mode, 'provisioned')
        config.validate_proton_recovery()
        self.assertTrue(config.proton_profile_dir.endswith('/profiles'))
        config._data['PROTON_CONNECTION_MODE'] = 'automatic'
        with self.assertRaises(ValueError):
            config.proton_connection_mode
        config._data['PROTON_CONNECTION_MODE'] = 'provisioned'
        config._data['PROTON_PROFILE_DIR'] = '../escape'
        with self.assertRaises(ValueError):
            config.proton_profile_dir

    def test_full_validation_and_mode_overrides(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config'
            path.write_text('VPN_PROVIDER=proton\nPROTON_CONNECTION_MODE=provisioned\n'
                            'PORT_FORWARD=false\nTORRENT_CLIENT=none\nDOT_ENABLED=false\n'
                            'PROTON_EXIT_VALIDATOR=/usr/bin/true\n'
                            'PROTON_VALIDATION_CGROUP_ROOT=/sys/fs/cgroup/mole-probes\n'
                            'PROTON_PROFILE_DIR=' + directory + '\n')
            original = builtins.__import__
            def forbid(name, *args, **kwargs):
                if name == 'proton' or name.startswith('proton.'):
                    raise AssertionError('account SDK imported during profile validation')
                return original(name, *args, **kwargs)
            with patch('builtins.__import__', side_effect=forbid), patch(
                    'mole_pkg.config.subprocess.run', return_value=Mock(returncode=0)):
                valid, messages = validate_config(str(path))
            self.assertTrue(valid, messages)
            self.assertFalse(any('PROTON_PASS' in item or 'PROTON_USER' in item for item in messages))
            with patch.dict(os.environ, MOLE_PROTON_CONNECTION_MODE='unknown'):
                with self.assertRaises(ValueError):
                    Config(str(path)).proton_connection_mode


class ProfileImports(unittest.TestCase):
    def test_broken_sdk_is_not_imported(self):
        script = '''
import builtins
original = builtins.__import__
def forbid(name, *args, **kwargs):
    if name == 'proton' or name.startswith('proton.'):
        raise RuntimeError('broken optional SDK')
    return original(name, *args, **kwargs)
builtins.__import__ = forbid
from mole_pkg.mole import Mole
from mole_pkg.cli import main
from mole_pkg.config import Config
from mole_pkg.mole import get_vpn_provider
from mole_pkg.utils import VPNState
assert get_vpn_provider(Config('/nonexistent'), VPNState()).name == 'PIA'
'''
        result = subprocess.run([sys.executable, '-B', '-c', script], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
