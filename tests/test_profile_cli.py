import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from mole_pkg import cli
from mole_pkg.config import Config, validate_config
from mole_pkg.profiles import ProfileStore
from tests.test_profiles import PRIVATE, VALID_PROFILE, manifest, write_private


class ProfileCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store_root = self.root / 'profiles'
        self.store_root.mkdir(mode=0o700)
        value = manifest()
        value['profiles'][0]['expires_at'] = 4102444800
        write_private(self.root / 'first.conf', VALID_PROFILE)
        self.input = self.root / 'manifest.json'
        write_private(self.input, json.dumps(value))
        self.config = self.root / 'config'
        self.config.write_text('VPN_PROVIDER=proton\nPROTON_CONNECTION_MODE=provisioned\n'
            'STATE_DIR=' + str(self.root) + '\nPROTON_PROFILE_DIR=' + str(self.store_root) + '\n'
            'PROTON_EXIT_VALIDATOR=/usr/bin/true\n'
            'PROTON_VALIDATION_CGROUP_ROOT=/sys/fs/cgroup/mole-probes\n'
            'PORT_FORWARD=false\nTORRENT_CLIENT=none\nHTTP_API_ENABLED=false\nPROXY_ENABLED=false\n'
            'NETNS_NAME=synthetic-vpn\n')
        self.netns_root = self.root / 'netns'
        self.resolv_conf = self.netns_root / 'synthetic-vpn' / 'resolv.conf'
        self.resolv_conf.parent.mkdir(parents=True)

    def run_cli(self, *args, legacy=False):
        entry = ['./mole'] if legacy else ['-m', 'mole_pkg']
        return subprocess.run([sys.executable, '-B'] + entry + list(args),
                              capture_output=True, text=True, timeout=10)

    def activate(self, revision):
        output = io.StringIO()
        with patch('mole_pkg.profile_resolver.NETNS_CONFIG_ROOT', self.netns_root), patch.object(
                sys, 'argv', ['mole', 'profiles', 'activate', '--bundle', revision,
                              '--config', str(self.config)]), contextlib.redirect_stdout(output):
            status = cli.main()
        return status, output.getvalue()

    def test_both_entrypoints_and_management_roundtrip(self):
        for legacy in (False, True):
            result = self.run_cli('profiles', '--help', legacy=legacy)
            self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_cli('profiles', 'import', '--manifest', str(self.input), '--config', str(self.config))
        self.assertEqual(result.returncode, 0, result.stderr)
        revision = json.loads(result.stdout)['revision']
        self.assertFalse((self.store_root / 'current.json').exists())
        inspected = self.run_cli('profiles', 'inspect', '--bundle', revision, '--json', '--config', str(self.config), legacy=True)
        self.assertEqual(inspected.returncode, 0, inspected.stderr)
        self.assertEqual(json.loads(inspected.stdout)['profiles'][0]['id'], 'first')
        self.resolv_conf.write_text('nameserver 192.0.2.53\n')
        status, output = self.activate(revision)
        self.assertEqual(status, 0, output)
        self.assertEqual(json.loads(output)['status'], 'queued')
        self.assertTrue((self.store_root / 'activation.json').exists())
        self.assertFalse((self.store_root / 'current.json').exists())

    def test_activation_checks_dns_setup_before_queueing(self):
        result = self.run_cli('profiles', 'import', '--manifest', str(self.input), '--config', str(self.config))
        self.assertEqual(result.returncode, 0, result.stderr)
        revision = json.loads(result.stdout)['revision']
        base = self.config.read_text()
        cases = [
            (None, ''),
            ('# no usable resolver\n', ''),
            ('nameserver 127.0.0.1\n', ''),
            ('nameserver 127.0.0.1\n', 'DOT_ENABLED=true\nDOT_UPSTREAM=custom\n'
                                         'DOT_CUSTOM_SERVER=unusable.example:853\n'),
            ('nameserver 127.0.0.1\n', 'DOT_ENABLED=true\nDOT_PORT=not-a-port\n'),
        ]
        for content, settings in cases:
            with self.subTest(content=content, settings=settings):
                if content is not None:
                    self.resolv_conf.write_text(content)
                self.config.write_text(base + settings)
                status, output = self.activate(revision)
                self.assertEqual(status, 1, output)
                self.assertIn('/etc/netns/<NETNS_NAME>/resolv.conf', output)
                self.assertNotIn('unusable.example', output)
                self.assertFalse((self.store_root / 'activation.json').exists())
                self.assertFalse((self.store_root / 'current.json').exists())

        self.config.write_text(base + 'DOT_ENABLED=true\nDOT_UPSTREAM=custom\n'
                                      'DOT_CUSTOM_SERVER=192.0.2.54:8853\n'
                                      'DOT_BLOCK_ADS=false\nDOT_BLOCK_MALWARE=false\n'
                                      'DOT_BLOCK_TRACKING=true\n')
        status, output = self.activate(revision)
        self.assertEqual(status, 1, output)
        self.assertIn('tracking.txt', output)
        self.assertFalse((self.store_root / 'activation.json').exists())
        caches = self.root / 'blocklists'
        caches.mkdir()
        (caches / 'tracking.txt').write_text('0.0.0.0 blocked.example\n')
        status, output = self.activate(revision)
        self.assertEqual(status, 0, output)
        self.assertEqual(json.loads(output)['status'], 'queued')

    def test_activation_with_provider_dns_needs_no_blocklist_cache(self):
        result = self.run_cli('profiles', 'import', '--manifest', str(self.input), '--config', str(self.config))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.resolv_conf.write_text('nameserver 192.0.2.53\n')
        with self.config.open('a') as stream:
            stream.write('DOT_ENABLED=true\nDOT_BLOCK_ADS=true\n')
        status, output = self.activate(json.loads(result.stdout)['revision'])
        self.assertEqual(status, 0, output)
        self.assertEqual(json.loads(output)['status'], 'queued')
        self.assertFalse((self.root / 'blocklists').exists())

    def test_discovery_helpers_do_not_cross_modes(self):
        before = self.config.read_bytes()
        for legacy in (False, True):
            regions = self.run_cli('regions', '--config', str(self.config), legacy=legacy)
            self.assertEqual(regions.returncode, 0, regions.stderr)
            self.assertEqual(json.loads(regions.stdout)['profiles'], [])
            selected = self.run_cli('autoselect', '--config', str(self.config), legacy=legacy)
            self.assertEqual(selected.returncode, 1)
            self.assertIn('profiles activate', selected.stdout)
        self.assertEqual(self.config.read_bytes(), before)

    def test_secret_safe_summary(self):
        write_private(self.root / 'first.conf', VALID_PROFILE + 'PostUp = secret-evidence-label\n')
        result = self.run_cli('profiles', 'import', '--manifest', str(self.input), '--config', str(self.config))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('profile_invalid', result.stdout + result.stderr)
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)
        self.assertNotIn('secret-evidence-label', result.stdout + result.stderr)

    def test_wizard_roundtrip_never_starts_service(self):
        directory, state = self.root / 'etc', self.root / 'state'
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(cli, 'DEFAULT_CONFIG_DIR', str(directory)))
            stack.enter_context(patch.object(cli, 'DEFAULT_STATE_DIR', str(state)))
            stack.enter_context(patch.object(cli, 'DEFAULT_CONFIG_FILE', str(directory / 'config')))
            stack.enter_context(patch('mole_pkg.cli.os.geteuid', return_value=0))
            stack.enter_context(patch('builtins.input', side_effect=[
                '2', '', '/usr/bin/true', '/sys/fs/cgroup/mole-probes']))
            stack.enter_context(patch.object(cli, 'run_cmd', side_effect=AssertionError('wizard must not start services')))
            output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(cli.cmd_init(argparse.Namespace(force=False)), 0)
        self.assertIn('/etc/netns/<NETNS_NAME>/resolv.conf', output.getvalue())
        self.assertFalse(self.resolv_conf.exists())
        config = Config(str(directory / 'config'))
        self.assertEqual(config.proton_connection_mode, 'provisioned')
        self.assertIsNone(config.get('PROTON_PASS'))
        with patch('mole_pkg.config.subprocess.run', return_value=Mock(returncode=0)):
            valid, messages = validate_config(str(directory / 'config'))
        self.assertTrue(valid, messages)

    def test_legacy_validation_is_nonmutating(self):
        self.config.write_text('VPN_PROVIDER=proton\nPROTON_USER=synthetic\nPROTON_PASS=synthetic\n'
                               'PORT_FORWARD=false\nHTTP_API_ENABLED=false\nPROXY_ENABLED=false\nTORRENT_CLIENT=none\n')
        before = self.config.read_bytes()
        with patch('mole_pkg.config.subprocess.run', return_value=Mock(returncode=0)):
            valid, messages = validate_config(str(self.config))
        self.assertTrue(valid, messages)
        self.assertEqual(sum('migrate to provisioned' in message for message in messages), 1)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(Config('/nonexistent').vpn_provider, 'pia')

    def test_installer_explicit_legacy_dependency_choice(self):
        help_ = subprocess.run(['bash', 'install.sh', '--help'], capture_output=True, text=True, timeout=5)
        self.assertEqual(help_.returncode, 0)
        self.assertIn('--legacy-proton-api', help_.stdout)
        bad = subprocess.run(['bash', 'install.sh', '--upgrade', '--legacy-proton-api'],
                             capture_output=True, text=True, timeout=5)
        self.assertEqual(bad.returncode, 2)

    def test_explicit_pia_regions_does_not_require_private_proton_config(self):
        with patch.object(cli, 'Config', side_effect=PermissionError('private config unavailable')), patch.object(
                cli, '_cmd_regions_pia', return_value=0):
            self.assertEqual(cli.cmd_regions(argparse.Namespace(provider='pia')), 0)

    def test_api_autoselect_rejects_custom_target_instead_of_editing_default(self):
        self.config.write_text('VPN_PROVIDER=proton\nPROTON_CONNECTION_MODE=api\n')
        output = io.StringIO()
        with patch.object(cli, '_cmd_autoselect_proton', return_value=0), patch.object(
                cli, '_cmd_autoselect_pia', return_value=0), contextlib.redirect_stdout(output):
            self.assertEqual(cli.cmd_autoselect(argparse.Namespace(config=str(self.config))), 1)
        self.assertIn('default configuration', output.getvalue())
