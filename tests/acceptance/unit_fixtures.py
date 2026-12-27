"""Supply missing distro dependencies to both offline suites, never to services."""
import json
import os
from pathlib import Path
import shutil
import sys
import sysconfig


def prepare(call):
    # The outer guard has verified the QA root. These mounts must be private
    # even from that root's systemd and the two running synthetic pairs.
    for namespace in ('mnt', 'net'):
        if Path('/proc/self/ns', namespace).samefile('/proc/1/ns/' + namespace):
            raise RuntimeError('unit tests require private mount and network namespaces')
    if not Path('/run/check-unit-baseline').is_file() or Path('/input').exists():
        raise RuntimeError('offline fixture unavailable')
    if [line.split()[0] for line in call('ip', '-br', 'link').stdout.splitlines()] != ['lo']:
        raise RuntimeError('unexpected test interface')
    call('ip', 'link', 'set', 'lo', 'up')
    call('mount', '--bind', '/run/empty', '/run/netns')
    call('ip', 'netns', 'add', 'vpn')

    # Host root UIDs are deliberately unmapped. Supply one root-owned true
    # for executable ownership tests while retaining the read-only toolchain.
    tools, fixtures = Path('/usr/distro'), Path('/run/unit-bin')
    tools.mkdir()
    fixtures.mkdir()
    call('mount', '--bind', '/usr/bin', str(tools))
    call('mount', '-o', 'remount,bind,ro,nodev,nosuid', str(tools))
    for tool in tools.iterdir():
        if tool.name != 'true':
            (fixtures / tool.name).symlink_to(tool)
    shutil.copy2(tools / 'true', fixtures / 'true')
    call('mount', '--bind', str(fixtures), '/usr/bin')
    call('mount', '-o', 'remount,bind,ro,nodev,nosuid', '/usr/bin')
    call('/usr/sbin/ldconfig', '-X', '/usr/lib/' + sysconfig.get_config_var('MULTIARCH'))

    # The minimal test OS has no CA bundle, PIA install, or time service.
    # These are presence fixtures, not evidence of TLS or NTP connectivity.
    Path('/etc/mole/providers').mkdir(parents=True)
    shutil.copy2('/etc/ssl/certs/ca-certificates.crt', '/etc/mole/providers/pia-ca.crt')
    stubs = Path('/run/unit-stubs')
    stubs.mkdir()
    clock = stubs / 'timedatectl'
    clock.write_text("#!/bin/sh\n[ \"$*\" = 'show --property=NTPSynchronized --value' ] || exit 61\n"
                     "printf 'yes\\n'\n")
    clock.chmod(0o755)
    os.environ['PATH'] = str(stubs) + ':' + os.environ['PATH']


def verify_provisioning(call, issue):
    """Check a fresh documented store with both CLI entrypoints, no daemon."""
    from mole_pkg import __version__
    from mole_pkg.instance import Instance
    from mole_pkg.profiles import ProfileStore

    guide = Path('/qa/examples/systemd/README.md').read_text()
    pair = Instance('guide', '10.231.4.16/30')
    for directory in (pair.config_dir, pair.state_dir, pair.state_dir / 'profiles'):
        directory.mkdir(mode=0o700)
    config = pair.config_dir / 'config'
    config.touch(mode=0o600)
    auth = pair.config_dir / 'qbittorrent.auth'
    auth.touch(mode=0o600)
    auth.write_text('fixture:unused\n')
    template = guide.split('```ini\n', 1)[1].split('```', 1)[0]
    config.write_text(template.replace('10.231.4.0/30', str(pair.subnet)))
    pair.resolver.parent.mkdir()
    pair.resolver.write_text('nameserver 192.0.2.1\n')
    pair.resolver.chmod(0o644)
    donor = Path('/run/guide-source')
    donor.mkdir(mode=0o700)
    (donor / 'profiles').mkdir(mode=0o700)
    issue('alpha', donor / 'profiles')

    def cli(*args):
        return call(sys.executable, '-B', '-m', 'mole_pkg.cli', *args,
                    '--config', str(config), cwd='/qa').stdout

    expected = 'MOLE v' + __version__
    assert call(sys.executable, '-B', '/qa/mole', '--version').stdout.strip() == expected
    assert call(sys.executable, '-B', '-m', 'mole_pkg.cli', '--version', cwd='/qa').stdout.strip() == expected
    cli('validate')
    record = json.loads(cli('profiles', 'import', '--manifest', str(donor / 'issuance/manifest.json')))
    revision = record['revision']
    assert json.loads(cli('profiles', 'inspect', '--bundle', revision, '--json')) == record
    assert json.loads(cli('profiles', 'activate', '--bundle', revision))['status'] == 'queued'
    assert ProfileStore(pair.state_dir / 'profiles', 0).read_activation().revision == revision
    report = cli('status')
    assert 'Activation: requested' in report and 'mole@guide.service' in report
    assert 'Workload ready: no' in report and "Namespace 'mole-i-guide': missing" in report
    assert not Path('/var/lib/mole').exists()
    print(expected, 'both entrypoints and fresh named provisioning passed', flush=True)
