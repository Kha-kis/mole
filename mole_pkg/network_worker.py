"""Bounded namespace bootstrap, owned as one process group by the supervisor."""
import json
import subprocess
import sys
from types import SimpleNamespace

from . import network
from .instance import Instance, namespace_prefix


def bounded_command(cmd, check=True, env=None):
    # These probes legitimately return nonzero for absent links/rules. Every
    # mutating bootstrap command must succeed before external connectivity.
    probe = cmd[:3] == ['ip', 'link', 'show'] or (cmd[:1] == ['iptables'] and '-C' in cmd)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10,
                          check=not probe, env=env)


def main():
    try:
        config = SimpleNamespace(**json.load(sys.stdin))
        if hasattr(config, 'instance_name'):
            config.instance = Instance(config.instance_name, config.instance_subnet)
            if (config.netns, config.veth_host_ip, config.veth_vpn_ip) != (
                    config.instance.netns, config.instance.host_ip, config.instance.vpn_ip):
                raise ValueError('inconsistent instance network')
        network.run_cmd = bounded_command
        def in_namespace(cmd, netns, check=True, env=None):
            return bounded_command(namespace_prefix(netns) + cmd, check, env)

        network.run_in_netns = in_namespace
        # Namespace probes are prefixed; their nonzero status is not used in
        # bootstrap, so the strict mutating-command check is intentional.
        network.setup_namespace(config)
    except Exception as error:
        if isinstance(error, subprocess.CalledProcessError):
            print('namespace setup command failed: {} ({})'.format(
                ' '.join(error.cmd[:3]), error.returncode), file=sys.stderr)
        else:
            print('namespace setup failed: {}'.format(type(error).__name__), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
