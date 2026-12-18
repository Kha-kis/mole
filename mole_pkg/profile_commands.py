"""Explicit local profile management; never opens account or VPN connections."""
import json
import os
from pathlib import Path
import time

from .config import Config
from .profile_resolver import BlocklistCacheError, dot_trial_endpoints, read_namespace_resolvers
from .profiles import ProfileError, ProfileStore, _atomic


_DNS_SETUP = ('Configure /etc/netns/<NETNS_NAME>/resolv.conf with usable IPv4 nameservers '
              'before activation. Loopback DNS requires the Mole DoT listener with literal IPv4 '
              'upstreams and valid ports.')


def cmd_profiles(args):
    try:
        config = Config(args.config)
        if config.vpn_provider.lower() not in ('proton', 'protonvpn') or config.proton_connection_mode != 'provisioned':
            raise ProfileError()
        store = ProfileStore(Path(config.proton_profile_dir), os.geteuid())
        if args.profile_action == 'import':
            revision = store.stage(Path(args.manifest), time.time())
            result = store.inspect(revision, time.time())
        elif args.profile_action == 'activate':
            try:
                servers = read_namespace_resolvers(config)
                dot_trial_endpoints(config, servers=servers)
            except BlocklistCacheError as error:
                print(error)
                return 1
            except (OSError, ValueError):
                print(_DNS_SETUP)
                return 1
            current = store._current_record()
            store.request_activation(args.bundle, (current or {}).get('generation', 0))
            result = dict(status='queued', revision=args.bundle)
        else:
            result = store.inspect(args.bundle, time.time())
        print(json.dumps(result, allow_nan=False))
        return 0
    except (ValueError, OSError):
        print('profile_invalid')
        return 1


def inspect_config(config):
    return ProfileStore(Path(config.proton_profile_dir), os.geteuid()).inspect(None, time.time())


def init_provisioned(config_dir, state_dir, config_file):
    from .constants import PROVISIONED_CONFIG_TEMPLATE
    validator = input('Trusted exit-validator executable (absolute path): ').strip()
    cgroup = input('Delegated cgroup-v2 root (absolute path): ').strip()
    for value in (validator, cgroup):
        if not Path(value).is_absolute() or '..' in Path(value).parts or any(ord(c) < 33 for c in value):
            print('profile_invalid')
            return 1
    profiles = state_dir / 'profiles'
    profiles.mkdir(mode=0o700, exist_ok=True)
    # UID is the real installation owner; no network/service operation occurs here.
    owner = os.getuid()
    ProfileStore(profiles, owner)
    content = PROVISIONED_CONFIG_TEMPLATE.format(state_dir=state_dir, profiles=profiles,
                                                validator=validator, cgroup=cgroup)
    _atomic(config_file, content.encode(), owner)
    print('Provisioned mode configured; no service started.')
    print(_DNS_SETUP)
    print('Import an approved manifest with mole profiles import, then queue profiles activate.')
    print('Run mole validate and verify kernel/validator prerequisites before starting Mole.')
    return 0
