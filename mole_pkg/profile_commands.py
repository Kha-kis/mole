"""Explicit profile management; never starts a VPN tunnel."""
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
    from .proton_expiry import CertificateListError, EXPIRY_ERRORS

    try:
        if args.profile_action == 'import' and getattr(args, 'from_proton', False) and os.geteuid() == 0:
            print('Run mole profiles proton-expiry as a non-root user, copy expires_at and expiry_evidence '
                  'into the private manifest, then import as root without --from-proton.')
            return 1
        if args.profile_action == 'proton-expiry':
            import base64
            import hashlib
            from .proton_expiry import lookup_from_proton, wireguard_identity
            from .profiles import _read, source_owner

            if not 1 <= len(args.wireguard) <= 32:
                raise ProfileError()
            keys = [wireguard_identity(_read(Path(path), source_owner())) for path in args.wireguard]
            expiry = lookup_from_proton(args.client_version)
            result = []
            for path, key in zip(args.wireguard, keys):
                name = Path(path).name
                try:
                    record = expiry(key, allow_expired=True)
                except ProfileError as error:
                    if str(error) not in ('proton_expiry_unknown', 'proton_expiry_ambiguous'):
                        raise
                    result.append(dict(profile=name, status=str(error)))
                else:
                    expired = record['expires_at'] <= max(time.time(), record['expiry_evidence']['observed_at'])
                    digest = hashlib.sha256(base64.b64decode(key, validate=True)).hexdigest()
                    result.append(dict(profile=name, status='expired' if expired else 'valid',
                                       credential_public_key_sha256=digest, expires_at=record['expires_at'],
                                       expiry_evidence=record['expiry_evidence']))
            print(json.dumps(result, allow_nan=False))
            return 0 if all(row['status'] == 'valid' for row in result) else 1
        config = Config(args.config)
        if config.vpn_provider.lower() not in ('proton', 'protonvpn') or config.proton_connection_mode != 'provisioned':
            raise ProfileError()
        store = ProfileStore(Path(config.proton_profile_dir), os.geteuid())
        if args.profile_action == 'import':
            if getattr(args, 'from_proton', False):
                from .proton_expiry import lookup_from_proton
                expiry = lookup_from_proton(config.proton_client_version)
                revision = store.stage(Path(args.manifest), time.time(), resolve_expiry=expiry)
            else:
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
    except CertificateListError as error:
        print(str(error))
        return 1
    except (ValueError, OSError) as error:
        print(str(error) if isinstance(error, ProfileError) and str(error) in EXPIRY_ERRORS else 'profile_invalid')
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
