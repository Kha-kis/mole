"""Proton runtime using approved local profiles, never account APIs."""
import asyncio
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import time

from .proton_transport import ProtonTransportProvider
from ..profiles import (CLOCK_SYNC_COMMAND, ProfileError, ProfileStore, _atomic, _require_clock_sync,
                        canonical_profile_candidate, credential_deadline, load_bundle)
from ..recovery import ApprovedServerPolicy
from ..utils import log


class ProvisionedProtonProvider(ProtonTransportProvider):
    def __init__(self, config, state):
        super().__init__(config, state)
        self.store = ProfileStore(Path(config.proton_profile_dir), os.geteuid())
        self._selected_server = None
        self._bundle = None
        self._recovery_policy = None
        self._validated_candidates = []
        self._validated_scope = None
        self._validated_deadline = 0
        self._deadlines = {}
        self._trial_revision = None
        self._rollback_profile_id = None
        self.before_recovery_change = None

    @property
    def name(self):
        return 'ProtonVPN (provisioned)'

    @property
    def failover_enabled(self):
        return self.config.proton_failover_enabled

    @property
    def peer_address(self):
        if self._selected_server is None or self._bundle is None:
            raise ProfileError()
        record = next(r for r in self._bundle.profiles if r.id == self._selected_server['profile_id'])
        return record.profile.address.split('/')[0]

    def _policy(self):
        if self._recovery_policy is None:
            raise ProfileError()
        return self._recovery_policy

    @staticmethod
    def _candidate(bundle, record):
        return canonical_profile_candidate(dict(source='provisioned', name=record.server_name,
            hostname=record.hostname, country=record.country, entry_ip=record.profile.endpoint_ip,
            port=record.profile.endpoint_port, public_key=record.profile.public_key,
            profile_id=record.id, profile_revision=bundle.revision, profile_digest=record.sha256,
            credential_public_key=record.credential_public_key, expires_at=record.expires_at))

    def _current(self):
        current = self.store._optional('current.json')
        if (not isinstance(current, dict) or set(current) != {'schema', 'revision', 'profile_id', 'generation'} or
                type(current['schema']) is not int or current['schema'] != 1 or
                type(current['generation']) is not int or current['generation'] < 1):
            raise ProfileError()
        return current

    async def authenticate(self):
        return await self.prepare_recovery()

    async def wait_for_boot_clock(self, shutdown):
        """Wait once behind quarantine, without setting or trusting a clock anchor."""
        budget = self.config.proton_boot_clock_wait_seconds
        if not budget or shutdown.is_set():
            return
        try:
            if self.store._clock_sync_target() is None:
                return
        except (OSError, ValueError, TypeError, KeyError):
            # The mandatory recovery path must still verify this record.
            log.warning('Profile clock record unavailable during startup')
            return
        deadline = time.monotonic() + budget
        waiting = False
        while not shutdown.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                result = await self._lease_command(list(CLOCK_SYNC_COMMAND), timeout=min(5, remaining))
                _require_clock_sync(result)
            except (asyncio.TimeoutError, OSError, ProfileError):
                if not waiting:
                    log.info('Waiting for synchronized time before profile startup')
                    waiting = True
            else:
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                await asyncio.wait_for(shutdown.wait(), min(1, remaining))
            except asyncio.TimeoutError:
                continue
        if not shutdown.is_set():
            log.warning('Profile boot clock wait expired; synchronization still required')

    async def prepare_recovery(self):
        try:
            current = self._current() if self._trial_revision is None else None
            revision = self._trial_revision or current['revision']
            synchronized_boot = self.store._clock_sync_target()
            if synchronized_boot is not None:
                try:
                    result = await self._lease_command(list(CLOCK_SYNC_COMMAND), timeout=5)
                except (asyncio.TimeoutError, OSError):
                    raise ProfileError('profile_clock_invalid') from None
                _require_clock_sync(result)
            now, mono = time.time(), time.monotonic()
            bundle = load_bundle(self.store.root, revision, now)
            with self.store._lock():
                persisted = self.store._clock(now, bundle.profiles, synchronized_boot=synchronized_boot, now_mono=mono)
            preferred_id = current['profile_id'] if current else bundle.preferred_id
            preferred = next((r for r in bundle.profiles if r.id == preferred_id), None)
            if preferred is None:
                raise ProfileError()
            failover = self.failover_enabled
            names = self.config.proton_failover_servers if failover else [preferred.server_name]
            pin = self.config.get('PROTON_SERVER', '').strip()
            if not names or (pin and pin not in names):
                raise ProfileError()
            candidates = []
            ordered = sorted(bundle.profiles, key=lambda record: record.id != preferred_id)
            for record in ordered:
                if record.server_name not in names or record.expires_at <= now:
                    continue
                if not failover and record.id != preferred_id:
                    continue
                if self.config.port_forward and not (record.p2p and record.natpmp):
                    continue
                identity = record.credential_public_key
                previous = min(self._deadlines.get(identity, persisted[identity]), persisted[identity])
                self._deadlines[identity] = credential_deadline(record.expires_at, now, mono, previous)
                if self._deadlines[identity] > mono:
                    candidates.append(self._candidate(bundle, record))
            if not candidates:
                raise ProfileError('profile_expired')
            eligible_names = {candidate['name'] for candidate in candidates}
            if pin and pin not in eligible_names:
                raise ProfileError()
            if self._rollback_profile_id is not None:
                candidates = [c for c in candidates if c['profile_id'] == self._rollback_profile_id]
                if not candidates:
                    raise ProfileError()
            if self._recovery_policy is None or self._recovery_policy.names != names:
                initial = pin or (preferred.server_name if any(c['profile_id'] == preferred_id for c in candidates) else '')
                self._recovery_policy = ApprovedServerPolicy(names, initial, self.config.proton_failover_cooldown)
            scope = hashlib.sha256(json.dumps(dict(revision=revision, candidates=candidates,
                preferred=preferred_id), sort_keys=True).encode()).hexdigest()
            if self.before_recovery_change is not None:
                await self.before_recovery_change(candidates, scope)
            self._bundle = bundle
            self._validated_candidates = candidates
            self._validated_scope = scope
            self._validated_deadline = max(self._deadlines[c['credential_public_key']] for c in candidates)
            self.state.discovery_source = 'provisioned'
            self.state.cache_age_seconds = None
            self.state.recovery_reason = 'none'
            return True
        except (ValueError, OSError, TypeError, KeyError) as error:
            if (isinstance(error, ProfileError) and str(error) == 'profile_store_conflict' and
                    self._selected_server is not None and self.authorization_current(self._selected_server)):
                return True
            if self.before_recovery_change is not None:
                await self.before_recovery_change([], None)
            self._validated_candidates = []
            self._validated_scope = None
            self._validated_deadline = 0
            self._selected_server = None
            self.state.recovery_reason = str(error) if isinstance(error, ProfileError) and str(error) in (
                'profile_expired', 'profile_clock_invalid') else 'profile_invalid'
            log.warning('Profile recovery refused: %s', self.state.recovery_reason)
            return False

    def authorization_current(self, candidate):
        try:
            now = time.time()
            checked = canonical_profile_candidate(dict(candidate))
            if (self._bundle is None or checked not in self._validated_candidates or
                    (self._rollback_profile_id is not None and checked['profile_id'] != self._rollback_profile_id) or
                    checked['profile_revision'] != self._bundle.revision or checked['expires_at'] <= now or
                    time.monotonic() >= self._deadlines.get(checked['credential_public_key'], 0)):
                return False
            current_revision = self._trial_revision or self._current()['revision']
            if current_revision != self._bundle.revision:
                return False
            bundle = load_bundle(self.store.root, current_revision, now)
            persisted = self.store.credential_bound(checked['credential_public_key'])
            self._deadlines[checked['credential_public_key']] = min(
                self._deadlines[checked['credential_public_key']], persisted)
            return (time.monotonic() < persisted and time.time() < checked['expires_at'] and
                    any(self._candidate(bundle, r) == checked for r in bundle.profiles))
        except (ValueError, OSError, KeyError, TypeError):
            return False

    async def get_server(self):
        if not self._validated_candidates or self._recovery_policy is None:
            return False
        for candidate in self._policy().candidates(self._validated_candidates, time.monotonic()):
            if self.authorization_current(candidate):
                self._selected_server = dict(candidate)
                return True
        return False

    async def restore_server(self, previous):
        if self.authorization_current(previous):
            self._selected_server = dict(previous)
            return True
        return False

    def record_server_failure(self, reason):
        if self._selected_server is not None:
            self._policy().failed(self._selected_server['entry_ip'], time.monotonic())

    def record_server_success(self):
        if self._selected_server is not None:
            self._policy().succeeded(self._selected_server['entry_ip'])

    async def register_wireguard(self):
        try:
            selected = self._selected_server
            if selected is None or not self.authorization_current(selected):
                return False
            record = next(r for r in self._bundle.profiles if r.id == selected['profile_id'])
            profile = record.profile
            from ..instance import Instance
            from ..client_claims import owner_for, reserve
            owner = owner_for(self.config)
            if owner is not None:
                if isinstance(owner, Instance) and ipaddress.IPv4Interface(profile.address).ip in owner.subnet:
                    log.error('Provisioned tunnel address overlaps the named transit network')
                    return False
                selected = dict(selected)
                try:
                    await reserve(owner, record.credential_public_key)
                except (RuntimeError, ValueError, OSError, asyncio.TimeoutError):
                    log.error('Provisioned client identity is in use or could not be reserved')
                    return False
                # Inventory and lock waits may outlive the selection or its deadline.
                if self._selected_server != selected or not self.authorization_current(selected):
                    return False
            lines = ['[Interface]', 'PrivateKey = ' + profile.private_key,
                     'Address = ' + profile.address]
            if self.config.wg_dns_in_conf:
                dns = self.config.dot_bind if self.config.dot_enabled else self._natpmp_gateway
                lines.append('DNS = ' + dns)
            lines.extend(['', '[Peer]', 'PublicKey = ' + profile.public_key,
                          'Endpoint = ' + profile.endpoint_ip + ':51820',
                          'AllowedIPs = 0.0.0.0/0', 'PersistentKeepalive = 25', ''])
            _atomic(Path(self.config.wg_conf), '\n'.join(lines).encode(), os.geteuid())
            if not self.state.tunnel_ready:
                self.state.peer_ip = profile.address.split('/')[0]
                self.state.server_ip = self.state.server_vip = profile.endpoint_ip
                self.state.server_hostname = record.hostname
                self.state.server_country = record.country
            return True
        except (ValueError, OSError, KeyError, StopIteration):
            return False
