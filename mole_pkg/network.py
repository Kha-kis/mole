"""
MOLE Network Management - Namespace, veth, and iptables utilities
"""

import asyncio
import json
import ipaddress
import math
import os
import re
import sys
import time
import functools
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple, TYPE_CHECKING

from .utils import log, run_cmd, run_in_netns, async_run_command, async_run_in_netns
from .instance import Instance, NETNS_PREFIX, namespace_path

if TYPE_CHECKING:
    from .config import Config


def _safe_cgroup_path(relative):
    return ('..' not in relative.parts and
            re.fullmatch(r'[A-Za-z0-9_./@-]+', str(relative)) is not None)


def _bounded_gate(method):
    @functools.wraps(method)
    async def bounded(*args, **kwargs):
        return await asyncio.wait_for(method(*args, **kwargs), 5)
    return bounded


@dataclass(frozen=True)
class TrialScope:
    cgroup: Path
    udp: Tuple[Tuple[ipaddress.IPv4Address, int], ...]
    tcp: Tuple[Tuple[ipaddress.IPv4Address, int], ...]
    dns_port: Optional[int] = None
    proxy_port: Optional[int] = None
    deadline: Optional[float] = None

    def __post_init__(self):
        object.__setattr__(self, 'cgroup', Path(self.cgroup))
        for protocol in ('udp', 'tcp'):
            endpoints = tuple((ipaddress.IPv4Address(address), port)
                              for address, port in getattr(self, protocol))
            object.__setattr__(self, protocol, tuple(dict.fromkeys(endpoints)))
        ports = [port for port in (self.dns_port, self.proxy_port) if port is not None]
        for port in ports + [port for _, port in self.udp + self.tcp]:
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('invalid trial port')
        if self.deadline is not None and not math.isfinite(self.deadline):
            raise ValueError('invalid trial deadline')

    def socket_scope(self):
        relative = self.cgroup.relative_to('/sys/fs/cgroup')
        if not 1 <= len(relative.parts) <= 254 or not _safe_cgroup_path(relative):
            raise ValueError('invalid trial service cgroup')
        depth = len(relative.parts)
        # A lookup one level deeper fails for an exact service socket. A
        # descendant has an ancestor at that level, and it cannot be the root.
        return (f'socket cgroupv2 level {depth + 1} != "/"',
                f'socket cgroupv2 level {depth} "{relative}"')


class ValidationGate:
    """Single-owner namespace guard. Never edits another table or host rules."""
    TABLE = 'inet mole_validation'
    TRIAL_CHAINS = ('trial_out', 'trial_in', 'local_out', 'local_in')
    PERMIT_CHAINS = ('workload', 'probes_out', 'probes_in', 'trial_out', 'trial_in')

    def __init__(self, netns, management_subnet):
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,63}', netns):
            raise ValueError('invalid gate namespace')
        subnet = ipaddress.ip_network(management_subnet)
        if subnet.version != 4 or subnet.prefixlen != 32:
            raise ValueError('management must identify the exact host IPv4 address')
        self.netns = netns
        self.management_subnet = str(subnet)
        self.lock = asyncio.Lock()
        self.attempt = None
        self.round = None
        self.active_round = None
        self.deadline = 0
        self._known_rounds = []
        self.trial = None
        self._promoted = False
        self._policy = None

    def closed_rules(self, trial=None, *, deny_local_dns=False):
        commands = [f'add table {self.TABLE}',
                    f'add chain {self.TABLE} workload',
                    f'add chain {self.TABLE} probes_out',
                    f'add chain {self.TABLE} probes_in',
                    f'add chain {self.TABLE} outer_out',
                    f'add chain {self.TABLE} outer_in']
        commands.extend(f'add chain {self.TABLE} {chain}' for chain in self.TRIAL_CHAINS)
        for hook in ('output', 'input', 'forward'):
            commands.append(f'add chain {self.TABLE} {hook} {{ type filter hook {hook} priority -150; policy drop; }}')
            prefix = f'add rule {self.TABLE} {hook}'
            commands.append(prefix + ' meta nfproto ipv6 counter drop')
            if hook != 'forward':
                direction = 'oifname' if hook == 'output' else 'iifname'
                address = 'daddr' if hook == 'output' else 'saddr'
                flow = 'reply' if hook == 'output' else 'original'
                lane = 'out' if hook == 'output' else 'in'
                commands.append(prefix + f' jump local_{lane}')
                commands.append(prefix + f' {direction} "lo" accept')
                commands.append(prefix + f' {direction} "veth-vpn" ip {address} {self.management_subnet} '
                                f'ct direction {flow} accept')
                commands.append(prefix + ' jump outer_' + ('out' if hook == 'output' else 'in'))
                commands.append(prefix + ' jump probes_' + ('out' if hook == 'output' else 'in'))
                commands.append(prefix + f' jump trial_{lane}')
            commands.append(prefix + ' jump workload')
            commands.append(prefix + ' counter drop')
        return '\n'.join(commands) + '\n' + (
            self._local_rules(trial, deny_dns=deny_local_dns) if trial is not None else '')

    def _local_rules(self, trial, *, deny_dns=False):
        deeper, exact = trial.socket_scope()
        out = f'add rule {self.TABLE} local_out'
        incoming = f'add rule {self.TABLE} local_in'
        links = '{ "lo", "veth-vpn" }'
        commands = []
        if trial.proxy_port is not None:
            port = trial.proxy_port
            commands.extend((f'{incoming} iifname {links} tcp dport {port} counter drop',
                             f'{out} oifname {links} tcp sport {port} ct direction reply counter drop'))
        if trial.dns_port is not None:
            mark = '0x4d4f4c44'
            for proto in ('udp', 'tcp'):
                request = f'{proto} dport {trial.dns_port}'
                reply = f'{proto} sport {trial.dns_port} ct direction reply'
                if not deny_dns:
                    commands.extend((
                        f'{out} oifname "lo" {request} {deeper} counter drop',
                        f'{out} oifname "lo" {request} ct direction original {exact} ct mark set {mark} return',
                        f'{incoming} iifname "lo" {request} ct direction original ct mark {mark} return',
                        f'{out} oifname "lo" {reply} ct mark {mark} return',
                    ))
                commands.extend((f'{out} oifname "lo" {request} counter drop',
                                 f'{incoming} iifname {links} {request} counter drop',
                                 f'{out} oifname {links} {reply} counter drop'))
        return ''.join(line + '\n' for line in commands)

    async def check_support(self, root):
        """Kernel validation only; do not commit a table during preflight."""
        import secrets
        relative = Path(root).relative_to('/sys/fs/cgroup')
        if not _safe_cgroup_path(relative):
            raise RuntimeError('unsupported probe cgroup path')
        table = 'inet mole_check_' + secrets.token_hex(8)
        script = self.closed_rules().replace(self.TABLE, table)
        script += (f'add set {table} fence {{ type mark; flags timeout; timeout 90s; }}\n'
                   f'add rule {table} probes_out meta mark & 0x0 @fence '
                   f'socket cgroupv2 level {len(relative.parts)} "{relative}" accept\n')
        result = await async_run_command(['nsenter', '--net=' + namespace_path(self.netns), '--',
            'nft', '--check', '-f', '-'], 5, input_data=script.encode())
        if result.returncode:
            raise RuntimeError('validated recovery enforcement unsupported')

    def peer_rules(self, attempt, *, trial=False):
        address, port = attempt.candidate['entry_ip'], attempt.candidate['port']
        # wg-quick saves the same fwmark in postrouting. Either peer can
        # initiate the outer UDP tuple; its conntrack direction is not fixed.
        tag_out = ' ct mark set 51820' if trial else ''
        tag_in = ' ct mark 51820' if trial else ''
        return (f'flush chain {self.TABLE} outer_out\nflush chain {self.TABLE} outer_in\n'
                f'add rule {self.TABLE} outer_out oifname "veth-vpn" ip daddr {address} '
                f'udp dport {port} meta mark 51820{tag_out} accept\n'
                f'add rule {self.TABLE} outer_in iifname "veth-vpn" ip saddr {address} '
                f'udp sport {port} ct state established{tag_in} accept\n')

    @staticmethod
    def _names(round_):
        return 'f_' + round_.id[:24], 'g_' + round_.id[:24]

    def round_rules(self, round_):
        fence, grant = self._names(round_)
        ttl = round_.fence_max_ttl
        return (f'add set {self.TABLE} {fence} {{ type mark; flags timeout; timeout {ttl}s; }}\n'
                f'add element {self.TABLE} {fence} {{ 0 timeout {ttl}s }}\n'
                f'add set {self.TABLE} {grant} {{ type mark; flags timeout; timeout {ttl}s; }}\n')

    @staticmethod
    def _credential_ttl(attempt):
        if attempt.credential_deadline is None:
            return 90
        # A gate mutation is bounded by five seconds. Reserve that entire
        # acknowledgement window so the kernel timer cannot cross key expiry.
        ttl = int(min(90, attempt.credential_deadline - time.monotonic() - 5))
        if ttl < 1:
            raise RuntimeError('credential validity cannot cover gate mutation')
        return ttl

    def grant_rules(self, round_):
        fence, grant = self._names(round_)
        ttl = min(round_.fence_max_ttl, self._credential_ttl(round_.attempt))
        rules = (self._trial_rules(round_) if self.trial is not None and not self._promoted
                 else self._workload_rules(round_))
        return f'add element {self.TABLE} {grant} {{ 0 timeout {ttl}s }}\n' + rules

    def _flush_chains(self, *chains):
        return ''.join(f'flush chain {self.TABLE} {chain}\n' for chain in chains)

    def _workload_rules(self, round_):
        fence, grant = self._names(round_)
        script = self._flush_chains('workload')
        # A late grant has no effect after the independently established fence.
        for direction in ('oifname', 'iifname'):
            script += (f'add rule {self.TABLE} workload {direction} "mole" '
                       f'meta mark & 0x0 @{fence} meta mark & 0x0 @{grant} counter accept\n')
        return script

    def _trial_rules(self, round_):
        fence, grant = self._names(round_)
        permit = f'meta mark & 0x0 @{fence} meta mark & 0x0 @{grant}'
        deeper, exact = self.trial.socket_scope()
        # Separate from probe, local DNS and outer VPN marks; scoped to this round.
        mark = hex(0x80000000 | (int(round_.id[:8], 16) & 0x7fffffff))
        out = f'add rule {self.TABLE} trial_out oifname "mole"'
        incoming = f'add rule {self.TABLE} trial_in iifname "mole"'
        script = self._flush_chains('workload', 'trial_out', 'trial_in')
        if self.trial.udp or self.trial.tcp:
            script += f'{out} {deeper} counter drop\n'
        for proto, endpoints in (('udp', self.trial.udp), ('tcp', self.trial.tcp)):
            for address, port in endpoints:
                script += (f'{out} ip daddr {address} {proto} dport {port} {permit} {exact} '
                           f'ct direction original ct mark set {mark} counter accept\n'
                           f'{incoming} ip saddr {address} {proto} sport {port} {permit} '
                           f'ct state established ct direction reply ct mark {mark} '
                           f'ct reply ip saddr {address} ct reply proto-src {port} counter accept\n')
        return script

    async def _command(self, script, *, echo=False, check=False):
        # ip-netns-exec remounts sysfs and hides cgroup v2 on some hosts.
        # Enter only the network namespace so nft can resolve the private leaf.
        result = await async_run_command(['nsenter', '--net=' + namespace_path(self.netns), '--', 'nft',
                                          *(['-je'] if echo else []),
                                          *(['--check'] if check else []), '-f', '-'],
                                         5, input_data=script.encode())
        if result.returncode:
            raise RuntimeError('validation gate mutation failed')
        if echo:
            return json.loads(result.stdout)['nftables']

    async def _table(self):
        result = await async_run_command(['nsenter', '--net=' + namespace_path(self.netns), '--',
                                          'nft', '-j', 'list', 'table', 'inet', 'mole_validation'], 5)
        if result.returncode:
            raise RuntimeError('validation gate verification failed')
        return json.loads(result.stdout)['nftables']

    async def _verify_base(self):
        entries = await self._table()
        self.verify_hooks(entries)
        return entries

    @staticmethod
    def verify_hooks(entries):
        chains = {x['chain']['name']: x['chain'] for x in entries if 'chain' in x}
        for hook in ('output', 'input', 'forward'):
            chain = chains.get(hook, {})
            if (chain.get('type') != 'filter' or chain.get('policy') != 'drop' or
                    chain.get('prio') != -150 or chain.get('hook') != hook):
                raise RuntimeError('validation gate is not fail closed')

    @staticmethod
    def _rule_proof(rule):
        # Packet counters are the only mutable statements in these rules.
        if type(rule['handle']) is not int or not rule['expr']:
            raise RuntimeError('invalid validation rule readback')
        return (rule['handle'], tuple({'counter': None} if 'counter' in expr else expr
                                      for expr in rule['expr']))

    async def _mutate_policy(self, script, *, reset=False):
        """Track installed rules from the transaction echo, not a later snapshot."""
        policy = {} if reset else self._policy.copy()
        counts = {}
        for line in script.splitlines():
            action, kind, _, _, *args = line.split()
            if kind == 'chain' and action in ('add', 'flush'):
                policy[args[0]] = ()
            elif kind == 'rule' and action == 'add':
                name = args[0]
                counts[name] = counts.get(name, 0) + 1
        if counts:
            echoed = await self._command(script, echo=True)
            rules = {chain: [] for chain in counts}
            for item in echoed:
                rule = item.get('add', {}).get('rule')
                if rule is not None:
                    rules[rule['chain']].append(self._rule_proof(rule))
            for chain, count in counts.items():
                if len(rules[chain]) != count:
                    raise RuntimeError('validation rule acknowledgement incomplete')
                policy[chain] += tuple(rules[chain])
        else:
            await self._command(script)
        self._policy = policy

    def _verify_policy(self, entries):
        if self._policy is None:
            raise RuntimeError('trial validation policy unavailable')
        chains = [item['chain']['name'] for item in entries if 'chain' in item]
        rules = {chain: [] for chain in chains}
        if len(chains) != len(rules):
            raise RuntimeError('duplicate validation chain readback')
        for item in entries:
            if 'rule' in item:
                rule = item['rule']
                rules[rule['chain']].append(self._rule_proof(rule))
        if {chain: tuple(values) for chain, values in rules.items()} != self._policy:
            raise RuntimeError('validation rules changed')

    def _verify_timers(self, entries, round_, before_read):
        deadline = round_.acknowledged_mono + round_.fence_max_ttl
        for name in self._names(round_):
            sets = [item['set'] for item in entries if item.get('set', {}).get('name') == name]
            if len(sets) != 1:
                raise RuntimeError('validation timer missing')
            timer = sets[0]
            elements = timer.get('elem', [])
            if (timer.get('type') != 'mark' or timer.get('flags') != ['timeout'] or
                    timer.get('timeout') != round_.fence_max_ttl or len(elements) != 1):
                raise RuntimeError('invalid validation timer')
            elem = elements[0]['elem']
            expires = elem['expires']
            if (type(elem['val']) is not int or elem['val'] != 0 or type(expires) is not int or
                    not 0 < expires <= elem.get('timeout', timer['timeout']) <= timer['timeout']):
                raise RuntimeError('validation timer expired or invalid')
            deadline = min(deadline, before_read + expires)
        if time.monotonic() >= deadline:
            raise RuntimeError('validation timer expired')
        return deadline

    async def _trial_proof(self, round_):
        before_read = time.monotonic()
        entries = await self._verify_base()
        self._verify_policy(entries)
        return self._verify_timers(entries, round_, before_read)

    async def _replace_trial(self, attempt, trial, *, deny_local_dns=False):
        # add table is idempotent, so delete + rebuild works even if readback
        # failed because the old table was missing.
        script = (f'add table {self.TABLE}\ndelete table {self.TABLE}\n' +
                  self.closed_rules(trial, deny_local_dns=deny_local_dns))
        if attempt is not None:
            script += self.peer_rules(attempt, trial=True)
        await self._mutate_policy(script, reset=True)
        self._verify_policy(await self._verify_base())

    async def _close_trial(self, attempt):
        self.deadline = 0
        self.round = self.active_round = None
        self._known_rounds = []
        self._promoted = False
        try:
            await self._replace_trial(attempt, self.trial)
        except Exception:
            # The old service cgroup may have disappeared. Keep relay denied
            # even if nft can no longer resolve an exact DNS exception.
            await self._replace_trial(attempt, self.trial, deny_local_dns=True)

    def _current(self, attempt):
        if self.attempt is None or self.attempt != attempt:
            raise RuntimeError('stale validation gate owner')

    @_bounded_gate
    async def quarantine(self, attempt, *, trial=None):
        async with self.lock:
            self.deadline = 0
            if trial is not None:
                if not isinstance(trial, TrialScope):
                    raise ValueError('invalid trial scope')
                trial.socket_scope()
                self.attempt, self.trial = attempt, trial
                await self._close_trial(attempt)
                return
            # Atomic replacement closes an old controller's permissions too.
            result = await async_run_in_netns(['nft', 'list', 'table', 'inet', 'mole_validation'],
                                               self.netns, 5)
            script = (f'delete table {self.TABLE}\n' if result.returncode == 0 else '') + self.closed_rules()
            await self._command(script)
            await self._verify_base()
            self.attempt, self.round = attempt, None
            self.active_round = None
            self._known_rounds = []
            self.trial, self._policy, self._promoted = None, None, False
            if attempt is not None:
                await self._command(self.peer_rules(attempt))

    @_bounded_gate
    async def prepare_round(self, attempt):
        from .validation import ValidationRound
        import secrets
        async with self.lock:
            self._current(attempt)
            ttl = self._credential_ttl(attempt)
            if self.trial is not None and not self._promoted and self.trial.deadline is not None:
                ttl = math.floor(min(ttl, self.trial.deadline - time.monotonic() - 5))
                if ttl < 1:
                    raise RuntimeError('trial deadline cannot cover gate mutation')
            round_ = ValidationRound(secrets.token_hex(32), attempt, 0, ttl)
            await self._command(self.round_rules(round_))
            acknowledged = time.monotonic()
            round_ = ValidationRound(round_.id, attempt, acknowledged, ttl)
            await self._verify_base()
            self.round = round_
            self._known_rounds.append(round_)
            return round_

    @_bounded_gate
    async def authorize(self, attempt, round_, evidence, current_check=None):
        async with self.lock:
            self._current(attempt)
            if current_check is not None and current_check() is not True:
                raise RuntimeError('candidate authorization invalidated')
            if (round_ is None or self.round != round_ or evidence.get('attempt') != attempt.to_dict() or
                    evidence.get('round_id') != round_.id or evidence.get('allowed') is not True or
                    min(evidence.get('authorization_deadline', 0), evidence.get('transport_deadline', 0)) <
                    round_.acknowledged_mono + round_.fence_max_ttl or
                    time.monotonic() >= round_.acknowledged_mono + round_.fence_max_ttl):
                raise RuntimeError('invalid gate evidence')
            try:
                if self.trial is None:
                    await self._command(self.grant_rules(round_))
                else:
                    await self._mutate_policy(self.grant_rules(round_))
                before_read = time.monotonic()
                entries = await self._verify_base()
                names = self._names(round_)
                if self.trial is None:
                    for name in names:
                        sets = [x['set'] for x in entries if 'set' in x and x['set'].get('name') == name]
                        if len(sets) != 1 or not sets[0].get('elem'):
                            raise RuntimeError('validation permit not verified')
                    deadline = round_.acknowledged_mono + round_.fence_max_ttl
                else:
                    self._verify_policy(entries)
                    deadline = self._verify_timers(entries, round_, before_read)
                keep = set(names) | {'p_' + round_.id[:24]}
                obsolete = [entry['set']['name'] for entry in entries if 'set' in entry and
                            re.fullmatch(r'[fgp]_[0-9a-f]{24}', entry['set'].get('name', '')) and
                            entry['set']['name'] not in keep]
                if obsolete:
                    await self._command(''.join(f'delete set {self.TABLE} {name}\n' for name in obsolete))
                if self.trial is not None and (time.monotonic() >= deadline or
                        (current_check is not None and current_check() is not True)):
                    raise RuntimeError('trial authorization invalidated')
                self.deadline, self.active_round = deadline, round_
                self._known_rounds = [round_]
            except (Exception, asyncio.CancelledError):
                if self.trial is not None:
                    await self._close_trial(attempt)
                raise

    @_bounded_gate
    async def prepare_probe(self, attempt, round_, group, targets):
        # The caller's fixed-adapter validator enforces global destinations.
        # This low-level packet primitive also serves isolated synthetic tests.
        addresses = [str(ipaddress.IPv4Address(target['ip'])) for target in targets]
        if not 1 <= len(addresses) <= 2:
            raise ValueError('invalid probe destinations')
        relative = Path(group).relative_to('/sys/fs/cgroup')
        path = str(relative)
        if not _safe_cgroup_path(relative):
            raise ValueError('invalid observer cgroup')
        name = 'p_' + round_.id[:24]
        async with self.lock:
            self._current(attempt)
            if self.round != round_:
                raise RuntimeError('stale probe round')
            elements = ', '.join(address + ' timeout 20s' for address in addresses)
            restricted = self.trial is not None and not self._promoted
            fence = f'meta mark & 0x0 @{self._names(round_)[0]} ' if restricted else ''
            original = 'ct direction original ' if restricted else ''
            reply = 'ct direction reply ' if restricted else ''
            script = (f'add set {self.TABLE} {name} {{ type ipv4_addr; flags timeout; timeout 20s; }}\n'
                      f'add element {self.TABLE} {name} {{ {elements} }}\n'
                      f'flush chain {self.TABLE} probes_out\nflush chain {self.TABLE} probes_in\n'
                      f'add rule {self.TABLE} probes_out oifname "mole" ip daddr @{name} '
                      f'tcp dport 443 {fence}socket cgroupv2 level {len(relative.parts)} "{path}" '
                      f'{original}ct mark set 0x4d4f4c45 counter accept\n'
                      f'add rule {self.TABLE} probes_in iifname "mole" ip saddr @{name} '
                      f'tcp sport 443 {fence}ct state established {reply}ct mark 0x4d4f4c45 counter accept\n')
            if self.trial is not None:
                await self._mutate_policy(script)
            else:
                await self._command(script)
            await self._verify_base()

    @_bounded_gate
    async def remove_probe(self, attempt, round_):
        async with self.lock:
            self._current(attempt)
            if self.round != round_:
                raise RuntimeError('stale probe cleanup')
            script = self._flush_chains('probes_out', 'probes_in')
            if self.trial is not None:
                await self._mutate_policy(script)
            else:
                await self._command(script)

    @_bounded_gate
    async def revoke(self, attempt):
        async with self.lock:
            self._current(attempt)
            if self.trial is not None:
                await self._close_trial(attempt)
                return
            self.deadline = 0
            await self._command(f'flush chain {self.TABLE} workload\n'
                                f'flush chain {self.TABLE} probes_out\n'
                                f'flush chain {self.TABLE} probes_in\n')
            await self._verify_base()
            self.round = None
            self.active_round = None

    @_bounded_gate
    async def verify_closed(self, attempt):
        async with self.lock:
            self._current(attempt)
            entries = await self._verify_base()
            if self.trial is not None:
                self._verify_policy(entries)
            return bool(self.deadline == 0 and self.active_round is None and not any(
                entry.get('rule', {}).get('chain') in self.PERMIT_CHAINS
                for entry in entries))

    @_bounded_gate
    async def verify_open(self, attempt):
        async with self.lock:
            self._current(attempt)
            if self.trial is not None:
                return self._promoted and await self._verify_trial_permit(attempt)
            if not self.active_round or time.monotonic() >= self.deadline:
                return False
            entries = await self._verify_base()
            for name in self._names(self.active_round):
                if not any(x.get('set', {}).get('name') == name and x['set'].get('elem') for x in entries):
                    return False
            return True

    async def _verify_trial_permit(self, attempt):
        if self.active_round is None:
            return False
        try:
            if time.monotonic() < self.deadline and self.active_round.attempt == attempt:
                self.deadline = min(self.deadline, await self._trial_proof(self.active_round))
                if time.monotonic() < self.deadline:
                    return True
        except Exception:
            pass
        await self._close_trial(attempt)
        return False

    @_bounded_gate
    async def verify_trial(self, attempt):
        async with self.lock:
            self._current(attempt)
            return self.trial is not None and not self._promoted and await self._verify_trial_permit(attempt)

    @_bounded_gate
    async def promote(self, attempt, *, current_check):
        async with self.lock:
            self._current(attempt)
            if self.trial is None or self._promoted:
                return False
            round_ = self.active_round
            try:
                if (round_ is None or self.round != round_ or round_.attempt != attempt or
                        current_check() is not True or time.monotonic() >= self.deadline):
                    await self._close_trial(attempt)
                    return False
                script = (self._flush_chains(*self.TRIAL_CHAINS, 'probes_out', 'probes_in') +
                          self._workload_rules(round_))
                await self._command(script, check=True)
                self.deadline = min(self.deadline, await self._trial_proof(round_))
                if current_check() is not True or self.deadline - time.monotonic() < 5:
                    await self._close_trial(attempt)
                    return False
                # This acknowledged transaction is the commit point. The same
                # kernel timers still guard traffic even if its acknowledgement
                # or the controller is delayed.
                await self._mutate_policy(script)
                self._promoted = True
                return True
            except (Exception, asyncio.CancelledError):
                await self._close_trial(attempt)
                raise


def disable_ipv6_in_namespace(netns: str) -> None:
    """Disable IPv6 inside the namespace to prevent leaks.

    PIA does not support IPv6, so all IPv6 traffic must be blocked
    to prevent leaks outside the VPN tunnel.
    """
    log.info("Disabling IPv6 in namespace...")

    # Disable IPv6 on all interfaces in namespace
    run_in_netns([
        "sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1"
    ], netns, check=False)
    run_in_netns([
        "sysctl", "-w", "net.ipv6.conf.default.disable_ipv6=1"
    ], netns, check=False)

    # Also block IPv6 with ip6tables as defense in depth
    run_in_netns(["ip6tables", "-P", "INPUT", "DROP"], netns, check=False)
    run_in_netns(["ip6tables", "-P", "OUTPUT", "DROP"], netns, check=False)
    run_in_netns(["ip6tables", "-P", "FORWARD", "DROP"], netns, check=False)

    log.debug("IPv6 disabled in namespace")


def setup_namespace(config: "Config") -> None:
    """Setup network namespace and veth pair"""
    instance = getattr(config, 'instance', None)
    if isinstance(instance, Instance):
        from .instance_network import setup_named
        setup_named(config, instance, sys.modules[__name__])
        return
    if config.netns.startswith(NETNS_PREFIX):
        raise ValueError('legacy setup cannot touch a named instance')
    netns = config.netns

    # Create namespace if needed
    result = run_cmd(["ip", "netns", "list"], check=False)
    if netns not in [line.split()[0] for line in result.stdout.splitlines() if line.split()]:
        log.info(f"Creating network namespace '{netns}'...")
        run_cmd(["ip", "netns", "add", netns])

    # Protect the namespace before bringing an external link or NAT online.
    setup_killswitch(config)
    disable_ipv6_in_namespace(netns)

    # Create veth pair if needed
    result = run_cmd(["ip", "link", "show", "veth-host"], check=False)
    if result.returncode != 0:
        log.info("Creating veth pair...")
        run_cmd(["ip", "link", "add", "veth-host", "type", "veth", "peer", "name", "veth-vpn"])
        run_cmd(["ip", "link", "set", "veth-vpn", "netns", netns])
        run_cmd(["ip", "addr", "add", f"{config.veth_host_ip}/24", "dev", "veth-host"])
        run_cmd(["ip", "link", "set", "veth-host", "up"])
        run_in_netns(["ip", "addr", "add", f"{config.veth_vpn_ip}/24", "dev", "veth-vpn"], netns)
        run_in_netns(["ip", "link", "set", "veth-vpn", "up"], netns)
        run_in_netns(["ip", "link", "set", "lo", "up"], netns)

    # Enable IP forwarding
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")

    # Setup NAT masquerade
    masq_check = run_cmd([
        "iptables", "-t", "nat", "-C", "POSTROUTING",
        "-s", "10.200.200.0/24", "-o", config.host_interface,
        "-j", "MASQUERADE"
    ], check=False)

    if masq_check.returncode != 0:
        run_cmd([
            "iptables", "-t", "nat", "-A", "POSTROUTING",
            "-s", "10.200.200.0/24", "-o", config.host_interface,
            "-j", "MASQUERADE"
        ])



async def async_setup_namespace(config: "Config") -> None:
    request = dict(netns=config.netns, veth_host_ip=config.veth_host_ip,
                   veth_vpn_ip=config.veth_vpn_ip, host_interface=config.host_interface)
    instance = getattr(config, 'instance', None)
    if isinstance(instance, Instance):
        request.update(instance_name=instance.name, instance_subnet=str(instance.subnet))
    env = dict(os.environ)
    env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1]) + os.pathsep + env.get('PYTHONPATH', '')
    result = await async_run_command([sys.executable, '-m', 'mole_pkg.network_worker'],
                                     120, env=env, input_data=json.dumps(request).encode())
    if result.returncode != 0:
        raise RuntimeError('namespace setup failed')


async def async_allow_vpn_server_ip(config: "Config", server_ip: str,
                                   old_server_ip: str = None) -> None:
    named = isinstance(getattr(config, 'instance', None), Instance)
    iptables = ['iptables', '-w', '5'] if named else ['iptables']

    async def command(args, required=True):
        result = await async_run_in_netns(iptables + args, config.netns, timeout=10)
        if result.returncode and (required or (named and result.returncode != 1)):
            raise RuntimeError('VPN endpoint policy failed')
        return result

    if old_server_ip and old_server_ip != server_ip:
        rule = ['OUTPUT', '-o', 'veth-vpn', '-d', old_server_ip, '-j', 'ACCEPT']
        # Remove all old duplicates, but bound reconciliation even if the ruleset
        # is being changed by an unexpected writer.
        for _ in range(32):
            if (await command(['-C'] + rule, False)).returncode != 0:
                break
            await command(['-D'] + rule)
        else:
            raise RuntimeError('VPN endpoint policy did not converge')
    rule = ['OUTPUT', '-o', 'veth-vpn', '-d', server_ip, '-j', 'ACCEPT']
    if (await command(['-C'] + rule, False)).returncode != 0:
        await command(['-I', 'OUTPUT', '3'] + rule[1:])
    await command(['-C'] + rule)


async def _wireguard_present(config):
    # An unsuccessful "ip link show dev ..." cannot distinguish an absent
    # device from a missing namespace, permissions failure or broken helper.
    inventory = ['ip', '-j', '-d', 'link', 'show']
    if config.netns.startswith(NETNS_PREFIX):
        result = await async_run_in_netns(inventory, config.netns, timeout=4)
    else:
        # Link inventory doesn't need ip-netns-exec's filesystem remounts.
        prefix = ['nsenter', '--net=' + namespace_path(config.netns), '--']
        result = await async_run_command(prefix + inventory, timeout=4)
    try:
        links = json.loads(result.stdout)
    except (TypeError, ValueError):
        raise RuntimeError('invalid tunnel interface inventory') from None
    if (result.returncode or not isinstance(links, list)
            or not all(isinstance(row, dict) and isinstance(row.get('ifname'), str) for row in links)
            or not any(row['ifname'] == 'lo' for row in links)):
        raise RuntimeError('cannot verify tunnel interface inventory')
    name = Path(config.wg_conf).stem
    for row in links:
        if row['ifname'] == name:
            if row.get('linkinfo', {}).get('info_kind') != 'wireguard':
                raise RuntimeError('refusing to stop a different link type')
            return True
    return False


async def async_disconnect_vpn(config: "Config", *, keep=None) -> None:
    from .client_claims import owner_for, release_after_down
    owner = owner_for(config)
    if owner is None:
        await async_run_in_netns(['wg-quick', 'down', config.wg_conf], config.netns, timeout=30)
        return
    if await _wireguard_present(config):
        result = await async_run_in_netns(['wg-quick', 'down', config.wg_conf], config.netns, timeout=30)
        if await _wireguard_present(config):
            raise RuntimeError('tunnel interface remains after shutdown')
        if result.returncode:
            raise RuntimeError('tunnel shutdown did not complete cleanly')
    release_after_down(owner, keep)


def setup_killswitch(config: "Config") -> None:
    """Setup kill switch iptables rules inside the namespace.

    This function is idempotent - it always flushes and reapplies rules
    to ensure they match the current version's expected configuration.
    """
    netns = config.netns
    instance = getattr(config, 'instance', None)
    management = instance.host_ip + '/32' if isinstance(instance, Instance) else '10.200.200.0/24'
    iptables = ['iptables', '-w', '5'] if isinstance(instance, Instance) else ['iptables']
    log.info("Setting up kill switch...")

    # Keep rule rebuilds fail-closed, including the interval after flushing.
    run_in_netns([*iptables, "-P", "OUTPUT", "DROP"], netns)
    run_in_netns([*iptables, "-P", "INPUT", "DROP"], netns)

    # Always flush and reapply rules (idempotent)
    # This ensures rules are always correct even after upgrades
    run_in_netns([*iptables, "-F", "OUTPUT"], netns, check=False)
    run_in_netns([*iptables, "-F", "INPUT"], netns, check=False)

    # Allow loopback
    run_in_netns([
        *iptables, "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"
    ], netns, check=False)
    run_in_netns([
        *iptables, "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"
    ], netns, check=False)

    # Allow traffic on veth-vpn only to the configured host management boundary.
    # This prevents leaks - traffic cannot route to internet via veth
    # VPN server IP will be added separately by allow_vpn_server_ip()
    run_in_netns([
        *iptables, "-A", "OUTPUT", "-o", "veth-vpn",
        "-d", management, "-j", "ACCEPT"
    ], netns, check=False)
    run_in_netns([
        *iptables, "-A", "INPUT", "-i", "veth-vpn",
        "-s", management, "-j", "ACCEPT"
    ], netns, check=False)

    # Allow traffic on mole (WireGuard) interface
    run_in_netns([
        *iptables, "-A", "OUTPUT", "-o", "mole", "-j", "ACCEPT"
    ], netns, check=False)
    run_in_netns([
        *iptables, "-A", "INPUT", "-i", "mole", "-j", "ACCEPT"
    ], netns, check=False)

    # Allow established/related connections
    run_in_netns([
        *iptables, "-A", "INPUT", "-m", "state",
        "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"
    ], netns, check=False)

    # The marker must drop, never unconditionally accept before the final drop.
    run_in_netns([
        *iptables, "-A", "OUTPUT", "-m", "comment",
        "--comment", "mole-killswitch", "-j", "DROP"
    ], netns, check=False)

    # Drop everything else (kill switch)
    run_in_netns([
        *iptables, "-A", "OUTPUT", "-j", "DROP"
    ], netns, check=False)
    run_in_netns([
        *iptables, "-A", "INPUT", "-j", "DROP"
    ], netns, check=False)

    log.info("Kill switch enabled - traffic blocked if VPN drops")


def allow_vpn_server_ip(config: "Config", server_ip: str, old_server_ip: str = None) -> None:
    """Add iptables rule to allow traffic to VPN server IP via veth-vpn.

    This must be called before connecting to the VPN so WireGuard UDP
    packets can reach the server through the veth pair.
    """
    netns = config.netns

    # Remove old server IP rule if switching servers
    if old_server_ip and old_server_ip != server_ip:
        log.debug(f"Removing old server IP rule: {old_server_ip}")
        run_in_netns([
            "iptables", "-D", "OUTPUT", "-o", "veth-vpn",
            "-d", old_server_ip, "-j", "ACCEPT"
        ], netns, check=False)

    # Check if rule already exists
    result = run_in_netns([
        "iptables", "-C", "OUTPUT", "-o", "veth-vpn",
        "-d", server_ip, "-j", "ACCEPT"
    ], netns, check=False)

    if result.returncode != 0:
        # Rule doesn't exist, add it
        # Insert after local subnet rule but before the DROP rule
        log.info(f"Allowing VPN server IP: {server_ip}")
        run_in_netns([
            "iptables", "-I", "OUTPUT", "3", "-o", "veth-vpn",
            "-d", server_ip, "-j", "ACCEPT"
        ], netns, check=False)


def cleanup_namespace(netns: str) -> None:
    """Cleanup network namespace and related interfaces"""
    if netns.startswith(NETNS_PREFIX):
        raise ValueError('legacy cleanup cannot touch a named instance')
    log.info(f"Cleaning up namespace '{netns}'...")

    # Delete veth pair (this automatically removes both ends)
    run_cmd(["ip", "link", "del", "veth-host"], check=False)

    # Delete namespace
    run_cmd(["ip", "netns", "del", netns], check=False)


def connect_vpn(config: "Config", server_ip: str, server_vip: str, old_server_ip: str = None) -> bool:
    """Establish VPN connection"""
    log.info("Connecting VPN...")

    netns = config.netns

    # Bring down existing connection
    run_in_netns(["wg-quick", "down", config.wg_conf], netns, check=False)

    # Allow traffic to VPN server IP through the kill switch
    allow_vpn_server_ip(config, server_ip, old_server_ip)

    # Update routes
    if old_server_ip:
        run_in_netns(["ip", "route", "del", old_server_ip, "via", config.veth_host_ip], netns, check=False)

    run_in_netns([
        "ip", "route", "add", server_ip,
        "via", config.veth_host_ip, "dev", "veth-vpn"
    ], netns, check=False)

    # Bring up WireGuard
    from .utils import sanitize_for_log
    result = run_in_netns(["wg-quick", "up", config.wg_conf], netns, check=False)
    if result.returncode != 0:
        log.error(f"Failed to bring up WireGuard: {sanitize_for_log(result.stderr)}")
        return False

    # Verify connection
    result = run_in_netns(["ping", "-c", "1", "-W", "5", server_vip], netns, check=False)
    if result.returncode != 0:
        log.warning("VPN connectivity check failed, but continuing...")

    log.info("VPN connected")
    return True


def disconnect_vpn(config: "Config") -> None:
    """Disconnect VPN"""
    log.info("Disconnecting VPN...")
    run_in_netns(["wg-quick", "down", config.wg_conf], config.netns, check=False)
