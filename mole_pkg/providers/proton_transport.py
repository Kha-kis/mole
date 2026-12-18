"""Account-independent Proton transport and NAT-PMP lease supervision."""
import asyncio
from datetime import datetime, timedelta
from pathlib import Path
import re
import time

from ..utils import VPNProvider, async_run_command, async_run_in_netns, log, secure_write_file


class ProtonTransportProvider(VPNProvider):
    def __init__(self, config, state):
        super().__init__(config, state)
        self._mapping_lock = None

    @staticmethod
    def candidate_identity(candidate):
        return tuple(candidate.get(name) for name in ('name', 'entry_ip', 'port', 'public_key'))

    @property
    def _natpmp_gateway(self):
        return self.config.get('PROTON_NATPMP_GATEWAY', '10.2.0.1')

    @property
    def peer_address(self):
        return '10.2.0.2'

    async def _lease_command(self, *args, **kwargs):
        return await async_run_command(*args, **kwargs)

    async def _lease_in_netns(self, *args, **kwargs):
        return await async_run_in_netns(*args, **kwargs)

    def _load_saved_port(self):
        try:
            return int((Path(self.config.state_dir) / 'port').read_text().strip())
        except (OSError, ValueError):
            return None

    async def setup_port_forward(self) -> bool:
        if not self.config.port_forward:
            return True
        result = await self._lease_command(['which', 'natpmpc'], timeout=10)
        if result.returncode != 0:
            log.error('natpmpc not installed')
            return False
        return await self._renew_port_mappings()

    async def _request_port_mapping(self, protocol, timeout):
        started = time.monotonic()
        result = await self._lease_in_netns(
            ['natpmpc', '-a', '1', '0', protocol, '60', '-g', self._natpmp_gateway],
            self.config.netns, timeout=timeout)
        if result.returncode != 0:
            return None
        match = re.search(r'^Mapped public port (\d+) protocol ' + protocol.upper() +
                          r' to local port \d+ lifetime (\d+)\s*$', result.stdout, re.MULTILINE)
        if not match:
            return None
        port, lifetime = map(int, match.groups())
        if not 1 <= port <= 65535 or lifetime <= 0:
            return None
        return port, started + lifetime

    def forwarding_valid(self) -> bool:
        valid = bool(self.state.port and self.state.port_deadline > time.monotonic())
        self.state.forwarding_ready = valid
        return valid

    def port_refresh_delay(self, configured):
        remaining = self.state.port_deadline - time.monotonic()
        if remaining <= 0:
            self.state.forwarding_ready = False
            return min(configured, 5)
        return min(configured, 45, max(.1, remaining / 2))

    async def _renew_port_mappings(self):
        generation = self.state.generation
        if self._mapping_lock is None:
            self._mapping_lock = asyncio.Lock()
        async with self._mapping_lock:
            if generation != self.state.generation:
                return False
            return await self._renew_locked(generation)

    async def _renew_locked(self, generation):
        old_port, old_deadline = self.state.port, self.state.port_deadline
        held = bool(old_port and old_deadline > time.monotonic())
        scoped_gate = self.state.gate_open is not None

        def authorized():
            return (self.state.gate_open is True or
                    (self.state.activation_restricted and self.state.authorization_ready is True))

        async def pair():
            replies = []
            for protocol in ('udp', 'tcp'):
                now = time.monotonic()
                limit = min(4, old_deadline - now - 1) if held else 10
                if scoped_gate:
                    if not authorized():
                        return None
                    limit = min(limit, self.state.authorization_deadline - now)
                if generation != self.state.generation or limit <= 0:
                    return None
                reply = await self._request_port_mapping(protocol, limit)
                if reply is None:
                    return None
                replies.append(reply)
            return replies

        try:
            retried = False
            try:
                result = await pair()
            except (TimeoutError, asyncio.TimeoutError):
                if (not held or old_deadline - time.monotonic() <= 1 or generation != self.state.generation
                        or (old_port, old_deadline) != (self.state.port, self.state.port_deadline)):
                    return False
                retried = True
                result = await pair()
            if result is None:
                return False
            udp, tcp = result
            deadline = min(udp[1], tcp[1])
            now = time.monotonic()
            if (generation != self.state.generation or deadline <= now or udp[0] != tcp[0]
                    or (held and (old_deadline <= now
                                  or (old_port, old_deadline) != (self.state.port, self.state.port_deadline)))
                    or (scoped_gate and (not authorized() or self.state.authorization_deadline <= now))
                    or (retried and udp[0] != old_port)):
                return False
            port = udp[0]
            previous = self.state.port or self._load_saved_port()
            secure_write_file(Path(self.config.state_dir) / 'port', str(port))
            self.state.port = port
            if previous != port:
                self.state.client_ready = False
            self.state.port_deadline = deadline
            self.state.port_expires = datetime.now() + timedelta(seconds=deadline - time.monotonic())
            self.state.forwarding_ready = True
            if retried:
                log.info('NAT-PMP paired lease recovered after a timeout before expiry')
            return True
        except Exception:
            self.forwarding_valid()
            log.warning('NAT-PMP mapping renewal failed or timed out')
            return False

    async def refresh_port_forward(self) -> bool:
        if not self.config.port_forward:
            return True
        self.forwarding_valid()
        return await self._renew_port_mappings()
