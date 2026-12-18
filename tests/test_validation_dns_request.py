import json
import socket
import unittest
from unittest.mock import MagicMock, patch

from mole_pkg.validation_worker import probe_dns
from tests.test_dns_health import answer


class ProbeEndpointRequest(unittest.TestCase):
    def test_fallback_uses_its_own_port_budget_and_fresh_query(self):
        request = json.loads(json.dumps({'resolvers': [('127.0.0.1', 5353), ('192.0.2.53', 53)]}))
        local, other = MagicMock(), MagicMock()
        clock = [20.0]

        def timeout(_):
            clock[0] += local.settimeout.call_args[0][0]
            raise socket.timeout

        local.recv.side_effect = timeout
        other.recv.side_effect = lambda size: answer(other.send.call_args[0][0])
        sockets = [MagicMock(), MagicMock()]
        sockets[0].__enter__.return_value = local
        sockets[1].__enter__.return_value = other
        with patch('mole_pkg.validation_worker.socket.socket', side_effect=sockets), patch(
                'mole_pkg.validation_worker.time.monotonic', side_effect=lambda: clock[0]):
            self.assertEqual(probe_dns(request), {'dns_ready': True})
        local.connect.assert_called_once_with(('127.0.0.1', 5353))
        other.connect.assert_called_once_with(('192.0.2.53', 53))
        self.assertAlmostEqual(local.settimeout.call_args[0][0], 4.25)
        self.assertAlmostEqual(other.settimeout.call_args[0][0], .75)
        self.assertNotEqual(local.send.call_args[0][0][12:], other.send.call_args[0][0][12:])

    def test_malformed_pairs_are_rejected_before_any_socket(self):
        for endpoints in (None, [], [('192.0.2.53', 53)] * 4, [('192.0.2.53',)],
                          [('192.0.2.53', 53, 'UDP')], [('192.0.2.53', 53), ('::1', 53)],
                          [('dns.example', 53)], [(1, 53)], [('192.0.2.53', '53')],
                          [('192.0.2.53', True)], [('192.0.2.53', 0)], [('192.0.2.53', 65536)]):
            with self.subTest(endpoints=endpoints), patch('mole_pkg.validation_worker.socket.socket') as opened:
                with self.assertRaises(ValueError):
                    probe_dns({'resolvers': endpoints})
                opened.assert_not_called()
