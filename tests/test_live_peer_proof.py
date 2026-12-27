"""Protocol-level regressions for the private WAN proof. No network required."""

from contextlib import nullcontext
from pathlib import Path
import socket
import struct
import sys
import unittest
from unittest.mock import Mock, patch


with patch.object(sys, 'path', [str(Path(__file__).parent/'acceptance')] + sys.path), \
        patch.dict(sys.modules, requests=Mock()):
    import live_transport_probe as probe


class PeerProofTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.
        self.tcp = Mock()
        self.udp = Mock()
        self.tcp.recv.side_effect = self.read_tcp
        self.udp.recv.side_effect = self.read_udp
        self.drop = 0
        self.syns = []
        self.responded = False
        self.corrupt = False
        self.udp.send.side_effect = self.record
        self.status = {'public_ip': '192.0.2.2', 'port': 46000}

    def read_tcp(self, size):
        if self.responded:
            return b''
        self.responded = True
        header = self.tcp.sendall.call_args.args[0]
        return header[:48]+b'p'*20

    def record(self, packet):
        if packet[0] == 0x41:
            self.syns.append(packet)
        return len(packet)

    def read_udp(self, size):
        if len(self.syns) <= self.drop:
            self.now += self.udp.settimeout.call_args.args[0]
            raise socket.timeout
        request = self.udp.send.call_args.args[0]
        _, _, conn, _, _, _, seq, _ = struct.unpack('!BBHIIIHH', self.syns[0])
        if request[0] == 0x11:
            return struct.pack('!BBHIIIHH', 0x11, 0, conn, 0, 0, 100, 4, (seq+1) & 65535)
        self.now += .05
        return struct.pack('!BBHIIIHH', 0x21, 0, conn, 0, 0, 100, 4, seq ^ self.corrupt)

    def verify(self, **kwargs):
        self.syns.clear()
        with patch.object(probe.socket, 'create_connection', return_value=nullcontext(self.tcp)), \
                patch.object(probe.socket, 'socket', return_value=nullcontext(self.udp)), \
                patch.object(probe.time, 'monotonic', side_effect=lambda: self.now):
            return probe.inbound(self.status, '42'*20, **kwargs)

    def test_lost_first_ack_retransmits_one_identical_syn_without_extending_budget(self):
        self.drop = 1
        self.assertEqual(self.verify(), (True, True))
        self.assertEqual(len(self.syns), 2)
        self.assertEqual(self.syns[0], self.syns[1])
        self.assertLessEqual(self.now, 3.)

    def test_blackhole_exhausts_original_budget_and_fails(self):
        self.drop = 4
        self.assertEqual(self.verify(), (True, False))
        self.assertEqual(self.now, 3.)
        self.assertEqual(len(self.syns), 2)

    def test_mismatched_ack_never_passes(self):
        self.corrupt = True
        self.assertEqual(self.verify(), (True, False))
        self.assertEqual(len(self.syns), 1)

    def test_wrong_udp_stream_or_fin_cannot_satisfy_syn_proof(self):
        for offset in (0, 2):
            with self.subTest(offset=offset):
                self.responded = False

                def wrong_packet(size):
                    packet = bytearray(self.read_udp(size))
                    packet[offset] ^= 0x30 if offset == 0 else 1
                    return bytes(packet)

                self.udp.recv.side_effect = wrong_packet
                evidence = {}
                self.assertEqual(self.verify(evidence=evidence), (True, False))
                self.assertEqual((evidence['udp'], len(self.syns)), ('wrong_ack', 1))

    def test_matching_proofs_finish_the_connections(self):
        self.assertEqual(self.verify(), (True, True))
        self.tcp.shutdown.assert_called_once_with(socket.SHUT_WR)
        self.assertGreater(self.tcp.recv.call_count, 1)
        packets = [c.args[0] for c in self.udp.send.call_args_list]
        self.assertEqual([p[0] for p in packets], [0x41, 0x11, 0x21])
        syn, fin, ack = [struct.unpack('!BBHIIIHH', p) for p in packets]
        self.assertEqual(fin[2], (syn[2] + 1) & 65535)
        self.assertEqual(fin[6], (syn[6] + 1) & 65535)
        self.assertEqual((ack[2], ack[7]), (fin[2], 4))

    def test_tcp_connect_without_matching_torrent_does_not_pass(self):
        other = b'\x13BitTorrent protocol' + bytes(8) + b'x'*20 + b'p'*20
        for data, reason in ((b'', 'peer_closed'), (other[:28], 'partial_reply'),
                             (other, 'wrong_handshake'), (b'X'*68, 'wrong_handshake')):
            with self.subTest(reason=reason):
                self.tcp.recv.side_effect = [data, b'']
                evidence = {}
                self.assertEqual(self.verify(evidence=evidence), (False, True))
                self.assertEqual(evidence['tcp'], reason)

    def test_trickling_response_cannot_extend_tcp_deadline(self):
        def trickle(_):
            self.now += min(2.5, self.tcp.settimeout.call_args.args[0])
            return b'x'

        self.tcp.recv.side_effect = trickle
        self.assertEqual(self.verify(), (False, True))
        self.assertEqual(self.tcp.recv.call_count, 2)
        self.assertAlmostEqual(self.now, 4.05)  # Four seconds TCP, then UDP.

    def test_missing_close_after_match_is_separate_from_lost_handshake(self):
        def no_fin(size):
            if self.udp.send.call_args.args[0][0] == 0x11:
                raise socket.timeout
            return self.read_udp(size)

        self.tcp.shutdown.side_effect = ConnectionResetError
        self.udp.recv.side_effect = no_fin
        evidence = {}
        self.assertEqual(self.verify(evidence=evidence), (True, True))
        self.assertFalse(evidence['tcp_closed'])
        self.assertFalse(evidence['udp_closed'])
        self.assertEqual(evidence['udp_attempts'], 1)

    def test_duplicate_syn_ack_before_peer_fin_still_closes(self):
        def reordered(size):
            if self.udp.recv.call_count == 2:
                self.now += .2
                return self.first_reply
            self.first_reply = self.read_udp(size)
            return self.first_reply

        self.udp.recv.side_effect = reordered
        evidence = {}
        self.assertEqual(self.verify(evidence=evidence), (True, True))
        self.assertTrue(evidence['udp_closed'])
        self.assertEqual([c.args[0][0] for c in self.udp.send.call_args_list], [0x41, 0x11, 0x21])
        self.assertAlmostEqual(self.udp.settimeout.call_args_list[-2].args[0], .4)

    def test_repeated_ack_cannot_restart_close_timeout(self):
        def duplicates(size):
            if self.udp.recv.call_count == 1:
                self.first_reply = self.read_udp(size)
            else:
                self.now += min(.25, self.udp.settimeout.call_args.args[0])
            self.assertLess(self.udp.recv.call_count, 6)
            return self.first_reply

        self.udp.recv.side_effect = duplicates
        evidence = {}
        self.assertEqual(self.verify(evidence=evidence), (True, True))
        self.assertFalse(evidence['udp_closed'])
        self.assertAlmostEqual(self.now, .65)

    def test_retransmit_and_success_are_both_observable(self):
        self.drop = 1
        evidence = {}
        self.assertEqual(self.verify(evidence=evidence), (True, True))
        self.assertEqual(evidence['udp_attempts'], 2)
        self.assertEqual((evidence['tcp'], evidence['udp']), ('matched', 'matched'))
