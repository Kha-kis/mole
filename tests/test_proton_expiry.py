import base64
from ctypes.util import find_library
from contextlib import nullcontext
from hashlib import sha512
import json
import shutil
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

from mole_pkg.profiles import ProfileError, credential_public_key
from mole_pkg.proton_expiry import (
    _page_loader, certificate_expiries, fetch_certificates, lookup_from_proton, wireguard_identity,
)


NOW = 1800000000
FIRST = base64.b64encode(b'a' * 32).decode()
SECOND = base64.b64encode(b'b' * 32).decode()


def cert(key, expiry=NOW + 60, **extra):
    return dict(Mode='persistent', ClientKey=key, ExpirationTime=expiry,
                DeviceName='same-server', **extra)


class ProtonExpiry(unittest.TestCase):
    def test_root_import_explains_two_step_workflow_without_authenticating(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from types import SimpleNamespace
        from mole_pkg.profile_commands import cmd_profiles
        with patch('mole_pkg.profile_commands.os.geteuid', return_value=0), \
                patch('mole_pkg.profile_commands.Config') as config, \
                patch('mole_pkg.proton_expiry.lookup_from_proton') as lookup, \
                redirect_stdout(StringIO()) as output:
            self.assertEqual(cmd_profiles(SimpleNamespace(profile_action='import', from_proton=True,
                                                         config='unused')), 1)
        lookup.assert_not_called()
        config.assert_not_called()
        self.assertIn('proton-expiry', output.getvalue())
        self.assertIn('without --from-proton', output.getvalue())

    def setUp(self):
        clock = patch('mole_pkg.proton_expiry.time.time', return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)

    @patch('mole_pkg.proton_expiry._certificate_identity', side_effect=lambda key: key)
    def test_matches_exact_key_not_device_name(self, _):
        found = certificate_expiries([cert(SECOND, NOW+90), cert(FIRST)], NOW)
        self.assertEqual(found(FIRST)['expires_at'], NOW+60)
        self.assertEqual(found(SECOND)['expires_at'], NOW+90)
        self.assertEqual(found(FIRST)['expiry_evidence']['kind'], 'provider_record')
        self.assertEqual(found(FIRST)['expiry_evidence']['observed_at'], NOW)

    @patch('mole_pkg.proton_expiry._certificate_identity', side_effect=lambda key: key)
    def test_rejects_unknown_expired_conflicting_and_non_numeric(self, _):
        for rows in ([], [cert(FIRST, NOW)], [cert(FIRST, '1800000060')],
                     [cert(FIRST), cert(FIRST, NOW+90)],
                     [dict(cert(FIRST), Mode='session')], [cert(FIRST, True)]):
            with self.subTest(rows=rows), self.assertRaises(ProfileError):
                certificate_expiries(rows, NOW)(FIRST)

    @patch('mole_pkg.proton_expiry._certificate_identity', side_effect=lambda key: key)
    def test_duplicate_identical_dates_are_unambiguous(self, _):
        self.assertEqual(certificate_expiries([cert(FIRST), cert(FIRST)], NOW)(FIRST)['expires_at'], NOW+60)

    @patch('mole_pkg.proton_expiry._certificate_identity', side_effect=lambda key: key)
    def test_expired_date_is_readable_but_not_importable(self, _):
        lookup = certificate_expiries([cert(FIRST, NOW-60)], NOW)
        self.assertEqual(lookup(FIRST, allow_expired=True)['expires_at'], NOW-60)
        with self.assertRaises(ProfileError):
            lookup(FIRST)

    @unittest.skipUnless(find_library('sodium') and shutil.which('wg'), 'requires libsodium and wg')
    def test_matches_proton_public_key_to_wireguard_export(self):
        try:
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError:
            self.skipTest('requires cryptography')
        # Public test seed from RFC 8032 section 7.1.
        seed = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        private_wg = base64.b64encode(sha512(seed).digest()[:32]).decode()
        identity = credential_public_key(private_wg)
        for encoding, fmt in ((Encoding.Raw, PublicFormat.Raw),
                              (Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
                              (Encoding.OpenSSH, PublicFormat.OpenSSH)):
            with self.subTest(encoding=encoding):
                wire = public.public_bytes(encoding, fmt)
                if encoding == Encoding.Raw:
                    wire = base64.b64encode(wire)
                self.assertEqual(certificate_expiries([cert(wire.decode())], NOW)(identity)['expires_at'],
                                 NOW + 60)

    @patch('mole_pkg.proton_expiry.sys.stdin.isatty', return_value=False)
    def test_does_not_attempt_auth_without_an_interactive_terminal(self, _):
        with self.assertRaisesRegex(ProfileError, '^proton_sign_in_required$'):
            lookup_from_proton(None)

    def test_unavailable_pinned_transport_fails_before_asking_for_password(self):
        from mole_pkg.constants import DEFAULT_PROTON_CLIENT_VERSION
        session = Mock(async_api_request=AsyncMock(side_effect=OSError('internal transport details')))
        with patch('mole_pkg.proton_expiry.sys.stdin.isatty', return_value=True), \
                patch('mole_pkg.proton_expiry.sys.stderr.isatty', return_value=True), \
                patch('mole_pkg.proton_expiry.os.getuid', return_value=1000), \
                patch('mole_pkg.proton_expiry._edwards_conversion'), \
                patch('mole_pkg.proton_expiry._private_proton_home', return_value=nullcontext()), \
                patch('mole_pkg.proton_expiry._hidden') as hidden, \
                patch('mole_pkg.proton_expiry._new_proton_session', return_value=session):
            with self.assertRaisesRegex(ProfileError, '^proton_expiry_transport_unavailable$'):
                lookup_from_proton(DEFAULT_PROTON_CLIENT_VERSION)
        hidden.assert_not_called()

    def test_separate_2fa_session_only_reads_certificate_records(self):
        from mole_pkg.constants import DEFAULT_PROTON_CLIENT_VERSION
        payload = {'Code': 1000, 'Certificates': [cert(FIRST)]}
        page = Mock(status_code=200, json=payload, data=json.dumps(payload).encode())
        session = Mock(authenticated=True, needs_twofa=True,
                       async_authenticate=AsyncMock(return_value=True),
                       async_validate_2fa_code=AsyncMock(return_value=True),
                       async_api_request=AsyncMock(side_effect=[{'Code': 1000}, page]))
        with patch('mole_pkg.proton_expiry.sys.stdin.isatty', return_value=True), \
                patch('mole_pkg.proton_expiry.sys.stderr.isatty', return_value=True), \
                patch('mole_pkg.proton_expiry.os.getuid', return_value=1000), \
                patch('mole_pkg.proton_expiry._edwards_conversion'), \
                patch('mole_pkg.proton_expiry._private_proton_home', return_value=nullcontext()), \
                patch('mole_pkg.proton_expiry._hidden', side_effect=['user', 'pass', 'otp']), \
                patch('mole_pkg.proton_expiry._new_proton_session', return_value=session), \
                patch('mole_pkg.proton_expiry._certificate_identity', side_effect=lambda key: key):
            self.assertEqual(lookup_from_proton(DEFAULT_PROTON_CLIENT_VERSION)(FIRST)['expires_at'], NOW+60)
        session.async_validate_2fa_code.assert_awaited_once_with('otp')
        self.assertEqual(session.async_api_request.await_args_list, [
            call('/tests/ping', method='get'),
            call('/vpn/v1/certificate/all', method='get', params=dict(Mode='persistent', Limit=51, Offset=0),
                 return_raw=True),
        ])

    @patch('mole_pkg.proton_expiry.credential_public_key', return_value=FIRST)
    def test_read_only_lookup_accepts_normal_dual_stack_export(self, derive):
        raw = (f'[Interface]\nPrivateKey = {SECOND}\nAddress = 10.2.0.2/32, fd00::2/128\n'
               f'[Peer]\nPublicKey = {FIRST}\nAllowedIPs = 0.0.0.0/0, ::/0\n').encode()
        self.assertEqual(wireguard_identity(raw), FIRST)
        derive.assert_called_once_with(SECOND)
        with self.assertRaises(ProfileError):
            wireguard_identity(b'[Interface]\nPrivateKey=\n')

    def test_first_party_read_only_list_paginates_by_serial(self):
        page = [cert(FIRST, SerialNumber=f'id{i}') for i in range(51)]
        get_page = Mock(side_effect=[
            {'Code': 1000, 'Total': 52, 'Certificates': page},
            {'Code': 1000, 'Total': 52, 'Certificates': [cert(SECOND, SerialNumber='last')]},
        ])
        self.assertEqual(len(fetch_certificates(get_page)), 52)
        self.assertEqual(get_page.call_args_list[0].args[0], dict(Mode='persistent', Limit=51, Offset=0))
        self.assertEqual(get_page.call_args_list[1].args[0],
                         dict(Mode='persistent', Limit=51, Offset=0, BeginID='id50'))

    def test_rejects_bad_api_page_and_repeated_cursor(self):
        with self.assertRaises(ProfileError):
            fetch_certificates(Mock(return_value={'Code': 401, 'Certificates': []}))
        page = [cert(FIRST, SerialNumber=f'id{i}') for i in range(51)]
        with self.assertRaises(ProfileError):
            fetch_certificates(Mock(return_value={'Code': 1000, 'Total': 101, 'Certificates': page}))

    def test_certificate_request_diagnostic_reports_only_numeric_error_metadata(self):
        failure = OSError('private provider error content')
        failure.http_code, failure.body_code = 403, 1234
        session = Mock(async_api_request=Mock())
        loader = _page_loader(session, Mock(side_effect=failure))
        with self.assertRaises(ProfileError) as caught:
            loader({})
        self.assertEqual(str(caught.exception),
                         'proton_certificate_list_failed reason=request_rejected http=403 api=1234')

    def test_certificate_pagination_diagnostic_does_not_print_returned_records(self):
        page = {'Code': 1000, 'Total': 'private provider metadata', 'Certificates': [cert(FIRST)]}
        with self.assertRaisesRegex(ProfileError, '^proton_certificate_list_failed reason=invalid_total$'):
            fetch_certificates(Mock(return_value=page))

    @patch('mole_pkg.proton_expiry._certificate_identity', side_effect=lambda key: key)
    def test_short_persistent_page_can_end_before_provider_total(self, _):
        get_page = Mock(return_value={'Code': 1000, 'Total': 70, 'Certificates': [cert(FIRST)]})
        lookup = certificate_expiries(fetch_certificates(get_page), NOW)
        self.assertEqual(lookup(FIRST)['expires_at'], NOW+60)
        with self.assertRaisesRegex(ProfileError, '^proton_expiry_unknown$'):
            lookup(SECOND)
        get_page.assert_called_once()


if __name__ == '__main__':
    unittest.main()
