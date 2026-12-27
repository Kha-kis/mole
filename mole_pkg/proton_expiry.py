"""One-shot lookup for manually generated Proton WireGuard credentials."""

import asyncio
import base64
import binascii
import configparser
from contextlib import contextmanager
from ctypes import CDLL, POINTER, c_int, c_ubyte
from ctypes.util import find_library
from functools import lru_cache
from getpass import GetPassWarning, getpass
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import time
import warnings

from .profiles import MAX_BYTES, ProfileError, _fixed_errors, credential_public_key


PAGE_SIZE = 51
MAX_RESPONSE = 1024 * 1024
EXPIRY_ERRORS = frozenset({
    'proton_sign_in_required', 'proton_sign_in_failed',
    'proton_expiry_unknown', 'proton_expiry_ambiguous', 'proton_expiry_dependencies_missing',
    'proton_expiry_transport_unavailable', 'proton_sign_in_requires_unprivileged_user',
})


class CertificateListError(ProfileError):
    def __init__(self, reason, *, http=None, api=None):
        detail = f'proton_certificate_list_failed reason={reason}'
        if type(http) is int and 100 <= http <= 599:
            detail += f' http={http}'
        if type(api) is int and 0 <= api <= 999999:
            detail += f' api={api}'
        super().__init__(detail)


@lru_cache(maxsize=1)
def _edwards_conversion():
    name = find_library('sodium')
    if not name:
        raise ProfileError('proton_expiry_dependencies_missing')
    try:
        function = CDLL(name).crypto_sign_ed25519_pk_to_curve25519
        function.argtypes = (POINTER(c_ubyte), POINTER(c_ubyte))
        function.restype = c_int
        return function
    except (OSError, AttributeError):
        raise ProfileError('proton_expiry_dependencies_missing') from None


def _certificate_identity(value):
    """Normalize Proton's client public key to the WireGuard form."""
    if not isinstance(value, str) or len(value) > 2048:
        return None
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    except ImportError:
        raise ProfileError('proton_expiry_dependencies_missing') from None
    try:
        data = value.strip().encode('ascii')
        if data.startswith(b'-----BEGIN PUBLIC KEY-----'):
            public = serialization.load_pem_public_key(data)
        elif data.startswith(b'ssh-ed25519 '):
            public = serialization.load_ssh_public_key(data)
        else:
            raw = base64.b64decode(data, validate=True)
            public = (ed25519.Ed25519PublicKey.from_public_bytes(raw) if len(raw) == 32
                      else serialization.load_der_public_key(raw))
        if not isinstance(public, (ed25519.Ed25519PublicKey, x25519.X25519PublicKey)):
            return None
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if isinstance(public, ed25519.Ed25519PublicKey):
            output = (c_ubyte * 32)()
            if _edwards_conversion()(output, (c_ubyte * 32).from_buffer_copy(raw)) != 0:
                return None
            raw = bytes(output)
        return base64.b64encode(raw).decode('ascii')
    except ProfileError:
        raise
    except (ValueError, TypeError, UnsupportedAlgorithm, binascii.Error):
        return None


@_fixed_errors
def wireguard_identity(raw):
    """Identify a credential without importing or applying the configuration."""
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES or b'\0' in raw:
        raise ProfileError()
    config = configparser.ConfigParser(interpolation=None, empty_lines_in_values=False)
    config.optionxform = str
    config.read_string(raw.decode('utf-8-sig'))
    if set(config.sections()) != {'Interface', 'Peer'} or config.defaults():
        raise ProfileError()
    return credential_public_key(config['Interface']['PrivateKey'])


def certificate_expiries(rows, observed_at):
    """Resolve by client key, never by server name, and fail on ambiguity."""
    expiry_by_key = {}
    for row in rows:
        if not isinstance(row, dict) or row.get('Mode') != 'persistent':
            continue
        key = _certificate_identity(row.get('ClientKey'))
        if key is None:
            continue
        expiry = row.get('ExpirationTime')
        if type(expiry) is not int or not 0 < expiry < 253402300800:
            expiry = None
        expiry_by_key.setdefault(key, set()).add(expiry)

    def lookup(key, *, allow_expired=False):
        candidates = expiry_by_key.get(key, ())
        if len(candidates) > 1:
            raise ProfileError('proton_expiry_ambiguous')
        expiry = next(iter(candidates), None)
        if expiry is None or (not allow_expired and expiry <= max(observed_at, time.time())):
            raise ProfileError('proton_expiry_unknown')
        return dict(expires_at=expiry, expiry_evidence=dict(
            kind='provider_record', observed_at=observed_at, reference='proton-certificate-list'))

    return lookup


def fetch_certificates(get_page):
    rows, cursors = [], set()
    params = dict(Mode='persistent', Limit=PAGE_SIZE, Offset=0)
    end = time.monotonic() + 40
    for _ in range(10):
        if time.monotonic() >= end:
            raise CertificateListError('deadline')
        result = get_page(params)
        if not isinstance(result, dict):
            raise CertificateListError('invalid_response')
        if result.get('Code') != 1000:
            raise CertificateListError('unexpected_status', api=result.get('Code'))
        page = result.get('Certificates')
        if not isinstance(page, list) or len(page) > PAGE_SIZE or any(not isinstance(row, dict) for row in page):
            raise CertificateListError('invalid_page')
        total = result.get('Total')
        if 'Total' in result and (type(total) is not int or len(page) > total):
            raise CertificateListError('invalid_total')
        rows.extend(page)
        # Proton's dashboard stops on a short filtered page even if Total is larger.
        if len(page) < PAGE_SIZE or len(page) == total:
            return rows
        if 'Total' in result:
            cursor = page[-1].get('SerialNumber')
            if not isinstance(cursor, str) or not re.fullmatch(r'[A-Za-z0-9_+=/.-]{1,128}', cursor) or cursor in cursors:
                raise CertificateListError('invalid_cursor')
            cursors.add(cursor)
            params = dict(Mode='persistent', Limit=PAGE_SIZE, Offset=0, BeginID=cursor)
        else:
            params = dict(Mode='persistent', Limit=PAGE_SIZE, Offset=len(rows))
    raise CertificateListError('page_limit')


def _status(error, attribute):
    try:
        return getattr(error, attribute)
    except (AttributeError, KeyError):
        return None


def _page_loader(session, run):
    def get_page(params):
        try:
            response = run(session.async_api_request(
                '/vpn/v1/certificate/all', method='get', params=params, return_raw=True), 8)
        except (TimeoutError, asyncio.TimeoutError):
            raise CertificateListError('timeout') from None
        except Exception as error:
            http, api = _status(error, 'http_code'), _status(error, 'body_code')
            raise CertificateListError('request_rejected' if http is not None else 'transport',
                                       http=http, api=api) from None
        if response.status_code != 200:
            raise CertificateListError('unexpected_status', http=response.status_code)
        if not isinstance(response.data, bytes) or len(response.data) > MAX_RESPONSE:
            raise CertificateListError('invalid_response')
        return response.json

    return get_page


@contextmanager
def _private_proton_home():
    # The SDK uses its own XDG cache for public SRP verification keys.
    with TemporaryDirectory(prefix='mole-proton-expiry-') as home:
        cache = Path(home) / '.cache'
        gpg = cache / 'Proton' / 'gnupg'
        gpg.mkdir(parents=True, mode=0o700)
        (gpg / 'gpg.conf').write_text('no-autostart\n', encoding='ascii')
        scoped = dict(HOME=home, XDG_CACHE_HOME=str(cache), XDG_CONFIG_HOME=str(Path(home) / '.config'),
                      GNUPGHOME=str(gpg))
        previous = {key: os.environ.get(key) for key in scoped}
        os.environ.update(scoped)
        try:
            yield
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


def _new_proton_session(version):
    try:
        from proton.session import Session
        from proton.session.environments import ProdEnvironment
        from proton.session.transports.aiohttp import AiohttpTransport
    except ImportError:
        raise ProfileError('proton_expiry_dependencies_missing') from None
    session = Session(appversion=f'linux-vpn@{version}', user_agent=f'Mole/{version} (Linux)')
    session.environment = ProdEnvironment()
    if not session.environment.tls_pinning_hashes:
        raise ProfileError('proton_expiry_transport_unavailable')
    session.transport_factory = AiohttpTransport
    return session


def _hidden(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter('error', GetPassWarning)
        return getpass(prompt)


def lookup_from_proton(client_version):
    """Sign in separately in a local terminal; never reuse or save a session."""
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ProfileError('proton_sign_in_required')
    if os.getuid() == 0:
        raise ProfileError('proton_sign_in_requires_unprivileged_user')
    from .config import validate_proton_client_version

    # Check the system dependency before asking for credentials.
    _edwards_conversion()
    version = validate_proton_client_version(client_version)
    loop = asyncio.new_event_loop()

    def run(operation, timeout):
        return loop.run_until_complete(asyncio.wait_for(operation, timeout))

    try:
        with _private_proton_home():
            session = _new_proton_session(version)
            try:
                if run(session.async_api_request('/tests/ping', method='get'), 8).get('Code') != 1000:
                    raise ProfileError('proton_expiry_transport_unavailable')
            except Exception:
                raise ProfileError('proton_expiry_transport_unavailable') from None
            try:
                if not run(session.async_authenticate(_hidden('Proton account username: '),
                                                      _hidden('Proton account password: ')), 24):
                    raise ProfileError('proton_sign_in_failed')
                if session.needs_twofa:
                    if not run(session.async_validate_2fa_code(_hidden('Proton verification code: ')), 15):
                        raise ProfileError('proton_sign_in_failed')
                if not session.authenticated:
                    raise ProfileError('proton_sign_in_failed')
            except (Exception, KeyboardInterrupt):
                raise ProfileError('proton_sign_in_failed') from None
            rows = fetch_certificates(_page_loader(session, run))
    except ProfileError:
        raise
    except Exception:
        raise ProfileError('proton_sign_in_failed') from None
    finally:
        loop.close()
    return certificate_expiries(rows, time.time())
