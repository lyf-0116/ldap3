"""
SASL SCRAM-SHA-256 and SCRAM-SHA-256-PLUS authentication (RFC 5802, RFC 7677).
"""

# This file is part of ldap3.
#
# ldap3 is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# ldap3 is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with ldap3 in the COPYING and COPYING.LESSER files.
# If not, see <http://www.gnu.org/licenses/>.

import base64
import hashlib
import hmac
import ssl

from ... import SCRAM_SHA_256, SCRAM_SHA_256_PLUS, TLS_CHANNEL_BINDING, SEQUENCE_TYPES
from ...core.exceptions import LDAPCommunicationError, LDAPInvalidValueError
from ...utils.log import log, log_enabled, ERROR
from .sasl import send_sasl_negotiation, random_hex_string, sasl_prep, validate_simple_password


SHA256_DIGEST_SIZE = 32
TLS_SERVER_END_POINT = 'tls-server-end-point'


def h(value):
    """Return the SHA-256 digest of value."""
    if not isinstance(value, bytes):
        value = value.encode('utf-8')
    return hashlib.sha256(value).digest()


def hmac_sha256(key, value):
    """Return HMAC-SHA-256(key, value) as bytes."""
    if not isinstance(key, bytes):
        key = key.encode('utf-8')
    if not isinstance(value, bytes):
        value = value.encode('utf-8')
    return hmac.new(key, value, hashlib.sha256).digest()


def hi(password, salt, iterations):
    """Return Hi(password, salt, iterations), i.e. PBKDF2-HMAC-SHA-256."""
    if not isinstance(password, bytes):
        password = password.encode('utf-8')
    if not isinstance(salt, bytes):
        salt = salt.encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', password, salt, iterations, SHA256_DIGEST_SIZE)


def salted_password(password, salt, iterations):
    return hi(password, salt, iterations)


def client_key(salted):
    return hmac_sha256(salted, b'Client Key')


def stored_key(clientkey):
    return h(clientkey)


def server_key(salted):
    return hmac_sha256(salted, b'Server Key')


def client_signature(stored, auth_message):
    return hmac_sha256(stored, auth_message)


def client_proof(clientkey, signature):
    return bytes(a ^ b for a, b in zip(clientkey, signature))


def server_signature(serverkey, auth_message):
    return hmac_sha256(serverkey, auth_message)


def verify_server_signature(serverkey, auth_message, signature):
    """Return True if signature is the valid server signature for auth_message."""
    if not isinstance(signature, bytes):
        signature = signature.encode('utf-8')
    return hmac.compare_digest(server_signature(serverkey, auth_message), signature)


def escape_saslname(value):
    """Escape a SCRAM saslname (RFC 5802, section 5.1)."""
    if isinstance(value, bytes):
        value = value.decode('utf-8')
    return value.replace('=', '=3D').replace(',', '=2C')


def prepare_saslname(value):
    """Apply SASLprep and SCRAM escaping to a user name or authzid."""
    if isinstance(value, bytes):
        value = value.decode('utf-8')
    elif not isinstance(value, str):
        value = str(value)
    return escape_saslname(sasl_prep(value))


def parse_scram_message(message):
    """Parse a SCRAM message into a dictionary of attributes."""
    if isinstance(message, (bytes, bytearray, memoryview)):
        message = bytes(message).decode('utf-8')
    attributes = {}
    if not message:
        return attributes
    for part in message.split(','):
        if '=' not in part:
            raise LDAPCommunicationError('malformed SCRAM message')
        key, value = part.split('=', 1)
        if not key or key in attributes:
            raise LDAPCommunicationError('malformed SCRAM message')
        attributes[key] = value
    return attributes


def _is_tls_connection(connection):
    server = getattr(connection, 'server', None)
    if server is not None and getattr(server, 'ssl', False):
        return True
    tls = getattr(server, 'tls', None) if server is not None else None
    if tls is not None and getattr(tls, 'peer_certificate', None):
        return True
    if getattr(connection, 'tls_started', False):
        return True
    sock = getattr(connection, 'socket', None)
    if isinstance(sock, ssl.SSLSocket):
        return True
    if sock is not None:
        try:
            return bool(sock.getpeercert(True))
        except Exception:
            pass
    return False


def _certificate_digest(certificate):
    """Return the RFC 5929 tls-server-end-point digest for a DER/PEM certificate."""
    if isinstance(certificate, str):
        certificate = certificate.encode('utf-8')
    elif not isinstance(certificate, bytes):
        certificate = bytes(certificate)
    if certificate.lstrip().startswith(b'-----BEGIN'):
        try:
            certificate = ssl.PEM_cert_to_DER_cert(certificate.decode('ascii'))
        except Exception:
            pass
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import hashes
    except ImportError:
        return hashlib.sha256(certificate).digest()

    try:
        cert = x509.load_der_x509_certificate(certificate, default_backend())
        algorithm = cert.signature_hash_algorithm
        if algorithm.name in ('md5', 'sha1'):
            algorithm = hashes.SHA256()
        digest = hashes.Hash(algorithm, default_backend())
        digest.update(certificate)
        return digest.finalize()
    except Exception:
        # A certificate is still better than aborting the bind if its ASN.1
        # encoding cannot be inspected by the installed cryptography version.
        return hashlib.sha256(certificate).digest()


def get_tls_channel_binding_data(connection):
    """Return the RFC 5929 tls-server-end-point hash for the TLS session."""
    certificate = None
    server = getattr(connection, 'server', None)
    tls = getattr(server, 'tls', None) if server is not None else None
    if tls is not None:
        certificate = getattr(tls, 'peer_certificate', None)
    if not certificate:
        sock = getattr(connection, 'socket', None)
        if sock is not None:
            try:
                certificate = sock.getpeercert(True)
            except Exception:
                certificate = None
    if not certificate:
        raise LDAPCommunicationError('unable to retrieve TLS peer certificate for channel binding')
    # In SCRAM the cbind-data is the certificate hash itself.  The
    # "tls-server-end-point" prefix belongs to the gs2 header, not to the
    # channel binding data (RFC 5802, section 5.1, and RFC 5929, section 4).
    return _certificate_digest(certificate)


def _parse_credentials(connection):
    credentials = getattr(connection, 'sasl_credentials', None)
    user = None
    password = None
    authzid = None

    if isinstance(credentials, dict):
        user = credentials.get('user', credentials.get('username'))
        password = credentials.get('password')
        authzid = credentials.get('authzid', credentials.get('authorization_id'))
    elif isinstance(credentials, (str, bytes)):
        password = credentials
    elif isinstance(credentials, SEQUENCE_TYPES) and not isinstance(credentials, bytes):
        if len(credentials) == 1:
            user = credentials[0]
        elif len(credentials) == 2:
            user, password = credentials
        elif len(credentials) == 3:
            if credentials[0] is None or credentials[0] == '':
                # DIGEST-MD5 style (realm, user, password)
                _, user, password = credentials
            else:
                # (user, password, authzid)
                user, password, authzid = credentials
        elif len(credentials) >= 4:
            # DIGEST-MD5 style (realm, user, password, authzid)
            _, user, password, authzid = credentials[:4]

    if user is None:
        user = getattr(connection, 'user', None)
    if password is None:
        password = getattr(connection, 'password', None)

    return user, password, authzid


def _base64(value):
    return base64.b64encode(value).decode('ascii')


def _fail(connection, message):
    connection.last_error = message
    if log_enabled(ERROR):
        log(ERROR, '%s for <%s>', message, connection)
    return None


def _sasl_credentials(result):
    if not isinstance(result, dict):
        return None
    credentials = result.get('saslCreds')
    if not credentials:
        return None
    return credentials


def sasl_scram_sha256(connection, controls):
    """Perform a SCRAM-SHA-256 SASL bind."""
    return _sasl_scram(connection, controls, SCRAM_SHA_256)


def sasl_scram_sha256_plus(connection, controls):
    """Perform a SCRAM-SHA-256-PLUS SASL bind."""
    return _sasl_scram(connection, controls, SCRAM_SHA_256_PLUS)


# Short name used by the connection dispatch table in older integrations.
sasl_scram = sasl_scram_sha256
scram_sha256 = sasl_scram_sha256
scram_sha256_plus = sasl_scram_sha256_plus


def _sasl_scram(connection, controls, mechanism):
    user, password, authzid = _parse_credentials(connection)
    if not user:
        return _fail(connection, 'SCRAM authentication requires a user name')
    if password is None or password == '':
        return _fail(connection, 'SCRAM authentication requires a password')

    channel_binding = getattr(connection, 'channel_binding', None)
    use_channel_binding = mechanism == SCRAM_SHA_256_PLUS or channel_binding in (TLS_CHANNEL_BINDING, TLS_SERVER_END_POINT, True)

    if use_channel_binding:
        if not _is_tls_connection(connection):
            connection.last_error = 'SCRAM channel binding requires a TLS connection'
            if log_enabled(ERROR):
                log(ERROR, '%s for <%s>', connection.last_error, connection)
            raise LDAPInvalidValueError(connection.last_error)
        binding_data = get_tls_channel_binding_data(connection)
        cbind_flag = 'p=' + TLS_SERVER_END_POINT
    else:
        binding_data = b''
        cbind_flag = 'n'

    authzid = '' if not authzid else prepare_saslname(authzid)
    gs2_header = (cbind_flag + ',' + ('a=' + authzid if authzid else '') + ',').encode('utf-8')
    cbind_input = gs2_header + binding_data

    client_nonce = random_hex_string(16)
    client_first_bare = ('n=' + prepare_saslname(user) + ',r=' + client_nonce).encode('utf-8')
    client_first_message = gs2_header + client_first_bare

    result = send_sasl_negotiation(connection, controls, client_first_message)
    challenge = _sasl_credentials(result)
    if challenge is None:
        return _fail(connection, 'invalid SCRAM server-first message')

    try:
        if isinstance(challenge, str):
            server_first_message = challenge.encode('utf-8')
        elif isinstance(challenge, (bytearray, memoryview)):
            server_first_message = bytes(challenge)
        else:
            server_first_message = challenge
        server_first = parse_scram_message(server_first_message)
    except (LDAPCommunicationError, UnicodeDecodeError):
        return _fail(connection, 'invalid SCRAM server-first message')

    if 'e' in server_first:
        return _fail(connection, 'SCRAM server error: ' + server_first['e'])
    if 'm' in server_first:
        return _fail(connection, 'unsupported SCRAM mandatory extension')
    if 'r' not in server_first or 's' not in server_first or 'i' not in server_first:
        return _fail(connection, 'invalid SCRAM server-first message')
    if not server_first['r'].startswith(client_nonce) or server_first['r'] == client_nonce:
        return _fail(connection, 'invalid SCRAM server nonce')

    try:
        salt = base64.b64decode(server_first['s'])
        iterations = int(server_first['i'])
    except (ValueError, TypeError):
        return _fail(connection, 'invalid SCRAM salt or iteration count')
    if not salt or iterations < 1:
        return _fail(connection, 'invalid SCRAM salt or iteration count')

    prepared_password = validate_simple_password(password)
    salted = salted_password(prepared_password, salt, iterations)
    clientkey = client_key(salted)
    storedkey = stored_key(clientkey)
    serverkey = server_key(salted)

    client_final_without_proof = (
        'c=' + _base64(cbind_input) + ',r=' + server_first['r']
    ).encode('utf-8')
    auth_message = (
        client_first_bare + b',' + server_first_message + b',' + client_final_without_proof
    )
    proof = client_proof(clientkey, client_signature(storedkey, auth_message))
    client_final_message = client_final_without_proof + b',p=' + _base64(proof).encode('ascii')

    result = send_sasl_negotiation(connection, controls, client_final_message)
    verified_signature = False
    extra_rounds = 0

    while True:
        server_final_message = _sasl_credentials(result)
        result_code = result.get('result') if isinstance(result, dict) else None

        if server_final_message is not None:
            try:
                server_final = parse_scram_message(server_final_message)
            except (LDAPCommunicationError, UnicodeDecodeError):
                return _fail(connection, 'invalid SCRAM server-final message')
            if 'e' in server_final:
                return _fail(connection, 'SCRAM server error: ' + server_final['e'])
            if 'v' in server_final:
                try:
                    signature = base64.b64decode(server_final['v'])
                except (ValueError, TypeError):
                    return _fail(connection, 'invalid SCRAM server signature')
                if not verify_server_signature(serverkey, auth_message, signature):
                    return _fail(connection, 'invalid SCRAM server signature')
                verified_signature = True
            elif result_code == 0:
                # The server signature is mandatory in SCRAM; success without
                # it is not a successful authentication.
                return _fail(connection, 'missing SCRAM server signature')
            else:
                return _fail(connection, 'invalid SCRAM server-final message')

        if result_code == 0:
            if not verified_signature:
                return _fail(connection, 'missing SCRAM server signature')
            return result
        if result_code != 14:
            return result

        # Some LDAP front-ends return the verifier in a saslBindInProgress
        # response and expect an empty bind to close the negotiation.
        if not verified_signature or extra_rounds:
            return _fail(connection, 'invalid SCRAM server-final message')
        extra_rounds += 1
        result = send_sasl_negotiation(connection, controls, b'')
