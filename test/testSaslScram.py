import base64
import unittest

from ldap3 import Server, Connection, SASL, SCRAM_SHA_256, TLS_CHANNEL_BINDING
from ldap3.core.connection import SASL_AVAILABLE_MECHANISMS
from ldap3.core.exceptions import LDAPInvalidValueError
from ldap3.protocol.sasl import scram


CLIENT_NONCE = 'rOprNGfwEbeRWgbNEkqO'
SERVER_NONCE = CLIENT_NONCE + '%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0'
SALT = base64.b64decode('W22ZaJ0SNY7soEsUEjb6gQ==')
SERVER_FIRST = ('r=' + SERVER_NONCE + ',s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096').encode('utf-8')
SERVER_SIGNATURE = b'6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4='


class FakeTls(object):
    peer_certificate = None


class FakeServer(object):
    ssl = False
    tls = None


class FakeConnection(object):
    def __init__(self, channel_binding=None):
        self.sasl_credentials = ('user', 'pencil')
        self.user = None
        self.password = None
        self.server = FakeServer()
        self.socket = None
        self.tls_started = False
        self.channel_binding = channel_binding
        self.last_error = None


class TestScram(unittest.TestCase):
    def setUp(self):
        self.connection = FakeConnection()
        self.original_send = scram.send_sasl_negotiation
        self.original_random = scram.random_hex_string
        scram.random_hex_string = lambda size: CLIENT_NONCE

    def tearDown(self):
        scram.send_sasl_negotiation = self.original_send
        scram.random_hex_string = self.original_random

    def test_rfc7677_vector_and_server_signature(self):
        calls = []
        salted = scram.hi(b'pencil', SALT, 4096)
        clientkey = scram.client_key(salted)
        storedkey = scram.stored_key(clientkey)
        serverkey = scram.server_key(salted)

        def fake_send(connection, controls, payload):
            calls.append(payload)
            if len(calls) == 1:
                self.assertEqual(payload, b'n,,n=user,r=' + CLIENT_NONCE.encode('utf-8'))
                return {'result': 14, 'saslCreds': SERVER_FIRST}
            client_final_without_proof = b'c=biws,r=' + SERVER_NONCE.encode('utf-8')
            auth_message = payload.split(b',p=')[0]
            self.assertEqual(auth_message, client_final_without_proof)
            auth_message = (b'n=user,r=' + CLIENT_NONCE.encode('utf-8') + b',' + SERVER_FIRST + b',' +
                            client_final_without_proof)
            self.assertEqual(payload.rsplit(b',p=', 1)[0], client_final_without_proof)
            proof = base64.b64decode(payload.rsplit(b',p=', 1)[1])
            self.assertEqual(proof, scram.client_proof(clientkey, scram.client_signature(storedkey, auth_message)))
            return {'result': 0, 'saslCreds': b'v=' + SERVER_SIGNATURE}

        scram.send_sasl_negotiation = fake_send
        result = scram.sasl_scram_sha256(self.connection, None)
        self.assertEqual(result['result'], 0)

    def test_server_signature_mismatch_is_rejected(self):
        calls = []

        def fake_send(connection, controls, payload):
            calls.append(payload)
            if len(calls) == 1:
                return {'result': 14, 'saslCreds': SERVER_FIRST}
            return {'result': 0, 'saslCreds': b'v=' + base64.b64encode(b'x' * 32)}

        scram.send_sasl_negotiation = fake_send
        self.assertIsNone(scram.sasl_scram_sha256(self.connection, None))
        self.assertEqual(self.connection.last_error, 'invalid SCRAM server signature')

    def test_channel_binding_is_put_in_gs2_header(self):
        self.connection.server.ssl = True
        self.connection.server.tls = FakeTls()
        self.connection.tls_started = True
        self.connection.channel_binding = TLS_CHANNEL_BINDING
        binding_data = b'0' * 32
        original_binding = scram.get_tls_channel_binding_data
        scram.get_tls_channel_binding_data = lambda connection: binding_data
        serverkey = scram.server_key(scram.hi(b'pencil', SALT, 4096))
        calls = []

        def fake_send(connection, controls, payload):
            calls.append(payload)
            if len(calls) == 1:
                self.assertTrue(payload.startswith(b'p=tls-server-end-point,,n=user,r='))
                return {'result': 14, 'saslCreds': SERVER_FIRST}
            gs2_header = b'p=tls-server-end-point,,'
            expected_cbind = base64.b64encode(gs2_header + binding_data)
            self.assertTrue(payload.startswith(b'c=' + expected_cbind + b',r='))
            auth_message = (b'n=user,r=' + CLIENT_NONCE.encode('utf-8') + b',' + SERVER_FIRST + b',' +
                            payload.rsplit(b',p=', 1)[0])
            signature = base64.b64encode(scram.server_signature(serverkey, auth_message))
            return {'result': 0, 'saslCreds': b'v=' + signature}

        try:
            scram.send_sasl_negotiation = fake_send
            self.assertEqual(scram.sasl_scram_sha256(self.connection, None)['result'], 0)
        finally:
            scram.get_tls_channel_binding_data = original_binding

    def test_channel_binding_without_tls_is_rejected(self):
        with self.assertRaises(LDAPInvalidValueError):
            Connection(Server('localhost'), authentication=SASL, sasl_mechanism=SCRAM_SHA_256,
                       sasl_credentials=('user', 'pencil'), channel_binding=TLS_CHANNEL_BINDING)

    def test_mechanism_is_available(self):
        self.assertIn(SCRAM_SHA_256, SASL_AVAILABLE_MECHANISMS)


if __name__ == '__main__':
    unittest.main()
