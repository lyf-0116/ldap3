"""
"""

# Created on 2026.11.28
#
# Author: Giovanni Cannata
#
# Copyright 2026 Giovanni Cannata
#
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

import unittest
import warnings

from ldap3 import Server, Connection, MOCK_SYNC


class Test(unittest.TestCase):
    def _connection(self, use_ssl=False, allowed_referral_hosts=None, tls_started=False):
        server = Server(host='localhost', use_ssl=use_ssl, allowed_referral_hosts=allowed_referral_hosts)
        connection = Connection(server,
                                user='cn=user1,o=test',
                                password='password1',
                                client_strategy=MOCK_SYNC,
                                lazy=True)
        connection.tls_started = tls_started
        return connection

    def test_default_allowed_referral_hosts_is_empty(self):
        self.assertEqual(Server('localhost').allowed_referral_hosts, [])

    def test_referral_not_followed_by_default(self):
        connection = self._connection()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            referral_list = connection.strategy.valid_referral_list(['ldap://remote.example.com/o=test'])
        self.assertEqual(referral_list, [])
        self.assertTrue(any('allowed_referral_hosts' in str(item.message) for item in caught))

    def test_referral_host_not_in_whitelist_is_rejected(self):
        connection = self._connection(allowed_referral_hosts=[('trusted.example.com', True)])
        referral_list = connection.strategy.valid_referral_list(['ldap://untrusted.example.com/o=test'])
        self.assertEqual(referral_list, [])

    def test_credential_sent_only_to_host_allowed_for_authentication(self):
        connection = self._connection(allowed_referral_hosts=[('trusted.example.com', True),
                                                              ('anonymous.example.com', False)])
        referral_list = connection.strategy.valid_referral_list(['ldap://trusted.example.com/o=test',
                                                                 'ldap://anonymous.example.com/o=test'])
        self.assertEqual(len(referral_list), 2)
        by_host = {referral['host']: referral for referral in referral_list}
        self.assertFalse(by_host['trusted.example.com']['anonymousBindOnly'])
        self.assertTrue(by_host['anonymous.example.com']['anonymousBindOnly'])

    def test_wildcard_without_auth_is_anonymous(self):
        connection = self._connection(allowed_referral_hosts=[('*', False)])
        referral_list = connection.strategy.valid_referral_list(['ldap://any.example.com/o=test'])
        self.assertEqual(len(referral_list), 1)
        self.assertTrue(referral_list[0]['anonymousBindOnly'])

    def test_cleartext_origin_follows_any_whitelisted_referral(self):
        connection = self._connection(allowed_referral_hosts=[('*', False)])
        self.assertFalse(connection.strategy._origin_transport_security())
        referral_list = connection.strategy.valid_referral_list(['ldap://plain.example.com/o=test',
                                                                 'ldaps://secure.example.com/o=test'])
        self.assertEqual(len(referral_list), 2)
        self.assertNotIn(True, [referral['requiresStartTls'] for referral in referral_list])

    def test_ldaps_origin_requires_start_tls_for_cleartext_target(self):
        connection = self._connection(use_ssl=True, allowed_referral_hosts=[('*', True)])
        self.assertTrue(connection.strategy._origin_transport_security())
        referral_list = connection.strategy.valid_referral_list(['ldap://plain.example.com/o=test',
                                                                 'ldaps://secure.example.com/o=test'])
        by_host = {referral['host']: referral for referral in referral_list}
        self.assertEqual(len(referral_list), 2)
        self.assertTrue(by_host['plain.example.com']['requiresStartTls'])
        self.assertFalse(by_host['secure.example.com']['requiresStartTls'])

    def test_starttls_origin_requires_tls_on_referral(self):
        connection = self._connection(allowed_referral_hosts=[('*', True)], tls_started=True)
        self.assertTrue(connection.strategy._origin_transport_security())
        referral_list = connection.strategy.valid_referral_list(['ldap://plain.example.com/o=test',
                                                                 'ldaps://secure.example.com/o=test'])
        by_host = {referral['host']: referral for referral in referral_list}
        self.assertTrue(by_host['plain.example.com']['requiresStartTls'])
        self.assertFalse(by_host['secure.example.com']['requiresStartTls'])

    def test_security_evaluation_uses_effective_transport_not_port(self):
        cleartext = self._connection(allowed_referral_hosts=[('*', True)])
        self.assertFalse(cleartext.strategy._origin_transport_security())
        start_tls = self._connection(allowed_referral_hosts=[('*', True)], tls_started=True)
        self.assertTrue(start_tls.strategy._origin_transport_security())
        ldaps = self._connection(use_ssl=True, allowed_referral_hosts=[('*', True)])
        self.assertTrue(ldaps.strategy._origin_transport_security())

    def test_security_matrix_never_downgrades(self):
        strategy = self._connection(allowed_referral_hosts=[('*', True)]).strategy
        meets = strategy._referral_meets_security
        # cleartext origin can follow cleartext or tls targets
        self.assertTrue(meets(False, False, False))
        self.assertTrue(meets(False, True, False))
        # tls origin keeps tls on an ldaps target, or upgrades a cleartext target with StartTLS
        self.assertTrue(meets(True, True, False))
        self.assertTrue(meets(True, False, True))
        # a cleartext target without the StartTLS upgrade is a downgrade and is rejected
        self.assertFalse(meets(True, False, False))

    def test_loop_referral_is_not_duplicated(self):
        connection = self._connection(allowed_referral_hosts=[('*', True)])
        connection.strategy._referrals = ['loop.example.com']
        referral_list = connection.strategy.valid_referral_list(['ldap://loop.example.com/o=test'])
        self.assertEqual(referral_list, [])


if __name__ == '__main__':
    unittest.main()
