import unittest
from unittest.mock import Mock
from cashewf.auth.login import login

class LoginTests(unittest.TestCase):
    def test_outcomes(self):
        for accepted, code, expected in [(True, 0, 'CSH-AUTH-000'), (False, 49, 'CSH-AUTH-002'), (False, 53, 'CSH-AUTH-003')]:
            with self.subTest(code=code):
                conn = Mock(bound=accepted, result={'result': code, 'message': 'secret'})
                conn.bind.return_value = accepted
                result = login('dc.lab.test', 'user@lab.test', 'secret', provider=lambda: conn)
                self.assertEqual(result.code, expected)
                self.assertEqual(result.ok, accepted)
                self.assertNotIn('secret', repr(result))
                conn.bind.assert_called_once()
                conn.unbind.assert_called_once()
    def test_transport_failure(self):
        conn = Mock()
        conn.bind.side_effect = OSError('secret')
        self.assertEqual(login('dc.lab.test','user','secret',provider=lambda:conn).code,'CSH-AUTH-004')
        conn.unbind.assert_called_once()
    def test_empty_password(self):
        provider = Mock()
        self.assertEqual(login('dc.lab.test','user','',provider=provider).code,'CSH-INPUT-001')
        provider.assert_not_called()
