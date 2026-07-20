# unit tests for authorization verification module
import unittest
import sys
import os

# append root path to system path for importing modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.authorization import verify_authorization
from core.errors import AuthorizationError

class TestAuthorization(unittest.TestCase):
    # verifies validator succeeds and sets tickets when checked
    def test_auth_success(self):
        res = verify_authorization(True, "ticket-789")
        self.assertTrue(res["authorized"])
        self.assertEqual(res["ticket_id"], "ticket-789")
        
    # verifies validation logs default value when ticket id is empty
    def test_auth_no_ticket(self):
        res = verify_authorization(True, "")
        self.assertEqual(res["ticket_id"], "None")
        
    # verifies validator raises authorization exceptions when checkbox is false
    def test_auth_failed(self):
        with self.assertRaises(AuthorizationError):
            verify_authorization(False, "ticket-789")

if __name__ == "__main__":
    unittest.main()
