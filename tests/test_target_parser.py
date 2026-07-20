# unit tests for target parser module in website-only scope
import unittest
import sys
import os

# append root path to system path for importing modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.target_parser import parse_target, is_valid_domain, is_ip_address
from core.errors import ValidationError

class TestTargetParser(unittest.TestCase):
    # verifies domain format validator
    def test_domain_validator(self):
        self.assertTrue(is_valid_domain("example.com"))
        self.assertTrue(is_valid_domain("sub.domain.co.uk"))
        self.assertFalse(is_valid_domain("invalid_domain"))
        self.assertFalse(is_valid_domain("spaced name.com"))
        
    # verifies ip check matches ipv4 and ipv6 structures
    def test_ip_check(self):
        self.assertTrue(is_ip_address("192.168.1.1"))
        self.assertTrue(is_ip_address("[2001:db8::1]"))
        self.assertTrue(is_ip_address("2001:db8::1"))
        self.assertFalse(is_ip_address("example.com"))
        
    # verifies parser rejects direct ipv4 and ipv6 targets
    def test_parse_ip_rejected(self):
        with self.assertRaises(ValidationError):
            parse_target("192.168.1.1")
        with self.assertRaises(ValidationError):
            parse_target("[2001:db8::1]")
        with self.assertRaises(ValidationError):
            parse_target("http://192.168.1.1")
            
    # verifies url target parsing and schema extracts
    def test_parse_url(self):
        res = parse_target("https://test.example.com/some/path?query=1")
        self.assertEqual(res["host"], "test.example.com")
        self.assertEqual(res["scheme"], "https")
        self.assertEqual(res["type"], "url")
        
    # verifies parsing malformed strings raises exceptions
    def test_parse_invalid(self):
        with self.assertRaises(ValidationError):
            parse_target("")
        with self.assertRaises(ValidationError):
            parse_target("not-a-valid-target-format")

if __name__ == "__main__":
    unittest.main()
