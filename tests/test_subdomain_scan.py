# unit tests for subdomain discovery module
# this module tests the root domain extraction logic for multi-level tlds (like .edu.pk, .co.uk)
# and verifies that subdomain resolution uses mocked socket calls for deterministic test outcomes.
import unittest
import sys
import os
from unittest.mock import patch

# append root path to system path for importing modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recon.subdomain_scan import scan_subdomains, extract_root_domain

class TestSubdomainScan(unittest.TestCase):
    # verifies root domain extraction for standard tlds
    def test_extract_root_standard(self):
        self.assertEqual(extract_root_domain("www.example.com"), "example.com")
        self.assertEqual(extract_root_domain("sub.domain.example.com"), "example.com")

    # verifies root domain extraction for multi-level tlds like .edu.pk
    def test_extract_root_multilevel(self):
        self.assertEqual(extract_root_domain("flexstudent.nu.edu.pk"), "nu.edu.pk")
        self.assertEqual(extract_root_domain("mail.nu.edu.pk"), "nu.edu.pk")
        self.assertEqual(extract_root_domain("nu.edu.pk"), "nu.edu.pk")

    # verifies root domain extraction for .co.uk tlds
    def test_extract_root_couk(self):
        self.assertEqual(extract_root_domain("www.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(extract_root_domain("api.shop.bbc.co.uk"), "bbc.co.uk")

    # verifies subdomain scan returns resolved subdomains when dns succeeds
    @patch("recon.subdomain_scan.socket.gethostbyname")
    def test_scan_resolves_subdomains(self, mock_resolve):
        # mock dns resolution - only resolve www and mail
        def side_effect(hostname):
            if hostname.startswith("www.") or hostname.startswith("mail."):
                return "1.2.3.4"
            raise OSError("host not found")

        mock_resolve.side_effect = side_effect
        result = scan_subdomains("example.com", False)

        self.assertTrue(result["status"])
        self.assertGreaterEqual(len(result["data"]["resolved_subdomains"]), 2)
        # verify root domain was correctly identified
        self.assertEqual(result["data"]["root_domain"], "example.com")

    # verifies subdomain scan skips ip targets
    def test_scan_skips_ip(self):
        result = scan_subdomains("8.8.8.8", True)
        self.assertTrue(result["status"])
        self.assertEqual(len(result["data"]["resolved_subdomains"]), 0)

if __name__ == "__main__":
    unittest.main()
