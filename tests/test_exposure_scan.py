# unit tests for web exposure scanner module
import unittest
import sys
import os
from unittest.mock import patch, MagicMock

# append root path to system path for importing modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recon.exposure_scan import scan_exposures

class TestExposureScan(unittest.TestCase):
    # verifies exposure scanner reports correct leaks when web requests are mocked
    @patch("requests.get")
    def test_scan_exposures_findings(self, mock_get):
        # mock returns for various scanned endpoints
        def get_side_effect(url, **kwargs):
            response = MagicMock()
            if "robots.txt" in url:
                response.status_code = 200
                response.text = "User-agent: *\nDisallow: /hidden\nDisallow: /secret"
            elif "security.txt" in url:
                response.status_code = 200
                response.text = "Contact: mailto:security@example.com\nPolicy: https://example.com/policy"
            elif "/.env" in url:
                response.status_code = 200
                response.text = "DB_HOST=localhost\nDB_PASS=secret123"
            elif "/admin" in url:
                response.status_code = 403
                response.text = "Forbidden"
            else:
                response.status_code = 404
                response.text = ""
            return response
            
        mock_get.side_effect = get_side_effect
        
        web_data = {"url_scanned": "https://example.com"}
        res = scan_exposures("example.com", is_ip=False, web_scan_data=web_data)
        
        self.assertTrue(res["status"])
        
        # assert robots.txt properties
        self.assertTrue(res["data"]["robots"]["exists"])
        self.assertEqual(res["data"]["robots"]["disallowed_paths"], ["/hidden", "/secret"])
        
        # assert security.txt properties
        self.assertTrue(res["data"]["security_txt"]["exists"])
        
        # assert exposed paths properties
        exposed = {item["path"]: item for item in res["data"]["exposed_paths"]}
        
        # .env should be marked exposed
        self.assertTrue(exposed["/.env"]["exposed"])
        self.assertEqual(exposed["/.env"]["status_code"], 200)
        
        # /admin should not be marked fully exposed (403 forbidden)
        self.assertFalse(exposed["/admin"]["exposed"])
        self.assertEqual(exposed["/admin"]["status_code"], 403)

if __name__ == "__main__":
    unittest.main()
