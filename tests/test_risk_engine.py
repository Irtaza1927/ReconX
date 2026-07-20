# unit tests for risk engine ruleset evaluator in website-only scope
# this module tests the security risk scoring calculations against various scan result combinations,
# verifying that port exposures, tls certificate expiration, missing security headers, and web
# directory exposures produce the correct risk scores, severity labels, and finding counts.
import unittest
import sys
import os

# append root path to system path for importing modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.risk_engine import calculate_risk

class TestRiskEngine(unittest.TestCase):
    # verifies empty or clean scan reports low risk
    def test_low_risk_defaults(self):
        scan_data = {
            "ports": {"data": {"open_ports": []}},
            "tls": {"data": {"has_tls": False}},
            "web": {"data": {"status_code": None}},
            "exposures": {"data": {
                "security_txt": {"exists": True},
                "exposed_paths": []
            }}
        }
        res = calculate_risk(scan_data)
        self.assertEqual(res["level"], "low")
        self.assertEqual(res["score"], 0)
        self.assertEqual(len(res["findings"]), 0)

    # verifies web port exposures raise score and risk categories
    def test_web_ports_exposure(self):
        scan_data = {
            "ports": {"data": {"open_ports": [8080]}},
            "tls": {"data": {"has_tls": False}},
            "web": {"data": {"status_code": None}},
            "exposures": {"data": {
                "security_txt": {"exists": True},
                "exposed_paths": []
            }}
        }
        res = calculate_risk(scan_data)
        self.assertEqual(res["level"], "low")
        self.assertEqual(res["score"], 3)
        self.assertEqual(len(res["findings"]), 1)

    # verifies dangerous service ports trigger high severity findings
    def test_dangerous_ports(self):
        scan_data = {
            "ports": {"data": {"open_ports": [135, 139, 445]}},
            "tls": {"data": {"has_tls": False}},
            "web": {"data": {"status_code": None}},
            "exposures": {"data": {
                "security_txt": {"exists": True},
                "exposed_paths": []
            }}
        }
        res = calculate_risk(scan_data)
        # 135=5pts + 139=5pts + 445=5pts = 15pts = high risk
        self.assertEqual(res["level"], "high")
        self.assertEqual(res["score"], 15)
        self.assertEqual(len(res["findings"]), 3)
        # verify all findings are high severity
        for f in res["findings"]:
            self.assertEqual(f["severity"], "high")

    # verifies tls certificate expiration triggers risk warnings
    def test_expired_tls(self):
        scan_data = {
            "ports": {"data": {"open_ports": []}},
            "tls": {"data": {
                "has_tls": True,
                "expired": True,
                "days_left": -2,
                "issuer": "lets encrypt",
                "subject": "example.com"
            }},
            "web": {"data": {"status_code": None}},
            "exposures": {"data": {
                "security_txt": {"exists": True},
                "exposed_paths": []
            }}
        }
        res = calculate_risk(scan_data)
        self.assertEqual(res["level"], "medium")
        self.assertEqual(res["score"], 5)

    # verifies critical exposures trigger high overall risk
    def test_high_risk_combination(self):
        scan_data = {
            "ports": {"data": {"open_ports": [80, 445]}},  # 1 + 5 = 6 points
            "tls": {"data": {
                "has_tls": True,
                "expired": True,
                "days_left": -2,
                "issuer": "lets encrypt",
                "subject": "example.com"
            }},  # 5 points
            "web": {"data": {
                "status_code": 200,
                "missing_headers": ["Content-Security-Policy", "X-Frame-Options"]
            }},  # 2 points
            "exposures": {"data": {
                "security_txt": {"exists": False},  # 1 point
                "exposed_paths": [
                    {"path": "/.env", "status_code": 200, "exposed": True}  # 10 points
                ]
            }}
        }
        res = calculate_risk(scan_data)
        self.assertEqual(res["level"], "high")
        # 1 (port80) + 5 (port445) + 5 (expired tls) + 2 (headers) + 1 (sec txt) + 10 (.env) = 24
        self.assertEqual(res["score"], 24)

if __name__ == "__main__":
    unittest.main()
