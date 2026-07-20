# unit tests for scan comparison comparator module
import unittest
import sys
import os

# append root path to system path for importing modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recon.compare_scan import compare_scans

class TestCompareScan(unittest.TestCase):
    # verifies baseline and latest comparison logic identifies modifications
    def test_compare_scans(self):
        baseline = {
            "target": {"host": "example.com"},
            "ports": {"data": {"open_ports": [80, 443]}},
            "dns": {"data": {"a_records": ["1.1.1.1"]}},
            "web": {"data": {
                "status_code": 200,
                "missing_headers": ["Content-Security-Policy"]
            }},
            "tls": {"data": {
                "expired": False,
                "issuer": "lets encrypt",
                "expiration": "2026-10-10"
            }},
            "risk": {
                "level": "low",
                "score": 1
            }
        }
        
        latest = {
            "target": {"host": "example.com"},
            "ports": {"data": {"open_ports": [80, 22]}}, # 443 closed, 22 opened
            "dns": {"data": {"a_records": ["1.1.1.1", "1.1.1.2"]}}, # 1.1.1.2 added
            "web": {"data": {
                "status_code": 200,
                "missing_headers": [] # resolved Content-Security-Policy
            }},
            "tls": {"data": {
                "expired": False,
                "issuer": "lets encrypt",
                "expiration": "2026-10-10"
            }},
            "risk": {
                "level": "medium",
                "score": 3 # increased due to port 22 open
            }
        }
        
        res = compare_scans(baseline, latest)
        
        # assert port changes
        self.assertTrue(res["ports"]["changed"])
        self.assertEqual(res["ports"]["new"], [22])
        self.assertEqual(res["ports"]["closed"], [443])
        
        # assert dns changes
        self.assertTrue(res["dns"]["changed"])
        self.assertEqual(res["dns"]["new_a"], ["1.1.1.2"])
        
        # assert web changes
        self.assertFalse(res["web"]["status_changed"])
        self.assertEqual(res["web"]["resolved_headers"], ["Content-Security-Policy"])
        
        # assert risk changes
        self.assertTrue(res["risk"]["level_changed"])
        self.assertEqual(res["risk"]["score_delta"], 2)

if __name__ == "__main__":
    unittest.main()
