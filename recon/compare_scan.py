# this delta analysis module compares target website configurations against baseline scans.
# it computes changes in active subdomains, exposed paths, resolved dns records,
# server status codes, missing web headers, and certificate parameters, reporting variations.

def compare_scans(baseline, latest):
    # returns differences between baseline and latest scans
    comparison = {
        "target": latest.get("target", {}).get("host", ""),
        "ports": {
            "new": [],
            "closed": [],
            "changed": False
        },
        "dns": {
            "new_a": [],
            "removed_a": [],
            "changed": False
        },
        "web": {
            "baseline_status": None,
            "latest_status": None,
            "status_changed": False,
            "new_missing_headers": [],
            "resolved_headers": []
        },
        "subdomains": {
            "new": [],
            "removed": [],
            "changed": False
        },
        "exposures": {
            "new": [],
            "fixed": [],
            "changed": False
        },
        "tls": {
            "issuer_changed": False,
            "expiration_changed": False,
            "baseline_expired": False,
            "latest_expired": False
        },
        "risk": {
            "baseline_level": "unknown",
            "latest_level": "unknown",
            "level_changed": False,
            "baseline_score": 0,
            "latest_score": 0,
            "score_delta": 0
        }
    }
    
    # 1. compare ports
    base_ports = set(baseline.get("ports", {}).get("data", {}).get("open_ports", []))
    lat_ports = set(latest.get("ports", {}).get("data", {}).get("open_ports", []))
    
    comparison["ports"]["new"] = list(lat_ports - base_ports)
    comparison["ports"]["closed"] = list(base_ports - lat_ports)
    comparison["ports"]["changed"] = len(comparison["ports"]["new"]) > 0 or len(comparison["ports"]["closed"]) > 0
    
    # 2. compare dns A records
    base_a = set(baseline.get("dns", {}).get("data", {}).get("a_records", []))
    lat_a = set(latest.get("dns", {}).get("data", {}).get("a_records", []))
    
    comparison["dns"]["new_a"] = list(lat_a - base_a)
    comparison["dns"]["removed_a"] = list(base_a - lat_a)
    comparison["dns"]["changed"] = len(comparison["dns"]["new_a"]) > 0 or len(comparison["dns"]["removed_a"]) > 0
    
    # 3. compare web status and missing headers
    base_web = baseline.get("web", {}).get("data", {})
    lat_web = latest.get("web", {}).get("data", {})
    
    comparison["web"]["baseline_status"] = base_web.get("status_code")
    comparison["web"]["latest_status"] = lat_web.get("status_code")
    comparison["web"]["status_changed"] = comparison["web"]["baseline_status"] != comparison["web"]["latest_status"]
    
    base_missing = set(base_web.get("missing_headers", []))
    lat_missing = set(lat_web.get("missing_headers", []))
    
    comparison["web"]["new_missing_headers"] = list(lat_missing - base_missing)
    comparison["web"]["resolved_headers"] = list(base_missing - lat_missing)
    
    # 4. compare resolved subdomains
    base_subs_list = baseline.get("subdomains", {}).get("data", {}).get("resolved_subdomains", [])
    lat_subs_list = latest.get("subdomains", {}).get("data", {}).get("resolved_subdomains", [])
    
    base_subs = set(s.get("subdomain") for s in base_subs_list if s.get("subdomain"))
    lat_subs = set(s.get("subdomain") for s in lat_subs_list if s.get("subdomain"))
    
    comparison["subdomains"]["new"] = list(lat_subs - base_subs)
    comparison["subdomains"]["removed"] = list(base_subs - lat_subs)
    comparison["subdomains"]["changed"] = len(comparison["subdomains"]["new"]) > 0 or len(comparison["subdomains"]["removed"]) > 0
    
    # 5. compare web exposures (paths fully exposed with status 200)
    base_exps_list = baseline.get("exposures", {}).get("data", {}).get("exposed_paths", [])
    lat_exps_list = latest.get("exposures", {}).get("data", {}).get("exposed_paths", [])
    
    base_exps = set(e.get("path") for e in base_exps_list if e.get("exposed"))
    lat_exps = set(e.get("path") for e in lat_exps_list if e.get("exposed"))
    
    comparison["exposures"]["new"] = list(lat_exps - base_exps)
    comparison["exposures"]["fixed"] = list(base_exps - lat_exps)
    comparison["exposures"]["changed"] = len(comparison["exposures"]["new"]) > 0 or len(comparison["exposures"]["fixed"]) > 0
    
    # 6. compare tls certificate details
    base_tls = baseline.get("tls", {}).get("data", {})
    lat_tls = latest.get("tls", {}).get("data", {})
    
    comparison["tls"]["baseline_expired"] = base_tls.get("expired", False)
    comparison["tls"]["latest_expired"] = lat_tls.get("expired", False)
    comparison["tls"]["issuer_changed"] = base_tls.get("issuer") != lat_tls.get("issuer")
    comparison["tls"]["expiration_changed"] = base_tls.get("expiration") != lat_tls.get("expiration")
    
    # 7. compare risk profile
    base_risk = baseline.get("risk", {})
    lat_risk = latest.get("risk", {})
    
    comparison["risk"]["baseline_level"] = base_risk.get("level", "unknown")
    comparison["risk"]["latest_level"] = lat_risk.get("level", "unknown")
    comparison["risk"]["level_changed"] = comparison["risk"]["baseline_level"] != comparison["risk"]["latest_level"]
    
    comparison["risk"]["baseline_score"] = base_risk.get("score", 0)
    comparison["risk"]["latest_score"] = lat_risk.get("score", 0)
    comparison["risk"]["score_delta"] = comparison["risk"]["latest_score"] - comparison["risk"]["baseline_score"]
    
    return comparison
