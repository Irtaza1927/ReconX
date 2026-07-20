# security risk rating scoring engine module
# this module evaluates the threat level of target websites based on compiled scan results.
# it calculates numerical risk points according to predefined security rules:
# * web ports: port 80 scores +1 point, alternate/dev ports (3000/5000/8000/8080) score +3 points.
# * dangerous service ports: smb (445), netbios (135/139), telnet (23), ftp (21) score +5 points each.
# * tls certificates: expired certificates score +5 points, self-signed certificates score +3 points.
# * security headers: missing standard security response headers score +1 point each.
# * exposures: missing security.txt scores +1 point, exposed database config (.env) or git files (.git)
#   score +10 points each, exposed backup archives score +8 points, admin panels score +3 points.
# it aggregates these points to assign an overall rating of low, medium, or high risk.
from datetime import datetime

# ports classified as dangerous windows/network service ports
DANGEROUS_PORTS = {
    21: {"name": "FTP", "severity": "medium", "points": 3,
         "message": "FTP service on port 21 is open, potentially allowing unencrypted file transfers."},
    22: {"name": "SSH", "severity": "low", "points": 1,
         "message": "SSH service on port 22 is open. Ensure strong authentication is configured."},
    23: {"name": "Telnet", "severity": "high", "points": 5,
         "message": "Telnet service on port 23 is open, transmitting credentials in plaintext."},
    25: {"name": "SMTP", "severity": "medium", "points": 3,
         "message": "SMTP mail relay on port 25 is open, potentially allowing spam relay attacks."},
    110: {"name": "POP3", "severity": "medium", "points": 3,
          "message": "POP3 mail service on port 110 is open with unencrypted authentication."},
    135: {"name": "MSRPC", "severity": "high", "points": 5,
          "message": "Microsoft RPC service on port 135 is exposed, enabling remote exploitation vectors."},
    139: {"name": "NetBIOS", "severity": "high", "points": 5,
          "message": "NetBIOS session service on port 139 is exposed, leaking network share information."},
    143: {"name": "IMAP", "severity": "medium", "points": 3,
          "message": "IMAP mail service on port 143 is open with unencrypted authentication."},
    445: {"name": "SMB", "severity": "high", "points": 5,
          "message": "SMB file sharing on port 445 is exposed, vulnerable to ransomware and lateral movement."},
    3389: {"name": "RDP", "severity": "high", "points": 5,
           "message": "Remote Desktop Protocol on port 3389 is exposed, allowing brute force login attempts."},
}

# ports classified as web development/alternate web service ports
DEV_WEB_PORTS = [3000, 5000, 8000, 8080, 8443]


def calculate_risk(scan_results):
    # calculates the overall risk score and findings list from scan data
    findings = []
    score = 0

    # 1. evaluate open ports (web ports, dev ports, and dangerous service ports)
    port_data = scan_results.get("ports", {}).get("data", {})
    open_ports = port_data.get("open_ports", [])

    for port in open_ports:
        if port == 80:
            findings.append({
                "severity": "low",
                "message": "Unencrypted HTTP server port 80 is open and accessible."
            })
            score += 1
        elif port in DANGEROUS_PORTS:
            info = DANGEROUS_PORTS[port]
            findings.append({
                "severity": info["severity"],
                "message": info["message"]
            })
            score += info["points"]
        elif port in DEV_WEB_PORTS:
            findings.append({
                "severity": "medium",
                "message": f"Development or alternate web port {port} is open, potentially exposing debug systems."
            })
            score += 3

    # 2. evaluate tls certificate
    tls_data = scan_results.get("tls", {}).get("data", {})
    if tls_data and tls_data.get("has_tls"):
        if tls_data.get("expired"):
            findings.append({
                "severity": "high",
                "message": "TLS certificate is expired, blocking secure trust handshakes."
            })
            score += 5
        else:
            days_left = tls_data.get("days_left", 365)
            if days_left < 30:
                findings.append({
                    "severity": "medium",
                    "message": f"TLS certificate will expire soon in {days_left} days."
                })
                score += 3

        # self signed certificate check
        issuer = tls_data.get("issuer", "")
        subject = tls_data.get("subject", "")
        if issuer and subject and issuer == subject:
            findings.append({
                "severity": "medium",
                "message": "TLS certificate is self signed and untrusted by browsers."
            })
            score += 3

    # 3. evaluate web headers
    web_data = scan_results.get("web", {}).get("data", {})
    if web_data and web_data.get("status_code"):
        missing_headers = web_data.get("missing_headers", [])
        for header in missing_headers:
            findings.append({
                "severity": "low",
                "message": f"Missing secure web response header: {header}."
            })
            score += 1

    # 4. evaluate web exposures
    exposure_data = scan_results.get("exposures", {}).get("data", {})
    if exposure_data:
        # check security.txt
        sec_txt = exposure_data.get("security_txt", {})
        if sec_txt and not sec_txt.get("exists"):
            findings.append({
                "severity": "low",
                "message": "Missing security.txt contact file in standard directories."
            })
            score += 1

        # check exposed paths
        exposed_paths = exposure_data.get("exposed_paths", [])
        for item in exposed_paths:
            path = item.get("path", "")
            status = item.get("status_code", 404)
            exposed = item.get("exposed", False)

            if exposed:
                # status code 200 (fully exposed)
                if path == "/.env":
                    findings.append({
                        "severity": "high",
                        "message": "Critical database credentials file .env is publicly exposed."
                    })
                    score += 10
                elif path == "/.git/HEAD":
                    findings.append({
                        "severity": "high",
                        "message": "Sensitive code repository files .git are publicly exposed."
                    })
                    score += 10
                elif path == "/backup.zip":
                    findings.append({
                        "severity": "high",
                        "message": "Server backups backup.zip are publicly exposed."
                    })
                    score += 8
                elif path in ["/admin", "/wp-admin"]:
                    findings.append({
                        "severity": "medium",
                        "message": f"Web administrative panel {path} is publicly accessible."
                    })
                    score += 3
                elif path == "/web.config":
                    findings.append({
                        "severity": "high",
                        "message": "IIS web.config file is publicly exposed, leaking server configuration."
                    })
                    score += 10
                elif path == "/elmah.axd":
                    findings.append({
                        "severity": "high",
                        "message": "ASP.NET error logging handler elmah.axd is publicly accessible."
                    })
                    score += 8
                elif path == "/trace.axd":
                    findings.append({
                        "severity": "high",
                        "message": "ASP.NET trace handler trace.axd is publicly accessible, leaking request details."
                    })
                    score += 8
                elif path == "/phpinfo.php":
                    findings.append({
                        "severity": "high",
                        "message": "PHP information disclosure page phpinfo.php is publicly accessible."
                    })
                    score += 8
                elif path == "/server-status":
                    findings.append({
                        "severity": "medium",
                        "message": "Apache server-status monitoring page is publicly accessible."
                    })
                    score += 3
                else:
                    findings.append({
                        "severity": "medium",
                        "message": f"Sensitive path {path} is publicly accessible (HTTP 200)."
                    })
                    score += 3
            else:
                # status code 403 or redirect (exists but protected)
                if status == 403:
                    findings.append({
                        "severity": "low",
                        "message": f"Path {path} exists but access is forbidden (HTTP 403)."
                    })
                    score += 1

    # determine overall risk level
    if score >= 12:
        level = "high"
    elif score >= 5:
        level = "medium"
    else:
        level = "low"

    return {
        "score": score,
        "level": level,
        "findings": findings
    }
