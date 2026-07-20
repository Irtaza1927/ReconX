# web server headers security auditor module
# this module performs HTTP web auditing against targets to capture response details.
# it evaluates server software disclosures, follows HTTP redirects to log navigation chains,
# and checks the returned response headers for security compliance against a dictionary of
# critical security-hardening headers (like CSP, HSTS, X-Frame-Options). it handles exceptions 
# (like connection timeouts, ssl cert warnings, and network failures) defensively using requests.
import requests
from requests.exceptions import RequestException, Timeout, SSLError
from config import DEFAULT_TIMEOUT

def scan_web(target_host, is_ip, scheme=None):
    # scans the web server for security headers and server details
    errors = []
    data = {
        "url_scanned": None,
        "status_code": None,
        "server": "unknown",
        "headers": {},
        "missing_headers": [],
        "redirect_chain": []
    }
    
    # security headers to check for compliance
    security_headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy"
    ]
    
    # determine urls to try based on scheme or target type
    urls_to_try = []
    if scheme:
        urls_to_try.append(f"{scheme}://{target_host}")
    elif is_ip:
        # try common ports for ip address targets
        urls_to_try.append(f"http://{target_host}")
        urls_to_try.append(f"https://{target_host}")
    else:
        # fallback for domain: try secure first, then unsecure
        urls_to_try.append(f"https://{target_host}")
        urls_to_try.append(f"http://{target_host}")
        
    response = None
    last_error = None
    
    for url in urls_to_try:
        try:
            # perform head request or get request with small timeout
            # verify false helps check self-signed certifications without crash
            response = requests.get(
                url, 
                timeout=DEFAULT_TIMEOUT, 
                verify=False, 
                allow_redirects=True
            )
            data["url_scanned"] = url
            break
        except SSLError as se:
            # retry with verify false is already set but record ssl warning
            last_error = f"SSL error scanning {url}: {str(se)}"
        except Timeout as te:
            last_error = f"Timeout connecting to {url}: {str(te)}"
        except RequestException as re:
            last_error = f"Connection failed for {url}: {str(re)}"
            
    if not response:
        errors.append(last_error or "Failed to establish connection to web server.")
        return {
            "status": False,
            "data": data,
            "errors": errors
        }
        
    # parse responses
    data["status_code"] = response.status_code
    data["server"] = response.headers.get("Server", "Not disclosed")
    
    # record headers in lower-case format
    norm_headers = {k.lower(): v for k, v in response.headers.items()}
    data["headers"] = dict(response.headers)
    
    # record redirect history
    if response.history:
        data["redirect_chain"] = [r.url for r in response.history] + [response.url]
        
    # check for missing security headers
    for s_header in security_headers:
        if s_header.lower() not in norm_headers:
            data["missing_headers"].append(s_header)
            
    return {
        "status": True,
        "data": data,
        "errors": []
    }
