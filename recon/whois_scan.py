# domain registration whois records queries module
# this module performs active registration lookups for domains. it connects directly to TCP port 43 
# WHOIS registry databases, queries IANA root WHOIS first to parse refer/registry servers, recursively 
# queries detailed registries (like Verisign), and extracts registrar identities, domain creation dates, 
# expiration dates, and nameservers using regular expressions. it catches connection socket exceptions.
import socket
import re
from config import DEFAULT_TIMEOUT

def query_whois_server(server, query_str):
    # connects to whois port 43 and returns server response
    sock = None
    response = b""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(DEFAULT_TIMEOUT)
        sock.connect((server, 43))
        
        # send query string followed by carriage return and newline
        sock.sendall(f"{query_str}\r\n".encode("utf-8"))
        
        # receive response until EOF
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
    except Exception as e:
        raise RuntimeError(f"Error querying whois server {server}: {str(e)}")
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
                
    return response.decode("utf-8", errors="ignore")

def scan_whois(target_host, is_ip):
    # runs a recursive whois query for domain names using socket connections
    errors = []
    data = {
        "is_domain": not is_ip,
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "name_servers": [],
        "raw": ""
    }
    
    # whois is only applicable to domain names
    if is_ip:
        return {
            "status": True,
            "data": data,
            "errors": ["WHOIS queries are skipped for IP addresses."]
        }
        
    try:
        # whois expects the root domain. Strip "www." if present.
        if target_host.lower().startswith("www."):
            target_host = target_host[4:]
            
        # start query at IANA root whois server
        root_server = "whois.iana.org"
        raw_res = query_whois_server(root_server, target_host)
        data["raw"] = raw_res
        
        # check if there is a refer server mentioned in the root response
        # e.g., "refer: whois.verisign-grs.com" or "whois: whois.denic.de"
        refer_match = re.search(r"refer:\s+(\S+)", raw_res)
        if not refer_match:
            refer_match = re.search(r"whois:\s+(\S+)", raw_res)
            
        if refer_match:
            refer_server = refer_match.group(1).strip()
            # query the specific registry server for complete details
            detailed_res = query_whois_server(refer_server, target_host)
            data["raw"] = detailed_res
            
        # parse key fields from detailed results using common patterns
        raw_lower = data["raw"].lower()
        
        # extract registrar
        registrar_match = re.search(r"registrar:\s*(.*)", data["raw"], re.IGNORECASE)
        if registrar_match:
            data["registrar"] = registrar_match.group(1).strip()
            
        # extract creation date
        created_match = re.search(
            r"(creation date|created|created on):\s*(.*)", data["raw"], re.IGNORECASE
        )
        if created_match:
            data["creation_date"] = created_match.group(2).strip()
            
        # extract expiration date
        expiry_match = re.search(
            r"(expiry date|expiration date|expires|registry expiry date):\s*(.*)", 
            data["raw"], 
            re.IGNORECASE
        )
        if expiry_match:
            data["expiration_date"] = expiry_match.group(2).strip()
            
        # extract name servers (must contain a dot to be a valid hostname)
        ns_matches = re.findall(r"[Nn]ame\s*[Ss]erver:\s*(\S+\.\S+)", data["raw"])
        if ns_matches:
            data["name_servers"] = list(set([ns.strip().lower().rstrip(".") for ns in ns_matches]))
            
    except Exception as e:
        errors.append(f"WHOIS query failed: {str(e)}")
        
    status = len(data["raw"]) > 0
    return {
        "status": status,
        "data": data,
        "errors": errors
    }
