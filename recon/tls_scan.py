# ssl/tls encryption certificate checker module
# this module connects to port 443 on target servers to retrieve and validate SSL/TLS certificate details.
# it wraps a standard network TCP socket inside an SSL context wrapper (resolving trust stores dynamically),
# extracts certificate subjects (common name), issuer metadata, and certificate expiration dates. it parses
# date structures, computes expiration countdown alerts, and flags expired or self-signed cert structures.
# it catches tls verification exceptions, connection timeout issues, and socket errors defensively.
import ssl
import socket
from datetime import datetime
from config import DEFAULT_TIMEOUT

def get_common_name(name_structure):
    # extracts commonName from certificate tuples
    if not name_structure:
        return "Unknown"
    for rdns in name_structure:
        for attr in rdns:
            if attr[0] == "commonName":
                return attr[1]
    return "Unknown"

def scan_tls(target_host):
    # retrieves and validates SSL/TLS certificate details
    errors = []
    data = {
        "has_tls": False,
        "verified": False,
        "issuer": None,
        "subject": None,
        "expiration": None,
        "days_left": None,
        "expired": False,
        "error_message": None
    }
    
    # establish standard socket and wrap with ssl context
    # try standard verification first
    context = ssl.create_default_context()
    context.timeout = DEFAULT_TIMEOUT
    
    sock = None
    conn = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(DEFAULT_TIMEOUT)
        
        # connect on port 443
        conn = context.wrap_socket(sock, server_hostname=target_host)
        conn.connect((target_host, 443))
        
        cert = conn.getpeercert()
        data["has_tls"] = True
        data["verified"] = True
        
        # parse certificate fields
        data["issuer"] = get_common_name(cert.get("issuer", []))
        data["subject"] = get_common_name(cert.get("subject", []))
        
        not_after_str = cert.get("notAfter")
        if not_after_str:
            # parse date string like "Oct 12 12:00:00 2026 GMT"
            # remove duplicate spaces to avoid parsing errors
            cleaned_date = " ".join(not_after_str.split())
            expiry = datetime.strptime(cleaned_date, "%b %d %H:%M:%S %Y %Z")
            data["expiration"] = expiry.strftime("%Y-%m-%d %H:%M:%S")
            
            # calculate days left
            delta = expiry - datetime.utcnow()
            data["days_left"] = delta.days
            data["expired"] = delta.days < 0
            
    except ssl.SSLCertVerificationError as ve:
        # tls is present but verification failed (expired, self-signed, etc)
        data["has_tls"] = True
        data["verified"] = False
        data["error_message"] = str(ve)
        errors.append(f"TLS certificate verification failed: {str(ve)}")
    except socket.timeout:
        # no response or timeout indicates port closed or filtered
        pass
    except ConnectionRefusedError:
        # connection refused indicates port 443 is not open
        pass
    except Exception as e:
        # other errors
        errors.append(f"TLS scan error: {str(e)}")
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
        elif sock:
            try:
                sock.close()
            except Exception:
                pass
                
    # if port 443 is open but tls handshake fails, return scan status
    status = data["has_tls"] or len(errors) == 0
    return {
        "status": status,
        "data": data,
        "errors": errors
    }
