# target parser and validation module
# this module normalizes user-provided target inputs into a structured dictionary containing
# hostnames, protocols, and target classification flags. it ensures that the application enforces a 
# website-only scanning scope by analyzing whether the target is an ip address or contains an ip address host,
# throwing validation errors to block them. it uses the standard ipaddress library to check for ipv4/ipv6 structures, 
# urllib.parse to dissect URLs, and a custom regular expression pattern to validate domain name formatting.
import ipaddress
import re
from urllib.parse import urlparse
from core.errors import ValidationError

def is_valid_domain(domain):
    # validates domain format using a simple regular expression
    # no capital letters or spaces, only valid dns characters allowed
    pattern = re.compile(
        r"^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$", re.IGNORECASE
    )
    return bool(pattern.match(domain))

def is_ip_address(host_str):
    # checks if the string is a valid ipv4 or ipv6 address
    # removes brackets for ipv6 check
    candidate = host_str
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False

def parse_target(target_str):
    # normalizes input target into domain or url schema, rejecting direct ip scans
    if not target_str:
        raise ValidationError("Target input cannot be empty.")
        
    cleaned = target_str.strip()
    
    # reject direct ip addresses
    if is_ip_address(cleaned):
        raise ValidationError("Target must be a website domain or URL. Direct IP scanning is disabled.")
        
    # check if target is a web url
    if cleaned.lower().startswith(("http://", "https://")):
        try:
            parsed = urlparse(cleaned)
            host = parsed.hostname
            if not host:
                raise ValidationError("Invalid URL structure or missing host.")
                
            # clean host brackets for ipv6 host check
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
                
            # reject ip hosts inside urls
            if is_ip_address(host):
                raise ValidationError("Target must be a website domain or URL. Direct IP scanning is disabled.")
                
            if not is_valid_domain(host):
                raise ValidationError(f"Invalid hostname in URL: {host}")
                
            return {
                "original": cleaned,
                "host": parsed.hostname,
                "scheme": parsed.scheme.lower(),
                "type": "url",
                "is_ip": False
            }
        except ValidationError:
            raise
        except Exception as e:
            raise ValidationError(f"Failed to parse URL: {str(e)}")
            
    # fallback to domain validation
    if is_valid_domain(cleaned):
        return {
            "original": cleaned,
            "host": cleaned,
            "scheme": None,
            "type": "domain",
            "is_ip": False
        }
        
    raise ValidationError("Invalid target format. Must be a domain (e.g. example.com) or web URL.")
