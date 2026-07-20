# dns records resolution module using dnspython for comprehensive lookups
# this module performs active name resolution queries against target hostnames using the dnspython
# library for full record type coverage. it queries ipv4 a records, ipv6 aaaa records, mail exchange
# mx records with priority ordering, txt records (capturing spf/dkim/dmarc entries), ns nameserver
# records, and cname alias records. for ip targets it performs reverse ptr lookups. it falls back
# to socket-based resolution if dnspython queries fail due to network or resolver configuration issues.
# additionally, if a valid external ip is resolved, it queries the free ip-api service to retrieve
# country, city, coordinates, and isp for display in the interactive geolocation map dashboard.
import socket
import requests
import dns.resolver
import dns.reversename
from config import DEFAULT_TIMEOUT

def scan_dns(target_host, is_ip):
    # returns comprehensive dns query results using dnspython resolver
    errors = []
    data = {
        "a_records": [],
        "aaaa_records": [],
        "mx_records": [],
        "txt_records": [],
        "ns_records": [],
        "cname_records": [],
        "reverse_dns": None,
        "geolocation": {
            "country": "Unknown",
            "city": "Unknown",
            "lat": 0.0,
            "lon": 0.0,
            "isp": "Unknown",
            "query": None
        }
    }

    # configure resolver with timeout settings
    resolver = dns.resolver.Resolver()
    resolver.timeout = DEFAULT_TIMEOUT
    resolver.lifetime = DEFAULT_TIMEOUT * 2

    # if target is already an ip address, perform reverse dns lookup only
    if is_ip:
        try:
            socket.setdefaulttimeout(DEFAULT_TIMEOUT)
            ptr_host, _, _ = socket.gethostbyaddr(target_host)
            data["reverse_dns"] = ptr_host
            data["geolocation"]["query"] = target_host
            
            # lookup geolocation for raw target ip
            if target_host != "127.0.0.1":
                try:
                    res = requests.get(f"http://ip-api.com/json/{target_host}", timeout=DEFAULT_TIMEOUT)
                    if res.status_code == 200:
                        geo = res.json()
                        if geo.get("status") == "success":
                            data["geolocation"] = {
                                "country": geo.get("country", "Unknown"),
                                "city": geo.get("city", "Unknown"),
                                "lat": geo.get("lat", 0.0),
                                "lon": geo.get("lon", 0.0),
                                "isp": geo.get("isp", "Unknown"),
                                "query": target_host
                            }
                except Exception:
                    pass
                    
            return {
                "status": True,
                "data": data,
                "errors": []
            }
        except Exception as e:
            errors.append(f"Reverse DNS lookup failed: {str(e)}")
            return {
                "status": False,
                "data": data,
                "errors": errors
            }

    # resolve ipv4 a records
    try:
        answers = resolver.resolve(target_host, "A")
        data["a_records"] = list(set([str(rdata) for rdata in answers]))
    except dns.resolver.NoAnswer:
        pass
    except dns.resolver.NXDOMAIN:
        errors.append(f"Domain {target_host} does not exist (NXDOMAIN).")
    except Exception as e:
        # fallback to socket for a records
        try:
            socket.setdefaulttimeout(DEFAULT_TIMEOUT)
            infos = socket.getaddrinfo(target_host, None, socket.AF_INET)
            data["a_records"] = list(set([info[4][0] for info in infos]))
        except Exception:
            errors.append(f"Failed to resolve A records: {str(e)}")

    # resolve ipv6 aaaa records
    try:
        answers = resolver.resolve(target_host, "AAAA")
        data["aaaa_records"] = list(set([str(rdata) for rdata in answers]))
    except Exception:
        pass

    # resolve mx mail exchange records with priority
    try:
        answers = resolver.resolve(target_host, "MX")
        mx_list = []
        for rdata in answers:
            mx_list.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.')}")
        # sort by priority (lowest number = highest priority)
        mx_list.sort(key=lambda x: int(x.split()[0]))
        data["mx_records"] = mx_list
    except dns.resolver.NoAnswer:
        data["mx_records"] = ["No MX records configured for this domain."]
    except dns.resolver.NXDOMAIN:
        pass
    except Exception as e:
        data["mx_records"] = [f"MX lookup failed: {str(e)}"]

    # resolve txt records (captures spf, dkim, dmarc entries)
    try:
        answers = resolver.resolve(target_host, "TXT")
        for rdata in answers:
            txt_value = str(rdata).strip('"')
            data["txt_records"].append(txt_value)
    except dns.resolver.NoAnswer:
        data["txt_records"] = ["No TXT records configured for this domain."]
    except Exception as e:
        data["txt_records"] = [f"TXT lookup failed: {str(e)}"]

    # resolve ns nameserver records
    try:
        answers = resolver.resolve(target_host, "NS")
        data["ns_records"] = [str(rdata).rstrip(".") for rdata in answers]
    except Exception:
        pass

    # resolve cname alias records
    try:
        answers = resolver.resolve(target_host, "CNAME")
        data["cname_records"] = [str(rdata).rstrip(".") for rdata in answers]
    except Exception:
        pass

    # query geolocation details for primary resolved IP address
    if data["a_records"]:
        primary_ip = data["a_records"][0]
        data["geolocation"]["query"] = primary_ip
        if primary_ip != "127.0.0.1":
            try:
                res = requests.get(f"http://ip-api.com/json/{primary_ip}", timeout=DEFAULT_TIMEOUT)
                if res.status_code == 200:
                    geo = res.json()
                    if geo.get("status") == "success":
                        data["geolocation"] = {
                            "country": geo.get("country", "Unknown"),
                            "city": geo.get("city", "Unknown"),
                            "lat": geo.get("lat", 0.0),
                            "lon": geo.get("lon", 0.0),
                            "isp": geo.get("isp", "Unknown"),
                            "query": primary_ip
                        }
            except Exception:
                pass

    status = len(data["a_records"]) > 0 or len(data["aaaa_records"]) > 0
    return {
        "status": status,
        "data": data,
        "errors": errors
    }
