# subdomain discovery and dns enumeration module
# this module maps active dns subdomains for target websites by extracting the registrable root domain
# from the input hostname (handling multi-level tlds like .edu.pk, .co.uk, .com.au) and probing a
# comprehensive wordlist of 70+ common subdomain prefixes against it. it uses socket.gethostbyname to
# attempt hostname resolution for each candidate subdomain, recording ip addresses of active endpoints.
# this approach ensures that scanning a subdomain like flexstudent.nu.edu.pk correctly discovers
# subdomains of nu.edu.pk (like mail.nu.edu.pk, vpn.nu.edu.pk) instead of nonsensical deeper nesting.
import socket
from config import DEFAULT_TIMEOUT

# known multi-level public suffix patterns for accurate root domain extraction
MULTI_LEVEL_TLDS = [
    ".edu.pk", ".com.pk", ".org.pk", ".net.pk", ".gov.pk",
    ".co.uk", ".org.uk", ".ac.uk", ".gov.uk",
    ".com.au", ".org.au", ".edu.au", ".gov.au",
    ".co.in", ".org.in", ".edu.in", ".gov.in",
    ".co.za", ".org.za", ".edu.za",
    ".com.br", ".org.br", ".edu.br",
    ".co.jp", ".or.jp", ".ac.jp",
    ".com.cn", ".org.cn", ".edu.cn",
    ".com.tr", ".org.tr", ".edu.tr",
    ".co.nz", ".org.nz", ".ac.nz",
    ".com.my", ".org.my", ".edu.my",
    ".com.sg", ".org.sg", ".edu.sg",
    ".com.bd", ".org.bd", ".edu.bd",
    ".co.kr", ".or.kr", ".ac.kr",
]

def extract_root_domain(hostname):
    # extracts the registrable root domain from a hostname
    # for example: flexstudent.nu.edu.pk -> nu.edu.pk
    # for example: www.example.com -> example.com
    hostname = hostname.lower().strip(".")

    # check multi-level tlds first (longest match wins)
    for tld in sorted(MULTI_LEVEL_TLDS, key=len, reverse=True):
        if hostname.endswith(tld):
            # strip the tld suffix, split remaining by dots, take last part
            prefix = hostname[: -len(tld)]
            parts = prefix.strip(".").split(".")
            if parts:
                return parts[-1] + tld
            return hostname

    # fallback for standard single-level tlds (like .com, .org, .net)
    parts = hostname.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname

def scan_subdomains(target_host, is_ip):
    # probes a comprehensive list of common subdomains for active dns mappings
    errors = []
    data = {
        "subdomains_scanned": [],
        "resolved_subdomains": [],
        "root_domain": None
    }

    # subdomains are only applicable to domain names
    if is_ip:
        return {
            "status": True,
            "data": data,
            "errors": ["Subdomain checks are skipped for IP targets."]
        }

    # extract root domain so we scan the correct parent
    root_domain = extract_root_domain(target_host)
    data["root_domain"] = root_domain

    # comprehensive list of common subdomain prefixes (70+ entries)
    subdomains_to_check = [
        "www", "mail", "remote", "blog", "webmail", "server",
        "ns1", "ns2", "ns3", "vpn", "api", "secure", "dev",
        "stage", "staging", "test", "testing", "portal", "support",
        "shop", "admin", "app", "cloud", "email", "ftp", "sftp",
        "cpanel", "whm", "webdisk", "autodiscover", "autoconfig",
        "smtp", "pop", "pop3", "imap", "mx", "exchange", "owa",
        "moodle", "lms", "library", "hr", "erp", "cms", "cdn",
        "media", "assets", "static", "img", "images", "video",
        "docs", "wiki", "help", "status", "monitor", "grafana",
        "jenkins", "gitlab", "git", "svn", "jira", "confluence",
        "db", "database", "mysql", "postgres", "redis", "elastic",
        "search", "login", "sso", "auth", "id", "accounts",
        "intranet", "internal", "proxy", "gateway", "edge",
        "backup", "old", "new", "beta", "alpha", "sandbox",
        "demo", "preview", "m", "mobile"
    ]

    data["subdomains_scanned"] = subdomains_to_check

    # check each subdomain using dns resolution
    for sub in subdomains_to_check:
        sub_host = f"{sub}.{root_domain}"
        try:
            socket.setdefaulttimeout(DEFAULT_TIMEOUT)
            # attempt to resolve hostname to ip address
            ip = socket.gethostbyname(sub_host)
            data["resolved_subdomains"].append({
                "subdomain": sub_host,
                "ip": ip
            })
        except socket.gaierror:
            # host resolution failed, indicating subdomain is likely inactive
            pass
        except Exception as e:
            errors.append(f"Failed to resolve {sub_host}: {str(e)}")

    status = len(data["resolved_subdomains"]) > 0 or len(errors) == 0
    return {
        "status": status,
        "data": data,
        "errors": errors
    }
