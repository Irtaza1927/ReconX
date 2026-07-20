# web exposures and sensitive file discovery scanning module
# this module performs checks for sensitive information disclosure on target web servers.
# it requests robots.txt (parsing crawl rules), checks security.txt standard directories,
# and probes a comprehensive list of sensitive paths including general files (.env, .git, backup.zip),
# iis/asp.net specific handlers (web.config, elmah.axd, trace.axd), php info pages (phpinfo.php),
# apache status endpoints (server-status, server-info), and common admin panels (/admin, /wp-admin,
# /administrator, /phpmyadmin). it classifies access states using http status codes and identifies
# risk findings. errors during individual path probes are captured without crashing the full scan.
import requests
import urllib3
from urllib.parse import urlparse
from config import DEFAULT_TIMEOUT

# disable ssl verification warnings for self-signed cert checks
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def scan_exposures(target_host, is_ip, web_scan_data=None):
    # probes standard web directories and config files for exposure leaks
    errors = []
    data = {
        "robots": {
            "exists": False,
            "url": None,
            "disallowed_paths": []
        },
        "security_txt": {
            "exists": False,
            "url": None
        },
        "exposed_paths": []
    }

    # determine base url using prior web scan details or fallbacks
    base_url = None
    if web_scan_data and web_scan_data.get("url_scanned"):
        # extract base scheme and hostname
        parsed = urlparse(web_scan_data["url_scanned"])
        base_url = f"{parsed.scheme}://{parsed.netloc}"
    else:
        # fallback sequence to find active service
        for scheme in ["https", "http"]:
            try:
                test_url = f"{scheme}://{target_host}"
                res = requests.get(
                    test_url,
                    timeout=DEFAULT_TIMEOUT,
                    verify=False,
                    allow_redirects=True
                )
                base_url = test_url
                break
            except Exception:
                continue

    if not base_url:
        return {
            "status": False,
            "data": data,
            "errors": ["Target does not appear to run a web server or port 80/443 is blocked."]
        }

    # 1. scan robots.txt
    robots_url = f"{base_url}/robots.txt"
    try:
        res = requests.get(robots_url, timeout=DEFAULT_TIMEOUT, verify=False)
        if res.status_code == 200 and "user-agent" in res.text.lower():
            data["robots"]["exists"] = True
            data["robots"]["url"] = robots_url

            # parse rules for disallowed paths
            disallowed = []
            for line in res.text.splitlines():
                if line.lower().startswith("disallow:"):
                    parts = line.split(":", 1)
                    if len(parts) > 1:
                        path = parts[1].strip()
                        if path and path not in disallowed:
                            disallowed.append(path)
            # cap disallowed paths to 15 entries for ui readability
            data["robots"]["disallowed_paths"] = disallowed[:15]
    except Exception as e:
        errors.append(f"Failed to check robots.txt: {str(e)}")

    # 2. scan security.txt
    # check standard well-known location first, then fallback to root
    security_urls = [
        f"{base_url}/.well-known/security.txt",
        f"{base_url}/security.txt"
    ]
    for sec_url in security_urls:
        try:
            res = requests.get(sec_url, timeout=DEFAULT_TIMEOUT, verify=False)
            if res.status_code == 200 and ("contact:" in res.text.lower() or "policy:" in res.text.lower()):
                data["security_txt"]["exists"] = True
                data["security_txt"]["url"] = sec_url
                break
        except Exception:
            continue

    # 3. probe comprehensive list of sensitive directories and files
    paths_to_probe = [
        # general sensitive files
        {"path": "/.env", "desc": "Environment variables configuration file"},
        {"path": "/.git/HEAD", "desc": "Git repository header file"},
        {"path": "/backup.zip", "desc": "Server files backup archive"},
        {"path": "/.htaccess", "desc": "Apache directory configuration file"},
        {"path": "/.htpasswd", "desc": "Apache password authentication file"},
        {"path": "/composer.json", "desc": "PHP Composer dependency manifest"},
        {"path": "/package.json", "desc": "Node.js dependency manifest"},
        # iis and asp.net specific
        {"path": "/web.config", "desc": "IIS server configuration file"},
        {"path": "/elmah.axd", "desc": "ASP.NET error logging handler"},
        {"path": "/trace.axd", "desc": "ASP.NET request trace handler"},
        # php specific
        {"path": "/phpinfo.php", "desc": "PHP server information disclosure page"},
        {"path": "/info.php", "desc": "PHP info disclosure page"},
        # apache specific
        {"path": "/server-status", "desc": "Apache server status monitoring page"},
        {"path": "/server-info", "desc": "Apache server information page"},
        # admin panels
        {"path": "/admin", "desc": "Administrative panel portal"},
        {"path": "/wp-admin", "desc": "WordPress administration directory"},
        {"path": "/administrator", "desc": "Joomla administration directory"},
        {"path": "/phpmyadmin", "desc": "phpMyAdmin database management panel"},
        {"path": "/adminer.php", "desc": "Adminer database management tool"},
        # wordpress specific
        {"path": "/wp-config.php.bak", "desc": "WordPress config backup file"},
        {"path": "/xmlrpc.php", "desc": "WordPress XML-RPC interface"},
        # api and documentation endpoints
        {"path": "/api", "desc": "API root endpoint"},
        {"path": "/swagger", "desc": "Swagger API documentation"},
        {"path": "/api-docs", "desc": "API documentation endpoint"},
    ]

    for item in paths_to_probe:
        probe_url = f"{base_url}{item['path']}"
        try:
            # perform get request with short timeout and no redirect following
            res = requests.get(
                probe_url,
                timeout=DEFAULT_TIMEOUT,
                verify=False,
                allow_redirects=False
            )
            # status code 200 means fully exposed and accessible
            # status code 403 means directory index exists but is forbidden
            # status code 301/302 means path exists but redirects (could indicate presence)
            if res.status_code in [200, 403, 301, 302]:
                is_exposed = (res.status_code == 200)

                # extra validation: check if 200 response is actually the target content
                # and not just a catch-all custom error page (soft 404 detection)
                if is_exposed and res.status_code == 200:
                    content_lower = res.text.lower()[:2000]
                    # if the response looks like a generic error or login page, skip it
                    if any(indicator in content_lower for indicator in [
                        "404", "not found", "page not found",
                        "does not exist", "cannot be found"
                    ]):
                        # this is a soft 404 disguised as 200
                        continue

                data["exposed_paths"].append({
                    "path": item["path"],
                    "description": item["desc"],
                    "url": probe_url,
                    "status_code": res.status_code,
                    "exposed": is_exposed
                })
        except requests.exceptions.Timeout:
            # timeout on specific path probe, skip silently
            pass
        except requests.exceptions.ConnectionError:
            # connection refused or reset, skip silently
            pass
        except Exception as e:
            errors.append(f"Error probing {item['path']}: {str(e)}")

    return {
        "status": True,
        "data": data,
        "errors": errors
    }
