# this is the core flask controller routing traffic for the website-only reconx platform.
# it handles user target submissions, processes sequential audits (dns, web headers, multithreaded tcp port scans,
# tls certificate expirations, subdomain discovery, and web directory exposures), detects active
# web technologies using fingerprint matches, handles delta comparisons, and supports CRUD actions
# (AJAX deletions and notes saves) and JSON attachments downloading.
import logging
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, jsonify, make_response, session

from core.target_parser import parse_target
from core.authorization import verify_authorization
from core.storage import save_scan, get_scan, list_scans, save_baseline, get_baseline, delete_scan, save_scan_notes
from core.risk_engine import calculate_risk
from core.errors import ValidationError, AuthorizationError

from recon.dns_scan import scan_dns
from recon.web_scan import scan_web
from recon.port_scan import scan_ports
from recon.tls_scan import scan_tls
from recon.whois_scan import scan_whois
from recon.subdomain_scan import scan_subdomains
from recon.exposure_scan import scan_exposures
from recon.compare_scan import compare_scans

app = Flask(__name__)
# secure key for session-based messaging if needed
app.secret_key = "reconx_secret_key_defensive"

# configure app logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("reconx.app")

def detect_technologies(web_res):
    # parses response headers and cookies to identify backend website technologies
    technologies = []
    if not web_res or not web_res.get("status"):
        return technologies
        
    headers = {k.lower(): v for k, v in web_res.get("data", {}).get("headers", {}).items()}
    headers_lower = {k: v.lower() for k, v in headers.items()}
    
    # 1. detect web servers (with version extraction)
    server = headers_lower.get("server", "")
    if "nginx" in server:
        # extract version if present (e.g. "nginx/1.18.0")
        name = "Nginx"
        if "/" in headers.get("server", ""):
            name = headers.get("server", "Nginx").split(" ")[0]
        technologies.append({"name": name, "category": "Web Server", "badge": "badge-status"})
    elif "microsoft-iis" in server:
        # extract iis version (e.g. "Microsoft-IIS/10.0")
        name = headers.get("server", "Microsoft-IIS")
        technologies.append({"name": name, "category": "Web Server", "badge": "badge-status"})
    elif "apache" in server:
        name = headers.get("server", "Apache").split(" ")[0]
        technologies.append({"name": name, "category": "Web Server", "badge": "badge-status"})
    elif "litespeed" in server:
        technologies.append({"name": "LiteSpeed", "category": "Web Server", "badge": "badge-status"})
    elif "gunicorn" in server:
        technologies.append({"name": "Gunicorn", "category": "Web Server", "badge": "badge-status"})
    elif "openresty" in server:
        technologies.append({"name": "OpenResty", "category": "Web Server", "badge": "badge-status"})
        
    # 2. detect hosting and cdns
    if "cf-ray" in headers_lower or "cloudflare" in server:
        technologies.append({"name": "Cloudflare", "category": "CDN / WAF", "badge": "badge-ticket"})
    if "x-amz-" in " ".join(headers_lower.keys()):
        technologies.append({"name": "Amazon AWS", "category": "Cloud Hosting", "badge": "badge-ticket"})
    if "x-azure-" in " ".join(headers_lower.keys()):
        technologies.append({"name": "Microsoft Azure", "category": "Cloud Hosting", "badge": "badge-ticket"})
    if "x-vercel-" in " ".join(headers_lower.keys()):
        technologies.append({"name": "Vercel", "category": "Hosting Platform", "badge": "badge-ticket"})
    if "x-netlify" in " ".join(headers_lower.keys()) or "netlify" in server:
        technologies.append({"name": "Netlify", "category": "Hosting Platform", "badge": "badge-ticket"})
        
    # 3. detect programming languages and frameworks
    powered = headers_lower.get("x-powered-by", "")
    if "php" in powered:
        # extract php version if present (e.g. "PHP/8.1.2")
        name = headers.get("X-Powered-By", "PHP")
        technologies.append({"name": name, "category": "Programming Language", "badge": "badge-host"})
    elif "express" in powered:
        technologies.append({"name": "Express.js", "category": "Backend Framework", "badge": "badge-host"})
    elif "asp.net" in powered:
        technologies.append({"name": "ASP.NET", "category": "Backend Framework", "badge": "badge-host"})
    elif "next.js" in powered:
        technologies.append({"name": "Next.js", "category": "Frontend Framework", "badge": "badge-host"})
        
    # 4. detect asp.net version details from additional headers
    aspnet_version = headers.get("X-AspNet-Version", headers.get("x-aspnet-version", ""))
    if aspnet_version:
        technologies.append({"name": f".NET Framework {aspnet_version}", "category": "Runtime", "badge": "badge-host"})
        
    mvc_version = headers.get("X-AspNetMvc-Version", headers.get("x-aspnetmvc-version", ""))
    if mvc_version:
        technologies.append({"name": f"ASP.NET MVC {mvc_version}", "category": "Web Framework", "badge": "badge-host"})
        
    # 5. detect cms from cookies and headers
    cookies = headers_lower.get("set-cookie", "")
    if "wp-settings" in cookies or "wordpress_" in cookies:
        technologies.append({"name": "WordPress", "category": "CMS", "badge": "badge-primary"})
    elif "joomla" in cookies:
        technologies.append({"name": "Joomla", "category": "CMS", "badge": "badge-primary"})
    elif "drupal" in cookies or "drupal" in headers_lower.get("x-generator", ""):
        technologies.append({"name": "Drupal", "category": "CMS", "badge": "badge-primary"})
    elif "phpsessid" in cookies:
        if not any(t["name"].startswith("PHP") for t in technologies):
            technologies.append({"name": "PHP", "category": "Programming Language", "badge": "badge-host"})
    elif "asp.net_sessionid" in cookies:
        if not any(t["name"] == "ASP.NET" for t in technologies):
            technologies.append({"name": "ASP.NET", "category": "Backend Framework", "badge": "badge-host"})
            
    return technologies

@app.route("/", methods=["GET", "POST"])
def index():
    # renders home target submission form and processes scan executions
    error_msg = None
    if request.method == "POST":
        target_input = request.form.get("target")
        auth_confirmed = request.form.get("authorized") == "on"
        ticket_id = request.form.get("ticket_id")
        
        try:
            # 1. validate authorization first
            auth_meta = verify_authorization(auth_confirmed, ticket_id)
            
            # 2. validate target input
            parsed_target = parse_target(target_input)
            
            # 3. run scanners
            host = parsed_target["host"]
            is_ip = parsed_target["is_ip"]
            scheme = parsed_target["scheme"]
            
            # dns lookup
            dns_res = scan_dns(host, is_ip)
            
            # port scan
            port_res = scan_ports(host)
            
            # web header lookup
            web_res = scan_web(host, is_ip, scheme)
            
            # tls scan
            tls_res = scan_tls(host)
            
            # whois lookups
            whois_res = scan_whois(host, is_ip)
            
            # subdomain check
            subdomain_res = scan_subdomains(host, is_ip)
            
            # web exposures lookup
            exposure_res = scan_exposures(host, is_ip, web_res.get("data"))
            
            # 3.5 detect technologies
            tech_list = detect_technologies(web_res)
            
            # 4. compile raw scan dataset
            scan_results = {
                "target": parsed_target,
                "authorization": auth_meta,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "dns": dns_res,
                "ports": port_res,
                "web": web_res,
                "tls": tls_res,
                "whois": whois_res,
                "subdomains": subdomain_res,
                "exposures": exposure_res,
                "technologies": tech_list,
                "notes": ""
            }
            
            # 5. calculate risk scores
            risk_meta = calculate_risk(scan_results)
            scan_results["risk"] = risk_meta
            
            # 6. save scan details
            filename = save_scan(scan_results)
            
            # 7. save scan id to user's session so they only see their own scans
            user_scans = session.get("user_scans", [])
            user_scans.append(filename)
            session["user_scans"] = user_scans
            session.modified = True
            
            return redirect(url_for("results", scan_id=filename))
            
        except ValidationError as ve:
            error_msg = str(ve)
        except AuthorizationError as ae:
            error_msg = str(ae)
        except Exception as e:
            logger.error(f"unexpected exception during scan: {str(e)}")
            error_msg = f"An unexpected error occurred: {str(e)}"
            
    return render_template("index.html", error=error_msg)

@app.route("/results/<scan_id>")
def results(scan_id):
    # displays the details of a completed scan
    scan_data = get_scan(scan_id)
    if not scan_data:
        return render_template("index.html", error="Requested scan record not found.")
        
    # check if baseline exists for this target
    target_host = scan_data["target"]["host"]
    baseline = get_baseline(target_host)
    
    # baseline status helper
    is_current_baseline = False
    if baseline:
        is_current_baseline = (baseline.get("timestamp") == scan_data.get("timestamp"))
        
    return render_template(
        "results.html", 
        scan=scan_data, 
        has_baseline=bool(baseline),
        is_current_baseline=is_current_baseline
    )

@app.route("/set_baseline/<scan_id>", methods=["POST"])
def set_baseline(scan_id):
    # flags the selected scan as the official comparison baseline
    scan_data = get_scan(scan_id)
    if not scan_data:
        return jsonify({"status": "error", "message": "Scan record not found."}), 404
        
    target_host = scan_data["target"]["host"]
    save_baseline(target_host, scan_data)
    
    return jsonify({"status": "success", "message": "Baseline set successfully."})

@app.route("/compare/<scan_id>")
def compare(scan_id):
    # compares the selected scan details against the saved baseline
    scan_data = get_scan(scan_id)
    if not scan_data:
        return render_template("index.html", error="Requested scan record not found.")
        
    target_host = scan_data["target"]["host"]
    baseline = get_baseline(target_host)
    if not baseline:
        return render_template(
            "results.html", 
            scan=scan_data, 
            error="No baseline found to compare against. Please set a baseline first."
        )
        
    comparison = compare_scans(baseline, scan_data)
    return render_template(
        "compare.html", 
        scan=scan_data, 
        baseline=baseline, 
        comparison=comparison
    )

@app.route("/history")
def history():
    # lists past scan executions with sorting and filtering options
    all_scans = list_scans()
    
    # filter scans to only show the ones belonging to the current user session
    user_scan_ids = session.get("user_scans", [])
    scans = [s for s in all_scans if s["id"] in user_scan_ids]
    
    # process optional filters
    search_query = request.args.get("search", "").strip().lower()
    risk_query = request.args.get("risk", "").strip().lower()
    
    if search_query:
        scans = [s for s in scans if search_query in s["host"].lower() or search_query in s["ticket_id"].lower()]
    if risk_query:
        scans = [s for s in scans if s["risk_level"].lower() == risk_query]
        
    return render_template("history.html", scans=scans, search=search_query, risk=risk_query)

@app.route("/delete_scan/<scan_id>", methods=["POST"])
def delete_scan_route(scan_id):
    # API route to delete a scan record from storage history
    success = delete_scan(scan_id)
    if success:
        return jsonify({"status": "success", "message": "Scan deleted successfully."})
    return jsonify({"status": "error", "message": "Failed to delete scan record."}), 400

@app.route("/save_notes/<scan_id>", methods=["POST"])
def save_notes_route(scan_id):
    # API route to save user notes to scan metadata
    notes_text = request.json.get("notes", "")
    success = save_scan_notes(scan_id, notes_text)
    if success:
        return jsonify({"status": "success", "message": "Notes saved successfully."})
    return jsonify({"status": "error", "message": "Failed to save notes."}), 400

@app.route("/export_scan/<scan_id>")
def export_scan_route(scan_id):
    # route to download raw scan results as a JSON attachment
    scan_data = get_scan(scan_id)
    if not scan_data:
        return render_template("index.html", error="Requested scan record not found.")
        
    response = make_response(jsonify(scan_data))
    response.headers["Content-Disposition"] = f"attachment; filename=reconx_scan_{scan_id}"
    response.headers["Content-Type"] = "application/json"
    return response

@app.route("/export_report/<scan_id>")
def export_report_route(scan_id):
    # renders a print-friendly HTML report that triggers the browser's PDF save utility
    scan_data = get_scan(scan_id)
    if not scan_data:
        return render_template("index.html", error="Requested scan record not found.")
        
    return render_template("report.html", scan=scan_data)

if __name__ == "__main__":
    # runs application locally on default port 5000
    app.run(host="127.0.0.1", port=5000, debug=True)
