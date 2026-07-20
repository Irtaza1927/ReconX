# scan data persistence and CRUD database operations module
# this module manages file-based persistence for scan histories and custom baselines inside the data directory.
# it provides helper functions to sanitize hostnames into filesystem-safe filenames, writes completed scan
# results to disk as formatted JSON datasets, reads scan logs by identifier, updates user notes in scan metadata 
# via in-place updates, deletes scan files to maintain storage hygiene, and handles baseline retrieval and updates.
import os
import json
import re
from datetime import datetime
from config import SCANS_DIR, BASELINES_DIR

def clean_filename(target_host):
    # makes target host safe for file system names
    # replaces non-alphanumeric characters with underscores
    return re.sub(r"[^a-zA-Z0-9.-]", "_", target_host)

def save_scan(scan_data):
    # saves scan results to scans directory with a timestamped name
    target_host = scan_data["target"]["host"]
    safe_host = clean_filename(target_host)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{safe_host}_{timestamp}.json"
    filepath = os.path.join(SCANS_DIR, filename)
    
    # store filename/id in scan_data for easy reference
    scan_data["id"] = filename
    # initialize empty notes if not present
    if "notes" not in scan_data:
        scan_data["notes"] = ""
    
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(scan_data, f, indent=4)
        
    return filename

def get_scan(scan_id):
    # retrieves a scan file by its filename
    filepath = os.path.join(SCANS_DIR, scan_id)
    if not os.path.exists(filepath):
        return None
        
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)

def delete_scan(scan_id):
    # deletes a scan file from history
    filepath = os.path.join(SCANS_DIR, scan_id)
    if os.path.exists(filepath):
        os.remove(filepath)
        return True
    return False

def save_scan_notes(scan_id, notes_text):
    # updates the notes parameter in scan data
    filepath = os.path.join(SCANS_DIR, scan_id)
    if not os.path.exists(filepath):
        return False
        
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)
        
    data["notes"] = notes_text.strip()
    
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)
        
    return True

def list_scans():
    # lists all saved scans in scans directory sorted by date
    scans = []
    if not os.path.exists(SCANS_DIR):
        return scans
        
    for filename in os.listdir(SCANS_DIR):
        if filename.endswith(".json") and filename.startswith("scan_"):
            filepath = os.path.join(SCANS_DIR, filename)
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    scans.append({
                        "id": filename,
                        "target": data.get("target", {}).get("original", ""),
                        "host": data.get("target", {}).get("host", ""),
                        "timestamp": data.get("timestamp", ""),
                        "risk_level": data.get("risk", {}).get("level", "unknown"),
                        "ticket_id": data.get("authorization", {}).get("ticket_id", "None"),
                        "notes": data.get("notes", "")
                    })
            except Exception:
                # ignore corrupt or invalid json files
                pass
                
    # sort scans by timestamp descending (newest first)
    scans.sort(key=lambda x: x["timestamp"], reverse=True)
    return scans

def save_baseline(target_host, scan_data):
    # saves a scan as the baseline for a specific target host
    safe_host = clean_filename(target_host)
    filename = f"baseline_{safe_host}.json"
    filepath = os.path.join(BASELINES_DIR, filename)
    
    # mark this scan data as baseline
    scan_data_copy = dict(scan_data)
    scan_data_copy["is_baseline"] = True
    
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(scan_data_copy, f, indent=4)
        
    return filename

def get_baseline(target_host):
    # retrieves the baseline scan for a specific target host
    safe_host = clean_filename(target_host)
    filename = f"baseline_{safe_host}.json"
    filepath = os.path.join(BASELINES_DIR, filename)
    
    if not os.path.exists(filepath):
        return None
        
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)
