# ReconX 🛡️ - Automated Web Reconnaissance Suite

> **Internship Security Project** | PK-CERT  
> ReconX is a modern, web-based automated reconnaissance and security auditing tool built for defensive security assessments, target domain analysis, and vulnerability exposure detection.

---

## 🌟 Overview

**ReconX** provides security analysts, ethical hackers, and sysadmins with an all-in-one dashboard to perform rapid, non-intrusive domain and web application reconnaissance. It eliminates manual multi-tool execution by unifying DNS inspection, port scanning, header security analysis, and exposure detection into a single intuitive GUI.

---

## ✨ Key Features

- **🌐 DNS Intelligence**: Queries `A`, `AAAA`, `MX`, and `TXT` records via `dnspython`.
- **🔌 Fast Multi-Threaded Port Scanner**: Scans top ports (1-1024) in parallel using `ThreadPoolExecutor` with a live 32x32 interactive heatmap grid.
- **🔒 TLS/SSL Certificate Inspection**: Verifies certificate validity, issue/expiry dates, issuer details, and SSL health.
- **🛡️ Web Security Header Audit**: Evaluates key security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`) and identifies dangerous server disclosures.
- **📁 Sensitive Endpoint Detection**: Detects public exposures like `/.env`, `/.git`, `/config.json`, and backup files with soft-404 filtering.
- **🗺️ Server Geolocation & IP Mapping**: Resolves target IP addresses and displays server host country on an SVG interactive map.
- **📊 Interactive Dashboard**: Features sonar radar animations, live progress steppers, risk donut gauges, and real-time scanning feedback.
- **📄 Professional Report Generator**: Generates print-ready & downloadable PDF security audit reports.

---

## 🛠️ Technology Stack

- **Backend Framework**: Python 3, Flask
- **Frontend Interface**: HTML5, Vanilla CSS3 (Custom Dark/Light Themes, Glassmorphism), Vanilla JavaScript
- **Networking & DNS**: `dnspython`, `requests`, Python `socket`, `ssl`
- **Concurrency**: `concurrent.futures.ThreadPoolExecutor`

---

## 🚀 Installation & How to Run

### Prerequisites
- Python 3.8+ installed on your system.

### Step-by-Step Setup

1. **Clone the Repository**
   ```bash
   git clone https://github.com/Irtaza1927/ReconX-.git
   cd ReconX
   ```

2. **Create & Activate a Virtual Environment**
   - **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - **Linux / macOS:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

3. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Launch the Application**
   ```bash
   python app.py
   ```

5. **Access the Dashboard**
   Open your browser and navigate to:
   `http://127.0.0.1:5000`

---

## 📂 Project Structure

```text
ReconX/
├── app.py                  # Main Flask Web Server & API Routes
├── requirements.txt        # Python Dependency List
├── README.md               # Project Documentation
├── recon/                  # Reconnaissance Logic Modules
│   ├── __init__.py
│   ├── dns_scan.py         # DNS Query Engine
│   ├── port_scan.py        # Multi-Threaded Port Scanner
│   ├── header_scan.py      # Security Header & Exposure Audit
│   └── cert_scan.py        # TLS/SSL Certificate Inspector
├── templates/              # HTML Templates
│   ├── index.html          # Scan Submission Page
│   ├── results.html        # Interactive Recon Dashboard
│   └── report.html         # Printable Security Audit Report
└── static/                 # Static Assets
    ├── style.css           # Custom Glassmorphism Styling & Themes
    └── app.js              # Live Radar, Heatmaps & UI Logic
```

---

## ⚠️ Disclaimer

ReconX is developed strictly for **educational, defensive, and authorized security testing purposes**. Always ensure you have explicit written permission from the target domain owner before conducting security assessments.
