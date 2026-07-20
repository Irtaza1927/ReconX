# ReconX

# reconnaissance tool for authorized security assessments

ReconX is a Flask-based web application that facilitates defensive reconnaissance checks. It helps gather details on target servers, domains, and IP addresses.

## Features
- target resolution and normalization (ip, domain, and web url support)
- network port scanning for common services
- dns record lookups (a, aaaa, mx, and txt)
- web security header analysis
- tls certificate validation
- whois query resolver
- scan history storage and baseline comparison
- risk rating generator

## Installation
1. ensure python 3 is installed
2. run `pip install -r requirements.txt`
3. execute `python app.py` to start the local web application
