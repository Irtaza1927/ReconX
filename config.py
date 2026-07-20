# configuration settings for the web reconx application
# this module is responsible for defining all global parameters and environment configurations
# used across the reconx platform. it sets up default folder directories for storing scans and baselines,
# defines standard timeouts for dns query lookups and web requests, and configures the default list of 
# tcp ports to scan which covers the entire privileged port range from 1 to 1024. it uses python's built-in
# os library to resolve paths dynamically and create the required data directories on the host filesystem.
import os

# timeout in seconds for network queries
DEFAULT_TIMEOUT = 5.0

# timeout in seconds for individual port checks
PORT_SCAN_TIMEOUT = 0.5

# default list of ports to scan spanning the entire privileged range from 1 to 1024
DEFAULT_PORTS = list(range(1, 1025))

# base directory of the project
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# data storage directories
DATA_DIR = os.path.join(BASE_DIR, "data")
SCANS_DIR = os.path.join(DATA_DIR, "scans")
BASELINES_DIR = os.path.join(DATA_DIR, "baselines")

# ensure data directories exist
os.makedirs(SCANS_DIR, exist_ok=True)
os.makedirs(BASELINES_DIR, exist_ok=True)
