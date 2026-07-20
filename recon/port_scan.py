# active network port scanner module
# this module is responsible for analyzing open tcp ports on a target host. it integrates nmap tcp 
# connect scanning (-sT) covering ports 1 to 1024 if the command line tool is accessible on the host path.
# if nmap is missing, it falls back to a multithreaded socket connect scanner using threadpoolexecutor from
# concurrent.futures to execute 1024 port probes in parallel across 100 threads, ensuring fast scan execution 
# without gateway timeouts or application hangs. open ports resolve service names via socket.getservbyport.
import socket
import subprocess
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from config import DEFAULT_PORTS, PORT_SCAN_TIMEOUT

def is_nmap_installed():
    # checks if nmap command line tool is accessible in the system path
    try:
        subprocess.run(
            ["nmap", "--version"], 
            stdout=subprocess.DEVNULL, 
            stderr=subprocess.DEVNULL, 
            shell=True
        )
        return True
    except FileNotFoundError:
        return False
    except Exception:
        return False

def check_port(target_host, port):
    # queries a single tcp port and returns status status
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(PORT_SCAN_TIMEOUT)
        result = sock.connect_ex((target_host, port))
        if result == 0:
            return port, True
    except Exception:
        pass
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
    return port, False

def scan_ports_socket(target_host, ports_to_scan):
    # fallback port scanner using threadpoolexecutor to run queries in parallel threads
    open_ports = []
    services = {}
    errors = []
    
    # standard service names mapping for fallback display
    common_services = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
        53: "dns", 80: "http", 110: "pop3", 143: "imap",
        443: "https", 445: "microsoft-ds", 3389: "ms-wbt-server",
        8080: "http-alt", 8443: "https-alt"
    }
    
    # execute scans concurrently using a thread pool of 100 workers
    with ThreadPoolExecutor(max_workers=100) as executor:
        futures = {executor.submit(check_port, target_host, port): port for port in ports_to_scan}
        for future in as_completed(futures):
            try:
                port, is_open = future.result()
                if is_open:
                    open_ports.append(port)
                    # attempt to resolve service name from system db
                    try:
                        service_name = socket.getservbyport(port, "tcp")
                    except Exception:
                        service_name = common_services.get(port, "unknown")
                    services[str(port)] = service_name
            except Exception as e:
                p = futures[future]
                errors.append(f"failed to scan port {p}: {str(e)}")
                
    # sort open ports list chronologically
    open_ports.sort()
    
    return {
        "status": True,
        "data": {
            "scanner_used": "socket_fallback",
            "ports_scanned": ports_to_scan,
            "open_ports": open_ports,
            "services": services
        },
        "errors": errors
    }

def scan_ports(target_host, ports_to_scan=None):
    # scans ports using nmap if available, otherwise falls back to sockets
    if ports_to_scan is None:
        ports_to_scan = DEFAULT_PORTS
        
    errors = []
    
    # check if nmap is available
    if is_nmap_installed():
        try:
            # run tcp connect scan covering ports 1 to 1024
            cmd = ["nmap", "-sT", "-p", "1-1024", target_host]
            
            # run process and capture standard output
            result = subprocess.run(
                cmd, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE, 
                text=True, 
                timeout=30.0,
                shell=True
            )
            
            if result.returncode != 0:
                raise RuntimeError(f"nmap exit code {result.returncode}: {result.stderr}")
                
            output = result.stdout
            open_ports = []
            services = {}
            
            # parse nmap port listings e.g. "80/tcp open  http"
            pattern = re.compile(r"(\d+)/tcp\s+open\s+(\S+)")
            for line in output.splitlines():
                match = pattern.search(line)
                if match:
                    port = int(match.group(1))
                    service = match.group(2)
                    open_ports.append(port)
                    services[str(port)] = service
                    
            return {
                "status": True,
                "data": {
                    "scanner_used": "nmap",
                    "ports_scanned": ports_to_scan,
                    "open_ports": open_ports,
                    "services": services
                },
                "errors": []
            }
        except Exception as e:
            errors.append(f"nmap execution failed, falling back: {str(e)}")
            
    # fallback to socket scanning if nmap is not installed or failed
    fallback_res = scan_ports_socket(target_host, ports_to_scan)
    if errors:
        fallback_res["errors"].extend(errors)
    return fallback_res
