"""
network-scanner/scanner.py
--------------------------
Scans a CIDR range for live hosts, open ports, and service banners.
Outputs results to the terminal and writes a timestamped CSV report.

Usage
-----
    python scanner.py 192.168.1.0/24 (Add your IPv4 range here)
    python scanner.py 192.168.1.0/24 --ports 22 80 443 3306
    python scanner.py 192.168.1.0/24 --timeout 1.0 --workers 200 --output reports/
"""

import argparse
import csv
import ipaddress
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from colorama import Fore, Style, init

init(autoreset=True)

# ── Default top-30 ports to scan if none specified ──────────────────────────
DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 8888, 27017, 5432, 6379, 11211, 2181, 9200, 1433, 5000,
]

# ── Known service names for common ports ────────────────────────────────────
SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "Jupyter", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB", 2181: "Zookeeper", 5000: "Flask-Dev",
}


# ── Low-level helpers ────────────────────────────────────────────────────────

def resolve_hostname(ip: str) -> str:
    """Reverse-resolve an IP to a hostname; return empty string on failure."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return ""


def grab_banner(ip: str, port: int, timeout: float) -> str:
    """
    Attempt to grab a service banner by sending a generic probe and reading
    the first 256 bytes. Returns an empty string on any failure.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                # Send HTTP probe — many services respond to this
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(256).decode("utf-8", errors="ignore").strip()
                # Return only the first meaningful line
                first_line = banner.splitlines()[0] if banner else ""
                return first_line[:80]
            except Exception:
                return ""
    except Exception:
        return ""


def scan_port(ip: str, port: int, timeout: float) -> dict | None:
    """
    Attempt a TCP connection to ip:port.
    Returns a dict with port details if open, None if closed/filtered.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            service = SERVICE_NAMES.get(port, "unknown")
            banner = grab_banner(ip, port, timeout)
            return {"port": port, "service": service, "banner": banner}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def ping_host(ip: str, timeout: float) -> bool:
    """
    'Ping' by attempting a TCP connection to port 80 or 443.
    Falls back to a raw socket connect on port 7 (echo).
    Not ICMP — works without root/admin privileges.
    """
    for probe_port in (80, 443, 22, 7):
        try:
            with socket.create_connection((ip, probe_port), timeout=timeout):
                return True
        except Exception:
            continue
    return False


# ── Per-host scanner ─────────────────────────────────────────────────────────

def scan_host(ip: str, ports: list[int], timeout: float, workers: int) -> dict | None:
    """
    Scan all requested ports on a single host using a thread pool.
    Returns a result dict if any ports are open, None otherwise.
    """
    open_ports = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_to_port = {
            pool.submit(scan_port, ip, port, timeout): port for port in ports
        }
        for future in as_completed(future_to_port):
            result = future.result()
            if result:
                open_ports.append(result)

    if not open_ports:
        return None

    open_ports.sort(key=lambda x: x["port"])
    hostname = resolve_hostname(ip)

    return {
        "ip": ip,
        "hostname": hostname,
        "open_ports": open_ports,
        "port_count": len(open_ports),
    }


# ── CSV writer ───────────────────────────────────────────────────────────────

def write_csv(results: list[dict], output_dir: str) -> str:
    """
    Write scan results to a timestamped CSV file.
    One row per open port (multiple rows per host if multiple ports open).
    Returns the path of the created file.
    """
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"scan_{timestamp}.csv")

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ip_address", "hostname", "port", "service", "banner"])
        for host in results:
            for p in host["open_ports"]:
                writer.writerow([
                    host["ip"],
                    host["hostname"],
                    p["port"],
                    p["service"],
                    p["banner"],
                ])

    return filepath


# ── Terminal output helpers ──────────────────────────────────────────────────

def print_banner():
    print(f"\n{Fore.CYAN}{'─' * 58}")
    print(f"  Network Scanner  •  python scanner.py <CIDR>")
    print(f"{'─' * 58}{Style.RESET_ALL}\n")


def print_host_result(host: dict):
    status_color = Fore.GREEN
    print(f"{status_color}[+] {host['ip']:<18}{Style.RESET_ALL}", end="")
    if host["hostname"]:
        print(f"  {Fore.YELLOW}{host['hostname']}{Style.RESET_ALL}", end="")
    print()
    for p in host["open_ports"]:
        port_str = f"{p['port']}/{p['service']}"
        banner_str = f"  ← {p['banner']}" if p["banner"] else ""
        print(f"    {Fore.WHITE}{port_str:<22}{Style.RESET_ALL}{Fore.CYAN}{banner_str}{Style.RESET_ALL}")


def print_summary(total_hosts: int, live_hosts: int, elapsed: float, csv_path: str):
    print(f"\n{Fore.CYAN}{'─' * 58}{Style.RESET_ALL}")
    print(f"  Hosts scanned : {total_hosts}")
    print(f"  Hosts up      : {Fore.GREEN}{live_hosts}{Style.RESET_ALL}")
    print(f"  Time elapsed  : {elapsed:.1f}s")
    print(f"  Report saved  : {Fore.YELLOW}{csv_path}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'─' * 58}{Style.RESET_ALL}\n")


# ── Main entry point ─────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="TCP port scanner — outputs live hosts and open ports to CSV",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "cidr",
        help="Target network in CIDR notation, e.g. 192.168.1.0/24",
    )
    parser.add_argument(
        "--ports", "-p",
        nargs="+",
        type=int,
        default=DEFAULT_PORTS,
        metavar="PORT",
        help="Space-separated list of ports to scan (default: top 30)",
    )
    parser.add_argument(
        "--timeout", "-t",
        type=float,
        default=0.5,
        metavar="SEC",
        help="TCP connection timeout in seconds (default: 0.5)",
    )
    parser.add_argument(
        "--workers", "-w",
        type=int,
        default=100,
        metavar="N",
        help="Max threads per host for port scanning (default: 100)",
    )
    parser.add_argument(
        "--output", "-o",
        default="reports",
        metavar="DIR",
        help="Directory to write CSV reports (default: ./reports)",
    )

    args = parser.parse_args()

# Validate CIDR
    try:
        network = ipaddress.ip_network(args.cidr, strict=False)
    except ValueError as e:
        print(f"{Fore.RED}[!] Invalid CIDR: {e}{Style.RESET_ALL}")
        raise SystemExit(1)

    hosts = list(network.hosts())
    if not hosts:
        print(f"{Fore.RED}[!] No usable hosts in {args.cidr}{Style.RESET_ALL}")
        raise SystemExit(1)

    print_banner()
    print(f"  Target  : {args.cidr}  ({len(hosts)} hosts)")
    print(f"  Ports   : {len(args.ports)} ports")
    print(f"  Timeout : {args.timeout}s   Workers/host : {args.workers}")
    print()

    results = []
    start = time.time()

    # Scan each host sequentially (ports inside each host are threaded)
    for i, host_ip in enumerate(hosts, 1):
        ip_str = str(host_ip)
        print(f"  Scanning {ip_str:<18} [{i}/{len(hosts)}]\r", end="", flush=True)
        host_result = scan_host(ip_str, args.ports, args.timeout, args.workers)
        if host_result:
            print(" " * 50 + "\r", end="")  # clear progress line
            print_host_result(host_result)
            results.append(host_result)

    elapsed = time.time() - start
    csv_path = write_csv(results, args.output)
    print_summary(len(hosts), len(results), elapsed, csv_path)


if __name__ == "__main__":
    main()
