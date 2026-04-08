"""
network-scanner/scanner.py
--------------------------
Scans a CIDR range for live hosts, open ports, and service banners.
Outputs results to the terminal and writes a timestamped CSV report.

no cap this thing will sniff out every device on your network fr fr

Usage
-----
    python scanner.py 192.168.1.0/24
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
# the roman empire of port lists. i think about this every day.
DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 8888, 27017, 5432, 6379, 11211, 2181, 9200, 1433, 5000,
]

# ── Known service names for common ports ────────────────────────────────────
# basically a cheat sheet so we don't have to memorize 30 port numbers like a nerd
# (we ARE nerds but that's our villain origin story)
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
# the unglamorous grind era of this codebase. respect the process bestie.

def resolve_hostname(ip: str) -> str:
    """Reverse-resolve an IP to a hostname; return empty string on failure.
    basically asking the network 'who are you' and hoping it doesn't ghost us"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        # it left us on read. we move.
        return ""


def grab_banner(ip: str, port: int, timeout: float) -> str:
    """
    Attempt to grab a service banner by sending a generic probe and reading
    the first 256 bytes. Returns an empty string on any failure.

    slay or flop -- either the service tells us its whole business or it doesn't.
    we respect both outcomes.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                # slide into the service's DMs with an HTTP probe
                # lowkey works on more services than it has any right to
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(256).decode("utf-8", errors="ignore").strip()
                # first line only -- we don't need their whole life story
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

    knocking on every door. rude? maybe. effective? absolutely.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            # it's giving OPEN. we love to see it.
            service = SERVICE_NAMES.get(port, "unknown")
            banner = grab_banner(ip, port, timeout)
            return {"port": port, "service": service, "banner": banner}
    except (socket.timeout, ConnectionRefusedError, OSError):
        # door closed. not our house. we respect it and move on.
        return None


def ping_host(ip: str, timeout: float) -> bool:
    """
    'Ping' by attempting a TCP connection to port 80 or 443.
    Falls back to a raw socket connect on port 7 (echo).
    Not ICMP -- works without root/admin privileges.

    we're not using ICMP because we're built different (and also we don't have root).
    """
    for probe_port in (80, 443, 22, 7):
        try:
            with socket.create_connection((ip, probe_port), timeout=timeout):
                return True  # it's alive bestie!!
        except Exception:
            continue
    return False  # nobody home. ghost town energy.


# ── Per-host scanner ─────────────────────────────────────────────────────────
# this is where we said "why do it slow when we can do it with 100 threads"

def scan_host(ip: str, ports: list[int], timeout: float, workers: int) -> dict | None:
    """
    Scan all requested ports on a single host using a thread pool.
    Returns a result dict if any ports are open, None otherwise.

    we're not serial we're PARALLEL -- ThreadPoolExecutor said the era of
    scanning one port at a time is OVER.
    """
    open_ports = []

    # spinning up 100 threads like it's nothing. this is the way.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_to_port = {
            pool.submit(scan_port, ip, port, timeout): port for port in ports
        }
        for future in as_completed(future_to_port):
            result = future.result()
            if result:
                open_ports.append(result)  # found something periodt

    if not open_ports:
        return None  # this host said "i'm an introvert" and we respect it

    # sort by port number so the output doesn't look unhinged
    open_ports.sort(key=lambda x: x["port"])
    hostname = resolve_hostname(ip)

    return {
        "ip": ip,
        "hostname": hostname,
        "open_ports": open_ports,
        "port_count": len(open_ports),  # the body count (of ports, we're professionals)
    }


# ── CSV writer ───────────────────────────────────────────────────────────────
# receipts. we keep receipts. always.

def write_csv(results: list[dict], output_dir: str) -> str:
    """
    Write scan results to a timestamped CSV file.
    One row per open port (multiple rows per host if multiple ports open).
    Returns the path of the created file.

    manifesting that the person reading this CSV opens it in Excel
    and not notepad. please. i'm begging.
    """
    os.makedirs(output_dir, exist_ok=True)  # mkdir -p but make it python
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"scan_{timestamp}.csv")

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        # column headers -- the main characters of this CSV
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

    return filepath  # here's your evidence bestie


# ── Terminal output helpers ──────────────────────────────────────────────────
# making it look clean for the portfolio screenshot. aesthetics matter fr.

def print_banner():
    # if this doesn't look cool in your terminal we can't be friends
    # one print() so Windows CMD can't sneak \r weirdness between lines
    sep = "─" * 58
    print(f"\n{Fore.CYAN}{sep}\n  Network Scanner  •  python scanner.py <CIDR>\n{sep}{Style.RESET_ALL}\n")


def print_host_result(host: dict):
    # green means it's alive -- like us after surviving finals week
    status_color = Fore.GREEN
    print(f"{status_color}[+] {host['ip']:<18}{Style.RESET_ALL}", end="")
    if host["hostname"]:
        print(f"  {Fore.YELLOW}{host['hostname']}{Style.RESET_ALL}", end="")
    print()
    for p in host["open_ports"]:
        port_str = f"{p['port']}/{p['service']}"
        banner_str = f"  <- {p['banner']}" if p["banner"] else ""
        # each open port is a little win. we celebrate small victories here.
        print(f"    {Fore.WHITE}{port_str:<22}{Style.RESET_ALL}{Fore.CYAN}{banner_str}{Style.RESET_ALL}")


def print_summary(total_hosts: int, live_hosts: int, elapsed: float, csv_path: str):
    # the moment of truth. the reveal. the roman empire.
    print(f"\n{Fore.CYAN}{'─' * 58}{Style.RESET_ALL}")
    print(f"  Hosts scanned : {total_hosts}")
    print(f"  Hosts up      : {Fore.GREEN}{live_hosts}{Style.RESET_ALL}")
    print(f"  Time elapsed  : {elapsed:.1f}s")
    print(f"  Report saved  : {Fore.YELLOW}{csv_path}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'─' * 58}{Style.RESET_ALL}\n")


# ── Main entry point ─────────────────────────────────────────────────────────
# the main character. everything else was the origin story.

def main():
    parser = argparse.ArgumentParser(
        description="TCP port scanner -- outputs live hosts and open ports to CSV",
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

    # trust the process -- if the CIDR is cooked we catch it here
    try:
        network = ipaddress.ip_network(args.cidr, strict=False)
    except ValueError as e:
        print(f"{Fore.RED}[!] Invalid CIDR: {e}{Style.RESET_ALL}")
        raise SystemExit(1)

    hosts = list(network.hosts())
    if not hosts:
        # bro what did you even type
        print(f"{Fore.RED}[!] No usable hosts in {args.cidr}{Style.RESET_ALL}")
        raise SystemExit(1)

    print_banner()
    print(f"  Target  : {args.cidr}  ({len(hosts)} hosts)")
    print(f"  Ports   : {len(args.ports)} ports")
    print(f"  Timeout : {args.timeout}s   Workers/host : {args.workers}")
    print()

    results = []
    start = time.time()  # starting the stopwatch. no pressure.

    # main loop -- sequential per host, chaotic (threaded) per port. balanced, as all things should be.
    for i, host_ip in enumerate(hosts, 1):
        ip_str = str(host_ip)
        # Windows CMD needs a full-width clear or old text bleeds through -- not the vibe
        progress = f"  Scanning {ip_str:<18} [{i}/{len(hosts)}]"
        print(f"{progress:<60}", end="\r", flush=True)
        host_result = scan_host(ip_str, args.ports, args.timeout, args.workers)
        if host_result:
            print(" " * 60, end="\r")  # nuke the progress line completely before printing results
            print_host_result(host_result)
            results.append(host_result)

    print(" " * 60, end="\r")  # clear whatever progress line is left when done

    elapsed = time.time() - start
    csv_path = write_csv(results, args.output)
    print_summary(len(hosts), len(results), elapsed, csv_path)
    # and that's a wrap. go touch grass. hydrate. you did great bestie.


if __name__ == "__main__":
    main()