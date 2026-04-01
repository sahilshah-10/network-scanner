# Network Scanner

A fast, multithreaded TCP port scanner written in Python.  
Identifies live hosts, open ports, service names, and banner info across a CIDR range.  
Saves results to a timestamped CSV report.

---

## Features

- **Threaded port scanning** — up to N concurrent connections per host (default 100)
- **Service identification** — maps port numbers to known service names (SSH, HTTP, MySQL, etc.)
- **Banner grabbing** — sends an HTTP probe and reads the first line of the response
- **Reverse DNS** — resolves hostnames for live hosts
- **CSV output** — one row per open port, timestamped filename, saved to `./reports/`
- **Colour-coded terminal output** — green for live hosts, cyan for banners
- **No root required** — pure TCP connect scan, no raw sockets or ICMP

---

## Project Structure

```
network-scanner/
├── scanner.py          # main script — run this
├── requirements.txt    # only needs colorama
├── reports/            # CSV reports saved here (auto-created)
└── README.md
```

---

## Setup

```bash
# 1. Clone or download the project
cd network-scanner

# 2. Create a virtual environment (recommended)
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run it
python scanner.py 192.168.1.0/24
```

---

## Usage

```
python scanner.py <CIDR> [options]
```

| Argument | Default | Description |
|---|---|---|
| `cidr` | required | Target network, e.g. `192.168.1.0/24` |
| `--ports` / `-p` | top 30 | Space-separated port list, e.g. `--ports 22 80 443` |
| `--timeout` / `-t` | `0.5` | TCP connection timeout in seconds |
| `--workers` / `-w` | `100` | Max threads per host |
| `--output` / `-o` | `reports/` | Directory to write CSV output |

### Examples

```bash
# Scan entire /24 with default ports
python scanner.py 192.168.1.0/24

# Scan specific ports only
python scanner.py 10.0.0.0/24 --ports 22 80 443 3306 5432

# Faster scan with higher timeout (more reliable on slow networks)
python scanner.py 192.168.1.0/24 --timeout 1.0 --workers 200

# Single host
python scanner.py 192.168.1.1/32

# Save report to a different folder
python scanner.py 192.168.1.0/24 --output /home/user/scans/
```

---

## CSV Output Format

Reports are saved as `reports/scan_YYYYMMDD_HHMMSS.csv`.

```
ip_address,hostname,port,service,banner
192.168.1.1,router.local,80,HTTP,HTTP/1.1 200 OK
192.168.1.1,router.local,443,HTTPS,
192.168.1.10,desktop-01.local,22,SSH,SSH-2.0-OpenSSH_8.9
192.168.1.10,desktop-01.local,3389,RDP,
192.168.1.20,,3306,MySQL,
192.168.1.25,nas.local,445,SMB,
192.168.1.25,nas.local,80,HTTP,HTTP/1.1 401 Unauthorized
```

---

## Notes for interviewers / portfolio

- The scanner uses `concurrent.futures.ThreadPoolExecutor` for per-host parallelism
- Port scan is a **TCP connect scan** — no elevated privileges needed
- Banner grabbing is opportunistic: it sends an HTTP HEAD probe and captures the first response line
- Hostname resolution uses `socket.gethostbyaddr()` (reverse DNS)
- The `DEFAULT_PORTS` list in `scanner.py` mirrors the ports in nmap's top-30 list

---

## Possible extensions

- Add `--ping-sweep` flag to skip port scan on hosts that don't respond on common ports
- Add OS fingerprinting based on TTL values (requires raw sockets / Scapy)
- Add JSON output mode alongside CSV
- Build a Flask front end to run scans and view history (see project 07 in the roadmap)