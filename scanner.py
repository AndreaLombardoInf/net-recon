# 🔍 NetRecon — Network Reconnaissance Tool

A professional-grade Python network scanner designed for security assessments and penetration testing engagements.

---

## Features

- **Port scanning** — TCP connect scan with configurable port ranges
- **Service fingerprinting** — Identifies services and grabs banners
- **Risk classification** — Flags high-risk services (Redis, Telnet, RDP, SMB, etc.)
- **Host discovery** — Ping sweep for CIDR ranges
- **Concurrent scanning** — Multithreaded for fast results
- **Report generation** — Human-readable TXT + JSON output
- **CVE hints** — Notes relevant vulnerabilities per service

---

## Requirements

```
Python 3.8+
```

No external dependencies required for core functionality. Optional:
```bash
pip install python-nmap   # for nmap integration (optional)
```

---

## Usage

```bash
# Scan a single host (top 100 ports)
python scanner.py 192.168.1.1

# Scan a hostname
python scanner.py scanme.nmap.org

# Scan specific ports
python scanner.py 192.168.1.1 -p 22,80,443,3306,5432

# Scan a port range
python scanner.py 192.168.1.1 -p 1-1024

# Scan top 1000 ports with 500 threads
python scanner.py 10.0.0.1 -p top1000 -t 500

# Scan a subnet (CIDR) with host discovery
python scanner.py 192.168.1.0/24 --discover

# Save report to file
python scanner.py 192.168.1.1 -p top1000 -o report_client_2024

# Scan multiple targets
python scanner.py 10.0.0.1 10.0.0.2 10.0.0.5

# Full port scan (all 65535 ports)
python scanner.py 10.0.0.1 -p all -t 1000
```

---

## Output Example

```
[+] Port   22/tcp  SSH
[+] Port   80/tcp  HTTP
[+] Port  443/tcp  HTTPS
[+] Port 3306/tcp  MySQL
[+] Port 6379/tcp  Redis   ⚠ HIGH - Often unauthenticated; remote code execution possible
```

---

## Report Fields

| Field | Description |
|-------|-------------|
| `port` | TCP port number |
| `state` | `open` |
| `service` | Identified service name |
| `banner` | Raw service banner (first 200 chars) |
| `risk` | Risk classification and CVE notes |

---

## Portfolio Value

This tool demonstrates:
- **Network programming** with Python sockets
- **Concurrent execution** (ThreadPoolExecutor)
- **IP/subnet handling** (ipaddress module)
- **Security mindset** — risk classification, CVE awareness
- **Professional output** — structured reports (TXT + JSON)
- **CLI design** — argparse, ANSI colors, UX polish

---

## ⚠ Legal Disclaimer

> This tool is for **authorized security testing only**. Always obtain written permission before scanning any network you do not own. Unauthorized port scanning may violate laws in your jurisdiction (e.g., Computer Fraud and Abuse Act, NIS2 Directive).

---

## Author

Built as a portfolio project for Penetration Tester / Cybersecurity Specialist roles.
