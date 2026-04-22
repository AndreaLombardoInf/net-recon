# NetRecon

TCP port scanner with service fingerprinting and risk classification.

## Requirements

Python 3.8+ — no external dependencies.

## Usage

```
python scanner.py <target> [options]

Arguments:
  targets           IP, hostname, or CIDR (space-separated for multiple)

Options:
  -p  top100        Top 100 known ports (default)
      top1000       Ports 1–1000
      all           All 65535 ports
      22,80,443     Comma-separated list
      1-8080        Range
  -t  INT           Threads (default: 200)
  -o  FILE          Write report to FILE.txt + FILE.json
  --sweep           Ping sweep before scanning (CIDR only)
```

## Examples

```bash
python scanner.py 192.168.1.1
python scanner.py 10.0.0.1 -p top1000 -t 500 -o report
python scanner.py 192.168.0.0/24 --sweep
python scanner.py 10.0.0.1 -p 22,80,443,3306,5432,6379
python scanner.py scanme.nmap.org -p all
```

## Output

Per open port: port number, service name, risk severity (CRITICAL/HIGH/MEDIUM), CVE notes, and raw banner (first 200 bytes).

Report files (with `-o`): plain text summary + JSON array with full per-host results.

## Risk classifications

| Service | Severity | Note |
|---------|----------|------|
| Redis | CRITICAL | unauthenticated RCE |
| Metasploit (4444) | CRITICAL | active listener |
| SMB | HIGH | MS17-010, CVE-2020-0796 |
| RDP | HIGH | CVE-2019-0708 BlueKeep |
| Telnet | HIGH | plaintext |
| MongoDB | HIGH | unauth by default |
| Jupyter | HIGH | unauth code exec |
| FTP | MEDIUM | anon login / plaintext |
| VNC | MEDIUM | CVE-2006-2369 |
| SNMP | MEDIUM | default community strings |
