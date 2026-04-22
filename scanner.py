#!/usr/bin/env python3

import socket
import subprocess
import platform
import concurrent.futures
import ipaddress
import json
import argparse
import sys
from datetime import datetime
from collections import defaultdict

R="\033[91m";G="\033[92m";Y="\033[93m";B="\033[94m";C="\033[96m";W="\033[97m";BO="\033[1m";DIM="\033[2m";RS="\033[0m"

SERVICES = {
    21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",
    110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",1433:"MSSQL",
    1521:"Oracle",2049:"NFS",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",
    5900:"VNC",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",
    8888:"Jupyter",27017:"MongoDB",4444:"Metasploit",161:"SNMP",
    389:"LDAP",636:"LDAPS",111:"RPC",873:"Rsync",1080:"SOCKS",
}

RISKS = {
    "Telnet":   ("HIGH",    "plaintext protocol"),
    "FTP":      ("MEDIUM",  "anonymous login / plaintext creds"),
    "SMB":      ("HIGH",    "check MS17-010, CVE-2020-0796"),
    "RDP":      ("HIGH",    "check CVE-2019-0708 BlueKeep"),
    "VNC":      ("MEDIUM",  "check CVE-2006-2369, weak auth"),
    "Redis":    ("CRITICAL","unauthenticated RCE possible"),
    "MongoDB":  ("HIGH",    "unauthenticated by default"),
    "Metasploit":("CRITICAL","active listener"),
    "SNMP":     ("MEDIUM",  "default community strings"),
    "Jupyter":  ("HIGH",    "unauthenticated code execution"),
}

def ping(host, timeout=1):
    p = "-n" if platform.system().lower() == "windows" else "-c"
    w = "-w" if platform.system().lower() == "windows" else "-W"
    try:
        r = subprocess.run(["ping", p, "1", w, str(timeout), host],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout+1)
        return r.returncode == 0
    except Exception:
        return False

def scan_port(host, port, timeout=0.5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((host, port)) == 0:
            banner = ""
            try:
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(1024).decode("utf-8", errors="ignore").strip()[:200]
            except Exception:
                pass
            s.close()
            svc = SERVICES.get(port, "unknown")
            risk = RISKS.get(svc, ("", ""))
            return {"port": port, "service": svc, "banner": banner,
                    "severity": risk[0], "risk": risk[1]}
        s.close()
    except Exception:
        pass
    return None

def scan_host(host, ports, threads=200):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, host, p): p for p in ports}
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r:
                results.append(r)
                col = R if r["severity"] in ("CRITICAL","HIGH") else Y if r["severity"] == "MEDIUM" else G
                risk_str = f" {col}[{r['severity']}]{RS} {r['risk']}" if r["severity"] else ""
                print(f"  {G}OPEN{RS}  {BO}{r['port']:>5}/tcp{RS}  {C}{r['service']:<14}{RS}{risk_str}")
    return sorted(results, key=lambda x: x["port"])

def sweep(network):
    live = []
    try:
        hosts = list(ipaddress.ip_network(network, strict=False).hosts())
        print(f"{B}[sweep]{RS} {network} — {len(hosts)} hosts")
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
            futures = {ex.submit(ping, str(h)): str(h) for h in hosts}
            for f in concurrent.futures.as_completed(futures):
                h = futures[f]
                if f.result():
                    live.append(h)
                    try: hn = socket.gethostbyaddr(h)[0]
                    except: hn = ""
                    print(f"  {G}UP{RS}  {BO}{h}{RS}  {DIM}{hn}{RS}")
    except ValueError as e:
        print(f"{R}[err]{RS} {e}")
    return sorted(live)

def resolve(target):
    try:
        ip = socket.gethostbyname(target)
        if ip != target:
            print(f"{B}[dns]{RS}  {target} → {ip}")
        return ip
    except socket.gaierror:
        print(f"{R}[err]{RS} cannot resolve {target}")
        sys.exit(1)

def report(all_results, outfile=None):
    lines = []
    lines.append("=" * 68)
    lines.append(f"  NETRECON  |  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 68)
    for r in all_results:
        lines.append(f"\nHOST: {r['host']}")
        lines.append("-" * 40)
        if not r["ports"]:
            lines.append("  no open ports")
        for p in r["ports"]:
            risk = f"  [{p['severity']}] {p['risk']}" if p["severity"] else ""
            lines.append(f"  {p['port']:>5}/tcp  {p['service']:<16}{risk}")
            if p["banner"]:
                lines.append(f"         {p['banner'][:80]}")
    lines.append("")
    text = "\n".join(lines)
    if outfile:
        with open(outfile + ".txt", "w") as f: f.write(text)
        with open(outfile + ".json", "w") as f: json.dump(all_results, f, indent=2)
        print(f"\n{G}[+]{RS} {outfile}.txt / {outfile}.json")
    return text

def main():
    parser = argparse.ArgumentParser(prog="scanner.py")
    parser.add_argument("targets", nargs="+")
    parser.add_argument("-p", "--ports", default="top100")
    parser.add_argument("-t", "--threads", type=int, default=200)
    parser.add_argument("-o", "--output")
    parser.add_argument("--sweep", action="store_true")
    args = parser.parse_args()

    if args.ports == "top100":
        ports = list(SERVICES.keys())
    elif args.ports == "top1000":
        ports = list(range(1, 1001))
    elif args.ports == "all":
        ports = list(range(1, 65536))
    elif "-" in args.ports:
        a, b = args.ports.split("-"); ports = list(range(int(a), int(b)+1))
    else:
        ports = [int(x.strip()) for x in args.ports.split(",")]

    print(f"{B}[*]{RS} {len(ports)} ports  {args.threads} threads\n")
    all_results = []

    for target in args.targets:
        if "/" in target:
            hosts = sweep(target) if args.sweep else [str(h) for h in ipaddress.ip_network(target, strict=False).hosts()]
        else:
            hosts = [resolve(target)]

        for host in hosts:
            print(f"\n{BO}[scan]{RS} {host}")
            ports_result = scan_host(host, ports, args.threads)
            all_results.append({"host": host, "ports": ports_result, "ts": datetime.now().isoformat()})

    print("\n" + report(all_results, args.output))

if __name__ == "__main__":
    main()
