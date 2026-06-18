#!/usr/bin/env python3
"""
asset_scanner.py — Network Asset Discovery & Inventory Tool

Sweeps a subnet with nmap, captures host details (hostname, IP, MAC, OS guess,
open ports), stores them in a SQLite database with a last_seen timestamp, and
flags any device that was not previously inventoried (a "new"/unauthorized host).

Designed as a portfolio piece for IT help desk / SOC analyst roles.
Maps to CIS Critical Control 1: Inventory and Control of Enterprise Assets.

USAGE
-----
    sudo python3 asset_scanner.py 192.168.1.0/24
    sudo python3 asset_scanner.py 192.168.1.0/24 --db assets.db --ports 1-1024
    python3 asset_scanner.py --report           # print inventory, no scan
    python3 asset_scanner.py --report --stale 30 # show hosts unseen 30+ days

NOTE: OS detection (-O) and MAC capture require root privileges (sudo).
Requires nmap installed on the system:  sudo apt install nmap

Author: Jordan
"""

import argparse
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta


# --------------------------------------------------------------------------- #
# Database layer
# --------------------------------------------------------------------------- #

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ip          TEXT    UNIQUE NOT NULL,
    hostname    TEXT,
    mac         TEXT,
    vendor      TEXT,
    os_guess    TEXT,
    open_ports  TEXT,
    first_seen  TEXT    NOT NULL,
    last_seen   TEXT    NOT NULL
);
"""


def get_db(path):
    """Open the SQLite database and ensure the schema exists."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute(SCHEMA)
    conn.commit()
    return conn


def upsert_host(conn, host, now):
    """
    Insert a new host or update an existing one.

    Returns True if the host is brand new to the inventory (potential
    unauthorized device), False if it already existed.
    """
    cur = conn.execute("SELECT id FROM assets WHERE ip = ?", (host["ip"],))
    existing = cur.fetchone()

    if existing:
        conn.execute(
            """UPDATE assets
               SET hostname = ?, mac = ?, vendor = ?, os_guess = ?,
                   open_ports = ?, last_seen = ?
               WHERE ip = ?""",
            (
                host["hostname"],
                host["mac"],
                host["vendor"],
                host["os_guess"],
                host["open_ports"],
                now,
                host["ip"],
            ),
        )
        conn.commit()
        return False

    conn.execute(
        """INSERT INTO assets
           (ip, hostname, mac, vendor, os_guess, open_ports, first_seen, last_seen)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            host["ip"],
            host["hostname"],
            host["mac"],
            host["vendor"],
            host["os_guess"],
            host["open_ports"],
            now,
            now,
        ),
    )
    conn.commit()
    return True


# --------------------------------------------------------------------------- #
# Scanning layer
# --------------------------------------------------------------------------- #

def run_nmap(target, ports):
    """
    Run nmap against the target and return its XML output as a string.

    -sS  : SYN scan (needs root; falls back gracefully if unprivileged)
    -O   : OS detection (needs root)
    -oX -: write XML to stdout
    """
    cmd = [
        "nmap",
        "-sS",
        "-O",
        "-p", ports,
        "--osscan-guess",
        "-oX", "-",
        target,
    ]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, check=True
        )
    except FileNotFoundError:
        sys.exit("Error: nmap is not installed. Run: sudo apt install nmap")
    except subprocess.CalledProcessError as e:
        sys.exit(f"nmap failed:\n{e.stderr}")
    return result.stdout


def parse_nmap_xml(xml_text):
    """Parse nmap XML into a list of host dictionaries."""
    hosts = []
    root = ET.fromstring(xml_text)

    for host_el in root.findall("host"):
        # Skip hosts that are down
        status = host_el.find("status")
        if status is not None and status.get("state") != "up":
            continue

        ip = hostname = mac = vendor = os_guess = ""
        open_ports = []

        # Addresses (IPv4 and MAC)
        for addr in host_el.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr", "")
                vendor = addr.get("vendor", "")

        # Hostname
        hostnames = host_el.find("hostnames")
        if hostnames is not None:
            hn = hostnames.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "")

        # OS guess (highest-accuracy match)
        os_el = host_el.find("os")
        if os_el is not None:
            matches = os_el.findall("osmatch")
            if matches:
                best = max(matches, key=lambda m: int(m.get("accuracy", 0)))
                os_guess = f"{best.get('name', '')} ({best.get('accuracy', '?')}%)"

        # Open ports
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                state = port.find("state")
                if state is not None and state.get("state") == "open":
                    num = port.get("portid")
                    svc = port.find("service")
                    name = svc.get("name", "") if svc is not None else ""
                    open_ports.append(f"{num}/{name}" if name else num)

        if ip:
            hosts.append({
                "ip": ip,
                "hostname": hostname,
                "mac": mac,
                "vendor": vendor,
                "os_guess": os_guess,
                "open_ports": ", ".join(open_ports),
            })

    return hosts


# --------------------------------------------------------------------------- #
# Reporting layer
# --------------------------------------------------------------------------- #

def print_inventory(conn, stale_days=None):
    """Print the current inventory, optionally flagging stale hosts."""
    rows = conn.execute(
        "SELECT * FROM assets ORDER BY ip"
    ).fetchall()

    if not rows:
        print("Inventory is empty. Run a scan first.")
        return

    cutoff = None
    if stale_days is not None:
        cutoff = datetime.now() - timedelta(days=stale_days)

    header = f"{'IP':<16}{'HOSTNAME':<22}{'OS':<28}{'PORTS':<24}{'LAST SEEN':<20}"
    print(header)
    print("-" * len(header))

    for r in rows:
        last_seen = r["last_seen"]
        flag = ""
        if cutoff is not None:
            try:
                seen_dt = datetime.fromisoformat(last_seen)
                if seen_dt < cutoff:
                    flag = "  [STALE]"
            except ValueError:
                pass

        print(
            f"{r['ip']:<16}"
            f"{(r['hostname'] or '-')[:21]:<22}"
            f"{(r['os_guess'] or '-')[:27]:<28}"
            f"{(r['open_ports'] or '-')[:23]:<24}"
            f"{last_seen[:19]:<20}{flag}"
        )

    print(f"\nTotal assets: {len(rows)}")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main():
    parser = argparse.ArgumentParser(
        description="Network asset discovery and inventory tool (CIS Control 1)."
    )
    parser.add_argument(
        "target", nargs="?",
        help="Subnet or host to scan, e.g. 192.168.1.0/24"
    )
    parser.add_argument(
        "--db", default="assets.db",
        help="SQLite database path (default: assets.db)"
    )
    parser.add_argument(
        "--ports", default="1-1024",
        help="Port range to scan (default: 1-1024)"
    )
    parser.add_argument(
        "--report", action="store_true",
        help="Print the inventory without scanning"
    )
    parser.add_argument(
        "--stale", type=int, metavar="DAYS",
        help="Flag hosts not seen in DAYS days (use with --report)"
    )
    args = parser.parse_args()

    conn = get_db(args.db)

    # Report-only mode
    if args.report:
        print_inventory(conn, stale_days=args.stale)
        return

    if not args.target:
        parser.error("a target subnet/host is required unless --report is used")

    print(f"[*] Scanning {args.target} (ports {args.ports})...")
    xml_text = run_nmap(args.target, args.ports)
    hosts = parse_nmap_xml(xml_text)
    print(f"[*] Found {len(hosts)} live host(s).\n")

    now = datetime.now().isoformat(timespec="seconds")
    new_hosts = []

    for host in hosts:
        is_new = upsert_host(conn, host, now)
        if is_new:
            new_hosts.append(host)
        tag = "[NEW]" if is_new else "     "
        print(f"  {tag} {host['ip']:<16} {host['hostname'] or '-':<20} "
              f"{host['os_guess'] or '-'}")

    if new_hosts:
        print(f"\n[!] {len(new_hosts)} previously-unseen device(s) detected:")
        for h in new_hosts:
            print(f"      {h['ip']}  {h['mac'] or '(no MAC)'}  "
                  f"{h['vendor'] or ''}")
        print("    Review these for unauthorized devices on the network.")
    else:
        print("\n[*] No new devices since last scan.")

    conn.close()


if __name__ == "__main__":
    main()
