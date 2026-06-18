# Help Desk Ticketing & Asset Inventory System

A self-hosted IT help desk built on **osTicket**, deployed on **Ubuntu Server 24.04 LTS (ARM64)** in a virtualized homelab, paired with a custom **Python network asset scanner**. This project simulates a Tier I IT support environment end to end — from ticket intake and SLA-driven triage through resolution — and ties ticketing to an automated asset inventory mapped to **CIS Critical Security Control 1 (Inventory and Control of Enterprise Assets)**.

> Built as a hands-on SOC / IT support portfolio project covering ticketing workflows, Linux server administration, and Python automation.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Tech Stack](#tech-stack)
- [Part 1 — osTicket Help Desk](#part-1--osticket-help-desk)
  - [Deployment](#deployment)
  - [Configuration](#configuration)
  - [Ticket Lifecycle Demonstration](#ticket-lifecycle-demonstration)
  - [Screenshots](#screenshots)
- [Part 2 — Python Asset Scanner](#part-2--python-asset-scanner)
- [Skills Demonstrated](#skills-demonstrated)
- [Roadmap](#roadmap)

---

## Overview

This project has two connected halves:

1. **A help desk ticketing system** (osTicket) — where users submit issues and technicians triage, route, document, and resolve them under defined SLAs.
2. **An asset inventory scanner** (custom Python) — which discovers hosts on the network, records them in a database, and flags previously-unseen devices as potential unauthorized assets.

The combination demonstrates both the IT support side (ticketing, ITSM workflow, SLA management) and the security side (asset visibility, rogue-device detection) that a SOC environment depends on.

---

## Architecture

```
            ┌─────────────────────────────────────────┐
            │     Ubuntu Server 24.04 LTS (ARM64)      │
            │            UTM VM on Apple Silicon       │
            │                                          │
            │   ┌──────────────┐    ┌───────────────┐  │
            │   │   osTicket    │    │ asset_scanner │  │
            │   │ (Apache/PHP)  │    │   (Python)    │  │
            │   └──────┬───────┘    └───────┬───────┘  │
            │          │                    │          │
            │          ▼                    ▼          │
            │   ┌──────────────┐    ┌───────────────┐  │
            │   │   MariaDB     │    │    SQLite     │  │
            │   │  (tickets)    │    │  (inventory)  │  │
            │   └──────────────┘    └───────────────┘  │
            └─────────────────────────────────────────┘
                              │
                              ▼
                     Administered via SSH
                  + browser access from host
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Hypervisor | UTM (virtualized, Apple Silicon / ARM64) |
| OS | Ubuntu Server 24.04 LTS (ARM64) |
| Web server | Apache 2 |
| Runtime | PHP 8.3 |
| Database | MariaDB (ticketing), SQLite (asset inventory) |
| Application | osTicket 1.18.3 |
| Automation | Python 3, nmap |
| Scheduling | cron (osTicket task runner + scheduled scans) |

---

## Part 1 — osTicket Help Desk

### Deployment

osTicket was deployed on a fresh, headless Ubuntu Server LTS VM, administered over SSH:

- Installed and configured the **LAMP stack** (Apache, MariaDB, PHP 8.3 with required extensions: imap, gd, intl, mbstring, xml, zip, apcu, bcmath).
- Created a dedicated MariaDB database and least-privilege application user.
- Configured an Apache virtual host and enabled URL rewriting.
- Completed the osTicket web installer and connected it to the database.
- **Hardened the install post-setup** — removed the `setup/` directory and set the config file to read-only, per osTicket's security guidance.
- Configured the **cron-based task runner** (`*/5 * * * *`) so SLA timers and background tasks fire correctly.

### Configuration

The instance was configured to mirror a real IT support desk rather than a default install:

- **Departments:** IT Support (Tier I), Network & Infrastructure, Onboarding / Accounts
- **Help Topics** mapped to departments for automatic routing: Password Reset, Software Installation, Hardware Issue, Network / Connectivity, VPN / Remote Access, New Employee Onboarding, Account Access
- **SLA Plans:** tiered response targets (Critical 4h / Standard 24h / Low 72h)
- **Agents & Teams** for multi-agent routing and ticket ownership
- **Canned Responses** for common replies (request received, password reset completed, resolution confirmation)

### Ticket Lifecycle Demonstration

Five realistic tickets were processed through the full lifecycle across all three departments and multiple priorities, demonstrating both **user-submitted** (web portal) and **agent-logged** intake paths. Each ticket was assigned an owner, set to an appropriate priority, answered with a customer-facing reply, documented with an internal technician note, and either resolved or kept in an active/escalated state to produce a realistic live queue.

| Ticket | Department | Priority | Outcome |
|---|---|---|---|
| Password expired – cannot log into email | IT Support | High | Resolved / Closed |
| Need Adobe Acrobat Pro installed | IT Support | Low | Resolved / Closed |
| Laptop won't connect to office Wi-Fi | Network & Infrastructure | Normal | In progress |
| VPN disconnects every few minutes | Network & Infrastructure | High | Open / Escalated |
| New hire starting Monday – needs accounts | Onboarding / Accounts | Normal | Open / In progress |

### Screenshots

> Place the image files in a `screenshots/` folder in this repo for these to render.

**Closed ticket queue — resolved tickets with full reply history:**

![Closed ticket queue](screenshots/closed-tickets.png)

**Active queue — tickets routed across departments with priority levels:**

![Active ticket queue](screenshots/active-queue.png)

**Agent ticket view — claimed ticket with reply workflow, canned responses, and status control:**

![Agent ticket reply view](screenshots/ticket-reply-view.png)

---

## Part 2 — Python Asset Scanner

A custom Python tool (`asset_scanner.py`) that complements the help desk with automated network asset discovery, mapped to **CIS Control 1**.

- Sweeps a subnet with **nmap**, capturing IP, hostname, MAC/vendor, OS guess, and open ports.
- Stores results in a **SQLite** database with `first_seen` / `last_seen` timestamps.
- **Flags previously-unseen hosts** as potential unauthorized devices.
- Includes a reporting mode that lists the inventory and flags **stale** assets (not seen in N days).
- Designed to run on a schedule via cron and uses only the Python standard library plus nmap (no external dependencies).

```bash
sudo python3 asset_scanner.py 192.168.64.0/24    # scan + inventory
python3 asset_scanner.py --report                # view inventory
python3 asset_scanner.py --report --stale 30     # flag stale hosts
```

---

## Skills Demonstrated

- **IT Service Management:** ticketing workflow, ticket lifecycle, SLA management, multi-department routing, ticket triage and escalation, internal documentation
- **Linux server administration:** headless Ubuntu Server deployment, SSH administration, service configuration, file permissions, hardening
- **Web stack:** Apache virtual hosts, PHP configuration and extensions, MariaDB database/user management
- **Python automation:** network discovery, database persistence, scheduled tasks, CLI design
- **Security fundamentals:** CIS Critical Control 1 (asset inventory), least-privilege database access, post-install hardening, network segmentation in a homelab
- **Virtualization:** running a segmented multi-VM homelab on Apple Silicon (UTM / ARM64)

---

## Roadmap

- [ ] Integrate asset inventory with tickets (link a ticket to a known asset for faster triage)
- [ ] Add a reporting/dashboard layer (open tickets by age, SLA breaches, asset counts by OS)
- [ ] Configure outbound email (SMTP) so ticket notifications deliver
- [ ] Add OAuth2 email fetching for true email-to-ticket intake
- [ ] Schedule recurring asset scans and route new-device alerts into the help desk

---

*Homelab portfolio project — IT support & SOC analyst track.*
