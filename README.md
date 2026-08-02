<h1 align="center">
  <br>
  🔍 Python Port Scanner
  <br>
</h1>

<h4 align="center">
  A professional-grade network port scanner and threat analysis tool built with Python.
</h4>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/License-MIT-22c55e?logo=opensourceinitiative&logoColor=white" alt="MIT License">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-94a3b8" alt="Cross Platform">
  <img src="https://img.shields.io/badge/Scan%20Types-TCP%20%7C%20UDP%20%7C%20SYN-f87171" alt="Scan Types">
  <img src="https://img.shields.io/badge/Interface-GUI%20%2B%20CLI-38bdf8" alt="GUI + CLI">
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#features">Features</a> •
  <a href="#installation">Installation</a> •
  <a href="#usage">Usage</a> •
  <a href="#folder-structure">Structure</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#example-output">Example Output</a> •
  <a href="#disclaimer">Disclaimer</a>
</p>

---

## Overview

**Python Port Scanner** is a full-featured network port scanner built in Python from the ground
up as a cybersecurity portfolio project. It supports three industry-standard scan techniques,
performs live service and banner detection, resolves hostnames via forward and reverse DNS, and
exports findings in four report formats — all through either a modern dark-themed GUI or an
interactive command-line interface.

The project was built across eight development phases, each adding a layer of
production-quality engineering: thread-safe GUI design, adaptive concurrency,
protocol-aware network probing, structured logging, multi-format reporting, and a
professional Python package layout.

> **Intended use:** Authorised security testing, network inventory on systems you own,
> and academic study of network programming concepts.

---

## Features

### Scanning Engine

| Capability | Detail |
|---|---|
| **TCP Connect Scan** | Full three-way handshake; most reliable method |
| **SYN Stealth Scan** | Half-open scan via Scapy raw sockets; leaves no connection in logs |
| **UDP Scan** | Protocol-specific probes (DNS, NTP); classifies Open / Closed / Open\|Filtered |
| **CIDR Network Sweep** | Scans every host in a subnet in parallel (e.g. `192.168.1.0/24`) |
| **Banner Grabbing** | Protocol-aware: HTTP GET on web ports, passive read everywhere else |
| **Service Detection** | Refines port-number guesses using actual banner content (SSH, FTP, SMTP, HTTP…) |
| **Reverse DNS** | PTR record lookup for every scanned host |
| **Configurable Timeout** | Per-scan timeout with sensible per-scan-type defaults |
| **Adaptive Threading** | Thread count scales with CPU count and port range; capped at 500 |
| **Retry Logic** | Opt-in retries for ambiguous UDP / SYN results |

### GUI (Tkinter)

- Modern dark theme with consistent colour palette
- Live results table (colour-coded by status) with horizontal/vertical scroll
- Real-time progress bar + percentage label updated per port
- Search/filter results across all columns — instant, client-side
- Collapsible console log panel
- Scan Summary panel (Open / Filtered / Closed / Total / Duration)
- Per-format export buttons (CSV / TXT / JSON / PDF)
- Thread-safe design: scan runs on a background thread; GUI never freezes
- Scan button disabled during active scan; re-enabled on completion

### Reporting

- **CSV** — structured, spreadsheet-ready (Target, Hostname, Scan Type, Timestamp, Duration, Port, Status, Service, Banner)
- **TXT** — human-readable fixed-width table
- **JSON** — machine-readable array; useful for integration with SIEM or other tools
- **PDF** — printable tabular report (requires `fpdf2`)
- **scan_results.txt** — live append log, one line per finding, written during the scan
- **scanner.log** — structured lifecycle log (scan start, completion, duration, errors)

---

## Installation

### Prerequisites

- Python 3.10 or later
- `pip`
- SYN and UDP scanning additionally requires **root / Administrator privileges** (Scapy raw sockets)
- Windows users: install [Npcap](https://npcap.com/) for Scapy raw-socket support

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/portscanner.git
cd portscanner

# 2. (Recommended) Create and activate a virtual environment
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) Install PDF support
pip install fpdf2
```

> **Linux / macOS:** SYN and UDP scans require raw-socket privileges.  
> Run `sudo python run_cli.py` or `sudo python run_gui.py` when using those scan types.

---

## Usage

### GUI

```bash
python run_gui.py

# With elevated privileges for SYN / UDP scanning
sudo python run_gui.py
```

Fill in the **Target**, choose a **Scan Module**, set **Start Port** and **End Port**,
then click **INITIATE SCAN**.

- Leave **Timeout** and **Threads** blank to use the adaptive defaults.
- Results appear in the table in real time as ports are scanned.
- Use the **Filter** box to search across port, status, service, or banner.
- Export buttons become active after the scan completes.

### CLI

```bash
python run_cli.py

# With elevated privileges for SYN / UDP scanning
sudo python run_cli.py
```

```
==================================================
Advanced Python Port Scanner
==================================================
Enter target IP or Network: 192.168.1.105
[TARGET] 192.168.1.105
[REVERSE DNS] 192.168.1.105 -> target.local
Scan Type (TCP/UDP/SYN): tcp
Start Port: 1
End Port: 1024
Timeout in seconds [default 0.5]:
Thread count [default 100]:

Scanning 192.168.1.105...

[OPEN] Port 21 (ftp)
Banner: 220 vsftpd 3.0.5
[OPEN] Port 22 (ssh)
Banner: SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13.5
[OPEN] Port 80 (http)
Banner: HTTP/1.1 200 OK  Server: Apache/2.4.57 (Ubuntu)

Report saved as: outputs/report.csv, outputs/report.txt,
                 outputs/report.json, outputs/report.pdf (3 result(s))
```

### Network Sweep (CIDR)

```bash
python run_cli.py
Enter target IP or Network: 192.168.1.0/24
```

Scans the top 100 ports on every host in the subnet using a two-tiered thread pool
(up to 20 hosts in parallel, 5 port-threads per host).

### Importing as a Library

```python
from portscanner.core.engine import run_threaded_scan
from portscanner.core.tcp_scan import tcp_connect_scan
from portscanner.reporting.reports import export_report
from datetime import datetime
import time

target = "192.168.1.1"
started = datetime.now()
t0 = time.perf_counter()

results = run_threaded_scan(
    target, 1, 1024, tcp_connect_scan,
    max_workers=100, timeout=0.5
)

duration = time.perf_counter() - t0
export_report(
    results,
    target=target,
    scan_type_label="TCP",
    timestamp=started.strftime("%Y-%m-%d %H:%M:%S"),
    duration=round(duration, 2),
)
```

---

## Folder Structure

```
portscanner/
│
├── run_gui.py                  # GUI entry point  → python run_gui.py
├── run_cli.py                  # CLI entry point  → python run_cli.py
├── requirements.txt
├── pyproject.toml
├── LICENSE
├── README.md
│
├── outputs/                    # Runtime files (gitignored)
│   ├── scanner.log             # Structured lifecycle log
│   ├── scan_results.txt        # Live per-finding append log
│   ├── report.csv              # Full-schema CSV report
│   ├── report.txt              # Human-readable table
│   ├── report.json             # Machine-readable JSON array
│   └── report.pdf              # Printable PDF (requires fpdf2)
│
└── portscanner/                # Python package
    ├── __init__.py             # Colorama init + full public API re-export
    │
    ├── config/
    │   └── settings.py         # All constants (timeouts, paths, status labels…)
    │
    ├── core/
    │   ├── tcp_scan.py         # TCP connect scan, banner grabbing, service detection
    │   ├── udp_scan.py         # UDP scan, protocol probes, ICMP classification
    │   ├── syn_scan.py         # SYN stealth scan, RST teardown
    │   └── engine.py           # run_threaded_scan(), scan_network_range()
    │
    ├── reporting/
    │   └── reports.py          # export_report(), export_single_format(), all writers
    │
    ├── logs/
    │   └── logger.py           # logging.basicConfig + log_scan_started/completed/error
    │
    ├── utils/
    │   └── validation.py       # Input validation, DNS helpers, privilege check
    │
    ├── gui/
    │   └── app.py              # Tkinter GUI — thread-safe, queue-based, dark-themed
    │
    └── cli/
        └── main.py             # Interactive CLI entry point
```

---

## Architecture

The project is structured as a clean three-layer Python package:

```
┌─────────────────────────────────────────────────────────┐
│                    Interface Layer                       │
│         gui/app.py              cli/main.py             │
│   (Tkinter, thread-safe)   (Interactive prompts)        │
└────────────────────┬────────────────────────────────────┘
                     │  calls
┌────────────────────▼────────────────────────────────────┐
│                    Engine Layer                          │
│   core/engine.py — run_threaded_scan()                  │
│   • ThreadPoolExecutor + as_completed()                 │
│   • on_result / on_progress callbacks                   │
│   • Adaptive thread count (CPU-aware)                   │
│   • Parallel CIDR host sweep                            │
└──────┬──────────┬──────────┬───────────────────────────┘
       │          │          │  dispatches to
┌──────▼──┐  ┌───▼────┐  ┌──▼──────┐
│tcp_scan │  │udp_scan│  │syn_scan  │
│connect()│  │Scapy SR│  │Scapy SR  │
│select() │  │probes  │  │RandShort │
│lru_cache│  │retries │  │RST tear  │
└──────┬──┘  └───┬────┘  └──┬──────┘
       └─────────┴───────────┘
                 │  results
┌────────────────▼────────────────────────────────────────┐
│                  Support Layer                           │
│  config/settings.py  — single source of truth           │
│  logs/logger.py      — lifecycle logging to outputs/    │
│  utils/validation.py — input validation + DNS + threads │
│  reporting/reports.py— CSV / TXT / JSON / PDF export    │
└─────────────────────────────────────────────────────────┘
```

### Thread-Safety Model (GUI)

```
Main Thread                    Background Scan Thread
──────────                     ──────────────────────
start_scan()                   _scan_thread_main()
  │ spawn ──────────────────►  run_threaded_scan()
  │                              │ per port:
  │                              │   worker thread → result
  │                              │   on_result()  → queue.put(RESULT)
  │                              │   on_progress()→ queue.put(PROGRESS)
  │                              └─► queue.put(DONE)
  │
  ├─ root.after(100ms) ──────► _process_queue()
  │   (self-reschedules)           │ get() from queue
  │                                │ _handle_message()
  │                                └─► widget update (SAFE — main thread only)
  │
  └─ [scan completes] ──────► _on_scan_done() → re-enable button, export reports
```

---

## Technologies Used

| Technology | Role |
|---|---|
| **Python 3.10+** | Core language |
| **Scapy** | Raw-packet crafting for SYN and UDP scans |
| **Tkinter / ttk** | Cross-platform GUI framework |
| **pandas** | CSV and TXT report generation |
| **fpdf2** | PDF report generation (optional) |
| **colorama** | Cross-platform ANSI colour output in the terminal |
| **concurrent.futures** | Thread pool with `as_completed()` for non-blocking result streaming |
| **select** | Non-blocking socket readability check in banner grabbing |
| **functools.lru_cache** | Service-name lookup cache (eliminates repeated syscalls) |
| **threading.Lock** | Thread-safe writes to scan_results.txt |
| **queue.Queue** | Thread-safe GUI message passing (scan thread → main thread) |
| **logging** | Structured lifecycle logging to outputs/scanner.log |
| **pathlib** | Portable, absolute output paths derived from package location |

---

## Screenshots

> The GUI is built with Tkinter and uses a custom dark theme applied via `ttk.Style`.

### GUI — Active Scan

```
╔══════════════════════════════════════════════════════════════════╗
║  🛡 Port Scanner — Network Reconnaissance & Threat Analysis    ║
║                                                                  ║
║  Target: [192.168.1.105    ]  Scan Module: [TCP Recon Scan ▾]   ║
║  Start Port: [1   ]  End Port: [1024]  Timeout: []  Threads: [] ║
║                                                                  ║
║              [ INITIATE SCAN ]  ← disabled during scan          ║
║                                                                  ║
║  ████████████████████████░░░░░░░░  72%  (737/1024 ports)        ║
║                                                                  ║
║  Port  │ Status │ Type │ Service │ Banner                        ║
║  ────  │ ────── │ ──── │ ─────── │ ──────────────────────────   ║
║    21  │  OPEN  │ TCP  │ ftp     │ 220 vsftpd 3.0.5             ║
║    22  │  OPEN  │ TCP  │ ssh     │ SSH-2.0-OpenSSH_9.6          ║
║    80  │  OPEN  │ TCP  │ http    │ HTTP/1.1 200 OK  Server: A…  ║
║   443  │  OPEN  │ TCP  │ https   │                              ║
║                                                                  ║
║  Filter: [ssh___________]  ← live filter, instant               ║
║                                                                  ║
║  │ Scan Summary      │  Export             │                    ║
║  │ Target:  192…     │  [ Export CSV  ]    │                    ║
║  │ Type:    TCP      │  [ Export TXT  ]    │                    ║
║  │ Duration: 1.24s   │  [ Export JSON ]    │                    ║
║  │ Open:    4        │  [ Export PDF  ]    │                    ║
║  │ Filtered: 0       │                     │                    ║
║  │ Closed:  0        │                     │                    ║
║  │ Total:   4        │                     │                    ║
╚══════════════════════════════════════════════════════════════════╝
```

---

## Example Output

### Terminal (TCP Scan)

```
==================================================
Advanced Python Port Scanner
==================================================
[TARGET] 192.168.1.105
[REVERSE DNS] 192.168.1.105 -> target.local
[OPEN] Port 21 (ftp)
Banner: 220 vsftpd 3.0.5
[OPEN] Port 22 (ssh)
Banner: SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13.5
[OPEN] Port 8080 (http-alt)
Banner: HTTP/1.1 200 OK
Server: Apache/2.4.57 (Ubuntu)

Report saved as: outputs/report.csv, outputs/report.txt,
                 outputs/report.json, outputs/report.pdf (3 result(s))
```

### outputs/report.csv

```csv
Target,Hostname,Scan Type,Timestamp,Duration,Port,Status,Service,Banner
192.168.1.105,target.local,TCP,2026-07-04 13:27:11,0.51,21,Open,ftp,220 vsftpd 3.0.5
192.168.1.105,target.local,TCP,2026-07-04 13:27:11,0.51,22,Open,ssh,SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13.5
192.168.1.105,target.local,TCP,2026-07-04 13:27:11,0.51,8080,Open,http (Apache/2.4.57),HTTP/1.1 200 OK...
```

### outputs/report.json

```json
[
  {
    "Target": "192.168.1.105",
    "Hostname": "target.local",
    "Scan Type": "TCP",
    "Timestamp": "2026-07-04 13:27:11",
    "Duration": 0.51,
    "Port": 21,
    "Status": "Open",
    "Service": "ftp",
    "Banner": "220 vsftpd 3.0.5"
  },
  {
    "Target": "192.168.1.105",
    "Hostname": "target.local",
    "Scan Type": "TCP",
    "Timestamp": "2026-07-04 13:27:11",
    "Duration": 0.51,
    "Port": 22,
    "Status": "Open",
    "Service": "ssh",
    "Banner": "SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13.5"
  }
]
```

### outputs/scanner.log

```
2026-07-04 13:27:11,100 - Scan started | target=192.168.1.105 | type=TCP | ports=1-1024
2026-07-04 13:27:11,705 - [TCP] 192.168.1.105:21 - Open (ftp) | Banner: 220 vsftpd 3.0.5
2026-07-04 13:27:11,707 - [TCP] 192.168.1.105:22 - Open (ssh) | Banner: SSH-2.0-OpenSSH_9.6
2026-07-04 13:27:12,164 - [TCP] 192.168.1.105:8080 - Open (http (Apache/2.4.57))
2026-07-04 13:27:12,450 - Scan completed | target=192.168.1.105 | type=TCP | duration=1.35s | results=3
2026-07-04 13:27:12,458 - Report exported to: outputs/report.csv, outputs/report.txt, outputs/report.json, outputs/report.pdf
```

### outputs/scan_results.txt

```
[TCP] 192.168.1.105:21  - Open (ftp)
[TCP] 192.168.1.105:22  - Open (ssh)
[TCP] 192.168.1.105:8080 - Open (http (Apache/2.4.57 (Ubuntu)))
```

---

## Future Improvements

- [ ] **OS Fingerprinting** — TCP/IP stack analysis to identify the target operating system
- [ ] **CVE Lookup** — cross-reference detected service versions against the NVD / CVE database
- [ ] **Service Version Detection** — extended probe payloads for databases, mail servers, VoIP
- [ ] **Export to HTML** — interactive, browser-viewable report with sortable columns
- [ ] **Scheduled Scans** — cron-style recurring scans with change-detection alerts
- [ ] **Async I/O** — migrate the TCP engine from `ThreadPoolExecutor` to `asyncio` for lower memory overhead on very large scans
- [ ] **Dark / Light Theme Toggle** — user-selectable theme in the GUI
- [ ] **SIEM Integration** — structured JSON streaming compatible with Splunk / Elastic
- [ ] **Unit Test Suite** — pytest suite with mocked sockets for CI/CD pipeline integration
- [ ] **Docker Container** — `Dockerfile` for reproducible, isolated deployment
- [ ] **Packet Capture Mode** — passive listener mode using Scapy's `sniff()`
- [ ] **Plugin Architecture** — drop-in scan-type plugins without modifying the core engine

---

## Disclaimer

> ⚠️ **Important — Read Before Use**

This project is developed **strictly for educational purposes** and **authorised security testing**.

**You must only scan networks and computer systems that you own, or for which you have received
explicit written authorisation from the system owner.** Unauthorised port scanning may be:

- Illegal under the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act (CMA),
  or equivalent legislation in your jurisdiction.
- A violation of your Internet Service Provider's terms of service.
- Treated as hostile reconnaissance by network security monitoring systems.

The author assumes **no liability** for any misuse, damage, or legal consequences resulting
from the use of this software. By using this project you agree that you are solely responsible
for ensuring your activities comply with all applicable laws and regulations.

**Scan responsibly. Hack ethically.**

---

## Contributing

Contributions are welcome. Please follow these steps:

1. **Fork** the repository and create a feature branch:
   `git checkout -b feature/my-improvement`
2. **Write clean, documented code** — follow the existing module structure and docstring style.
3. **Test your changes** — verify both CLI and GUI paths; add automated tests in `tests/` where possible.
4. **Open a Pull Request** with a clear description of what changed and why.

For significant changes, please open an issue first to discuss the approach.

See [CONTRIBUTING.md](CONTRIBUTING.md) for detailed guidelines.

---

## License

This project is released under the **MIT License** — see [LICENSE](LICENSE) for the full text.

---

<p align="center">
  Built as a cybersecurity portfolio project · Python · Scapy · Tkinter
</p>
