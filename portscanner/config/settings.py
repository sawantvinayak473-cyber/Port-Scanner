"""
portscanner/config/settings.py

Single source of truth for every constant used across the project.
All other modules import from here — no magic numbers anywhere else.

Output paths are derived from this file's location so reports always
land in the project's outputs/ directory regardless of the working
directory the user runs the tool from.
"""

import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Project-level paths
# ---------------------------------------------------------------------------

# portscanner/config/settings.py  →  .parent = portscanner/config/
#                                 →  .parent = portscanner/
#                                 →  .parent = portscanner_project/  (project root)
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
OUTPUTS_DIR  = PROJECT_ROOT / "outputs"
HISTORY_DIR  = OUTPUTS_DIR / "history"

# Output file paths — all land in outputs/ so the project root stays clean.
REPORT_CSV_PATH       = str(OUTPUTS_DIR / "report.csv")
REPORT_TXT_PATH       = str(OUTPUTS_DIR / "report.txt")
REPORT_JSON_PATH      = str(OUTPUTS_DIR / "report.json")
REPORT_PDF_PATH       = str(OUTPUTS_DIR / "report.pdf")
REPORT_HTML_PATH      = str(OUTPUTS_DIR / "report.html")
SCAN_RESULTS_TXT_PATH = str(OUTPUTS_DIR / "scan_results.txt")
SCANNER_LOG_PATH      = str(OUTPUTS_DIR / "scanner.log")

# Column order used by every exported report format.
# Risk Level and Risk Notes are populated by the analysis layer after scanning.
REPORT_COLUMNS = [
    "Target", "Hostname", "Scan Type", "Timestamp",
    "Duration", "Port", "Status", "Service", "Banner",
    "Risk Level", "Risk Notes",
]

# ---------------------------------------------------------------------------
# Scan presets
# ---------------------------------------------------------------------------

# Each preset maps a display label to (start_port, end_port).
# None signals the GUI to leave the port fields manually editable.
SCAN_PRESETS: dict = {
    "Common  (1 – 1 024)":   (1,    1024),
    "Extended (1 – 10 000)": (1,   10000),
    "Full  (1 – 65 535)":    (1,   65535),
    "Custom":                 None,
}

# ---------------------------------------------------------------------------
# Timeouts and buffer sizes
# ---------------------------------------------------------------------------

TCP_CONNECT_TIMEOUT = 0.5    # seconds to wait for a TCP handshake
RAW_PACKET_TIMEOUT  = 1      # seconds to wait for a SYN / UDP raw-packet reply
BANNER_RECV_BUFFER  = 1024   # bytes to read when grabbing a service banner

# Banner grabbing uses a shorter, dedicated timeout so an open port that
# sends no unsolicited data doesn't hold a worker thread for the full
# connect timeout.  0.3 s covers SSH / FTP / SMTP greetings comfortably.
BANNER_TIMEOUT = 0.3

# ---------------------------------------------------------------------------
# Thread pool sizing
# ---------------------------------------------------------------------------

DEFAULT_MAX_WORKERS = 100   # fallback thread count when auto-sizing isn't used

# Maximum hosts scanned in parallel during a CIDR sweep.
# Port-level workers per host = DEFAULT_MAX_WORKERS // MAX_HOST_WORKERS,
# keeping total live threads roughly constant across the sweep.
MAX_HOST_WORKERS = 20

# auto_thread_count() formula: max(MIN_THREADS, cpu_count × MULTIPLIER)
# capped to min(port_range_size, 500).
ADAPTIVE_THREAD_MULTIPLIER = 16
MIN_THREADS                = 100   # floor = Phase 5 default → never regresses

# ---------------------------------------------------------------------------
# Retry defaults for raw-socket scans
# ---------------------------------------------------------------------------

# 0 = single attempt (previous behaviour).  Callers opt in to retries.
UDP_DEFAULT_RETRIES = 0
SYN_DEFAULT_RETRIES = 0

# ---------------------------------------------------------------------------
# Port bounds and sweep range
# ---------------------------------------------------------------------------

MIN_PORT = 1
MAX_PORT = 65535

# Ports checked per host during a network sweep
COMMON_PORTS_START = 1
COMMON_PORTS_END   = 100

# ---------------------------------------------------------------------------
# Banner-grabbing probe strategy
# ---------------------------------------------------------------------------

# Ports that receive an active HTTP GET probe during banner grabbing.
# All other ports are read passively (no probe sent).
HTTP_PORTS = {80, 443, 8000, 8080, 8443, 8888}

# ---------------------------------------------------------------------------
# TCP / ICMP protocol constants
# ---------------------------------------------------------------------------

TCP_FLAGS_SYN_ACK = 0x12   # SYN + ACK  → port open
TCP_FLAGS_RST_ACK = 0x14   # RST + ACK  → port closed

ICMP_TYPE_DEST_UNREACHABLE = 3
ICMP_CODE_PORT_UNREACHABLE = 3

# ---------------------------------------------------------------------------
# Canonical status / scan-type labels
# ---------------------------------------------------------------------------

STATUS_OPEN          = "Open"
STATUS_CLOSED        = "Closed"
STATUS_FILTERED      = "Filtered"
STATUS_OPEN_FILTERED = "Open|Filtered"
STATUS_UNKNOWN       = "Unknown"

SCAN_TYPE_TCP = "TCP"
SCAN_TYPE_UDP = "UDP"
SCAN_TYPE_SYN = "SYN"

# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

# Loose hostname / domain character check.  Real validity is confirmed by
# resolve_target() via DNS — this just rejects obviously malformed input
# (spaces, empty strings, stray characters) before a lookup is attempted.
HOSTNAME_REGEX = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$"
)
