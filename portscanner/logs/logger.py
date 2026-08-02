"""
portscanner/logs/logger.py

Configures the Python logging module and exposes four lifecycle functions:

    log_open_port       — called per open/notable port by every scan function
    log_scan_started    — called once before run_threaded_scan
    log_scan_completed  — called once after run_threaded_scan, includes duration
    log_error           — called from every exception handler

The outputs/ directory is created here (on first import) because this
module owns the first write to that directory via logging.basicConfig.
"""

import logging
import threading
from colorama import Fore

from portscanner.config.settings import (
    SCANNER_LOG_PATH,
    SCAN_RESULTS_TXT_PATH,
    OUTPUTS_DIR,
)

# Ensure the outputs directory exists before logging.basicConfig tries to
# open SCANNER_LOG_PATH inside it.
OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    filename=SCANNER_LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s - %(message)s",
)

# Guards concurrent writes to SCAN_RESULTS_TXT_PATH from worker threads.
_scan_results_file_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Public logging helpers
# ---------------------------------------------------------------------------

def log_open_port(target, port, scan_type, status, service="", banner=""):
    """
    Appends a one-line summary to scan_results.txt and writes a matching
    entry to scanner.log for any noteworthy finding.  Thread-safe.
    """
    line = f"[{scan_type}] {target}:{port} - {status}"
    if service:
        line += f" ({service})"

    with _scan_results_file_lock:
        try:
            with open(SCAN_RESULTS_TXT_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError as e:
            print(Fore.YELLOW + f"Could not write to {SCAN_RESULTS_TXT_PATH}: {e}")

        logging.info(f"{line} | Banner: {banner}" if banner else line)


def log_scan_started(target, scan_type, start_port=None, end_port=None):
    """
    Logs the start of a scan.  Port range is optional because a network
    sweep logs once per CIDR block rather than once per port range.
    """
    if start_port is not None and end_port is not None:
        logging.info(
            f"Scan started | target={target} | type={scan_type} | "
            f"ports={start_port}-{end_port}"
        )
    else:
        logging.info(f"Scan started | target={target} | type={scan_type}")


def log_scan_completed(target, scan_type, duration_seconds, result_count):
    """Logs scan completion including total duration and result count."""
    logging.info(
        f"Scan completed | target={target} | type={scan_type} | "
        f"duration={duration_seconds:.2f}s | results={result_count}"
    )


def log_error(context, error):
    """
    Logs an error encountered anywhere in the scan lifecycle — validation
    failures, network errors, permission errors, report-write failures —
    tagged with what was happening when it occurred.
    """
    logging.error(f"{context}: {error}")
