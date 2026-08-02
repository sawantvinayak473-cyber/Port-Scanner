"""
portscanner/core/engine.py

The shared scanning engine used by both the CLI (cli/main.py) and the
GUI (gui/app.py):

    run_threaded_scan      — thread-pool runner for a port range
    scan_network_range     — parallel CIDR host sweep
    SCAN_FUNCTIONS_BY_KEYWORD — CLI dispatch table
"""

import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from colorama import Fore

from portscanner.config.settings import (
    COMMON_PORTS_START, COMMON_PORTS_END,
    DEFAULT_MAX_WORKERS, MAX_HOST_WORKERS,
    TCP_CONNECT_TIMEOUT, SCAN_TYPE_TCP,
)
from portscanner.logs.logger import (
    log_scan_started, log_scan_completed, log_error,
)
from portscanner.utils.validation import auto_thread_count
from portscanner.core.tcp_scan import tcp_connect_scan
from portscanner.core.udp_scan import udp_scan
from portscanner.core.syn_scan import syn_scan
from portscanner.reporting.reports import _build_report_rows, _write_report_files


# Maps the CLI's free-text scan-type input to the function that implements it.
# The GUI keeps its own equivalent dict keyed by combobox label (gui/app.py).
SCAN_FUNCTIONS_BY_KEYWORD = {
    "tcp": tcp_connect_scan,
    "udp": udp_scan,
    "syn": syn_scan,
}


# ---------------------------------------------------------------------------
# Shared thread-pool scan runner
# ---------------------------------------------------------------------------

def run_threaded_scan(target, start_port, end_port, scan_func,
                       max_workers=None, on_result=None,
                       on_progress=None, **scan_kwargs):
    """
    Runs scan_func(target, port, **scan_kwargs) across the inclusive port
    range [start_port, end_port] using a thread pool, collecting every
    non-None result into a list.

    Thread count (priority order):
      1. Caller-supplied max_workers.
      2. auto_thread_count(port_range_size) — adapts to CPU count, capped to 500.
    Always capped to port_range_size so small scans don't over-allocate.

    Futures are processed via as_completed() rather than in submission order
    so open ports (fast) are reported immediately without waiting for
    filtered / timed-out ports that were submitted earlier.

    on_result(result):        called once per non-None result, on calling thread.
    on_progress(done, total): called after every port (open or closed).
    scan_kwargs:              forwarded to scan_func (e.g. timeout=, retries=).

    Returns the list of collected result dicts.
    """
    port_count = end_port - start_port + 1

    if max_workers is None:
        effective_workers = auto_thread_count(port_count)
    else:
        effective_workers = max(1, min(max_workers, port_count))

    collected_results = []
    completed         = 0

    with ThreadPoolExecutor(max_workers=effective_workers) as executor:
        future_to_port = {
            executor.submit(scan_func, target, port, **scan_kwargs): port
            for port in range(start_port, end_port + 1)
        }

        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                result = future.result()
            except Exception as e:
                print(Fore.RED + f"Unexpected error on port {port}: {e}")
                log_error(f"Unexpected error scanning {target}:{port}", e)
                result = None

            completed += 1

            if result:
                collected_results.append(result)
                if on_result:
                    on_result(result)

            if on_progress:
                on_progress(completed, port_count)

    return collected_results


# ---------------------------------------------------------------------------
# Parallel CIDR network sweep
# ---------------------------------------------------------------------------

def scan_network_range(network_range, max_host_workers=MAX_HOST_WORKERS,
                        timeout=TCP_CONNECT_TIMEOUT):
    """
    Scans the common ports (COMMON_PORTS_START-COMMON_PORTS_END) over TCP
    on every host within a CIDR network range (e.g. 192.168.1.0/24).

    Parallelism is two-tiered:
      Outer pool  — up to max_host_workers hosts concurrently.
      Inner pools — each host uses DEFAULT_MAX_WORKERS // max_host_workers
                    port-level workers so total live threads stay bounded.

    Results are collected via as_completed() on the outer pool and written
    to a combined report once all hosts finish.
    """
    try:
        network = ipaddress.ip_network(network_range, strict=False)
    except ValueError as e:
        print(Fore.RED + f"Invalid network range '{network_range}': {e}")
        log_error("Network range validation", e)
        return

    hosts = list(network.hosts())
    if not hosts:
        print(Fore.YELLOW + f"No scannable hosts in {network_range}")
        return

    port_workers = max(1, DEFAULT_MAX_WORKERS // max_host_workers)

    print(
        Fore.CYAN + f"\nScanning Network: {network_range}  "
        f"({len(hosts)} host(s), {max_host_workers} parallel, "
        f"{port_workers} port-threads/host)\n"
    )

    scan_type_label = SCAN_TYPE_TCP
    started_at      = datetime.now()
    log_scan_started(network_range, scan_type_label)
    scan_start_perf = time.perf_counter()

    all_rows      = []
    all_rows_lock = threading.Lock()

    def scan_one_host(host_ip):
        ip_str = str(host_ip)
        print(Fore.YELLOW + f"  Scanning Host: {ip_str}")
        host_results = run_threaded_scan(
            ip_str, COMMON_PORTS_START, COMMON_PORTS_END,
            tcp_connect_scan,
            max_workers=port_workers,
            timeout=timeout,
        )
        return ip_str, host_results

    effective_host_workers = min(max_host_workers, len(hosts))

    with ThreadPoolExecutor(max_workers=effective_host_workers) as host_executor:
        host_futures = {
            host_executor.submit(scan_one_host, ip): ip
            for ip in hosts
        }
        for future in as_completed(host_futures):
            try:
                ip_str, host_results = future.result()
            except Exception as e:
                log_error(f"Host scan error in {network_range}", e)
                continue

            rows = _build_report_rows(
                host_results, ip_str, "", scan_type_label, None, None
            )
            with all_rows_lock:
                all_rows.extend(rows)

    duration  = time.perf_counter() - scan_start_perf
    timestamp = started_at.strftime("%Y-%m-%d %H:%M:%S")

    for row in all_rows:
        row["Timestamp"] = timestamp
        row["Duration"]  = round(duration, 2)

    log_scan_completed(network_range, scan_type_label, duration, len(all_rows))

    if all_rows:
        written_paths = _write_report_files(all_rows)
        if written_paths:
            print(
                Fore.CYAN + f"\nReport saved as: {', '.join(written_paths)} "
                f"({len(all_rows)} result(s))"
            )
            logging.info(f"Report exported to: {', '.join(written_paths)}")
    else:
        print(Fore.YELLOW + "\nNo results found — no report files were created")
        logging.info("No results to export — report generation skipped")
