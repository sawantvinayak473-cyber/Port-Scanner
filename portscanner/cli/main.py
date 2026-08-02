"""
portscanner/cli/main.py

Command-line entry point for the port scanner.

Usage:
    python run_cli.py
"""

import ipaddress
import time
from datetime import datetime

from colorama import Fore

from portscanner.config.settings import (
    SCAN_RESULTS_TXT_PATH,
    TCP_CONNECT_TIMEOUT, RAW_PACKET_TIMEOUT, DEFAULT_MAX_WORKERS,
)
from portscanner.logs.logger import log_scan_started, log_scan_completed, log_error
from portscanner.utils.validation import (
    resolve_target, describe_target, reverse_dns_lookup,
    validate_port_range, validate_timeout, validate_thread_count,
    check_raw_socket_privileges,
)
from portscanner.core.tcp_scan import tcp_connect_scan
from portscanner.core.udp_scan import udp_scan
from portscanner.core.syn_scan import syn_scan
from portscanner.core.engine import (
    run_threaded_scan, scan_network_range, SCAN_FUNCTIONS_BY_KEYWORD,
)
from portscanner.analysis.risk import (
    enrich_with_risk, generate_recommendations, risk_summary,
)
from portscanner.analysis.statistics import compute_statistics
from portscanner.reporting.reports import export_report
from portscanner.history.store import save_scan


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _print_dns_info(target_input, target):
    print(Fore.CYAN + f"[TARGET]      {describe_target(target_input, target)}")
    hostname = reverse_dns_lookup(target)
    if hostname:
        print(Fore.CYAN + f"[REVERSE DNS] {target} -> {hostname}")
    else:
        print(Fore.CYAN + f"[REVERSE DNS] No PTR record found for {target}")
    return hostname


def _print_risk_summary(enriched_results):
    """Prints a compact risk summary table to the terminal."""
    summary = risk_summary(enriched_results)
    if not summary:
        return
    from portscanner.config.port_risk import RISK_LEVEL_COLORS
    COLOR_MAP = {
        "Critical": Fore.RED, "High": Fore.YELLOW,
        "Medium": Fore.CYAN,  "Low": Fore.GREEN,
        "Info": Fore.BLUE,    "Unknown": Fore.WHITE,
    }
    print(Fore.CYAN + "\n── Risk Summary ─────────────────")
    for level in ["Critical", "High", "Medium", "Low", "Info", "Unknown"]:
        count = summary.get(level, 0)
        if count:
            color = COLOR_MAP.get(level, Fore.WHITE)
            bar = "█" * min(count, 20)
            print(f"  {color}{level:<10}{Fore.WHITE} {count:>3}  {color}{bar}")


def _print_recommendations(recommendations):
    """Prints numbered security recommendations to the terminal."""
    if not recommendations:
        return
    print(Fore.CYAN + "\n── Security Recommendations ─────")
    for i, rec in enumerate(recommendations, 1):
        # Colour by severity prefix
        if "[CRITICAL]" in rec or "⚠" in rec:
            color = Fore.RED
        elif "[HIGH]" in rec:
            color = Fore.YELLOW
        elif "[MEDIUM]" in rec:
            color = Fore.CYAN
        elif "[LOW]" in rec:
            color = Fore.GREEN
        elif "✓" in rec:
            color = Fore.GREEN
        else:
            color = Fore.WHITE
        print(f"  {color}{i:>2}. {rec}")


def _print_statistics(stats):
    """Prints a compact statistics block to the terminal."""
    print(Fore.CYAN + "\n── Scan Statistics ──────────────")
    print(f"  Ports scanned : {stats['total_scanned']}")
    print(f"  Open          : {stats['open_count']}  "
          f"({stats['open_pct']}%)")
    print(f"  Filtered      : {stats['filtered_count']}")
    print(f"  Scan rate     : {stats['scan_rate']} ports/s")
    if stats.get("top_services"):
        services_str = ", ".join(
            f"{svc}×{cnt}" for svc, cnt in stats["top_services"]
        )
        print(f"  Top services  : {services_str}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    """
    Interactive CLI. Prompts for target, scan type, port range, and
    optional timeout / thread count. After scanning:
      - Enriches results with risk data
      - Prints a risk summary, recommendations, and statistics
      - Exports reports in all formats (CSV / TXT / JSON / PDF / HTML)
      - Saves the scan to history
    """
    print("=" * 50)
    print("Advanced Python Port Scanner")
    print("=" * 50)

    open(SCAN_RESULTS_TXT_PATH, "w").close()

    target_input = input("Enter target IP or Network: ").strip()

    # Network sweep mode
    if "/" in target_input:
        try:
            ipaddress.ip_network(target_input, strict=False)
        except ValueError as e:
            print(Fore.RED + f"Invalid network range '{target_input}': {e}")
            log_error("Network range validation", e)
            return
        scan_network_range(target_input)
        return

    # Single target
    try:
        target = resolve_target(target_input)
    except ValueError as e:
        print(Fore.RED + f"Invalid target: {e}")
        log_error("Target validation", e)
        return

    hostname = _print_dns_info(target_input, target)

    scan_type = input("Scan Type (TCP/UDP/SYN): ").strip().lower()
    scan_func = SCAN_FUNCTIONS_BY_KEYWORD.get(scan_type)
    if scan_func is None:
        msg = f"Invalid scan type '{scan_type}'. Choose TCP, UDP, or SYN."
        print(Fore.RED + msg)
        log_error("Scan type validation", msg)
        return

    if scan_func in (udp_scan, syn_scan) and not check_raw_socket_privileges():
        msg = f"{scan_type.upper()} scanning requires raw socket access"
        print(Fore.RED + f"{msg}. Re-run as Administrator / sudo.")
        log_error("Privilege check", msg)
        return

    try:
        start_port, end_port = validate_port_range(
            input("Start Port: ").strip(),
            input("End Port: ").strip(),
        )
    except ValueError as e:
        print(Fore.RED + f"Invalid port range: {e}")
        log_error("Port range validation", e)
        return

    default_timeout = (TCP_CONNECT_TIMEOUT if scan_func is tcp_connect_scan
                       else RAW_PACKET_TIMEOUT)
    try:
        timeout = validate_timeout(
            input(f"Timeout (s) [default {default_timeout}]: ").strip(),
            default=default_timeout,
        )
    except ValueError as e:
        print(Fore.RED + f"Invalid timeout: {e}")
        return

    try:
        thread_count = validate_thread_count(
            input(f"Threads [default {DEFAULT_MAX_WORKERS}]: ").strip(),
            default=DEFAULT_MAX_WORKERS,
        )
    except ValueError as e:
        print(Fore.RED + f"Invalid thread count: {e}")
        return

    print(Fore.CYAN + f"\nScanning {target}...\n")

    scan_type_label = scan_type.upper()
    started_at      = datetime.now()
    log_scan_started(target, scan_type_label, start_port, end_port)

    t0 = time.perf_counter()
    raw_results = run_threaded_scan(
        target, start_port, end_port, scan_func,
        max_workers=thread_count, timeout=timeout,
    )
    duration = time.perf_counter() - t0

    log_scan_completed(target, scan_type_label, duration, len(raw_results))

    # ── Post-scan analysis ───────────────────────────────────────────────────
    enriched_results  = enrich_with_risk(raw_results)
    recommendations   = generate_recommendations(enriched_results)
    stats             = compute_statistics(
        enriched_results, start_port, end_port, duration
    )

    _print_risk_summary(enriched_results)
    _print_statistics(stats)
    _print_recommendations(recommendations)
    print()

    # ── Export + history ─────────────────────────────────────────────────────
    timestamp = started_at.strftime("%Y-%m-%d %H:%M:%S")

    export_report(
        enriched_results,
        target          = target,
        scan_type_label = scan_type_label,
        timestamp       = timestamp,
        duration        = round(duration, 2),
        hostname        = hostname,
        statistics      = stats,
        recommendations = recommendations,
    )

    meta = dict(
        target          = target,
        hostname        = hostname,
        scan_type_label = scan_type_label,
        timestamp       = timestamp,
        duration        = round(duration, 2),
    )
    save_scan(enriched_results, meta, stats, recommendations)


if __name__ == "__main__":
    main()
