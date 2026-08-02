"""
portscanner — Python Port Scanner

Public API (import from here or from sub-packages directly):

    Scanning:
        tcp_connect_scan, udp_scan, syn_scan
        run_threaded_scan, scan_network_range

    Validation / DNS:
        resolve_target, describe_target, reverse_dns_lookup
        validate_port, validate_port_range, validate_timeout,
        validate_thread_count, check_raw_socket_privileges,
        auto_thread_count, is_valid_ip, is_valid_domain

    Analysis (Phase 9):
        enrich_with_risk, find_dangerous_services,
        generate_recommendations, risk_summary
        compute_statistics

    Reporting:
        export_report, export_single_format

    History (Phase 9):
        save_scan, list_scans, load_scan, delete_scan

    Logging:
        log_open_port, log_scan_started, log_scan_completed, log_error

    Constants:
        STATUS_OPEN, STATUS_CLOSED, STATUS_FILTERED, STATUS_OPEN_FILTERED,
        SCAN_TYPE_TCP, SCAN_TYPE_UDP, SCAN_TYPE_SYN,
        TCP_CONNECT_TIMEOUT, RAW_PACKET_TIMEOUT, BANNER_TIMEOUT,
        DEFAULT_MAX_WORKERS, REPORT_COLUMNS, OUTPUTS_DIR,
        SCAN_PRESETS, HISTORY_DIR, …
"""

from colorama import init as _colorama_init
_colorama_init(autoreset=True)

# ── Config ───────────────────────────────────────────────────────────────────
from portscanner.config.settings import *          # noqa: F401, F403

# ── Logging ──────────────────────────────────────────────────────────────────
from portscanner.logs.logger import (              # noqa: F401
    log_open_port, log_scan_started, log_scan_completed, log_error,
)

# ── Validation / DNS ─────────────────────────────────────────────────────────
from portscanner.utils.validation import (         # noqa: F401
    is_valid_ip, is_valid_domain, resolve_target, describe_target,
    reverse_dns_lookup, validate_port, validate_port_range,
    validate_timeout, validate_thread_count, check_raw_socket_privileges,
    auto_thread_count,
)

# ── Core scanning ─────────────────────────────────────────────────────────────
from portscanner.core.tcp_scan import (            # noqa: F401
    tcp_connect_scan, _lookup_service_name,
    _detect_service_from_banner, _grab_banner,
)
from portscanner.core.udp_scan import (            # noqa: F401
    udp_scan, _classify_udp_response, _build_udp_probe,
)
from portscanner.core.syn_scan import (            # noqa: F401
    syn_scan, _classify_syn_response,
)
from portscanner.core.engine import (              # noqa: F401
    run_threaded_scan, scan_network_range, SCAN_FUNCTIONS_BY_KEYWORD,
)

# ── Analysis (Phase 9) ───────────────────────────────────────────────────────
from portscanner.analysis.risk import (            # noqa: F401
    enrich_with_risk, find_dangerous_services,
    generate_recommendations, risk_summary,
)
from portscanner.analysis.statistics import (      # noqa: F401
    compute_statistics,
)

# ── Reporting ─────────────────────────────────────────────────────────────────
from portscanner.reporting.reports import (        # noqa: F401
    export_report, export_single_format,
    _build_report_rows, _write_report_files,
)

# ── History (Phase 9) ────────────────────────────────────────────────────────
from portscanner.history.store import (            # noqa: F401
    save_scan, list_scans, load_scan, delete_scan,
)
