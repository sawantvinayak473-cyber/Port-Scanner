"""
portscanner/utils/validation.py

Input validation, DNS resolution, and privilege-checking helpers used
by both the CLI (cli/main.py) and the GUI (gui/app.py).

No scanning logic lives here — this module is purely about turning raw
user input into verified, ready-to-use values or raising clear errors.
"""

import ipaddress
import os
import socket

from portscanner.config.settings import (
    HOSTNAME_REGEX,
    MIN_PORT, MAX_PORT,
    TCP_CONNECT_TIMEOUT, DEFAULT_MAX_WORKERS,
    ADAPTIVE_THREAD_MULTIPLIER, MIN_THREADS,
)


# ---------------------------------------------------------------------------
# Target validation and DNS
# ---------------------------------------------------------------------------

def is_valid_ip(value):
    """Returns True if value parses as a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_domain(value):
    """Returns True if value is a structurally plausible hostname/domain."""
    if not value or len(value) > 253:
        return False
    return bool(HOSTNAME_REGEX.match(value))


def resolve_target(target):
    """
    Validates a target (IP address or domain/hostname) and returns the
    resolved IP address as a string.

    Raises ValueError with a specific, user-facing message if the target
    is empty, malformed, or cannot be resolved via DNS.
    """
    host = target.split("/")[0].strip()

    if not host:
        raise ValueError("Target cannot be empty")

    if is_valid_ip(host):
        return host

    if not is_valid_domain(host):
        raise ValueError(f"'{host}' is not a valid IP address or domain name")

    try:
        return socket.gethostbyname(host)
    except socket.gaierror as e:
        raise ValueError(f"Domain '{host}' could not be resolved: {e}")


def describe_target(original_input, resolved_ip):
    """
    Returns a display string showing whether the target required forward
    DNS resolution, e.g. 'example.com -> 93.184.216.34', or just the IP
    itself if the user already typed an IP address.
    """
    host_part = original_input.split("/")[0].strip()
    if host_part != resolved_ip:
        return f"{host_part} -> {resolved_ip}"
    return resolved_ip


def reverse_dns_lookup(ip_address):
    """
    Attempts a PTR (reverse DNS) lookup for an IP address.

    Returns the resolved hostname, or None if no PTR record exists or the
    lookup otherwise fails — this is common and not treated as an error.
    """
    try:
        hostname, _aliases, _addresses = socket.gethostbyaddr(ip_address)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


# ---------------------------------------------------------------------------
# Port / timeout / thread-count validation
# ---------------------------------------------------------------------------

def validate_port(value):
    """Parses and bounds-checks a single port number. Raises ValueError on failure."""
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"Port must be a whole number, got '{value}'")

    if not (MIN_PORT <= port <= MAX_PORT):
        raise ValueError(f"Port {port} is out of range (must be {MIN_PORT}-{MAX_PORT})")

    return port


def validate_port_range(start_value, end_value):
    """Validates a start/end port pair. Raises ValueError if either is invalid or out of order."""
    start_port = validate_port(start_value)
    end_port   = validate_port(end_value)

    if start_port > end_port:
        raise ValueError(
            f"Start port ({start_port}) cannot be greater than end port ({end_port})"
        )

    return start_port, end_port


def validate_timeout(value, default=TCP_CONNECT_TIMEOUT):
    """
    Parses an optional, user-supplied timeout in seconds.  An empty / blank
    value falls back to `default` so pressing Enter accepts the default.
    """
    if value is None or str(value).strip() == "":
        return default

    try:
        timeout = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"Timeout must be a number, got '{value}'")

    if timeout <= 0:
        raise ValueError(f"Timeout must be greater than 0, got {timeout}")

    return timeout


def validate_thread_count(value, default=DEFAULT_MAX_WORKERS):
    """
    Parses an optional, user-supplied thread count.  An empty / blank value
    falls back to `default`.
    """
    if value is None or str(value).strip() == "":
        return default

    try:
        count = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"Thread count must be a whole number, got '{value}'")

    if count < 1:
        raise ValueError(f"Thread count must be at least 1, got {count}")

    return count


# ---------------------------------------------------------------------------
# Privilege check
# ---------------------------------------------------------------------------

def check_raw_socket_privileges():
    """
    Performs a one-time check for raw-socket (root / Administrator) privileges
    required by udp_scan() and syn_scan().  Doing this once up front avoids
    flooding the user with one PermissionError per port when privileges are
    simply missing.
    """
    try:
        test_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        test_sock.close()
        return True
    except (PermissionError, OSError):
        return False


# ---------------------------------------------------------------------------
# Adaptive thread-count helper
# ---------------------------------------------------------------------------

def auto_thread_count(port_range_size):
    """
    Returns a sensible thread count for an I/O-bound port scan.

    Formula: max(MIN_THREADS, cpu_count × ADAPTIVE_THREAD_MULTIPLIER),
    capped to min(port_range_size, 500).

    MIN_THREADS = 100 ensures single-core machines never get fewer threads
    than the Phase 5 fixed default, while multi-core machines scale up
    automatically.
    """
    cpu_cores = os.cpu_count() or 4
    ideal     = max(MIN_THREADS, cpu_cores * ADAPTIVE_THREAD_MULTIPLIER)
    hard_cap  = 500
    return max(1, min(ideal, port_range_size, hard_cap))
