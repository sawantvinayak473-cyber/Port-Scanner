"""
portscanner/core/tcp_scan.py

TCP connect-scan implementation with protocol-aware banner grabbing and
banner-based service-name refinement.
"""

import functools
import select
import socket

from colorama import Fore

from portscanner.config.settings import (
    BANNER_TIMEOUT, BANNER_RECV_BUFFER, HTTP_PORTS,
    TCP_CONNECT_TIMEOUT, STATUS_OPEN, SCAN_TYPE_TCP,
)
from portscanner.logs.logger import log_open_port, log_error


# ---------------------------------------------------------------------------
# Service detection
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=1024)
def _lookup_service_name(port):
    """
    Returns the well-known service name for a port, or 'Unknown' if
    unregistered.  Cached via lru_cache so repeated scans only pay the
    /etc/services syscall once per unique port number for the lifetime of
    the process.
    """
    try:
        return socket.getservbyport(port)
    except OSError:
        return "Unknown"


def _detect_http_server(http_response_text):
    """Extracts the 'Server:' header value from a raw HTTP response, if present."""
    for line in http_response_text.splitlines():
        if line.lower().startswith("server:"):
            server_value = line.split(":", 1)[1].strip()
            return f"http ({server_value})" if server_value else "http"
    return None


def _detect_service_from_banner(banner, fallback_service):
    """
    Refines the port-based service guess using the banner text actually
    returned by the service.  Port numbers are only a convention — the
    banner is a much stronger signal.
    """
    if not banner:
        return fallback_service

    text       = banner.lstrip()
    upper_text = text.upper()

    if text.startswith("SSH-"):
        return "ssh"
    if text.startswith("220") and "FTP" in upper_text:
        return "ftp"
    if text.startswith("220") and ("SMTP" in upper_text or "MAIL" in upper_text):
        return "smtp"
    if text.startswith("HTTP/"):
        return _detect_http_server(text) or "http"
    if text.startswith("+OK"):
        return "pop3"
    if text.startswith("* OK"):
        return "imap"

    return fallback_service


# ---------------------------------------------------------------------------
# Banner grabbing
# ---------------------------------------------------------------------------

def _grab_banner(sock, target, port, timeout):
    """
    Reads a service banner using a strategy appropriate to the port:

    - HTTP_PORTS receive an active HTTP GET probe (web servers say nothing
      until spoken to).
    - All other ports are read passively — SSH / FTP / SMTP / POP3 / IMAP
      send an unsolicited banner immediately on connect; sending them an
      HTTP request is both useless and can look like malformed traffic.

    select.select() is used with BANNER_TIMEOUT (a short, dedicated timeout
    independent of the TCP connect timeout) so a port that is open but
    sends no banner data returns in BANNER_TIMEOUT seconds rather than
    blocking for the full connect timeout.

    Returns the decoded banner text, or "" on any failure — banner grabbing
    is best-effort and must never abort the scan.
    """
    banner_wait = min(BANNER_TIMEOUT, timeout)

    try:
        if port in HTTP_PORTS:
            sock.send(f"GET / HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())

        readable, _, _ = select.select([sock], [], [], banner_wait)
        if not readable:
            return ""

        return sock.recv(BANNER_RECV_BUFFER).decode(errors="ignore").strip()

    except (socket.timeout, ConnectionResetError, OSError, select.error):
        return ""


# ---------------------------------------------------------------------------
# Public scan function
# ---------------------------------------------------------------------------

def tcp_connect_scan(target, port, timeout=TCP_CONNECT_TIMEOUT):
    """
    Performs a full TCP connect() scan against a single port.  On success,
    attempts a protocol-aware banner grab and refines the detected service
    name from the banner contents.

    `timeout` controls how long to wait for the TCP handshake (seconds).

    Returns a result dict (port, service, banner, status, scan_type) if
    the port is open, otherwise None.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)

            connect_result = sock.connect_ex((target, port))
            if connect_result != 0:
                return None

            service = _lookup_service_name(port)
            print(Fore.GREEN + f"[OPEN] Port {port} ({service})")

            banner = _grab_banner(sock, target, port, timeout)
            if banner:
                print(Fore.BLUE + f"Banner: {banner}")
                service = _detect_service_from_banner(banner, service)

        log_open_port(target, port, SCAN_TYPE_TCP, STATUS_OPEN, service, banner)

        return {
            "port":      port,
            "service":   service,
            "banner":    banner,
            "status":    STATUS_OPEN,
            "scan_type": SCAN_TYPE_TCP,
        }

    except socket.timeout:
        return None
    except (ConnectionRefusedError, OSError) as e:
        print(Fore.YELLOW + f"[TCP] Port {port}: {e}")
        log_error(f"TCP scan error on {target}:{port}", e)
        return None
