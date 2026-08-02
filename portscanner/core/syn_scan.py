"""
portscanner/core/syn_scan.py

SYN ("half-open") stealth scan using Scapy raw sockets.
"""

from colorama import Fore
from scapy.all import IP, TCP, ICMP, RandShort, sr1, send

from portscanner.config.settings import (
    RAW_PACKET_TIMEOUT, SYN_DEFAULT_RETRIES,
    TCP_FLAGS_SYN_ACK, TCP_FLAGS_RST_ACK,
    STATUS_OPEN, STATUS_CLOSED, STATUS_FILTERED, STATUS_UNKNOWN,
    SCAN_TYPE_SYN,
)
from portscanner.logs.logger import log_open_port, log_error


# ---------------------------------------------------------------------------
# Response classification
# ---------------------------------------------------------------------------

def _classify_syn_response(response):
    """
    Interprets a Scapy response (or None) from a TCP SYN probe.
    Returns STATUS_OPEN, STATUS_CLOSED, STATUS_FILTERED, or STATUS_UNKNOWN.
    No side effects — printing and RST teardown happen in syn_scan().
    """
    if response is None:
        return STATUS_FILTERED

    if response.haslayer(TCP):
        flags = response.getlayer(TCP).flags
        if flags == TCP_FLAGS_SYN_ACK:
            return STATUS_OPEN
        if flags == TCP_FLAGS_RST_ACK:
            return STATUS_CLOSED
        return STATUS_UNKNOWN

    if response.haslayer(ICMP):
        return STATUS_FILTERED

    return STATUS_UNKNOWN


# ---------------------------------------------------------------------------
# Public scan function
# ---------------------------------------------------------------------------

def syn_scan(target, port, timeout=RAW_PACKET_TIMEOUT, retries=SYN_DEFAULT_RETRIES):
    """
    Performs a half-open SYN scan against a single port using Scapy raw
    sockets.  Each probe uses a randomised source port (RandShort()).

    On a SYN-ACK reply (Open), a properly-addressed RST is sent immediately
    so the target's TCP stack accepts it and no half-open connection is left
    behind.  The RST carries the matching source port and the correct ACK-
    derived sequence number.

    `retries` controls how many additional attempts are made when the result
    is Filtered (ambiguous); Open / Closed results skip remaining retries.

    Returns a result dict or None on permission / network error.
    """
    local_port = RandShort()
    status     = STATUS_FILTERED
    response   = None

    try:
        for _attempt in range(retries + 1):
            syn_packet = IP(dst=target) / TCP(
                sport=local_port, dport=port, flags="S"
            )
            response = sr1(syn_packet, timeout=timeout, verbose=0)
            status   = _classify_syn_response(response)

            if status != STATUS_FILTERED:
                break   # definitive answer — no need to retry

        if status == STATUS_OPEN:
            print(Fore.GREEN + f"[SYN OPEN] Port {port}")
            rst_packet = IP(dst=target) / TCP(
                sport=local_port, dport=port, flags="R",
                seq=response[TCP].ack
            )
            send(rst_packet, verbose=0)
        elif status == STATUS_CLOSED:
            print(Fore.RED + f"[SYN] Port {port} - Closed")
        elif status == STATUS_FILTERED:
            print(Fore.YELLOW + f"[SYN] Port {port} - Filtered")
        else:
            print(Fore.YELLOW + f"[SYN] Port {port} - Unknown response")

        if status == STATUS_OPEN:
            log_open_port(target, port, SCAN_TYPE_SYN, status)

        return {
            "port":      port,
            "service":   "",
            "banner":    "",
            "status":    status,
            "scan_type": SCAN_TYPE_SYN,
        }

    except PermissionError:
        print(
            Fore.RED +
            f"[SYN] Port {port}: Permission denied — SYN scanning requires "
            "Administrator / root privileges"
        )
        log_error(f"SYN scan permission error on {target}:{port}", "raw socket access denied")
        return None
    except OSError as e:
        print(Fore.RED + f"SYN Error on port {port}: {e}")
        log_error(f"SYN scan error on {target}:{port}", e)
        return None
