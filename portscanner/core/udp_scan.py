"""
portscanner/core/udp_scan.py

UDP scan implementation with protocol-specific probe payloads and
intelligent response classification (Open / Closed / Open|Filtered).
"""

from colorama import Fore
from scapy.all import IP, UDP, ICMP, DNS, DNSQR, sr1

from portscanner.config.settings import (
    RAW_PACKET_TIMEOUT, UDP_DEFAULT_RETRIES,
    STATUS_OPEN, STATUS_CLOSED, STATUS_OPEN_FILTERED,
    SCAN_TYPE_UDP,
    ICMP_TYPE_DEST_UNREACHABLE, ICMP_CODE_PORT_UNREACHABLE,
)
from portscanner.logs.logger import log_open_port, log_error


# ---------------------------------------------------------------------------
# Protocol-specific probe payloads
# ---------------------------------------------------------------------------

# Most UDP services never reply to an empty datagram; a protocol-appropriate
# payload gets a real reply far more often.  Extend this table with more
# services (SNMP, NetBIOS, …) without touching the scanning logic itself.
_COMMON_UDP_PROBE_BUILDERS = {
    53:  lambda: DNS(rd=1, qd=DNSQR(qname=".")),   # minimal DNS query for root
    123: lambda: b"\x1b" + b"\x00" * 47,            # NTP client request (mode 3)
}


def _build_udp_probe(port):
    """
    Returns a protocol-appropriate payload for `port` if one is known,
    otherwise an empty payload (the less effective but universal default).
    """
    probe_builder = _COMMON_UDP_PROBE_BUILDERS.get(port)
    return probe_builder() if probe_builder else b""


# ---------------------------------------------------------------------------
# Response classification
# ---------------------------------------------------------------------------

def _classify_udp_response(response):
    """
    Interprets a Scapy response (or None) from a UDP probe.

    UDP is connectionless — "no response" cannot be distinguished from a
    silently dropped / firewalled probe.  Only an explicit ICMP "port
    unreachable" reply lets us confidently say Closed.  Everything else
    is Open|Filtered, mirroring nmap's convention.
    """
    if response is None:
        return STATUS_OPEN_FILTERED

    if response.haslayer(ICMP):
        icmp = response.getlayer(ICMP)
        if (int(icmp.type) == ICMP_TYPE_DEST_UNREACHABLE
                and int(icmp.code) == ICMP_CODE_PORT_UNREACHABLE):
            return STATUS_CLOSED
        return STATUS_OPEN_FILTERED

    if response.haslayer(UDP):
        return STATUS_OPEN

    return STATUS_OPEN_FILTERED


_UDP_STATUS_COLORS = {
    STATUS_OPEN:          Fore.GREEN,
    STATUS_CLOSED:        Fore.RED,
    STATUS_OPEN_FILTERED: Fore.MAGENTA,
}


# ---------------------------------------------------------------------------
# Public scan function
# ---------------------------------------------------------------------------

def udp_scan(target, port, timeout=RAW_PACKET_TIMEOUT, retries=UDP_DEFAULT_RETRIES):
    """
    Sends a UDP probe to `port` (protocol-specific where known, empty
    otherwise) and classifies the result.  Requires raw-socket privileges.

    `retries` controls how many additional attempts are made when the result
    is Open|Filtered (ambiguous); a definitive answer skips remaining retries.

    Returns a result dict or None on permission / network error.
    """
    probe_payload = _build_udp_probe(port)
    status        = STATUS_OPEN_FILTERED

    try:
        for _attempt in range(retries + 1):
            packet   = IP(dst=target) / UDP(dport=port) / probe_payload
            response = sr1(packet, timeout=timeout, verbose=0)
            status   = _classify_udp_response(response)

            if status != STATUS_OPEN_FILTERED:
                break   # definitive answer — no need to retry

        color = _UDP_STATUS_COLORS.get(status, Fore.YELLOW)
        print(color + f"[UDP] Port {port} - {status}")

        if status in (STATUS_OPEN, STATUS_OPEN_FILTERED):
            log_open_port(target, port, SCAN_TYPE_UDP, status)

        return {
            "port":      port,
            "service":   "",
            "banner":    "",
            "status":    status,
            "scan_type": SCAN_TYPE_UDP,
        }

    except PermissionError:
        print(
            Fore.RED +
            f"[UDP] Port {port}: Permission denied — raw socket access "
            "requires Administrator / root privileges"
        )
        log_error(f"UDP scan permission error on {target}:{port}", "raw socket access denied")
        return None
    except OSError as e:
        print(Fore.RED + f"[UDP] Port {port}: Network error — {e}")
        log_error(f"UDP scan error on {target}:{port}", e)
        return None
