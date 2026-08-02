"""
portscanner/config/port_risk.py

Risk database for well-known ports.

Each entry maps a port number to:
    level          — "Critical" | "High" | "Medium" | "Low" | "Info"
    service        — canonical service name
    description    — one sentence explaining why this port is notable
    recommendation — one actionable sentence telling the operator what to do

This module has zero internal imports — it is pure data.
All risk levels in descending severity order: Critical > High > Medium > Low > Info.
"""

# Colour associated with each risk level — used by GUI and HTML report.
RISK_LEVEL_COLORS = {
    "Critical": "#ef4444",   # red
    "High":     "#f97316",   # orange
    "Medium":   "#eab308",   # yellow
    "Low":      "#22c55e",   # green
    "Info":     "#38bdf8",   # blue
    "Unknown":  "#94a3b8",   # grey  (port not in database)
}

PORT_RISK_DB: dict[int, dict] = {
    # ── Remote access (cleartext) ────────────────────────────────────────────
    23: {
        "level":          "Critical",
        "service":        "Telnet",
        "description":    "All traffic including credentials is transmitted in cleartext.",
        "recommendation": "Disable Telnet immediately and replace with SSH (port 22).",
    },
    512: {
        "level":          "High",
        "service":        "rexec",
        "description":    "Remote execution with cleartext credentials; no modern use case.",
        "recommendation": "Disable rexec; use SSH for all remote access.",
    },
    513: {
        "level":          "High",
        "service":        "rlogin",
        "description":    "Trust-based remote login with cleartext traffic.",
        "recommendation": "Disable rlogin; use SSH with key-based authentication.",
    },
    514: {
        "level":          "High",
        "service":        "RSH / Syslog",
        "description":    "Remote Shell (cleartext) or Syslog — check which service is running.",
        "recommendation": "Disable RSH; use SSH. If Syslog, restrict to internal networks.",
    },

    # ── File transfer (cleartext) ────────────────────────────────────────────
    20: {
        "level":          "High",
        "service":        "FTP Data",
        "description":    "FTP data channel — file content transmitted in cleartext.",
        "recommendation": "Disable FTP; replace with SFTP or SCP.",
    },
    21: {
        "level":          "High",
        "service":        "FTP",
        "description":    "FTP control channel — credentials and commands sent in cleartext.",
        "recommendation": "Disable FTP; replace with SFTP (port 22) or SCP.",
    },
    69: {
        "level":          "High",
        "service":        "TFTP",
        "description":    "No authentication and no encryption; UDP-based file transfer.",
        "recommendation": "Disable TFTP unless required for PXE boot on isolated networks.",
    },
    873: {
        "level":          "Medium",
        "service":        "Rsync",
        "description":    "Rsync daemon can expose large parts of the filesystem if misconfigured.",
        "recommendation": "Require authentication; restrict source IPs; prefer rsync over SSH.",
    },

    # ── Web ──────────────────────────────────────────────────────────────────
    80: {
        "level":          "Medium",
        "service":        "HTTP",
        "description":    "Unencrypted web traffic; susceptible to interception and injection.",
        "recommendation": "Redirect all HTTP to HTTPS (443) and enforce HSTS.",
    },
    443: {
        "level":          "Info",
        "service":        "HTTPS",
        "description":    "Encrypted web traffic — verify TLS version and certificate validity.",
        "recommendation": "Enforce TLS 1.2+ only; check certificate expiry and cipher suites.",
    },
    8000: {
        "level":          "Medium",
        "service":        "HTTP Alternate",
        "description":    "Alternate HTTP port — often used for development servers.",
        "recommendation": "Confirm this is intentional; redirect to HTTPS if serving production traffic.",
    },
    8080: {
        "level":          "Medium",
        "service":        "HTTP Alternate",
        "description":    "Alternate HTTP port — often a proxy or development server.",
        "recommendation": "Restrict to internal networks or redirect to HTTPS.",
    },
    8443: {
        "level":          "Low",
        "service":        "HTTPS Alternate",
        "description":    "Alternate HTTPS port — check TLS configuration.",
        "recommendation": "Enforce TLS 1.2+; verify certificate validity.",
    },
    8888: {
        "level":          "Medium",
        "service":        "HTTP / Jupyter",
        "description":    "Often a Jupyter Notebook — may allow arbitrary code execution if unsecured.",
        "recommendation": "Add token authentication; bind to localhost; use a reverse proxy with TLS.",
    },

    # ── Email ────────────────────────────────────────────────────────────────
    25: {
        "level":          "Medium",
        "service":        "SMTP",
        "description":    "SMTP relay — can be abused for spam if open relay is enabled.",
        "recommendation": "Disable open relay; require SMTP AUTH; enforce STARTTLS.",
    },
    110: {
        "level":          "High",
        "service":        "POP3",
        "description":    "POP3 retrieves email with credentials sent in cleartext.",
        "recommendation": "Use POP3S (port 995) with TLS; prefer IMAPS (993).",
    },
    143: {
        "level":          "High",
        "service":        "IMAP",
        "description":    "IMAP retrieves email with credentials sent in cleartext.",
        "recommendation": "Use IMAPS (port 993) with TLS only.",
    },
    465: {
        "level":          "Low",
        "service":        "SMTPS",
        "description":    "SMTP over SSL — encrypted email submission.",
        "recommendation": "Verify certificate validity and require SMTP AUTH.",
    },
    587: {
        "level":          "Low",
        "service":        "SMTP Submission",
        "description":    "Intended for authenticated email submission with STARTTLS.",
        "recommendation": "Require SMTP AUTH and enforce STARTTLS.",
    },
    993: {
        "level":          "Low",
        "service":        "IMAPS",
        "description":    "IMAP over SSL — encrypted email access.",
        "recommendation": "Verify certificate validity; enforce TLS 1.2+.",
    },
    995: {
        "level":          "Low",
        "service":        "POP3S",
        "description":    "POP3 over SSL — encrypted email access.",
        "recommendation": "Verify certificate validity; enforce TLS 1.2+.",
    },

    # ── Directory / naming ───────────────────────────────────────────────────
    53: {
        "level":          "Medium",
        "service":        "DNS",
        "description":    "DNS zone transfer attacks possible if not restricted.",
        "recommendation": "Allow zone transfers only to authorised secondary servers.",
    },
    389: {
        "level":          "Medium",
        "service":        "LDAP",
        "description":    "Unencrypted LDAP exposes directory queries and credentials.",
        "recommendation": "Use LDAPS (port 636) or enforce StartTLS.",
    },
    636: {
        "level":          "Low",
        "service":        "LDAPS",
        "description":    "LDAP over SSL — encrypted directory access.",
        "recommendation": "Verify certificate validity and restrict access to internal networks.",
    },

    # ── Microsoft / Windows ──────────────────────────────────────────────────
    135: {
        "level":          "High",
        "service":        "MS-RPC",
        "description":    "Microsoft RPC Endpoint Mapper — significant attack surface.",
        "recommendation": "Block at perimeter firewall; not required externally.",
    },
    137: {
        "level":          "High",
        "service":        "NetBIOS-NS",
        "description":    "NetBIOS Name Service leaks host and network information.",
        "recommendation": "Disable NetBIOS over TCP/IP; block at perimeter firewall.",
    },
    138: {
        "level":          "High",
        "service":        "NetBIOS-DGM",
        "description":    "NetBIOS Datagram Service — unnecessary on modern networks.",
        "recommendation": "Disable NetBIOS over TCP/IP; block at perimeter firewall.",
    },
    139: {
        "level":          "High",
        "service":        "NetBIOS-SSN",
        "description":    "SMB over NetBIOS — legacy protocol with wide attack history.",
        "recommendation": "Disable if possible; use direct SMB (445) with modern Windows only.",
    },
    445: {
        "level":          "High",
        "service":        "SMB",
        "description":    "SMB — targeted by WannaCry, NotPetya, and other ransomware campaigns.",
        "recommendation": "Block from internet; ensure fully patched; disable SMBv1.",
    },
    3389: {
        "level":          "High",
        "service":        "RDP",
        "description":    "Windows Remote Desktop — frequently brute-forced and exploited.",
        "recommendation": "Block from internet; use VPN; enable NLA; consider changing default port.",
    },
    5985: {
        "level":          "Medium",
        "service":        "WinRM HTTP",
        "description":    "Windows Remote Management over HTTP — credentials in cleartext.",
        "recommendation": "Use WinRM over HTTPS (port 5986); restrict to management networks.",
    },
    5986: {
        "level":          "Low",
        "service":        "WinRM HTTPS",
        "description":    "Windows Remote Management over HTTPS.",
        "recommendation": "Restrict to management networks; verify certificate.",
    },

    # ── Databases ────────────────────────────────────────────────────────────
    1433: {
        "level":          "High",
        "service":        "MSSQL",
        "description":    "Microsoft SQL Server — database exposed to network.",
        "recommendation": "Never expose to internet; use firewall rules; enforce strong SA password.",
    },
    1521: {
        "level":          "High",
        "service":        "Oracle DB",
        "description":    "Oracle Database — database exposed to the network.",
        "recommendation": "Never expose to internet; enforce strong authentication and auditing.",
    },
    3306: {
        "level":          "High",
        "service":        "MySQL / MariaDB",
        "description":    "MySQL/MariaDB database exposed to the network.",
        "recommendation": "Bind to localhost or restrict with firewall; use strong passwords.",
    },
    5432: {
        "level":          "High",
        "service":        "PostgreSQL",
        "description":    "PostgreSQL database exposed to the network.",
        "recommendation": "Restrict with pg_hba.conf; bind to localhost; use strong passwords.",
    },
    6379: {
        "level":          "Critical",
        "service":        "Redis",
        "description":    "Redis has no authentication by default; unauthenticated access enables RCE.",
        "recommendation": "Enable requirepass; bind to 127.0.0.1; never expose to internet.",
    },
    9200: {
        "level":          "High",
        "service":        "Elasticsearch",
        "description":    "Elasticsearch REST API — older versions have no authentication by default.",
        "recommendation": "Enable X-Pack security; bind to localhost; never expose to internet.",
    },
    27017: {
        "level":          "Critical",
        "service":        "MongoDB",
        "description":    "MongoDB — older versions have no authentication by default.",
        "recommendation": "Enable authentication; bind to localhost; never expose to internet.",
    },

    # ── Infrastructure / DevOps ──────────────────────────────────────────────
    22: {
        "level":          "Low",
        "service":        "SSH",
        "description":    "SSH — encrypted remote access (generally safe when properly configured).",
        "recommendation": "Enforce key-based auth; disable password auth and direct root login.",
    },
    111: {
        "level":          "High",
        "service":        "RPCBind",
        "description":    "RPCBind/Portmapper — information disclosure and pivot risk.",
        "recommendation": "Block from internet; restrict to internal networks only.",
    },
    161: {
        "level":          "High",
        "service":        "SNMP",
        "description":    "SNMPv1/v2c use community strings with no encryption.",
        "recommendation": "Use SNMPv3 with authentication and encryption; change default community strings.",
    },
    2049: {
        "level":          "High",
        "service":        "NFS",
        "description":    "NFS can expose the filesystem if exports are misconfigured.",
        "recommendation": "Restrict exports to specific hosts; use NFSv4 with Kerberos.",
    },
    2375: {
        "level":          "Critical",
        "service":        "Docker (no TLS)",
        "description":    "Docker daemon API without TLS — grants full control of the host.",
        "recommendation": "Bind to localhost only; enable TLS client authentication immediately.",
    },
    2376: {
        "level":          "Medium",
        "service":        "Docker (TLS)",
        "description":    "Docker daemon API over TLS.",
        "recommendation": "Verify TLS certificate; restrict API access to authorised clients only.",
    },
    4444: {
        "level":          "Critical",
        "service":        "Backdoor / Metasploit",
        "description":    "Default Metasploit listener port — presence likely indicates compromise.",
        "recommendation": "Investigate immediately; isolate host; perform incident response.",
    },

    # ── Remote desktop / VNC ─────────────────────────────────────────────────
    5900: {
        "level":          "High",
        "service":        "VNC",
        "description":    "VNC remote desktop — often poorly secured or running cleartext.",
        "recommendation": "Block from internet; use VPN; enforce VNC authentication.",
    },
    5901: {
        "level":          "High",
        "service":        "VNC Display 1",
        "description":    "VNC session on display 1 — same risks as port 5900.",
        "recommendation": "Block from internet; use VPN; enforce VNC authentication.",
    },

    # ── Proxy / tunnelling ───────────────────────────────────────────────────
    1080: {
        "level":          "High",
        "service":        "SOCKS Proxy",
        "description":    "SOCKS proxy can be abused for anonymisation and lateral movement.",
        "recommendation": "Block from internet unless intentionally public; require authentication.",
    },
    3128: {
        "level":          "Medium",
        "service":        "Squid Proxy",
        "description":    "HTTP proxy — can be abused as an open proxy if misconfigured.",
        "recommendation": "Restrict to authorised source IPs; require authentication.",
    },

    # ── Printing / legacy ────────────────────────────────────────────────────
    515: {
        "level":          "Medium",
        "service":        "LPD",
        "description":    "Line Printer Daemon — can be exploited for information disclosure or DoS.",
        "recommendation": "Restrict to internal networks; disable if not required.",
    },
    631: {
        "level":          "Low",
        "service":        "IPP",
        "description":    "Internet Printing Protocol.",
        "recommendation": "Restrict to internal networks; disable external access.",
    },
    9100: {
        "level":          "Medium",
        "service":        "Raw Printing",
        "description":    "Raw printing port — can be abused to read printer memory on some models.",
        "recommendation": "Restrict to print server only; update printer firmware.",
    },

    # ── Media / IoT ──────────────────────────────────────────────────────────
    554: {
        "level":          "Medium",
        "service":        "RTSP",
        "description":    "RTSP often used by IP cameras — frequently found with default credentials.",
        "recommendation": "Change default credentials; restrict to internal network.",
    },
    1900: {
        "level":          "Medium",
        "service":        "UPnP / SSDP",
        "description":    "UPnP allows automatic port forwarding — commonly exploited on IoT devices.",
        "recommendation": "Disable UPnP on internet-facing routers; block UDP 1900 at perimeter.",
    },
}


def get_port_risk(port: int) -> dict | None:
    """
    Returns the risk entry for a port, or None if the port is not in the
    database.  Callers should treat None as risk level 'Unknown'.
    """
    return PORT_RISK_DB.get(port)
