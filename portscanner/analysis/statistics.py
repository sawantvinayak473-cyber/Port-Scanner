"""
portscanner/analysis/statistics.py

Computes per-scan statistics from a completed result list.
Pure function — no I/O, no side effects.
"""

from collections import Counter


def compute_statistics(results: list[dict], start_port: int,
                        end_port: int, duration: float) -> dict:
    """
    Returns a statistics dict for a completed scan:

        total_scanned   — number of ports in the scanned range
        open_count      — ports with status "Open"
        filtered_count  — ports with status "Filtered" or "Open|Filtered"
        closed_count    — ports with status "Closed"
        other_count     — any other status (e.g. "Unknown")
        open_pct        — open_count / total_scanned * 100 (rounded to 1 dp)
        scan_rate       — ports per second (rounded to 1 dp)
        duration        — total scan duration in seconds
        top_services    — list of (service, count) tuples, top 5, descending
        risk_breakdown  — dict mapping risk level → count (only levels present)
    """
    total = max(end_port - start_port + 1, 1)

    status_counts: Counter = Counter(r.get("status", "") for r in results)
    open_count     = status_counts.get("Open", 0)
    filtered_count = (status_counts.get("Filtered", 0)
                      + status_counts.get("Open|Filtered", 0))
    closed_count   = status_counts.get("Closed", 0)
    other_count    = len(results) - open_count - filtered_count - closed_count

    # Services — only for open ports, skip blank entries
    services = [
        r.get("service", "").split("(")[0].strip()   # strip e.g. "http (nginx/1.18)"
        for r in results
        if r.get("status") == "Open" and r.get("service")
    ]
    top_services = Counter(services).most_common(5)

    # Risk breakdown
    risk_breakdown: dict[str, int] = {}
    for r in results:
        level = r.get("risk_level", "")
        if level:
            risk_breakdown[level] = risk_breakdown.get(level, 0) + 1

    scan_rate = round(total / max(duration, 0.001), 1)

    return {
        "total_scanned":  total,
        "open_count":     open_count,
        "filtered_count": filtered_count,
        "closed_count":   closed_count,
        "other_count":    other_count,
        "open_pct":       round(open_count / total * 100, 1),
        "scan_rate":      scan_rate,
        "duration":       round(duration, 2),
        "top_services":   top_services,
        "risk_breakdown": risk_breakdown,
    }
