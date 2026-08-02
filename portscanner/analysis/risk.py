"""
portscanner/analysis/risk.py

Post-scan risk analysis layer.  All functions in this module are pure
(no I/O, no printing) and operate on lists of result dicts returned by
run_threaded_scan.

Public API:
    enrich_with_risk(results)       → results with risk_level / risk_notes added
    find_dangerous_services(results)→ list of Critical/High entries with context
    generate_recommendations(results)→ deduplicated actionable recommendation strings
    risk_summary(results)           → counts per risk level
"""

from portscanner.config.port_risk import PORT_RISK_DB, get_port_risk, RISK_LEVEL_COLORS

# Risk level ordering — lower index = higher severity.
RISK_ORDER = ["Critical", "High", "Medium", "Low", "Info", "Unknown"]


# ---------------------------------------------------------------------------
# Result enrichment
# ---------------------------------------------------------------------------

def enrich_with_risk(results: list[dict]) -> list[dict]:
    """
    Returns a new list of result dicts with two extra keys added to each:
        risk_level  — string from RISK_ORDER, or "Unknown" if port not in DB
        risk_notes  — short description string, or "" if port not in DB

    The original result dicts are not mutated.
    """
    enriched = []
    for r in results:
        entry = dict(r)   # shallow copy — don't mutate the original
        risk = get_port_risk(r.get("port", 0))
        if risk:
            entry["risk_level"] = risk["level"]
            entry["risk_notes"] = risk["description"]
        else:
            entry["risk_level"] = "Unknown"
            entry["risk_notes"] = ""
        enriched.append(entry)
    return enriched


# ---------------------------------------------------------------------------
# Dangerous service detection
# ---------------------------------------------------------------------------

def find_dangerous_services(results: list[dict]) -> list[dict]:
    """
    Returns only the results whose risk_level is Critical or High.
    Each returned dict includes the full risk entry from PORT_RISK_DB.
    Call enrich_with_risk() first, or pass already-enriched results.
    """
    dangerous = []
    for r in results:
        level = r.get("risk_level", "Unknown")
        if level in ("Critical", "High"):
            risk_entry = get_port_risk(r.get("port", 0)) or {}
            dangerous.append({
                "port":        r.get("port"),
                "service":     r.get("service") or risk_entry.get("service", ""),
                "risk_level":  level,
                "description": risk_entry.get("description", ""),
                "recommendation": risk_entry.get("recommendation", ""),
            })
    return dangerous


# ---------------------------------------------------------------------------
# Recommendation generation
# ---------------------------------------------------------------------------

def generate_recommendations(results: list[dict]) -> list[str]:
    """
    Returns a deduplicated, severity-ordered list of actionable recommendation
    strings derived from the open ports found in `results`.

    Adds a general closing note when no Critical/High ports were found, or
    an urgent escalation header when they were.

    Call enrich_with_risk() first, or pass already-enriched results.
    """
    seen:  set[str] = set()
    recs:  list[tuple[int, str]] = []   # (severity_index, text)

    for r in results:
        port = r.get("port", 0)
        risk = get_port_risk(port)
        if not risk:
            continue

        rec  = risk["recommendation"]
        level = risk["level"]

        if rec not in seen:
            seen.add(rec)
            label = f"[{level.upper()}] Port {port} ({risk['service']}): {rec}"
            idx   = RISK_ORDER.index(level) if level in RISK_ORDER else len(RISK_ORDER)
            recs.append((idx, label))

    # Sort by severity (Critical first)
    recs.sort(key=lambda x: x[0])
    lines = [text for _, text in recs]

    if not lines:
        lines.append(
            "[INFO] No known-risk ports were detected in this scan range. "
            "Verify that the full port range was covered."
        )
    elif any("[CRITICAL]" in l or "[HIGH]" in l for l in lines):
        lines.insert(0,
            "⚠  Critical or High-risk services detected — prioritise remediation immediately."
        )
    else:
        lines.append(
            "✓  No Critical or High-risk ports found. Review Medium-risk findings as time allows."
        )

    return lines


# ---------------------------------------------------------------------------
# Risk summary
# ---------------------------------------------------------------------------

def risk_summary(results: list[dict]) -> dict[str, int]:
    """
    Returns a dict mapping each risk level to the count of results at that
    level.  Only levels with at least one finding are included.
    """
    counts: dict[str, int] = {}
    for r in results:
        level = r.get("risk_level", "Unknown")
        counts[level] = counts.get(level, 0) + 1
    return counts
