"""
portscanner/history/store.py

Lightweight scan history stored as individual JSON files in
outputs/history/.  Each file holds one complete scan:
    meta            — target, hostname, scan_type, timestamp, duration
    results         — enriched result list (includes risk_level / risk_notes)
    statistics      — output of compute_statistics()
    recommendations — output of generate_recommendations()

Public API:
    save_scan(results, meta, statistics, recommendations) → Path | None
    list_scans()  → list of dicts (filename, meta summary)
    load_scan(filename) → dict | None
    delete_scan(filename) → bool
"""

import json
import re
from datetime import datetime
from pathlib import Path

from portscanner.config.settings import HISTORY_DIR


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ensure_history_dir() -> None:
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)


def _safe_filename(target: str, timestamp: str) -> str:
    """
    Builds a filesystem-safe filename from a timestamp and target string.
    e.g. '20260704_132711_192.168.1.105.json'
    """
    safe_ts     = timestamp.replace(" ", "_").replace(":", "")
    safe_target = re.sub(r"[^\w\.\-]", "_", target)[:40]
    return f"{safe_ts}_{safe_target}.json"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def save_scan(results: list[dict], meta: dict,
              statistics: dict, recommendations: list[str]) -> Path | None:
    """
    Saves a completed scan to outputs/history/<timestamp>_<target>.json.
    Returns the Path written on success, or None on failure.
    """
    _ensure_history_dir()
    filename = _safe_filename(
        meta.get("target", "unknown"),
        meta.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    path = HISTORY_DIR / filename

    payload = {
        "meta":            meta,
        "results":         results,
        "statistics":      statistics,
        "recommendations": recommendations,
    }
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, default=str)
        return path
    except OSError:
        return None


def list_scans() -> list[dict]:
    """
    Returns a list of summary dicts for every scan in the history directory,
    sorted newest-first:
        filename    — bare filename (pass to load_scan / delete_scan)
        target      — scan target
        scan_type   — TCP / UDP / SYN
        timestamp   — human-readable timestamp string
        result_count— number of findings
    """
    _ensure_history_dir()
    summaries = []

    for path in sorted(HISTORY_DIR.glob("*.json"), reverse=True):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            meta = data.get("meta", {})
            summaries.append({
                "filename":     path.name,
                "target":       meta.get("target", "?"),
                "scan_type":    meta.get("scan_type_label", "?"),
                "timestamp":    meta.get("timestamp", "?"),
                "result_count": len(data.get("results", [])),
            })
        except (OSError, json.JSONDecodeError):
            continue   # skip corrupted files silently

    return summaries


def load_scan(filename: str) -> dict | None:
    """
    Loads and returns the full payload of a history file by filename.
    Returns None if the file cannot be read or parsed.
    """
    path = HISTORY_DIR / filename
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def delete_scan(filename: str) -> bool:
    """
    Deletes a history file by filename.
    Returns True on success, False if the file did not exist or could not be deleted.
    """
    path = HISTORY_DIR / filename
    try:
        path.unlink()
        return True
    except OSError:
        return False
