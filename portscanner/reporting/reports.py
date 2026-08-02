"""
portscanner/reporting/reports.py

Multi-format report export: CSV, TXT, JSON, PDF, and HTML.

Public API:
    export_report         — write all formats after a complete scan
    export_single_format  — write one named format (used by GUI export buttons)
"""

import json
import logging

import pandas as pd
from colorama import Fore

from portscanner.config.settings import (
    REPORT_COLUMNS,
    REPORT_CSV_PATH, REPORT_TXT_PATH,
    REPORT_JSON_PATH, REPORT_PDF_PATH, REPORT_HTML_PATH,
)
from portscanner.config.port_risk import RISK_LEVEL_COLORS
from portscanner.logs.logger import log_error


# ---------------------------------------------------------------------------
# Row builder
# ---------------------------------------------------------------------------

def _build_report_rows(scan_results, target, hostname,
                        scan_type_label, timestamp, duration):
    """
    Converts internal scan result dicts into the full REPORT_COLUMNS schema.
    risk_level and risk_notes are included when results have been enriched by
    analysis.risk.enrich_with_risk(); otherwise those columns are blank.
    """
    rows = []
    for result in scan_results:
        rows.append({
            "Target":     target,
            "Hostname":   hostname or "",
            "Scan Type":  scan_type_label,
            "Timestamp":  timestamp,
            "Duration":   duration,
            "Port":       result.get("port"),
            "Status":     result.get("status"),
            "Service":    result.get("service", ""),
            "Banner":     result.get("banner", ""),
            "Risk Level": result.get("risk_level", ""),
            "Risk Notes": result.get("risk_notes", ""),
        })
    return rows


# ---------------------------------------------------------------------------
# Per-format writers
# ---------------------------------------------------------------------------

def _export_csv_report(rows, path):
    """Writes report rows to a CSV file using REPORT_COLUMNS as column order."""
    pd.DataFrame(rows, columns=REPORT_COLUMNS).to_csv(path, index=False)


def _export_txt_report(rows, path):
    """Writes report rows as a human-readable fixed-width table."""
    df = pd.DataFrame(rows, columns=REPORT_COLUMNS)
    with open(path, "w", encoding="utf-8") as f:
        f.write(df.to_string(index=False))
        f.write("\n")


def _export_json_report(rows, path):
    """Writes report rows as a JSON array, one object per result."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2, default=str)


def _sanitize_for_pdf(value):
    """Replaces characters the base PDF font (Latin-1) cannot render."""
    return str(value).encode("latin-1", errors="replace").decode("latin-1")


def _export_pdf_report(rows, path):
    """
    Generates a tabular PDF report using the optional fpdf2 package.
    Returns True if written, False if fpdf2 is not installed.
    """
    try:
        from fpdf import FPDF
    except ImportError:
        print(Fore.YELLOW + "PDF export skipped: install 'fpdf2' to enable it")
        logging.warning("PDF export skipped — fpdf2 is not installed")
        return False

    column_widths = {
        "Target": 24, "Hostname": 24, "Scan Type": 14, "Timestamp": 28,
        "Duration": 14, "Port": 11, "Status": 16, "Service": 22,
        "Banner": 44, "Risk Level": 18, "Risk Notes": 44,
    }

    try:
        pdf = FPDF(orientation="L", unit="mm", format="A4")
        pdf.add_page()

        pdf.set_font("Helvetica", "B", 6)
        for col in REPORT_COLUMNS:
            pdf.cell(column_widths[col], 7, col, border=1)
        pdf.ln()

        pdf.set_font("Helvetica", size=5)
        for row in rows:
            for col in REPORT_COLUMNS:
                pdf.cell(column_widths[col], 6,
                         _sanitize_for_pdf(row.get(col, ""))[:55], border=1)
            pdf.ln()

        pdf.output(path)
        return True

    except OSError as e:
        print(Fore.RED + f"Could not write {path}: {e}")
        log_error(f"Writing {path}", e)
        return False


def _export_html_report(rows, path, meta=None, statistics=None, recommendations=None):
    """
    Generates a self-contained HTML report with embedded CSS and vanilla JS.
    Includes: scan metadata, risk summary cards, security recommendations,
    sortable findings table with risk-coloured cells, and scan statistics.
    Returns True on success, False on OSError.
    """
    meta            = meta or {}
    statistics      = statistics or {}
    recommendations = recommendations or []

    # Risk summary cards
    risk_breakdown = statistics.get("risk_breakdown", {})
    risk_cards_html = ""
    for level in ["Critical", "High", "Medium", "Low", "Info", "Unknown"]:
        count = risk_breakdown.get(level, 0)
        if count:
            color = RISK_LEVEL_COLORS.get(level, "#94a3b8")
            risk_cards_html += (
                f'<div class="risk-card" style="border-color:{color}">'
                f'<span class="risk-count" style="color:{color}">{count}</span>'
                f'<span class="risk-label">{level}</span></div>'
            )

    # Recommendations
    rec_html = ""
    for rec in recommendations:
        css = ("rec-critical" if "[CRITICAL]" in rec else
               "rec-high"     if "[HIGH]"     in rec else
               "rec-medium"   if "[MEDIUM]"   in rec else
               "rec-low"      if "[LOW]"      in rec else "rec-info")
        rec_html += f'<div class="rec-item {css}">{rec}</div>\n'

    # Table rows — colour the Risk Level cell
    table_rows_html = ""
    for row in rows:
        level  = row.get("Risk Level", "")
        color  = RISK_LEVEL_COLORS.get(level, "#94a3b8")
        cells  = ""
        for col in REPORT_COLUMNS:
            val = str(row.get(col, "") or "")
            if col == "Risk Level" and val:
                cells += (f'<td style="color:{color};font-weight:bold">{val}</td>')
            else:
                cells += f"<td>{val}</td>"
        table_rows_html += f"<tr>{cells}</tr>\n"

    # Statistics cards
    stats_html = ""
    if statistics:
        for label, value in [
            ("Ports Scanned",  statistics.get("total_scanned", "")),
            ("Open",           statistics.get("open_count", "")),
            ("Filtered",       statistics.get("filtered_count", "")),
            ("Closed",         statistics.get("closed_count", "")),
            ("Open %",         f'{statistics.get("open_pct", 0)}%'),
            ("Scan Rate",      f'{statistics.get("scan_rate", 0)} p/s'),
            ("Duration",       f'{statistics.get("duration", 0)}s'),
        ]:
            stats_html += (
                f'<div class="stat-card">'
                f'<span class="stat-value">{value}</span>'
                f'<span class="stat-label">{label}</span></div>'
            )

    col_headers = "".join(
        f'<th onclick="sortTable({i})">{c}</th>'
        for i, c in enumerate(REPORT_COLUMNS)
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Port Scanner Report — {meta.get('target','')}</title>
<style>
:root{{--bg:#0a0f1e;--panel:#0f172a;--widget:#1e293b;--accent:#38bdf8;
      --muted:#94a3b8;--text:#e2e8f0;--border:#334155}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--text);
     font-family:'Consolas','Courier New',monospace;padding:24px}}
h1{{color:var(--accent);font-size:1.8rem;margin-bottom:4px}}
h2{{color:var(--accent);font-size:.9rem;margin:24px 0 12px;
    text-transform:uppercase;letter-spacing:.1em}}
.subtitle{{color:var(--muted);font-size:.85rem;margin-bottom:20px}}
.meta-grid{{display:flex;flex-wrap:wrap;gap:20px;margin-bottom:20px}}
.meta-item{{color:var(--muted);font-size:.82rem}}
.meta-item span{{color:var(--text);font-weight:bold}}
.risk-cards,.stat-cards{{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:20px}}
.risk-card{{background:var(--panel);border:2px solid;border-radius:8px;
            padding:10px 18px;text-align:center;min-width:80px}}
.risk-count{{display:block;font-size:1.8rem;font-weight:bold}}
.risk-label{{display:block;font-size:.7rem;color:var(--muted);
             text-transform:uppercase;letter-spacing:.05em}}
.rec-item{{padding:7px 11px;border-radius:4px;margin-bottom:5px;
           font-size:.8rem;border-left:4px solid}}
.rec-critical{{background:#1a0505;border-color:#ef4444}}
.rec-high{{background:#1a0d05;border-color:#f97316}}
.rec-medium{{background:#1a1705;border-color:#eab308}}
.rec-low{{background:#051a0a;border-color:#22c55e}}
.rec-info{{background:#051217;border-color:#38bdf8}}
.stat-card{{background:var(--panel);border:1px solid var(--border);
            border-radius:8px;padding:9px 16px;text-align:center;min-width:90px}}
.stat-value{{display:block;font-size:1.3rem;font-weight:bold;color:var(--accent)}}
.stat-label{{display:block;font-size:.7rem;color:var(--muted);
             text-transform:uppercase;letter-spacing:.05em}}
.table-wrap{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:.78rem}}
th{{background:var(--panel);color:var(--accent);padding:7px 9px;
    text-align:left;cursor:pointer;border-bottom:2px solid var(--border);
    white-space:nowrap}}
th:hover{{background:var(--widget)}}
td{{padding:5px 9px;border-bottom:1px solid var(--border);
    max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
tr:hover td{{background:var(--widget)}}
.footer{{margin-top:28px;color:var(--muted);font-size:.72rem;text-align:center}}
</style>
</head>
<body>
<h1>🔍 Port Scanner Report</h1>
<p class="subtitle">Network Reconnaissance &amp; Threat Analysis</p>
<div class="meta-grid">
  <div class="meta-item">Target <span>{meta.get('target','')}</span></div>
  <div class="meta-item">Hostname <span>{meta.get('hostname','') or '—'}</span></div>
  <div class="meta-item">Scan Type <span>{meta.get('scan_type_label','')}</span></div>
  <div class="meta-item">Timestamp <span>{meta.get('timestamp','')}</span></div>
  <div class="meta-item">Duration <span>{meta.get('duration','')}s</span></div>
  <div class="meta-item">Findings <span>{len(rows)}</span></div>
</div>
<h2>Risk Summary</h2>
<div class="risk-cards">{risk_cards_html or '<p style="color:var(--muted)">No findings.</p>'}</div>
<h2>Security Recommendations</h2>
<div>{rec_html or '<p style="color:var(--muted)">No recommendations generated.</p>'}</div>
<h2>Statistics</h2>
<div class="stat-cards">{stats_html}</div>
<h2>Findings</h2>
<div class="table-wrap">
<table id="T">
  <thead><tr>{col_headers}</tr></thead>
  <tbody>{table_rows_html}</tbody>
</table>
</div>
<p class="footer">
  Generated by Python Port Scanner &nbsp;|&nbsp;
  Authorised security testing only &nbsp;|&nbsp; {meta.get('timestamp','')}
</p>
<script>
let d={{}};
function sortTable(c){{
  const t=document.getElementById('T');
  const r=Array.from(t.tBodies[0].rows);
  const a=d[c]!==true;d[c]=a;
  r.sort((x,y)=>{{
    const av=x.cells[c]?.textContent.trim()||'';
    const bv=y.cells[c]?.textContent.trim()||'';
    const an=parseFloat(av),bn=parseFloat(bv);
    if(!isNaN(an)&&!isNaN(bn))return a?an-bn:bn-an;
    return a?av.localeCompare(bv):bv.localeCompare(av);
  }});
  r.forEach(row=>t.tBodies[0].appendChild(row));
}}
</script>
</body>
</html>"""

    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return True
    except OSError as e:
        print(Fore.RED + f"Could not write {path}: {e}")
        log_error(f"Writing {path}", e)
        return False


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def _write_report_files(rows, meta=None, statistics=None, recommendations=None):
    """
    Writes rows to every supported format. Each format's failure is independent.
    Returns the list of paths written.
    """
    written_paths = []

    for export_fn, path in (
        (_export_csv_report,  REPORT_CSV_PATH),
        (_export_txt_report,  REPORT_TXT_PATH),
        (_export_json_report, REPORT_JSON_PATH),
    ):
        try:
            export_fn(rows, path)
            written_paths.append(path)
        except OSError as e:
            print(Fore.RED + f"Could not write {path}: {e}")
            log_error(f"Writing {path}", e)

    if _export_pdf_report(rows, REPORT_PDF_PATH):
        written_paths.append(REPORT_PDF_PATH)

    if _export_html_report(rows, REPORT_HTML_PATH, meta, statistics, recommendations):
        written_paths.append(REPORT_HTML_PATH)

    return written_paths


# ---------------------------------------------------------------------------
# Public export API
# ---------------------------------------------------------------------------

def export_report(scan_results, target, scan_type_label, timestamp, duration,
                   hostname=None, statistics=None, recommendations=None):
    """
    Builds report rows from scan_results and writes all formats.
    `statistics` and `recommendations` are embedded in the HTML report.
    Returns [] if scan_results is empty.
    """
    if not scan_results:
        print(Fore.YELLOW + "\nNo results found — no report files were created")
        logging.info("No results to export — report generation skipped")
        return []

    rows = _build_report_rows(
        scan_results, target, hostname, scan_type_label, timestamp, duration
    )
    meta = dict(target=target, hostname=hostname,
                scan_type_label=scan_type_label,
                timestamp=timestamp, duration=duration)

    written_paths = _write_report_files(rows, meta, statistics, recommendations)

    if written_paths:
        print(Fore.CYAN +
              f"\nReport saved as: {', '.join(written_paths)} "
              f"({len(scan_results)} result(s))")
        logging.info(f"Report exported to: {', '.join(written_paths)}")

    return written_paths


def export_single_format(scan_results, target, scan_type_label,
                          timestamp, duration, fmt, hostname=None,
                          statistics=None, recommendations=None):
    """
    Exports to one named format: 'csv', 'txt', 'json', 'pdf', or 'html'.
    Returns the path written, or None on failure.
    """
    if not scan_results:
        return None

    rows = _build_report_rows(
        scan_results, target, hostname, scan_type_label, timestamp, duration
    )
    meta = dict(target=target, hostname=hostname,
                scan_type_label=scan_type_label,
                timestamp=timestamp, duration=duration)

    dispatch = {
        "csv":  (_export_csv_report,  REPORT_CSV_PATH),
        "txt":  (_export_txt_report,  REPORT_TXT_PATH),
        "json": (_export_json_report, REPORT_JSON_PATH),
        "pdf":  (_export_pdf_report,  REPORT_PDF_PATH),
        "html": (_export_html_report, REPORT_HTML_PATH),
    }

    if fmt not in dispatch:
        logging.error(f"export_single_format: unknown format '{fmt}'")
        return None

    export_fn, path = dispatch[fmt]
    try:
        if fmt == "html":
            ok = export_fn(rows, path, meta, statistics, recommendations)
        elif fmt == "pdf":
            ok = export_fn(rows, path)
        else:
            export_fn(rows, path)
            ok = True
        if not ok:
            return None
        logging.info(f"Single-format export: {path}")
        return path
    except OSError as e:
        log_error(f"export_single_format({fmt})", e)
        return None
