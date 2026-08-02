"""
portscanner/gui/app.py

Tkinter front-end for the SentinelShield Security Console.

Phase 9 additions (on top of the Phase 5-8 foundation):
  - Scan preset dropdown (Common / Extended / Full / Custom)
  - Risk column in the results Treeview, colour-coded by severity
  - Recommendations panel (collapsible, same pattern as console)
  - Risk + statistics fields in the Scan Summary panel
  - History browser (Toplevel window, load / delete past scans)
  - HTML added to the per-format export buttons

Thread-safety: unchanged from Phase 5. Background thread → queue → main thread only.
"""

import queue
import sys
import threading
import time
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox

from portscanner.core.tcp_scan import tcp_connect_scan
from portscanner.core.udp_scan import udp_scan
from portscanner.core.syn_scan import syn_scan
from portscanner.core.engine import run_threaded_scan
from portscanner.utils.validation import (
    resolve_target, describe_target, reverse_dns_lookup,
    validate_port_range, validate_timeout, validate_thread_count,
    check_raw_socket_privileges,
)
from portscanner.reporting.reports import export_report, export_single_format
from portscanner.logs.logger import log_scan_started, log_scan_completed, log_error
from portscanner.analysis.risk import (
    enrich_with_risk, generate_recommendations, risk_summary,
)
from portscanner.analysis.statistics import compute_statistics
from portscanner.history.store import save_scan, list_scans, load_scan, delete_scan
from portscanner.config.settings import (
    SCAN_RESULTS_TXT_PATH, TCP_CONNECT_TIMEOUT,
    RAW_PACKET_TIMEOUT, DEFAULT_MAX_WORKERS, SCAN_PRESETS,
)
from portscanner.config.port_risk import RISK_LEVEL_COLORS


# ─────────────────────────────────────────────────────────────────────────────
# Theme / palette  (unchanged from Phase 5)
# ─────────────────────────────────────────────────────────────────────────────

BG_DEEP     = "#0a0f1e"
BG_PANEL    = "#0f172a"
BG_WIDGET   = "#1e293b"
ACCENT_BLUE = "#38bdf8"
ACCENT_GREEN = "#22c55e"
ACCENT_RED  = "#f87171"
ACCENT_GOLD = "#fbbf24"
FG_PRIMARY  = "#e2e8f0"
FG_MUTED    = "#94a3b8"
FG_CONSOLE  = "#00ff41"
FONT_TITLE  = ("Consolas", 22, "bold")
FONT_HEAD   = ("Consolas", 11, "bold")
FONT_BODY   = ("Consolas", 10)
FONT_SMALL  = ("Consolas", 9)
FONT_TABLE  = ("Consolas", 9)


# ─────────────────────────────────────────────────────────────────────────────
# Scan-function dispatch
# ─────────────────────────────────────────────────────────────────────────────

SCAN_FUNCTIONS_BY_LABEL = {
    "TCP Recon Scan":   tcp_connect_scan,
    "UDP Recon Scan":   udp_scan,
    "Stealth SYN Scan": syn_scan,
}


# ─────────────────────────────────────────────────────────────────────────────
# Thread-safe message queue
# ─────────────────────────────────────────────────────────────────────────────

_scan_queue = queue.Queue()
_last_scan_results = []
_last_scan_meta    = {}
_last_scan_stats   = {}
_last_scan_recs    = []


# ─────────────────────────────────────────────────────────────────────────────
# ttk style configuration  (unchanged from Phase 5)
# ─────────────────────────────────────────────────────────────────────────────

def _configure_style(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=BG_PANEL, foreground=FG_PRIMARY,
                    font=FONT_BODY, bordercolor=BG_WIDGET, focuscolor=ACCENT_BLUE)
    style.configure("TFrame", background=BG_PANEL)
    style.configure("TLabel", background=BG_PANEL, foreground=FG_PRIMARY, font=FONT_BODY)
    style.configure("Muted.TLabel", background=BG_PANEL, foreground=FG_MUTED, font=FONT_SMALL)
    style.configure("TEntry", fieldbackground=BG_WIDGET, foreground=FG_PRIMARY,
                    insertcolor=FG_PRIMARY, bordercolor=ACCENT_BLUE, font=FONT_BODY)
    style.map("TEntry", bordercolor=[("focus", ACCENT_BLUE), ("!focus", BG_WIDGET)])
    style.configure("TCombobox", fieldbackground=BG_WIDGET, background=BG_WIDGET,
                    foreground=FG_PRIMARY, arrowcolor=ACCENT_BLUE,
                    bordercolor=BG_WIDGET, font=FONT_BODY)
    style.map("TCombobox",
              fieldbackground=[("readonly", BG_WIDGET)],
              foreground=[("readonly", FG_PRIMARY)],
              selectbackground=[("readonly", BG_WIDGET)],
              selectforeground=[("readonly", FG_PRIMARY)])
    style.configure("Accent.TButton", background=ACCENT_BLUE, foreground="#000000",
                    font=("Consolas", 12, "bold"), borderwidth=0, padding=(20, 10))
    style.map("Accent.TButton",
              background=[("disabled", BG_WIDGET), ("active", "#7dd3fc")],
              foreground=[("disabled", FG_MUTED)])
    style.configure("Export.TButton", background=BG_WIDGET, foreground=ACCENT_BLUE,
                    font=FONT_SMALL, borderwidth=1, padding=(8, 4))
    style.map("Export.TButton",
              background=[("active", "#1e3a4a"), ("disabled", BG_PANEL)],
              foreground=[("disabled", FG_MUTED)])
    style.configure("History.TButton", background=BG_WIDGET, foreground=ACCENT_GOLD,
                    font=FONT_SMALL, borderwidth=1, padding=(8, 4))
    style.map("History.TButton",
              background=[("active", "#2a1e00")],
              foreground=[("disabled", FG_MUTED)])
    style.layout("Horizontal.Scan.TProgressbar",
                 style.layout("Horizontal.TProgressbar"))
    style.configure("Horizontal.Scan.TProgressbar",
                    troughcolor=BG_WIDGET, background=ACCENT_BLUE,
                    bordercolor=BG_WIDGET, lightcolor=ACCENT_BLUE,
                    darkcolor=ACCENT_BLUE, thickness=14)
    style.configure("TSeparator", background=BG_WIDGET)
    style.configure("Results.Treeview", background=BG_WIDGET, foreground=FG_PRIMARY,
                    fieldbackground=BG_WIDGET, rowheight=22, font=FONT_TABLE,
                    bordercolor=BG_WIDGET, borderwidth=0)
    style.configure("Results.Treeview.Heading", background=BG_PANEL,
                    foreground=ACCENT_BLUE, font=("Consolas", 9, "bold"),
                    relief="flat", borderwidth=0)
    style.map("Results.Treeview",
              background=[("selected", "#1e3a5f")], foreground=[("selected", FG_PRIMARY)])
    style.map("Results.Treeview.Heading", background=[("active", BG_WIDGET)])


# ─────────────────────────────────────────────────────────────────────────────
# Queue processing
# ─────────────────────────────────────────────────────────────────────────────

def _process_queue():
    try:
        for _ in range(50):
            msg = _scan_queue.get_nowait()
            _handle_message(msg)
    except queue.Empty:
        pass
    if scan_button["state"] == "disabled":
        root.after(100, _process_queue)


def _handle_message(msg):
    kind = msg["type"]
    if kind == "LOG":
        _console_append(msg["text"])
    elif kind == "RESULT":
        _table_add_row(msg["data"])
        _console_append(_format_result_line(msg["data"]))
    elif kind == "PROGRESS":
        completed, total = msg["completed"], msg["total"]
        pct = int(completed / total * 100)
        progress_var.set(pct)
        progress_label_var.set(f"{pct}%  ({completed}/{total} ports)")
        status_var.set(f"Scanning…  {completed}/{total} ports")
    elif kind == "DONE":
        _on_scan_done(msg)
    elif kind == "ERROR":
        _console_append(f"[!] {msg['text']}")
        status_var.set("Error during scan — see console")
        _set_scanning(False)


def _format_result_line(result):
    risk  = result.get("risk_level", "")
    port  = result.get("port", "")
    stype = result.get("scan_type", "")
    svc   = result.get("service", "")
    bnr   = result.get("banner", "")
    line  = f"[{result.get('status','').upper()}] Port {port} ({stype})"
    if risk:
        line += f"  [{risk}]"
    if svc:
        line += f"  |  {svc}"
    if bnr:
        line += f"\n    Banner: {bnr[:80].replace(chr(13)+chr(10),' ')}"
    return line


def _on_scan_done(msg):
    global _last_scan_results, _last_scan_meta, _last_scan_stats, _last_scan_recs

    raw_results = msg["results"]
    meta        = msg["meta"]

    # Enrich with risk, compute stats & recommendations
    enriched   = enrich_with_risk(raw_results)
    stats      = compute_statistics(enriched, meta["start_port"],
                                    meta["end_port"], meta["duration"])
    recs       = generate_recommendations(enriched)

    _last_scan_results = enriched
    _last_scan_meta    = meta
    _last_scan_stats   = stats
    _last_scan_recs    = recs

    # Re-populate table with enriched rows (risk column now filled)
    _table_clear()
    for r in enriched:
        _table_add_row(r)

    _update_recommendations(recs)
    _update_summary(enriched, meta, stats)
    _set_export_buttons("normal")
    _set_scanning(False)

    export_report(
        enriched,
        target          = meta["target"],
        scan_type_label = meta["scan_type_label"],
        timestamp       = meta["timestamp"],
        duration        = meta["duration"],
        hostname        = meta.get("hostname"),
        statistics      = stats,
        recommendations = recs,
    )

    save_scan(enriched, meta, stats, recs)

    count = len(enriched)
    dur   = meta["duration"]
    status_var.set(f"Scan complete — {count} result(s) in {dur:.2f}s")
    _console_append(
        f"\n{'─'*55}\n"
        f"Scan completed  |  {count} result(s)  |  {dur:.2f}s\n"
        f"Reports: CSV / TXT / JSON / PDF / HTML\n"
        f"Scan saved to history.\n"
    )
    log_scan_completed(meta["target"], meta["scan_type_label"], dur, count)


# ─────────────────────────────────────────────────────────────────────────────
# Background scan thread
# ─────────────────────────────────────────────────────────────────────────────

def _scan_thread_main(target, start_port, end_port, scan_func,
                       scan_type_label, timeout, thread_count,
                       hostname, timestamp, started_at_perf):
    def on_result(result):
        _scan_queue.put({"type": "RESULT", "data": result})

    def on_progress(completed, total):
        _scan_queue.put({"type": "PROGRESS", "completed": completed, "total": total})

    try:
        results = run_threaded_scan(
            target, start_port, end_port, scan_func,
            max_workers=thread_count, timeout=timeout,
            on_result=on_result, on_progress=on_progress,
        )
    except Exception as e:
        _scan_queue.put({"type": "ERROR", "text": str(e)})
        log_error("Background scan thread", e)
        return

    duration = time.perf_counter() - started_at_perf
    _scan_queue.put({
        "type": "DONE",
        "results": results,
        "meta": {
            "target":          target,
            "hostname":        hostname,
            "scan_type_label": scan_type_label,
            "timestamp":       timestamp,
            "duration":        round(duration, 2),
            "start_port":      start_port,
            "end_port":        end_port,
        },
    })


# ─────────────────────────────────────────────────────────────────────────────
# Preset handler
# ─────────────────────────────────────────────────────────────────────────────

def _on_preset_selected(event=None):
    """Auto-fills Start/End Port fields when a preset (other than Custom) is chosen."""
    label = preset_var.get()
    ports = SCAN_PRESETS.get(label)
    if ports is None:
        # Custom — unlock the port fields for manual entry
        start_port_entry.configure(state="normal")
        end_port_entry.configure(state="normal")
        start_port_entry.delete(0, "end")
        end_port_entry.delete(0, "end")
    else:
        start_port_entry.configure(state="normal")
        end_port_entry.configure(state="normal")
        start_port_entry.delete(0, "end"); start_port_entry.insert(0, str(ports[0]))
        end_port_entry.delete(0, "end");   end_port_entry.insert(0, str(ports[1]))
        # Lock the fields so the user can see the values but not accidentally
        # change them (they can always switch back to Custom to edit manually)
        start_port_entry.configure(state="readonly")
        end_port_entry.configure(state="readonly")


# ─────────────────────────────────────────────────────────────────────────────
# start_scan
# ─────────────────────────────────────────────────────────────────────────────

def start_scan():
    target_input = target_entry.get().strip()
    try:
        target = resolve_target(target_input)
    except ValueError as e:
        messagebox.showerror("Invalid Target", str(e))
        log_error("Target validation", e)
        return

    # Temporarily unlock port fields so we can read their values
    start_port_entry.configure(state="normal")
    end_port_entry.configure(state="normal")
    sp_val = start_port_entry.get().strip()
    ep_val = end_port_entry.get().strip()
    # Restore readonly state if preset is active
    _on_preset_selected()

    try:
        start_port, end_port = validate_port_range(sp_val, ep_val)
    except ValueError as e:
        messagebox.showerror("Invalid Port Range", str(e))
        log_error("Port range validation", e)
        return

    scan_label = scan_type_var.get()
    scan_func  = SCAN_FUNCTIONS_BY_LABEL.get(scan_label)
    if scan_func is None:
        messagebox.showerror("Unknown Scan Type", f"Unknown: {scan_label}")
        return

    if scan_func in (udp_scan, syn_scan) and not check_raw_socket_privileges():
        msg = (f"{scan_label} requires raw socket access.\n"
               "Re-run as Administrator (Windows) or with sudo (Linux/macOS).")
        messagebox.showerror("Insufficient Privileges", msg)
        log_error("Privilege check", scan_label)
        return

    default_timeout = (TCP_CONNECT_TIMEOUT if scan_func is tcp_connect_scan
                       else RAW_PACKET_TIMEOUT)
    try:
        timeout = validate_timeout(timeout_entry.get().strip(), default=default_timeout)
    except ValueError as e:
        messagebox.showerror("Invalid Timeout", str(e))
        return

    try:
        thread_count = validate_thread_count(threads_entry.get().strip(),
                                              default=DEFAULT_MAX_WORKERS)
    except ValueError as e:
        messagebox.showerror("Invalid Thread Count", str(e))
        return

    _table_clear()
    _console_clear()
    _summary_clear()
    _recs_clear()
    _set_export_buttons("disabled")
    _set_scanning(True)
    progress_var.set(0)
    progress_label_var.set("0%  (0/0 ports)")

    scan_type_label = scan_label.split()[0].upper()
    hostname        = reverse_dns_lookup(target)
    timestamp       = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    started_at_perf = time.perf_counter()

    open(SCAN_RESULTS_TXT_PATH, "w").close()
    log_scan_started(target, scan_type_label, start_port, end_port)

    _console_append(
        f"{'─'*55}\n"
        f"Port Scanner Activated\n"
        f"{'─'*55}\n"
        f"Target     : {describe_target(target_input, target)}\n"
        f"Reverse DNS: {hostname or 'no PTR record'}\n"
        f"Scan Mode  : {scan_label}\n"
        f"Port Range : {start_port} – {end_port}  ({end_port-start_port+1} ports)\n"
        f"Timeout    : {timeout}s   Threads: {thread_count}\n"
        f"{'─'*55}\n"
    )
    status_var.set(f"Scanning {target}  |  {end_port-start_port+1} ports  |  {scan_label}")

    thread = threading.Thread(
        target=_scan_thread_main,
        args=(target, start_port, end_port, scan_func,
              scan_type_label, timeout, thread_count,
              hostname, timestamp, started_at_perf),
        daemon=True,
    )
    thread.start()
    root.after(100, _process_queue)


# ─────────────────────────────────────────────────────────────────────────────
# Export button handlers
# ─────────────────────────────────────────────────────────────────────────────

def _export(fmt):
    if not _last_scan_results:
        messagebox.showinfo("No Results", "Run a scan first.")
        return
    path = export_single_format(
        _last_scan_results,
        target          = _last_scan_meta.get("target", ""),
        scan_type_label = _last_scan_meta.get("scan_type_label", ""),
        timestamp       = _last_scan_meta.get("timestamp", ""),
        duration        = _last_scan_meta.get("duration", 0),
        hostname        = _last_scan_meta.get("hostname"),
        statistics      = _last_scan_stats,
        recommendations = _last_scan_recs,
        fmt             = fmt,
    )
    if path:
        messagebox.showinfo("Exported", f"Saved to {path}")
    else:
        messagebox.showerror("Export Failed",
                             f"Could not write {fmt.upper()} report.\n"
                             "Check scanner.log for details.")


# ─────────────────────────────────────────────────────────────────────────────
# History browser
# ─────────────────────────────────────────────────────────────────────────────

def _open_history():
    """Opens a simple Toplevel window listing past scans."""
    scans = list_scans()

    win = tk.Toplevel(root)
    win.title("Scan History")
    win.geometry("750x420")
    win.configure(bg=BG_DEEP)
    win.grab_set()

    tk.Label(win, text="Scan History", font=FONT_HEAD,
             fg=ACCENT_GOLD, bg=BG_DEEP).pack(pady=(12, 4))
    tk.Label(win, text="Double-click a row to load it into the main window",
             font=FONT_SMALL, fg=FG_MUTED, bg=BG_DEEP).pack(pady=(0, 8))

    cols = ("Timestamp", "Target", "Type", "Findings")
    tree = ttk.Treeview(win, columns=cols, show="headings",
                        style="Results.Treeview", height=14)
    col_w = {"Timestamp": 160, "Target": 200, "Type": 80, "Findings": 80}
    for c in cols:
        tree.heading(c, text=c)
        tree.column(c, width=col_w[c], anchor="w")
    tree.pack(fill="both", expand=True, padx=12, pady=4)

    # Map iid → filename for load/delete
    iid_to_file: dict[str, str] = {}
    for s in scans:
        iid = tree.insert("", "end", values=(
            s["timestamp"], s["target"], s["scan_type"], s["result_count"]
        ))
        iid_to_file[iid] = s["filename"]

    btn_frame = ttk.Frame(win)
    btn_frame.pack(pady=8)

    def load_selected():
        sel = tree.selection()
        if not sel:
            return
        filename = iid_to_file[sel[0]]
        data = load_scan(filename)
        if not data:
            messagebox.showerror("Load Failed", f"Could not load {filename}", parent=win)
            return
        # Populate main window
        _table_clear()
        for r in data.get("results", []):
            _table_add_row(r)
        _update_recommendations(data.get("recommendations", []))
        meta  = data.get("meta", {})
        stats = data.get("statistics", {})
        _update_summary(data.get("results", []), meta, stats)
        global _last_scan_results, _last_scan_meta, _last_scan_stats, _last_scan_recs
        _last_scan_results = data.get("results", [])
        _last_scan_meta    = meta
        _last_scan_stats   = stats
        _last_scan_recs    = data.get("recommendations", [])
        _set_export_buttons("normal")
        status_var.set(f"Loaded history: {meta.get('target','')}  "
                       f"({meta.get('timestamp','')})")
        win.destroy()

    def delete_selected():
        sel = tree.selection()
        if not sel:
            return
        filename = iid_to_file[sel[0]]
        if messagebox.askyesno("Delete", f"Delete {filename}?", parent=win):
            delete_scan(filename)
            tree.delete(sel[0])
            del iid_to_file[sel[0]]

    tree.bind("<Double-1>", lambda _e: load_selected())

    ttk.Button(btn_frame, text="Load Selected", style="Export.TButton",
               command=load_selected).pack(side="left", padx=6)
    ttk.Button(btn_frame, text="Delete Selected", style="Export.TButton",
               command=delete_selected).pack(side="left", padx=6)
    ttk.Button(btn_frame, text="Close", style="Export.TButton",
               command=win.destroy).pack(side="left", padx=6)

    if not scans:
        tree.insert("", "end", values=("No history yet", "", "", ""))


# ─────────────────────────────────────────────────────────────────────────────
# Search / filter
# ─────────────────────────────────────────────────────────────────────────────

_all_row_ids: list = []


def _apply_filter(*_):
    term = search_var.get().lower().strip()
    for iid in _all_row_ids:
        try:
            values = results_tree.item(iid, "values")
        except tk.TclError:
            continue
        visible = not term or any(term in str(v).lower() for v in values)
        if visible:
            results_tree.reattach(iid, "", "end")
        else:
            results_tree.detach(iid)


# ─────────────────────────────────────────────────────────────────────────────
# Widget-update helpers
# ─────────────────────────────────────────────────────────────────────────────

# Status colours for result status (Open / Closed / Filtered …)
_STATUS_TAG_COLORS = {
    "Open":          ACCENT_GREEN,
    "Closed":        ACCENT_RED,
    "Filtered":      ACCENT_GOLD,
    "Open|Filtered": ACCENT_GOLD,
    "Unknown":       FG_MUTED,
}


def _table_add_row(result):
    status    = result.get("status", "")
    risk_lv   = result.get("risk_level", "")
    risk_col  = RISK_LEVEL_COLORS.get(risk_lv, FG_MUTED) if risk_lv else FG_MUTED
    values = (
        result.get("port", ""),
        status,
        result.get("scan_type", ""),
        result.get("service", ""),
        result.get("banner", "")[:80],
        risk_lv,
    )
    status_tag = status.lower().replace("|", "_")
    risk_tag   = f"risk_{risk_lv.lower()}" if risk_lv else "risk_unknown"
    iid = results_tree.insert("", "end", values=values,
                               tags=(status_tag, risk_tag))
    _all_row_ids.append(iid)

    term = search_var.get().lower().strip()
    if term and not any(term in str(v).lower() for v in values):
        results_tree.detach(iid)


def _table_clear():
    for iid in list(results_tree.get_children()):
        results_tree.delete(iid)
    for iid in _all_row_ids:
        try:
            results_tree.delete(iid)
        except tk.TclError:
            pass
    _all_row_ids.clear()


def _console_append(text):
    console_box.configure(state="normal")
    console_box.insert("end", text + "\n")
    console_box.configure(state="disabled")
    console_box.see("end")


def _console_clear():
    console_box.configure(state="normal")
    console_box.delete("1.0", "end")
    console_box.configure(state="disabled")


def _recs_clear():
    recs_box.configure(state="normal")
    recs_box.delete("1.0", "end")
    recs_box.configure(state="disabled")


def _update_recommendations(recs):
    recs_box.configure(state="normal")
    recs_box.delete("1.0", "end")
    for i, rec in enumerate(recs, 1):
        recs_box.insert("end", f"{i:>2}. {rec}\n")
    recs_box.configure(state="disabled")


def _summary_clear():
    for var in (sum_target_var, sum_type_var, sum_duration_var,
                sum_open_var, sum_filtered_var, sum_closed_var,
                sum_total_var, sum_rate_var, sum_risk_var):
        var.set("—")


def _update_summary(results, meta, stats):
    statuses  = [r.get("status", "") for r in results]
    sum_target_var.set(meta.get("target", "—"))
    sum_type_var.set(meta.get("scan_type_label", "—"))
    sum_duration_var.set(f"{meta.get('duration', 0):.2f}s")
    sum_open_var.set(str(statuses.count("Open")))
    sum_filtered_var.set(
        str(statuses.count("Filtered") + statuses.count("Open|Filtered")))
    sum_closed_var.set(str(statuses.count("Closed")))
    sum_total_var.set(str(len(results)))
    if stats:
        sum_rate_var.set(f"{stats.get('scan_rate', 0)} p/s")
        rb = stats.get("risk_breakdown", {})
        parts = [f"{lvl}:{cnt}" for lvl, cnt in rb.items() if cnt]
        sum_risk_var.set("  ".join(parts) if parts else "—")


def _set_scanning(is_scanning):
    state = "disabled" if is_scanning else "normal"
    scan_button.configure(state=state)
    for widget in _form_inputs:
        widget.configure(state=state)
    # Restore readonly state of preset-locked port fields
    if not is_scanning:
        _on_preset_selected()


def _set_export_buttons(state):
    for btn in _export_buttons:
        btn.configure(state=state)


# ─────────────────────────────────────────────────────────────────────────────
# Window construction
# ─────────────────────────────────────────────────────────────────────────────

root = tk.Tk()
root.title("SentinelShield Security Console")
root.geometry("1150x860")
root.minsize(900, 720)
root.configure(bg=BG_DEEP)

_configure_style(root)

# ── Title bar ────────────────────────────────────────────────────────────────
title_frame = ttk.Frame(root)
title_frame.pack(fill="x", padx=24, pady=(18, 4))

tk.Label(title_frame, text="SentinelShield",
         font=FONT_TITLE, fg=ACCENT_BLUE, bg=BG_DEEP).pack(side="left")
tk.Label(title_frame,
         text="Network Reconnaissance & Threat Analysis Framework",
         font=FONT_SMALL, fg=FG_MUTED, bg=BG_DEEP).pack(
         side="left", padx=(16, 0), pady=(8, 0))
ttk.Button(title_frame, text="📋 History", style="History.TButton",
           command=_open_history).pack(side="right", padx=4)

ttk.Separator(root, orient="horizontal").pack(fill="x", padx=24, pady=(4, 10))


# ── Input form ───────────────────────────────────────────────────────────────
_form_inputs = []

form_frame = ttk.Frame(root)
form_frame.pack(fill="x", padx=24, pady=(0, 6))


def _labelled_entry(parent, label, width, row, col, placeholder=""):
    ttk.Label(parent, text=label).grid(
        row=row, column=col, sticky="w", padx=(0, 6), pady=4)
    var   = tk.StringVar(value=placeholder)
    entry = ttk.Entry(parent, textvariable=var, width=width)
    entry.grid(row=row, column=col + 1, sticky="ew", padx=(0, 18), pady=4)
    _form_inputs.append(entry)
    return entry, var


# Row 0: Target + Scan Module
target_entry, _ = _labelled_entry(form_frame, "Target", 28, 0, 0)

ttk.Label(form_frame, text="Scan Module").grid(
    row=0, column=2, sticky="w", padx=(0, 6), pady=4)
scan_type_var = tk.StringVar()
scan_dropdown = ttk.Combobox(form_frame, textvariable=scan_type_var,
                              values=list(SCAN_FUNCTIONS_BY_LABEL),
                              state="readonly", width=22)
scan_dropdown.current(0)
scan_dropdown.grid(row=0, column=3, sticky="ew", padx=(0, 18), pady=4)
_form_inputs.append(scan_dropdown)

# Row 1: Preset + optional overrides
ttk.Label(form_frame, text="Preset").grid(
    row=1, column=0, sticky="w", padx=(0, 6), pady=4)
preset_var = tk.StringVar()
preset_dropdown = ttk.Combobox(form_frame, textvariable=preset_var,
                                values=list(SCAN_PRESETS), state="readonly", width=24)
preset_dropdown.current(0)
preset_dropdown.grid(row=1, column=1, sticky="ew", padx=(0, 18), pady=4)
preset_dropdown.bind("<<ComboboxSelected>>", _on_preset_selected)
_form_inputs.append(preset_dropdown)

start_port_entry, _ = _labelled_entry(form_frame, "Start Port", 8, 1, 2)
end_port_entry,   _ = _labelled_entry(form_frame, "End Port",   8, 1, 4)

# Row 2: Timeout + Threads
timeout_entry, _ = _labelled_entry(form_frame, "Timeout (s)", 8, 2, 0, "")
threads_entry, _ = _labelled_entry(form_frame, "Threads",     8, 2, 2, "")
ttk.Label(form_frame, text="Leave blank for defaults",
          style="Muted.TLabel").grid(row=2, column=4, sticky="w", pady=4)

# Apply default preset
_on_preset_selected()

# ── Scan button ───────────────────────────────────────────────────────────────
scan_button = ttk.Button(root, text="INITIATE SCAN",
                          style="Accent.TButton", command=start_scan)
scan_button.pack(pady=(6, 10))

# ── Progress bar ──────────────────────────────────────────────────────────────
progress_frame = ttk.Frame(root)
progress_frame.pack(fill="x", padx=24, pady=(0, 8))

progress_var = tk.IntVar(value=0)
progress_bar = ttk.Progressbar(progress_frame, variable=progress_var,
                                maximum=100, mode="determinate",
                                style="Scan.TProgressbar", length=800)
progress_bar.pack(side="left", fill="x", expand=True)

progress_label_var = tk.StringVar(value="0%")
ttk.Label(progress_frame, textvariable=progress_label_var,
          font=FONT_SMALL, foreground=ACCENT_BLUE,
          background=BG_DEEP).pack(side="left", padx=(10, 0))


# ── Main content: results table + summary panel ───────────────────────────────
content_frame = ttk.Frame(root)
content_frame.pack(fill="both", expand=True, padx=24, pady=(0, 4))
content_frame.columnconfigure(0, weight=1)
content_frame.columnconfigure(1, weight=0)
content_frame.rowconfigure(0, weight=1)

# ── Results table ─────────────────────────────────────────────────────────────
table_frame = ttk.Frame(content_frame)
table_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
table_frame.rowconfigure(1, weight=1)
table_frame.columnconfigure(0, weight=1)

search_bar = ttk.Frame(table_frame)
search_bar.grid(row=0, column=0, sticky="ew", pady=(0, 4))

ttk.Label(search_bar, text="Filter results:").pack(side="left", padx=(0, 8))
search_var = tk.StringVar()
search_var.trace_add("write", _apply_filter)
search_entry = ttk.Entry(search_bar, textvariable=search_var, width=28)
search_entry.pack(side="left")
ttk.Label(search_bar, text="(port, status, service, risk…)",
          style="Muted.TLabel").pack(side="left", padx=(8, 0))
ttk.Label(search_bar, text="Results", font=FONT_HEAD,
          foreground=ACCENT_BLUE).pack(side="right")

# Phase 9: Risk column added to the table
TABLE_COLS = ("Port", "Status", "Type", "Service", "Banner", "Risk")
results_tree = ttk.Treeview(table_frame, columns=TABLE_COLS,
                             show="headings", style="Results.Treeview",
                             selectmode="browse")
results_tree.grid(row=1, column=0, sticky="nsew")

_col_widths = {"Port": 55, "Status": 95, "Type": 55,
               "Service": 110, "Banner": 350, "Risk": 90}
for col in TABLE_COLS:
    results_tree.heading(col, text=col)
    results_tree.column(col, width=_col_widths[col], minwidth=40, anchor="w")

# Status colour tags
for status_key, colour in _STATUS_TAG_COLORS.items():
    results_tree.tag_configure(
        status_key.lower().replace("|", "_"), foreground=colour)

# Risk colour tags (Phase 9)
for level, colour in RISK_LEVEL_COLORS.items():
    results_tree.tag_configure(f"risk_{level.lower()}", foreground=colour)

tree_vsb = ttk.Scrollbar(table_frame, orient="vertical",
                          command=results_tree.yview)
tree_vsb.grid(row=1, column=1, sticky="ns")
results_tree.configure(yscrollcommand=tree_vsb.set)

tree_hsb = ttk.Scrollbar(table_frame, orient="horizontal",
                          command=results_tree.xview)
tree_hsb.grid(row=2, column=0, sticky="ew")
results_tree.configure(xscrollcommand=tree_hsb.set)


# ── Summary panel ─────────────────────────────────────────────────────────────
summary_frame = ttk.Frame(content_frame, width=220)
summary_frame.grid(row=0, column=1, sticky="ns")
summary_frame.pack_propagate(False)

tk.Label(summary_frame, text="Scan Summary",
         font=FONT_HEAD, fg=ACCENT_BLUE, bg=BG_PANEL).pack(pady=(10, 6))
ttk.Separator(summary_frame, orient="horizontal").pack(fill="x", padx=8)


def _summary_row(parent, label):
    f = ttk.Frame(parent)
    f.pack(fill="x", padx=12, pady=2)
    ttk.Label(f, text=label, style="Muted.TLabel",
              width=10, anchor="w").pack(side="left")
    var = tk.StringVar(value="—")
    ttk.Label(f, textvariable=var, font=FONT_SMALL,
              foreground=FG_PRIMARY).pack(side="left")
    return var


sum_target_var   = _summary_row(summary_frame, "Target")
sum_type_var     = _summary_row(summary_frame, "Scan Type")
sum_duration_var = _summary_row(summary_frame, "Duration")
sum_rate_var     = _summary_row(summary_frame, "Rate")

ttk.Separator(summary_frame, orient="horizontal").pack(fill="x", padx=8, pady=4)

sum_open_var     = _summary_row(summary_frame, "Open")
sum_filtered_var = _summary_row(summary_frame, "Filtered")
sum_closed_var   = _summary_row(summary_frame, "Closed")
sum_total_var    = _summary_row(summary_frame, "Total")
sum_risk_var     = _summary_row(summary_frame, "Risks")

ttk.Separator(summary_frame, orient="horizontal").pack(fill="x", padx=8, pady=6)

tk.Label(summary_frame, text="Export",
         font=FONT_HEAD, fg=ACCENT_BLUE, bg=BG_PANEL).pack(pady=(0, 4))

_export_buttons = []
for fmt_label, fmt_key in (("CSV", "csv"), ("TXT", "txt"),
                             ("JSON", "json"), ("PDF", "pdf"), ("HTML", "html")):
    btn = ttk.Button(summary_frame, text=f"Export {fmt_label}",
                     style="Export.TButton",
                     command=lambda k=fmt_key: _export(k))
    btn.pack(fill="x", padx=12, pady=2)
    btn.configure(state="disabled")
    _export_buttons.append(btn)


# ── Recommendations panel (Phase 9 addition) ─────────────────────────────────
recs_label = tk.Label(root, text="▸  Security Recommendations",
                       font=FONT_BODY, fg=ACCENT_GOLD, bg=BG_DEEP, cursor="hand2")
recs_label.pack(anchor="w", padx=26, pady=(4, 0))

recs_frame = ttk.Frame(root)
recs_frame.pack(fill="x", padx=24, pady=(2, 2))

recs_box = tk.Text(recs_frame, height=5, bg=BG_PANEL, fg=ACCENT_GOLD,
                    insertbackground=FG_PRIMARY, font=FONT_SMALL,
                    state="disabled", relief="flat", wrap="word")
recs_box.pack(side="left", fill="x", expand=True)

recs_vsb = ttk.Scrollbar(recs_frame, orient="vertical", command=recs_box.yview)
recs_vsb.pack(side="right", fill="y")
recs_box.configure(yscrollcommand=recs_vsb.set)

_recs_visible = True


def _toggle_recs(_event=None):
    global _recs_visible
    _recs_visible = not _recs_visible
    if _recs_visible:
        recs_frame.pack(fill="x", padx=24, pady=(2, 2))
        recs_label.configure(text="▸  Security Recommendations")
    else:
        recs_frame.pack_forget()
        recs_label.configure(text="▹  Security Recommendations  (click to expand)")


recs_label.bind("<Button-1>", _toggle_recs)


# ── Console panel ─────────────────────────────────────────────────────────────
console_label = tk.Label(root, text="▸  Console Output",
                          font=FONT_BODY, fg=FG_MUTED, bg=BG_DEEP, cursor="hand2")
console_label.pack(anchor="w", padx=26, pady=(2, 0))

console_frame = ttk.Frame(root)
console_frame.pack(fill="x", padx=24, pady=(2, 4))

console_box = tk.Text(console_frame, height=6, bg=BG_DEEP, fg=FG_CONSOLE,
                       insertbackground=FG_PRIMARY, font=FONT_SMALL,
                       state="disabled", relief="flat", wrap="none")
console_box.pack(side="left", fill="x", expand=True)

con_vsb = ttk.Scrollbar(console_frame, orient="vertical", command=console_box.yview)
con_vsb.pack(side="right", fill="y")
console_box.configure(yscrollcommand=con_vsb.set)

_console_visible = True


def _toggle_console(_event=None):
    global _console_visible
    _console_visible = not _console_visible
    if _console_visible:
        console_frame.pack(fill="x", padx=24, pady=(2, 4))
        console_label.configure(text="▸  Console Output")
    else:
        console_frame.pack_forget()
        console_label.configure(text="▹  Console Output  (click to expand)")


console_label.bind("<Button-1>", _toggle_console)


# ── Status bar ────────────────────────────────────────────────────────────────
status_var = tk.StringVar(value="SYSTEM STATUS : OPERATIONAL")
status_bar = tk.Label(root, textvariable=status_var, bd=1, relief="sunken",
                       anchor="w", bg="#111827", fg=ACCENT_GREEN,
                       font=FONT_SMALL, padx=12)
status_bar.pack(side="bottom", fill="x")


root.mainloop()
