# Contributing to portscanner

Thank you for your interest in contributing. This document explains how to get
started, what the project expects from contributors, and how pull requests are
reviewed.

---

## Code of Conduct

Be respectful, constructive, and professional. Contributions that improve the
project's functionality, documentation, or security are always welcome.

---

## Getting Started

```bash
# 1. Fork the repository on GitHub, then clone your fork
git clone https://github.com/YOUR_USERNAME/portscanner.git
cd portscanner

# 2. Create a virtual environment
python -m venv .venv
source .venv/bin/activate   # Linux / macOS
.venv\Scripts\activate      # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Create a feature branch
git checkout -b feature/my-improvement
```

---

## Project Structure

Before contributing, read through the [Architecture section of the README](README.md#architecture)
and familiarise yourself with the module split:

| Module | Responsibility |
|---|---|
| `portscanner/config/settings.py` | All constants — add new ones here, never inline |
| `portscanner/core/` | Scanning logic only — no I/O, no UI |
| `portscanner/reporting/` | Report export — CSV, TXT, JSON, PDF |
| `portscanner/logs/` | Logging setup and lifecycle helpers |
| `portscanner/utils/` | Validation, DNS, privilege checks |
| `portscanner/gui/` | Tkinter presentation only — no scan logic |
| `portscanner/cli/` | CLI presentation only — no scan logic |

---

## Coding Standards

- **Python 3.10+** — use modern syntax (`match/case`, `|` union types, `pathlib`).
- **Docstrings** — every public function needs a docstring explaining *what* and *why*.
- **No magic numbers** — add constants to `config/settings.py`.
- **Thread safety** — the GUI's main thread must never be blocked by scan I/O.
  Use `_scan_queue.put(...)` from background threads and `_handle_message()` on the main thread.
- **No bare `except:`** — catch specific exceptions with meaningful error messages.
- **Imports** — follow the existing layered import graph; do not introduce circular imports.

---

## Testing

Before opening a pull request, verify that:

1. **Both entry points work:**
   ```bash
   python run_cli.py      # interactive TCP scan against localhost
   python run_gui.py      # GUI launches without errors
   ```

2. **All four report formats are written correctly** after a scan completes.

3. **The GUI stays responsive** during a scan — progress bar animates, window can be moved.

4. **Validation rejects bad input** — test empty target, invalid port range (letters, reversed
   range, out-of-range values).

If you have added or modified scanning logic, also test:

- TCP scan against `localhost` on a known-open port.
- Empty port range / no results path — no report files should be created.
- SYN / UDP scan (requires sudo / Administrator) if applicable.

---

## Pull Request Guidelines

- **One concern per PR** — a PR that adds OS fingerprinting should not also fix a typo
  in the README. Keep changes focused.
- **Describe the change** — the PR description should explain *what* changed, *why* it
  was needed, and *how* you tested it.
- **Update documentation** — if you add a feature, update the relevant section of
  `README.md` and the docstrings in the affected modules.
- **No new dependencies without discussion** — open an issue first if your contribution
  requires a new third-party library.

---

## Reporting Issues

When opening a bug report, include:

- Python version (`python --version`)
- Operating system and version
- Exact command or GUI action that triggered the issue
- Full error message / traceback
- Contents of `outputs/scanner.log` if relevant

---

## Ethical Use Reminder

All contributions must respect the project's authorised-use policy. Features designed
to facilitate unauthorised access, evade detection, or cause harm will not be accepted.
