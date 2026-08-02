"""
run_gui.py — Launch the SentinelShield GUI.

Usage:
    python run_gui.py
"""

# gui/app.py builds and starts the Tkinter window at module level
# (root.mainloop() is the last statement), so importing it IS running it.
import portscanner.gui.app  # noqa: F401
