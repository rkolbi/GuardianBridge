#!/usr/bin/env python3
"""Restart the dispatcher when MAP asks (Settings > Dispatcher service).

Run by systemd as guardianbridge-restart.service, started by guardianbridge-restart.path when
MAP writes data/dispatcher_restart_request.json. This script only checks the request; if it is
allowed it exits 0 and the unit's ExecStartPost (a fixed `systemctl restart guardianbridge`)
does the restart. Refused (exit 2): an SOS is active, a radio firmware update is running, or the
dispatcher was restarted from MAP less than RESTART_GAP_SECONDS ago.
"""
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import settings  # noqa: E402

REQUEST_FILE = os.path.join(settings.DATA_DIR, "dispatcher_restart_request.json")
STATE_FILE = os.path.join(settings.DATA_DIR, "dispatcher_restart_state.json")
RESTART_GAP_SECONDS = 180


def _read(path):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _write_state(data):
    tmp = STATE_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, STATE_FILE)


def refusal(now=None):
    """Why the dispatcher must not be restarted now, or None."""
    now = now or time.time()
    try:
        import gb_db

        if gb_db.load_active_sos_logs():
            return "An SOS is active; restart after it is closed (or at the server if really needed)."
    except Exception as e:
        return f"Could not check for active SOS ({e}); not restarting."
    from dispatcher import firmware

    if firmware.update_in_progress():
        return "A radio firmware update is running; the dispatcher restarts by itself when it finishes."
    last = float((_read(STATE_FILE) or {}).get("restarted_at") or 0)
    if now - last < RESTART_GAP_SECONDS:
        return f"The dispatcher was restarted less than {RESTART_GAP_SECONDS // 60} minutes ago."
    return None


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    request = _read(REQUEST_FILE)
    try:
        os.remove(REQUEST_FILE)  # first, so a bad request can never trigger again
    except FileNotFoundError:
        pass
    if request is None:
        logging.info("No restart request waiting.")
        return 2
    who = str(request.get("requested_by") or "?")[:60]
    previous = _read(STATE_FILE) or {}
    reason = refusal()
    now = time.time()
    state = {"requested_by": who, "requested_at": request.get("requested_at", ""),
             "handled_at": datetime.now(timezone.utc).isoformat(), "restarted_at": previous.get("restarted_at", 0)}
    if reason:
        state.update(result="refused", message=reason)
        _write_state(state)
        logging.warning(f"Dispatcher restart requested by {who} refused: {reason}")
        return 2
    state.update(result="restarting", restarted_at=now, message="Restarting the dispatcher.")
    _write_state(state)
    logging.info(f"Dispatcher restart requested by {who}: restarting.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
