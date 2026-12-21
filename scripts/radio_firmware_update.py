#!/usr/bin/env python3
"""Install radio firmware requested from MAP (Radio tab). Run by systemd as
guardianbridge-radio-update.service (started by guardianbridge-radio-update.path when MAP or
the dispatcher writes data/radio_update_request.json). systemd stops the dispatcher before this
runs and starts it again afterwards. See dispatcher/firmware.py for the steps and checks.
"""
import fcntl
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import settings  # noqa: E402
from dispatcher import firmware  # noqa: E402


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    os.makedirs(settings.DATA_DIR, exist_ok=True)
    lock_fd = os.open(firmware.LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o640)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)  # the dispatcher waits while this is held
    try:
        return _run_locked()
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _run_locked():
    request = firmware.take_request()
    if request is None:
        logging.info("No radio firmware request waiting.")
        return 0
    port = getattr(settings, "MESHTASTIC_PORT", None)
    if not port:
        logging.error("MESHTASTIC_PORT is not set; the radio port must be named for a firmware update.")
        state = firmware.read_json(firmware.STATE_FILE) or {}
        state.update(stage="done", result="failed", message="MESHTASTIC_PORT is not set in .env.")
        firmware.write_json(firmware.STATE_FILE, state)
        firmware.finish_request()
        return 1
    logging.info(f"Radio firmware {request.get('kind')} requested by {request.get('requested_by', '?')} "
                 f"(attempt {request.get('attempt', 0)})")
    state = firmware.Updater(port).run(request)
    firmware.finish_request()
    logging.info(f"Radio firmware {request.get('kind')}: {state.get('result')}: {state.get('message')}")
    return 0 if state.get("result") in ("updated", "rolled_back") else 1


if __name__ == "__main__":
    sys.exit(main())
