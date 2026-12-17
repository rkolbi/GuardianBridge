"""Is the system clock trustworthy?

A gateway that boots without internet may have the wrong time: computers without a clock
battery (most single-board computers, including the Raspberry Pi) start from the time they last
saved, which after a power cut can be hours or days behind. Desktop and server computers keep
time on a battery-backed clock and are normally fine without internet.

So "not synchronized with a time server" alone is no reason to warn. We warn only when the clock
is not synchronized AND there is evidence it is wrong:
  - the gateway radio's own clock (set from the mesh) disagrees by SUSPECT_SECONDS or more, or
  - at startup, the clock was earlier than the gateway's last recorded activity (files written
    before the restart), which a correct clock can never be.
Linux only; elsewhere the synchronized state is unknown and only the evidence counts.
"""

import ctypes
import ctypes.util
import logging
import os
import statistics
import threading
import time
from collections import deque

import settings

SUSPECT_SECONDS = 600           # disagreements smaller than 10 minutes are not reported
# A quiet mesh may be heard only every hour or so; a clock error does not drift, so a few
# samples over hours are as good as many in minutes.
MESH_SAMPLE_MAX_AGE = 6 * 3600  # radio-clock samples older than this are ignored
MESH_MIN_SAMPLES = 2            # need more than one packet before trusting the radio's clock
CLOCK_STEP_SECONDS = 60         # the system clock was changed: earlier samples no longer apply
_SANE_EPOCH = 1_704_067_200     # 2024-01-01: a radio without time reports 0 or a 1970 date
_TIME_ERROR = 5                 # adjtimex(): "clock not synchronized"

_lock = threading.Lock()
_mesh_offsets = deque(maxlen=15)  # (monotonic time, system time minus radio time)
_wall_minus_mono = None           # to notice the system clock being changed between samples
_behind_at_start = None           # seconds the clock was behind the last recorded activity
_last_suspect = False
_libc = None


def kernel_synced():
    """True/False from the kernel's time-sync flag (set by systemd-timesyncd, chrony or ntpd),
    None when it cannot be read (not Linux)."""
    global _libc
    try:
        if _libc is None:
            _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        buf = ctypes.create_string_buffer(1024)  # struct timex with modes=0: read only, any word size
        state = _libc.adjtimex(buf)
    except (OSError, AttributeError):
        return None
    if state < 0:
        return None
    return state != _TIME_ERROR


def note_mesh_time(rx_time, now=None):
    """A packet from another node: rx_time is when our radio received it, by the radio's clock."""
    try:
        rx_time = float(rx_time or 0)
    except (TypeError, ValueError):
        return
    if rx_time < _SANE_EPOCH:
        return
    global _wall_minus_mono
    now = time.time() if now is None else now
    mono = time.monotonic()
    with _lock:
        step = time.time() - mono
        if _wall_minus_mono is not None and abs(step - _wall_minus_mono) > CLOCK_STEP_SECONDS:
            _mesh_offsets.clear()  # someone or something set the clock: start over
        _wall_minus_mono = step
        _mesh_offsets.append((mono, now - rx_time))


def mesh_offset():
    """Median of recent (system minus radio) clock differences in seconds, or None if too few."""
    cutoff = time.monotonic() - MESH_SAMPLE_MAX_AGE
    with _lock:
        recent = [off for mono, off in _mesh_offsets if mono >= cutoff]
    if len(recent) < MESH_MIN_SAMPLES:
        return None
    return statistics.median(recent)


def _last_activity_paths():
    paths = [settings.DB_PATH, settings.DB_PATH + "-wal", settings.DISPATCHER_STATE_FILE,
             getattr(settings, "DISPATCHER_STATUS_FILE", "")]
    backup_dir = getattr(settings, "AUTO_BACKUP_DIR", "")
    try:
        paths += [os.path.join(backup_dir, n) for n in os.listdir(backup_dir) if n.endswith(".db")]
    except OSError:
        pass
    return [p for p in paths if p]


def mark_startup(now=None):
    """Call before the dispatcher writes anything: compare the clock with the newest file time."""
    global _behind_at_start
    newest = 0.0
    for path in _last_activity_paths():
        try:
            newest = max(newest, os.path.getmtime(path))
        except OSError:
            continue
    now = time.time() if now is None else now
    behind = newest - now
    _behind_at_start = behind if behind >= SUSPECT_SECONDS else None
    if _behind_at_start:
        logging.warning(f"System clock is {_span(behind)} earlier than the gateway's last recorded activity.")
    return _behind_at_start


def _span(seconds):
    seconds = abs(int(seconds))
    if seconds < 5400:
        return f"{max(1, round(seconds / 60))} min"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.1f} days"


def status():
    """The clock part of dispatcher_status.json: {suspect, synced, mesh_offset_seconds, message}."""
    global _last_suspect
    synced = kernel_synced()
    offset = mesh_offset()
    reasons = []
    if synced is not True:
        if offset is not None and abs(offset) >= SUSPECT_SECONDS:
            reasons.append(f"it is {_span(offset)} {'ahead of' if offset > 0 else 'behind'} the gateway radio's clock")
        elif offset is None and _behind_at_start:
            reasons.append(f"at startup it was {_span(_behind_at_start)} earlier than the gateway's last recorded activity")
    suspect = bool(reasons)
    message = ""
    if suspect:
        message = (f"The system clock may be wrong: {reasons[0]}, and it is not synchronized with an internet "
                   "time server. Times of messages, SOS alerts and backups may be off. It corrects itself once "
                   "the gateway reaches the internet; a computer without a clock battery should be fitted with one "
                   "(see the deployment guide).")
    if suspect != _last_suspect:
        _last_suspect = suspect
        if suspect:
            logging.warning(message)
        else:
            logging.info("System clock looks right again.")
    return {
        "suspect": suspect,
        "synced": synced,
        "mesh_offset_seconds": None if offset is None else int(offset),
        "behind_at_start_seconds": None if not _behind_at_start else int(_behind_at_start),
        "message": message,
    }
