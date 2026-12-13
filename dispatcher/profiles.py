"""Subscriber contact details that responders need: name, phone, address, location."""
import logging
import time

import gb_db

from . import core
from .messaging import send_meshtastic_message

GAP_LABELS = {"name": "name", "phone": "phone", "address": "address", "location": "location"}
# Exact commands, so the reply can be typed as shown.
GAP_HOWTO = {
    "name": "name/Your Name",
    "phone": "phone/1/your number",
    "address": "address/Street, City, ST ZIP",
    "location": "turn on position sharing in the Meshtastic app (Settings > Position)",
}
REQUEST_COOLDOWN_SECONDS = 24 * 3600


def has_location(status):
    try:
        lat = float((status or {}).get("latitude"))
        lon = float((status or {}).get("longitude"))
    except (TypeError, ValueError):
        return False
    return not (lat == 0 and lon == 0)


def profile_gaps(node_id, sub, status):
    """List of missing details for one subscriber, in GAP_LABELS order."""
    sub = sub or {}
    gaps = []
    name = str(sub.get("name") or "").strip()
    if not name or name == node_id:
        gaps.append("name")
    if not any(str(sub.get(k) or "").strip() for k in ("phone_1", "phone_2")):
        gaps.append("phone")
    address = sub.get("address")
    if isinstance(address, dict):
        filled = bool(str(address.get("street") or "").strip())
    else:
        filled = bool(str(address or "").strip())
    if not filled:
        gaps.append("address")
    if not has_location(status):
        gaps.append("location")
    return gaps


def incomplete_profiles(subscribers=None, statuses=None):
    """{node_id: [gaps]} for active subscribers (not blocked, not the gateway itself)."""
    if subscribers is None:
        with core.subscribers_lock:
            subscribers = {k: dict(v) for k, v in core.subscribers.items()}
    if statuses is None:
        statuses = gb_db.load_node_statuses_dict() or {}
    result = {}
    for node_id, sub in subscribers.items():
        if sub.get("blocked") or node_id == core.gateway_node_id:
            continue
        gaps = profile_gaps(node_id, sub, statuses.get(node_id))
        if gaps:
            result[node_id] = gaps
    return result


def request_message(gaps):
    steps = "; ".join(GAP_HOWTO[g] for g in gaps)
    return f"Please complete your emergency contact details so responders can find you. Send: {steps}"[:200]


def request_profile_updates(node_ids=None, actor="panel", now_ts=None):
    """DM each listed subscriber (default: all incomplete) what is missing. Returns how many were asked.

    Each person is asked at most once a day, so repeated clicks cannot spam them.
    """
    now_ts = now_ts if now_ts is not None else time.time()
    gaps_by_node = incomplete_profiles()
    if node_ids is not None:
        wanted = {str(n) for n in node_ids}
        gaps_by_node = {n: g for n, g in gaps_by_node.items() if n in wanted}
    asked = 0
    for node_id, gaps in sorted(gaps_by_node.items()):
        with core.subscribers_lock:
            last = float((core.subscribers.get(node_id) or {}).get("profile_requested_at") or 0)
        if now_ts - last < REQUEST_COOLDOWN_SECONDS:
            continue
        send_meshtastic_message(request_message(gaps), destinationId=node_id, wantAck=True)

        def mark(current, ts=now_ts):
            data = dict(current or {})
            data["profile_requested_at"] = ts
            return data

        core.update_subscriber(node_id, mark)
        asked += 1
    logging.info(f"{actor} asked {asked} subscriber(s) to complete their contact details.")
    return asked
