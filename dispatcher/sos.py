import logging
import itertools
import math
from datetime import datetime
from typing import Iterable, Optional, Set, Tuple

import gb_db
import settings
from . import core
from .email_queue import queue_sos_email_notification
from .messaging import broadcast_to_subscribers, send_meshtastic_message


def request_fresh_position(node_id):
    """Ask a node for its position without waiting for the answer.

    The answer arrives as a normal position packet and is relayed to responders by the receive
    handler. Never use iface.sendPosition(wantResponse=True) here: it blocks until the answer or
    the library timeout (300 s in meshtastic 2.7.11), which would hold up the SOS alert itself.
    """
    if not core.iface:
        return False
    try:
        from meshtastic.protobuf import mesh_pb2, portnums_pb2

        # The radio library does not lock its serial writes: never at the same time as the
        # sender thread or a radio settings change (both hold radio_io_lock).
        with core.radio_io_lock:
            core.iface.sendData(
                mesh_pb2.Position(),
                destinationId=node_id,
                portNum=portnums_pb2.PortNum.POSITION_APP,
                wantResponse=True,
            )
        return True
    except Exception as e:
        logging.error(f"Could not request position from {node_id}: {e}")
        return False

# Re-notify responders of an SOS sender's new position at most this often, and only if moved this far.
SOS_POSITION_NOTIFY_MIN_SECONDS = 120
SOS_POSITION_NOTIFY_MIN_METERS = 30


# --- helpers -----------------------------------------------------------------

DRILL_WORDS = {"TEST", "DRILL"}
DRILL_PREFIX = "[TEST]"
DRILL_PAYLOAD = "TEST DRILL - not a real emergency"


def _send_urgent(text: str, destination_id: str, drill: bool = False, incident=None) -> None:
    """All SOS traffic goes through the priority queue and is retried if undelivered.

    Drill traffic is marked [TEST] so nobody mistakes it for a real emergency.
    """
    if drill:
        text = f"{DRILL_PREFIX} {text}"
    if incident and (incident.get("id") or 0) > 0:
        text += f" [#{incident['id']}]"
    send_meshtastic_message(text, destinationId=destination_id, wantAck=True, priority=True,
                             _scope=_incident_scope(incident))


def _incident_scope(entry):
    if not entry or not entry.get("id") or entry["id"] < 0:
        return None
    kind = "sos" if entry.get("active") else "standdown"
    return f"{kind}:{entry['id']}"


def is_drill(entry) -> bool:
    return bool((entry or {}).get("drill"))


def _is_admin(node_id: str) -> bool:
    with core.subscribers_lock:
        tags = core.subscribers.get(node_id, {}).get("tags") or []
    return "ADMIN" in [str(t).upper() for t in tags]


def _nodes_with_tag(tag: str) -> Set[str]:
    tag = tag.upper()
    with core.subscribers_lock:
        return {
            node_id
            for node_id, data in core.subscribers.items()
            if not data.get("blocked", False) and tag in [str(t).upper() for t in (data.get("tags") or [])]
        }


SOS_RESPONDER_TAGS = ("SOS", "SOSM", "SOSF", "SOSP")


def get_sos_responders(sos_code: str, exclude: Iterable[str] = ()) -> Tuple[Set[str], bool]:
    """Responders for an SOS type, and whether the fallback was used.

    If nobody is tagged for this type (e.g. SOSM), fall back to every SOS
    responder (SOS, SOSM, SOSF and SOSP tags) and admins, so the alert always
    reaches someone on the mesh.
    """
    exclude = set(exclude)
    responders = _nodes_with_tag(sos_code) - exclude
    if responders:
        return responders, False
    fallback = set()
    for tag in SOS_RESPONDER_TAGS + ("ADMIN",):
        fallback |= _nodes_with_tag(tag)
    return fallback - exclude, True


def select_sos_recipients(sos_code: str, exclude: Iterable[str] = ()):
    """Responders for a new SOS, widened when none of them can currently be reached.

    Returns (recipients, used_fallback, reachable). If every responder for this SOS type
    has been silent longer than SOS_RESPONDER_STALE_HOURS, all SOS responders and admins
    are added. reachable is the subset heard recently; if it is empty the caller
    escalates network-wide immediately instead of waiting for an ACK that cannot come.
    """
    recipients, used_fallback = get_sos_responders(sos_code, exclude)
    reachable = {r for r in recipients if core.node_is_reachable(r)}
    if recipients and not reachable and not used_fallback:
        wider = set()
        for tag in SOS_RESPONDER_TAGS + ("ADMIN",):
            wider |= _nodes_with_tag(tag)
        recipients |= wider - set(exclude)
        reachable = {r for r in recipients if core.node_is_reachable(r)}
        used_fallback = True
    return recipients, used_fallback, reachable


def responder_coverage(now_ts=None):
    """Per SOS type: (responders, reachable) counts, for the panel and admin notices."""
    coverage = {}
    for code in SOS_RESPONDER_TAGS:
        tagged = _nodes_with_tag(code)
        coverage[code] = {
            "responders": len(tagged),
            "reachable": sum(1 for r in tagged if core.node_is_reachable(r, now_ts)),
        }
    admins = _nodes_with_tag("ADMIN")
    coverage["ADMIN"] = {"responders": len(admins), "reachable": sum(1 for r in admins if core.node_is_reachable(r, now_ts))}
    return coverage


def _name_of(node_id: str) -> str:
    with core.subscribers_lock:
        return core.subscribers.get(node_id, {}).get("name") or node_id


def _coords(lat, lon) -> Optional[str]:
    """Plain decimal coordinates, usable on any GPS or paper map without internet."""
    try:
        return f"{float(lat):.5f}, {float(lon):.5f}"
    except (TypeError, ValueError):
        return None


def _maps_link(lat, lon) -> Optional[str]:
    coords = _coords(lat, lon)
    if coords is None:
        return None
    return f"https://www.google.com/maps?q={coords.replace(' ', '')}"


def _location_text(lat, lon) -> Optional[str]:
    """Coordinates first (work offline), then the map link."""
    coords = _coords(lat, lon)
    if coords is None:
        return None
    return f"{coords} {_maps_link(lat, lon)}"


def _best_known_position(node_id: str):
    """Freshest position: the radio's node DB first, then the stored node status."""
    iface = core.iface
    try:
        node = iface.nodes.get(node_id) if iface is not None else None
        position = (node or {}).get("position") or {}
        lat, lon = position.get("latitude"), position.get("longitude")
        if lat is not None and lon is not None:
            return lat, lon
    except Exception:
        pass
    try:
        status = gb_db.get_node_status(node_id) or {}
    except Exception as e:
        logging.error(f"Could not read stored position for {node_id}: {e}")
        status = {}
    return status.get("latitude"), status.get("longitude")


# If SQLite is unavailable, keep live incidents in memory and persist them when it returns.
# Access is serialized by sos_log_lock. Negative IDs never refer to database rows.
_memory_sos = {}
_saved_active_sos = {}
_pending_sos_updates = {}
_memory_ids = itertools.count(-1, -1)


def _all_active_sos():
    with core.sos_log_lock:
        try:
            saved = gb_db.load_active_sos_logs() or []
            _saved_active_sos.clear()
            _saved_active_sos.update((e["id"], e) for e in saved)
        except Exception:
            logging.exception("Could not read active SOS logs; using last known state")
        saved = [_pending_sos_updates.get(i, e) for i, e in _saved_active_sos.items()]
        return [e for e in saved if e.get("active")] + [e for e in _memory_sos.values() if e.get("active")]


def _save_sos(entry_id, entry):
    if entry_id < 0:
        _memory_sos[entry_id] = entry
        return
    try:
        gb_db.update_sos_log(entry_id, entry)
        _pending_sos_updates.pop(entry_id, None)
        if entry.get("active"):
            _saved_active_sos[entry_id] = entry
        else:
            _saved_active_sos.pop(entry_id, None)
    except Exception:
        logging.exception("Could not update SOS #%s; retaining update in memory", entry_id)
        # Keep the latest state until it can be written, including a pending clear.
        _pending_sos_updates[entry_id] = entry


def _flush_memory_sos():
    with core.sos_log_lock:
        try:
            for entry_id, entry in list(_pending_sos_updates.items()):
                gb_db.update_sos_log(entry_id, entry)
                del _pending_sos_updates[entry_id]
            for entry_id, entry in list(_memory_sos.items()):
                with gb_db.write_transaction():
                    new_id = gb_db.insert_sos_log(entry)
                entry["id"] = new_id
                if entry.get("active"):
                    _saved_active_sos[new_id] = entry
                del _memory_sos[entry_id]
        except Exception:
            logging.exception("Could not persist in-memory SOS state yet")


def _active_sos_entries_for(node_id: str):
    return [e for e in _all_active_sos() if e.get("node_id") == node_id]


def _participants(entry) -> Set[str]:
    return set(entry.get("acknowledged_by", []) or []) | set(entry.get("responding_list", []) or [])


def update_sos_status(node_id: str, sos_code: Optional[str]) -> None:
    with core.node_statuses_lock:
        status = gb_db.get_node_status(node_id) or {}
        if sos_code:
            status["sos"] = sos_code
            logging.info(f"Set SOS status for {node_id} to {sos_code}")
        elif "sos" in status:
            del status["sos"]
            logging.info(f"Cleared SOS status for {node_id}")
        gb_db.upsert_node_status(node_id, status)


def _drill_audience(entry) -> Set[str]:
    """Who a drill's 'network-wide' messages go to: responders and admins only."""
    audience = set(entry.get("alerted") or [])
    for tag in SOS_RESPONDER_TAGS + ("ADMIN",):
        audience |= _nodes_with_tag(tag)
    return audience - {entry["node_id"]}


def _broadcast_for(entry, text: str) -> None:
    """Network-wide message about an SOS; for a drill, only responders and admins get it."""
    if is_drill(entry):
        for node_id in _drill_audience(entry):
            _send_urgent(text, node_id, drill=True, incident=entry)
    else:
        broadcast_to_subscribers(f"{text} [#{entry['id']}]", "alerts", priority=True, scope=_incident_scope(entry))


def _wide_alert(entry) -> None:
    """Network-wide alert to every alert subscriber (responders and admins only for a drill)."""
    sender_name = entry.get("user_info", {}).get("name", entry["node_id"])
    payload = entry.get("message_payload", "")
    link = _location_text(entry.get("latitude"), entry.get("longitude"))
    location_info = f"LKP: {link}" if link else "Location not available."
    msg_1 = f"{core.PREFIX_SOS} {entry['sos_type']} from {sender_name}" + (f": {payload}" if payload else "")
    msg_2 = f"{core.PREFIX_SOS} {location_info}"
    _broadcast_for(entry, f"[WIDE ALERT] {msg_1}")
    _broadcast_for(entry, f"[WIDE ALERT] {msg_2}")


def _commit_wide_alert(entry) -> None:
    """Save the alert with its mark, and still alert from memory if storage fails."""
    from .messaging import NoticeRetries, send_once
    if not hasattr(_commit_wide_alert, "retries"):
        _commit_wide_alert.retries = NoticeRetries()
    with core.sos_log_lock:
        # _all_active_sos includes an SOS kept only in memory while the database is down.
        current = next((row for row in _all_active_sos() if row["id"] == entry["id"]), None)
        if not current or current.get("escalated_no_ack") or _has_qualified_response(current):
            return False
        def record():
            current["escalated_no_ack"] = True
            _save_sos(current["id"], current)
        # Row IDs can be reused after a database reset; retry delays belong to an
        # incident, not to every future incident assigned the same row ID.
        retry_key = ("sos_wide", current["id"], current.get("node_id"), current.get("timestamp"))
        return send_once(retry_key, _commit_wide_alert.retries,
                         lambda: _wide_alert(current), record)


# --- SOS lifecycle -------------------------------------------------------------

def handle_sos_alert(sender_id: str, sos_code: str, message_payload: str, from_safety_timer: bool = False,
                     timer_started=None) -> bool:
    """from_safety_timer: raised by the member's safety timer, which ends the timer itself once
    the SOS is open (ending it here first lost the retry when saving the SOS failed).
    timer_started: that timer run's start; the SOS is saved only if the run still exists at
    that moment (in the same transaction), so a BACK sent meanwhile always wins."""
    logging.info(f"SOS '{sos_code}' from {sender_id} with payload: '{message_payload}'. Initiating alert protocol.")

    if _handle_repeat_sos(sender_id, sos_code, message_payload):
        return True

    drill = (message_payload or "").strip().upper() in DRILL_WORDS
    if drill and not _is_admin(sender_id):
        _sos_link_test(sender_id, sos_code)
        return False
    if drill:
        message_payload = DRILL_PAYLOAD
    else:
        if not from_safety_timer:
            from .safety_timer import end_for_sos

            try:
                end_for_sos(sender_id)   # the SOS takes over from their safety timer
            except Exception:
                logging.exception("Could not end safety timer for %s", sender_id)

    request_fresh_position(sender_id)

    with core.subscribers_lock:
        sender_info = dict(core.subscribers.get(sender_id, {}))
    sender_name = sender_info.get("name", f"Unknown ({sender_id})")
    lat, lon = _best_known_position(sender_id)
    now_iso = datetime.now(core.local_tz).isoformat()

    entry = {
        "timestamp": now_iso,
        "sos_type": sos_code,
        "node_id": sender_id,
        "user_info": sender_info,
        "active": True,
        "message_payload": message_payload,
        "latitude": lat,
        "longitude": lon,
        "acknowledged_by": [],
        "responding_list": [],
        "last_checkin_time": now_iso,
        "checkin_attempts": 0,
        "escalated_no_ack": False,
        "escalated_unresponsive": False,
    }
    if drill:
        entry["drill"] = True

    mesh_recipients, used_fallback, reachable = select_sos_recipients(sos_code, exclude={sender_id})
    if used_fallback:
        logging.warning(
            f"Using fallback responders for {sos_code} (all SOS responders and ADMIN): {len(mesh_recipients)} node(s)."
        )
    email_recipients = set()
    if sender_info.get("sos_notify"):
        contacts = [c.strip() for c in sender_info["sos_notify"].split(",") if c.strip()]
        for contact in contacts:
            if "@" in contact:
                email_recipients.add(contact.lower())
            elif contact.startswith("!"):
                mesh_recipients.add(contact)
            else:
                with core.subscribers_lock:
                    found_id = next(
                        (nid for nid, data in core.subscribers.items() if (data.get("name") or "").lower() == contact.lower()),
                        None,
                    )
                if found_id:
                    mesh_recipients.add(found_id)
    mesh_recipients.discard(sender_id)
    reachable = {r for r in mesh_recipients if r in reachable or core.node_is_reachable(r)}
    entry["personal_emails"] = sorted(email_recipients)
    entry["alerted"] = sorted(mesh_recipients)
    entry["unreachable"] = sorted(mesh_recipients - reachable)
    nobody_reachable = bool(mesh_recipients) and not reachable

    stood_down = False
    with core.sos_log_lock, core.mesh_scope_lock:
        try:
            with gb_db.write_transaction():
                # BACK deletes the timer in its own write; writes take turns, so it is either
                # done (no SOS) or comes after the SOS (BACK then points to CLEAR).
                stood_down = timer_started is not None and not gb_db.safety_timer_run_exists(sender_id, timer_started)
                if not stood_down:
                    if not drill:
                        for previous in _active_sos_entries_for(sender_id):
                            if is_drill(previous):
                                previous.update(active=False, cleared_at=now_iso, cleared_by=sender_id,
                                                cleared_reason="Superseded by real SOS")
                                _save_sos(previous["id"], previous)
                    entry["id"] = gb_db.insert_sos_log(entry)
        except Exception:
            logging.exception("Could not save SOS from %s; handling from memory", sender_id)
            entry["id"] = next(_memory_ids)
            _memory_sos[entry["id"]] = entry
    if stood_down:
        logging.info(f"Safety timer SOS for {sender_id} not raised: they sent BACK meanwhile.")
        return False
    if not drill:
        try:
            from .welfare import note_sos_from

            note_sos_from(sender_id)
        except Exception:
            logging.exception("Could not update welfare check for SOS from %s", sender_id)
    with core.active_sos_nodes_lock:
        core.active_sos_nodes.add(sender_id)
    if not drill:
        try:
            update_sos_status(sender_id, sos_code)
        except Exception as e:
            logging.error(f"Could not set SOS map status for {sender_id}: {e}")

    link = _location_text(lat, lon)
    alert_message_1 = f"{core.PREFIX_SOS} {sos_code} from {sender_name}" + (f": {message_payload}" if message_payload else "")
    alert_message_2 = f"{core.PREFIX_SOS} " + (f"LKP: {link}" if link else "Location not available.")

    info_parts = [p for p in (sender_info.get("full_name"), sender_info.get("phone_1"), sender_info.get("phone_2")) if p]
    address_dict = sender_info.get("address", {})
    if isinstance(address_dict, dict):
        if address_dict.get("street"):
            info_parts.append(address_dict["street"])
        if address_dict.get("city"):
            info_parts.append(address_dict["city"])
        state_zip_parts = [part for part in [address_dict.get("state"), address_dict.get("zip")] if part]
        if state_zip_parts:
            info_parts.append(" ".join(state_zip_parts))

    alert_message_3 = ""
    if info_parts:
        info_string = "\n".join(info_parts)
        full_info_message = f"{core.PREFIX_SOS} INFO:\n{info_string}"
        max_len = 200
        if len(full_info_message.encode("utf-8")) > max_len:
            overhead = len(f"{core.PREFIX_SOS} INFO:\n...".encode("utf-8"))
            truncated_bytes = info_string.encode("utf-8")[: max_len - overhead]
            info_string = truncated_bytes.decode("utf-8", "ignore").rsplit("\n", 1)[0]
            full_info_message = f"{core.PREFIX_SOS} INFO:\n{info_string}..."
        alert_message_3 = full_info_message

    if mesh_recipients:
        logging.info(f"Relaying {'TEST ' if drill else ''}SOS alert to {len(mesh_recipients)} mesh nodes.")
        for r_id in mesh_recipients:
            _send_urgent(alert_message_1, r_id, drill, entry)
            _send_urgent(alert_message_2, r_id, drill, entry)
            if alert_message_3:
                _send_urgent(alert_message_3, r_id, drill, entry)
        sender_reply = f"{core.PREFIX_BOT_RESPONSE} Your {sos_code} has been received. Alerting {len(mesh_recipients)} responder(s)."
        if nobody_reachable:
            logging.warning(
                f"None of the {len(mesh_recipients)} responder(s) for {sos_code} from {sender_id} heard recently. Escalating network-wide now."
            )
            if _commit_wide_alert(entry):
                sender_reply += " None heard recently, so the alert was also sent network-wide."
    else:
        logging.warning(f"No mesh responders available for {sos_code} from {sender_id}. Sending network-wide alert now.")
        _commit_wide_alert(entry)
        sender_reply = f"{core.PREFIX_BOT_RESPONSE} Your {sos_code} has been received. No assigned responders; alert sent network-wide."
    if drill:
        sender_reply += f" Drill ends when you send CLEAR, or after {settings.SOS_DRILL_MAX_MINS} min."

    _send_urgent(sender_reply, sender_id, drill, entry)

    address_str = "N/A"
    if isinstance(address_dict, dict):
        parts = [address_dict.get(k, "") for k in ("street", "city", "state", "zip")]
        address_str = ", ".join(part for part in parts if part) or "N/A"
    user_details = "\n".join(
        [
            f"Full Name: {sender_info.get('full_name', 'N/A')}",
            f"Node ID: {sender_id}",
            f"Name: {sender_info.get('name', 'N/A')}",
            f"Phone 1: {sender_info.get('phone_1', 'N/A')}",
            f"Phone 2: {sender_info.get('phone_2', 'N/A')}",
            f"Address: {address_str}",
        ]
    )
    email_subject = f"[GuardianBridge ALERT] {sos_code} from {sender_name}"
    email_body = (
        ("THIS IS A TEST DRILL. It is not a real emergency.\n\n" if drill else "")
        + f"A {sos_code} alert was triggered by {sender_name} at {core.get_formatted_timestamp()}.\n\n"
        f"Message: {message_payload or 'No message provided.'}\n\n"
        f"--- User Information ---\n{user_details}\n\n"
        f"--- Last Known Location ---\n{link or 'Location not available.'}\n\n"
        "This is an automated alert."
    )
    if drill:
        email_subject = f"[TEST] {email_subject}"
    try:
        queue_sos_email_notification(
            sos_code, email_subject, email_body, extra_recipients=email_recipients, use_fallback=used_fallback
        )
    except Exception as e:
        logging.error(f"Could not queue SOS email for {sender_id}: {e}", exc_info=True)
    return True


def _sos_link_test(sender_id: str, sos_code: str) -> None:
    """'SOS TEST' from a non-admin: confirm the gateway heard them; nobody else is alerted."""
    recipients, _, reachable = select_sos_recipients(sos_code, exclude={sender_id})
    logging.info(f"SOS link test from {sender_id}: {len(recipients)} responder(s), {len(reachable)} reachable.")
    _send_urgent(
        f"{core.PREFIX_BOT_RESPONSE} SOS test OK: the gateway heard you. A real {sos_code} would alert "
        f"{len(recipients)} responder(s) ({len(reachable)} heard recently). Nobody was alerted.",
        sender_id,
        drill=True,
    )


def _handle_repeat_sos(sender_id: str, sos_code: str, message_payload: str) -> bool:
    """A second SOS from someone with an active SOS updates it instead of creating a duplicate."""
    now_iso = datetime.now(core.local_tz).isoformat()
    with core.sos_log_lock:
        # Keep the lookup and update together so a concurrent CLEAR cannot be undone.
        current = _active_sos_entries_for(sender_id)
        if not current:
            return False
        entry = current[0]
        if is_drill(entry) and (message_payload or "").strip().upper() not in DRILL_WORDS:
            # Insert the live incident and retire the drill in the same transaction.
            return False
        entry.setdefault("updates", []).append({"timestamp": now_iso, "sos_type": sos_code, "payload": message_payload})
        # Sending a message shows they are alive: reset the check-in clock.
        entry["last_checkin_time"] = now_iso
        entry["checkin_attempts"] = 0
        _save_sos(entry["id"], entry)

    responders, _ = get_sos_responders(entry["sos_type"], exclude={sender_id})
    if sos_code != entry["sos_type"]:
        extra, _ = get_sos_responders(sos_code, exclude={sender_id})
        responders |= extra
    recipients = (responders | _participants(entry) | set(entry.get("alerted") or [])) - {sender_id}

    sender_name = _name_of(sender_id)
    drill = is_drill(entry)
    update = f"{core.PREFIX_SOS} [SOS UPDATE] {sos_code} from {sender_name}" + (f": {message_payload}" if message_payload else " (repeated)")
    for r_id in recipients:
        _send_urgent(update, r_id, drill, entry)
    if not recipients:
        _wide_alert(entry)
    logging.info(f"Repeat SOS from {sender_id}: updated existing alert and notified {len(recipients)} node(s).")
    _send_urgent(
        f"{core.PREFIX_BOT_RESPONSE} Your SOS is still active. Update sent to {len(recipients) or 'all'} responder(s). Send CLEAR when safe.",
        sender_id,
        drill, entry,
    )
    return True


def handle_sos_clear(sender_id: str, admin_clear: bool = False, reason: Optional[str] = None,
                     incident_id: Optional[int] = None, actor: Optional[str] = None) -> bool:
    logging.info(f"SOS CLEAR initiated for {sender_id}." + (" (Admin)" if admin_clear else ""))

    with core.sos_log_lock, core.mesh_scope_lock:
        active_entries = _active_sos_entries_for(sender_id)
        if incident_id is not None and {e["id"] for e in active_entries} != {incident_id}:
            logging.warning("Ignoring obsolete CLEAR for SOS #%s", incident_id)
            return False
        if not active_entries:
            logging.warning(f"Received CLEAR for {sender_id}, but no active SOS was found.")
            if not admin_clear:
                _send_urgent(f"{core.PREFIX_BOT_RESPONSE} You have no active alert to clear.", sender_id)
            return False
        now_iso = datetime.now(core.local_tz).isoformat()
        # Clear every active entry for this node (also cleans up any older duplicates).
        for entry in active_entries:
            entry["active"] = False
            entry["cleared_at"] = now_iso
            entry["cleared_by"] = (actor or "admin") if admin_clear else sender_id
            if reason:
                entry["cleared_reason"] = reason
            _save_sos(entry["id"], entry)
    with core.active_sos_nodes_lock:
        core.active_sos_nodes.discard(sender_id)

    try:
        update_sos_status(sender_id, None)
    except Exception as e:
        logging.error(f"Could not clear SOS map status for {sender_id}: {e}")

    primary = max(active_entries, key=lambda e: e["id"])
    drill = is_drill(primary)
    active_sos_code = primary["sos_type"]
    clearer_name = _name_of(sender_id)
    responders = set()
    for entry in active_entries:
        tagged, _ = get_sos_responders(entry["sos_type"], exclude={sender_id})
        responders |= tagged | _participants(entry) | set(entry.get("alerted") or [])
    responders.discard(sender_id)

    if responders:
        stand_down_message = f"STAND DOWN: {clearer_name} has cleared the {active_sos_code} alert."
        logging.info(f"Sending stand down message to {len(responders)} responders.")
        for responder_id in responders:
            _send_urgent(stand_down_message, responder_id, drill, primary)
    if any(e.get("escalated_no_ack") for e in active_entries):
        _broadcast_for(primary, f"STAND DOWN: the {active_sos_code} alert from {clearer_name} has been cleared.")

    original_user_name = primary.get("user_info", {}).get("name", primary.get("node_id"))
    message_payload = primary.get("message_payload", "")
    payload_str = f": {message_payload}" if message_payload else ""
    email_subject = f"{'[TEST] ' if drill else ''}[GuardianBridge STAND DOWN] {active_sos_code} from {original_user_name}{payload_str}"
    email_body = (
        f"The {active_sos_code} alert originally triggered by {original_user_name} has been cleared.\n\n"
        f"Cleared By: {clearer_name} ({sender_id})\n"
        f"Time Cleared: {core.get_formatted_timestamp()}\n\n"
        "All responding units can stand down."
    )
    try:
        queue_sos_email_notification(active_sos_code, email_subject, email_body,
                                     extra_recipients=primary.get("personal_emails") or [])
    except Exception as e:
        logging.error(f"Could not queue stand-down email for {sender_id}: {e}", exc_info=True)

    if drill:
        _report_drill(primary, now_iso, reason)
    elif not admin_clear:
        _send_urgent(f"{core.PREFIX_BOT_RESPONSE} Your {active_sos_code} alert has been cleared.", sender_id, incident=primary)
    return True


def _elapsed(start_iso, end_iso) -> str:
    try:
        secs = int((datetime.fromisoformat(end_iso) - datetime.fromisoformat(start_iso)).total_seconds())
    except (TypeError, ValueError):
        return "?"
    return f"{secs // 60}:{secs % 60:02d}"


def drill_summary(entry, end_iso: str) -> str:
    alerted = list(entry.get("alerted") or [])
    times = entry.get("response_times") or {}
    answered = [r for r in alerted if r in times] + [r for r in times if r not in alerted]
    silent = [r for r in alerted if r not in times]
    parts = [f"Drill result ({entry['sos_type']}): {len(answered)}/{len(alerted)} responder(s) answered"]
    if answered:
        parts.append(", ".join(f"{_name_of(r)} {_elapsed(entry['timestamp'], times[r])}" for r in answered))
    if silent:
        parts.append("no answer: " + ", ".join(_name_of(r) for r in silent))
    unreachable = entry.get("unreachable") or []
    if unreachable:
        parts.append("not heard before drill: " + ", ".join(_name_of(r) for r in unreachable))
    if entry.get("escalated_no_ack"):
        parts.append("escalation was triggered")
    return ". ".join(parts) + "."


def _report_drill(entry, end_iso: str, reason: Optional[str]) -> None:
    summary = drill_summary(entry, end_iso)
    if reason:
        summary += f" ({reason})"
    logging.info(summary)
    _send_urgent(f"{core.PREFIX_BOT_RESPONSE} {summary}", entry["node_id"], drill=True)
    try:
        from .health import notify_admins

        notify_admins(
            f"drill:{entry.get('id')}",
            f"[TEST] {summary}",
            email_subject=f"[GuardianBridge] SOS drill result ({entry['sos_type']})",
            force=True,
            exclude_mesh={entry["node_id"]},
        )
    except Exception as e:
        logging.error(f"Could not send drill result to admins: {e}")


def handle_sos_action_initial(sender_id: str, command: str) -> None:
    with core.sos_log_lock:
        active_sos_events = _all_active_sos()

    if not active_sos_events:
        _send_urgent(f"{core.PREFIX_BOT_RESPONSE} There are no active SOS alerts.", sender_id)
        return

    parts = command.split()
    command = core.first_command_word(command)
    number = parts[1].lstrip("#") if len(parts) == 2 else ""
    if number.isdecimal() and len(number) <= 19:
        handle_sos_choice(sender_id, command, int(number))
        return
    # Any other extra words ("ACK OK", "RESPONDING now") are treated as a plain ACK or
    # RESPONDING: acted on when one SOS is active, otherwise answered with the list.
    if len(active_sos_events) == 1:
        target_sos_id = active_sos_events[0]["node_id"]
        if command in core.ACK_COMMANDS:
            handle_sos_ack(sender_id, target_sos_id, active_sos_events[0]["id"])
        elif command in core.RESPONDING_COMMANDS:
            handle_sos_responding(sender_id, target_sos_id, active_sos_events[0]["id"])
    else:
        menu_text = "Multiple active alerts. Reply with command and incident ID (e.g., ACK 2):\n"
        for sos in active_sos_events:
            menu_text += f"#{sos['id']}. {sos['sos_type']}{' TEST' if is_drill(sos) else ''} from {_name_of(sos['node_id'])}\n"
        with core.user_interaction_state_lock:
            core.user_interaction_state[sender_id] = "awaiting_sos_choice"
        ids = ",".join(str(e["id"]) for e in active_sos_events)
        send_meshtastic_message(menu_text, destinationId=sender_id, wantAck=True, priority=True,
                                 _scope=f"sos_menu:{ids}")


def handle_sos_choice(responder_id: str, command: str, choice_num: int) -> None:
    with core.sos_log_lock:
        active_sos_events = _all_active_sos()

    selected = next((e for e in active_sos_events if e["id"] == choice_num), None)
    if not selected:
        _send_urgent(f"{core.PREFIX_BOT_RESPONSE} That incident is no longer active. Send ACK to check current alerts.", responder_id)
    elif command.upper() in core.ACK_COMMANDS:
        handle_sos_ack(responder_id, selected["node_id"], choice_num)
    elif command.upper() in core.RESPONDING_COMMANDS:
        handle_sos_responding(responder_id, selected["node_id"], choice_num)


def handle_sos_ack(responder_id: str, target_sos_id: str, incident_id=None) -> None:
    with core.sos_log_lock:
        entries = _active_sos_entries_for(target_sos_id)
        if incident_id is not None:
            entries = [e for e in entries if e["id"] == incident_id]
        if not entries:
            return
        active_sos = entries[0]
        if responder_id == target_sos_id:
            _send_urgent(f"{core.PREFIX_BOT_RESPONSE} You can't acknowledge your own SOS; send OK to check in.",
                         responder_id, is_drill(active_sos), active_sos)
            return
        if responder_id in active_sos.get("acknowledged_by", []):
            already = True
        else:
            already = False
            active_sos.setdefault("acknowledged_by", []).append(responder_id)
            active_sos.setdefault("response_times", {}).setdefault(responder_id, datetime.now(core.local_tz).isoformat())
            _save_sos(active_sos["id"], active_sos)

    drill = is_drill(active_sos)
    if already:
        _send_urgent(f"{core.PREFIX_BOT_RESPONSE} You have already acknowledged this alert.", responder_id, drill, active_sos)
        return
    logging.info(f"SOS from {target_sos_id} acknowledged by {responder_id}.")
    _send_urgent(f"{core.PREFIX_BOT_RESPONSE} Your ACK has been logged.", responder_id, drill, active_sos)
    if responder_id != target_sos_id:
        _send_urgent(
            f"{core.PREFIX_BOT_RESPONSE} {_name_of(responder_id)} has acknowledged your {active_sos['sos_type']}.",
            target_sos_id,
            drill, active_sos,
        )


def handle_sos_responding(responder_id: str, target_sos_id: str, incident_id=None) -> None:
    with core.sos_log_lock:
        entries = _active_sos_entries_for(target_sos_id)
        if incident_id is not None:
            entries = [e for e in entries if e["id"] == incident_id]
        if not entries:
            logging.warning(f"Received RESPONDING from {responder_id} for inactive/invalid SOS {target_sos_id}.")
            return
        active_sos = entries[0]
        if responder_id == target_sos_id:
            _send_urgent(f"{core.PREFIX_BOT_RESPONSE} You can't acknowledge your own SOS; send OK to check in.",
                         responder_id, is_drill(active_sos), active_sos)
            return
        active_sos.setdefault("responding_list", [])
        already = responder_id in active_sos["responding_list"]
        if not already:
            active_sos["responding_list"].append(responder_id)
            active_sos.setdefault("response_times", {}).setdefault(responder_id, datetime.now(core.local_tz).isoformat())
            if responder_id in active_sos.get("acknowledged_by", []):
                active_sos["acknowledged_by"].remove(responder_id)
            _save_sos(active_sos["id"], active_sos)

    drill = is_drill(active_sos)
    if already:
        logging.info(f"User {responder_id} is already marked as responding. Ignoring duplicate command.")
        _send_urgent(f"{core.PREFIX_BOT_RESPONSE} You are already marked as responding to this alert.", responder_id, drill, active_sos)
        return

    responder_name = _name_of(responder_id)
    sos_user_name = active_sos.get("user_info", {}).get("name", active_sos["node_id"])
    update_msg = f"[SOS UPDATE] {responder_name} is now also responding to the {active_sos['sos_type']} from {sos_user_name}."
    logging.info(update_msg)

    tagged, _ = get_sos_responders(active_sos["sos_type"], exclude={target_sos_id})
    responders_to_notify = (_participants(active_sos) | tagged | set(active_sos.get("alerted") or [])) - {responder_id, target_sos_id}
    for r_id in responders_to_notify:
        _send_urgent(update_msg, r_id, drill, active_sos)

    responding_names = ", ".join(_name_of(r_id) for r_id in active_sos["responding_list"])
    _send_urgent(f"{core.PREFIX_BOT_RESPONSE} Help is on the way. Responding: {responding_names}.", target_sos_id, drill, active_sos)
    _send_urgent(f"{core.PREFIX_BOT_RESPONSE} You are now marked as responding.", responder_id, drill, active_sos)


def handle_sos_checkin_response(sender_id: str) -> None:
    with core.sos_log_lock:
        entries = _active_sos_entries_for(sender_id)
    if not entries:
        # Not in an SOS: OK / Y / YES may be an answer to a welfare check.
        try:
            from .welfare import handle_welfare_ok

            handle_welfare_ok(sender_id)
        except Exception as e:
            logging.error(f"Welfare reply from {sender_id} failed: {e}", exc_info=True)
        return
    with core.sos_log_lock:
        entries = _active_sos_entries_for(sender_id)
        if not entries:
            return
        was_unresponsive = any(e.get("escalated_unresponsive") for e in entries)
        now_iso = datetime.now(core.local_tz).isoformat()
        for entry in entries:
            entry["last_checkin_time"] = now_iso
            entry["checkin_attempts"] = 0
            entry["escalated_unresponsive"] = False
            _save_sos(entry["id"], entry)
    logging.info(f"Received check-in response from {sender_id}. Resetting attempt counter.")
    drill = is_drill(entries[0])
    _send_urgent(f"{core.PREFIX_BOT_RESPONSE} Check-in received. Your alert stays active until you send CLEAR.", sender_id, drill, entries[0])

    if was_unresponsive:
        entry = entries[0]
        tagged, _ = get_sos_responders(entry["sos_type"], exclude={sender_id})
        msg = f"[SOS UPDATE] {_name_of(sender_id)} has responded to check-in and is no longer unresponsive."
        for r_id in (tagged | _participants(entry) | set(entry.get("alerted") or [])) - {sender_id}:
            _send_urgent(msg, r_id, drill, entry)


def handle_sos_position_update(node_id: str, lat: float, lon: float) -> None:
    """A fresh position arrived from a node with an active SOS: store it and tell responders."""
    with core.sos_log_lock:
        entries = _active_sos_entries_for(node_id)
        if not entries:
            with core.active_sos_nodes_lock:
                core.active_sos_nodes.discard(node_id)
            return
        entry = entries[0]
        old_lat, old_lon = entry.get("latitude"), entry.get("longitude")
        moved_m = _distance_m(old_lat, old_lon, lat, lon)
        last_notified = entry.get("position_notified_ts") or 0
        now_ts = datetime.now(core.local_tz).timestamp()
        if moved_m is not None and moved_m < SOS_POSITION_NOTIFY_MIN_METERS:
            return
        if now_ts - last_notified < SOS_POSITION_NOTIFY_MIN_SECONDS:
            return
        entry["latitude"], entry["longitude"] = lat, lon
        entry["position_notified_ts"] = now_ts
        _save_sos(entry["id"], entry)

    tagged, _ = get_sos_responders(entry["sos_type"], exclude={node_id})
    recipients = (tagged | _participants(entry) | set(entry.get("alerted") or [])) - {node_id}
    msg = f"{core.PREFIX_SOS} [SOS LOCATION] {_name_of(node_id)}: {_location_text(lat, lon)}"
    logging.info(f"Updated SOS position for {node_id}; notifying {len(recipients)} responder(s).")
    for r_id in recipients:
        _send_urgent(msg, r_id, is_drill(entry), entry)


def _distance_m(lat1, lon1, lat2, lon2):
    if None in (lat1, lon1, lat2, lon2):
        return None
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _has_qualified_response(entry):
    allowed = set(entry.get("alerted") or [])
    for tag in SOS_RESPONDER_TAGS + ("ADMIN",):
        allowed |= _nodes_with_tag(tag)
    allowed.discard(entry["node_id"])
    return bool(_participants(entry) & allowed)


def handle_active_sos_tasks(now: datetime) -> None:
    _flush_memory_sos()
    with core.sos_log_lock:
        active_sos_events = _all_active_sos()
    with core.active_sos_nodes_lock:
        core.active_sos_nodes.clear()
        core.active_sos_nodes.update(e.get("node_id") for e in active_sos_events if e.get("node_id"))
    if not active_sos_events:
        return

    drill_limit = max(1, int(getattr(settings, "SOS_DRILL_MAX_MINS", 30))) * 60
    for active_sos in active_sos_events:
        drill = is_drill(active_sos)
        if drill:
            try:
                started = datetime.fromisoformat(active_sos["timestamp"])
                if (now - started).total_seconds() > drill_limit:
                    handle_sos_clear(active_sos["node_id"], admin_clear=True, reason="drill time limit reached",
                                     incident_id=active_sos["id"])
                    continue
            except (KeyError, TypeError, ValueError):
                pass
        changes = {}
        read_checkin_time = active_sos.get("last_checkin_time")
        if (
            not _has_qualified_response(active_sos)
            and not active_sos.get("escalated_no_ack", False)
        ):
            sos_start_time = datetime.fromisoformat(active_sos["timestamp"])
            unreachable = set(active_sos.get("unreachable") or ())
            alerted = set(active_sos.get("alerted") or ())
            if (not alerted or alerted <= unreachable or
                    (now - sos_start_time).total_seconds() > settings.SOS_ACK_TIMEOUT_MINS * 60):
                logging.warning(
                    f"SOS from {active_sos['node_id']} has not been acknowledged after {settings.SOS_ACK_TIMEOUT_MINS} mins. Escalating network-wide."
                )
                _commit_wide_alert(active_sos)

        if read_checkin_time:
            last_checkin_time = datetime.fromisoformat(read_checkin_time)
            if (now - last_checkin_time).total_seconds() > settings.SOS_CHECKIN_INTERVAL_MINS * 60:
                attempts = active_sos.get("checkin_attempts", 0)
                if attempts >= settings.SOS_CHECKIN_MAX_ATTEMPTS:
                    if not active_sos.get("escalated_unresponsive", False):
                        logging.warning(f"SOS user {active_sos['node_id']} is UNRESPONSIVE. Escalating alert.")
                        sender_name = active_sos.get("user_info", {}).get("name", active_sos["node_id"])
                        tagged, _ = get_sos_responders(active_sos["sos_type"], exclude={active_sos["node_id"]})
                        responders_to_notify = (_participants(active_sos) | tagged | set(active_sos.get("alerted") or [])) - {active_sos["node_id"]}
                        escalation_msg = f"[SOS ESCALATION] User {sender_name} is UNRESPONSIVE. Last check-in failed."
                        for r_id in responders_to_notify:
                            _send_urgent(escalation_msg, r_id, drill, active_sos)
                        changes["escalated_unresponsive"] = True
                else:
                    logging.info(f"Sending check-in ping to {active_sos['node_id']} (Attempt {attempts + 1})")
                    _send_urgent("[CHECK-IN] Are you OK? Please reply Y if you are.", active_sos["node_id"], drill, active_sos)
                    changes["last_checkin_time"] = now.isoformat()
                    changes["checkin_attempts"] = attempts + 1

        if not changes:
            continue
        with core.sos_log_lock:
            # Re-read and apply only what this task changed, so a concurrent ACK, RESPONDING
            # or check-in reply is never overwritten.
            current = next(
                (e for e in _active_sos_entries_for(active_sos["node_id"]) if e.get("id") == active_sos["id"]),
                None,
            )
            if current is None:
                continue  # cleared meanwhile
            checkin_keys = ("last_checkin_time", "checkin_attempts", "escalated_unresponsive")
            if current.get("last_checkin_time") != read_checkin_time:
                # The user checked in while we were working: keep their reply.
                changes = {k: v for k, v in changes.items() if k not in checkin_keys}
            current.update(changes)
            _save_sos(current["id"], current)
