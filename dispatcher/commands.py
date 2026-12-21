import logging
from queue import Empty
import json
import os
import re
import random
import subprocess
import sys
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, Optional, Tuple

import gb_db
import settings
from . import core
from .email_queue import queue_email_task
from .messaging import command_progress, send_meshtastic_message
from .sos import (
    handle_sos_action_initial,
    handle_sos_alert,
    handle_sos_checkin_response,
    handle_sos_clear,
)
from .weather import (
    current_weather_line,
    get_current_forecast_message,
    load_active_alert_headlines,
    suppress_alerts_for,
    unsuppress_alerts_for,
)
from .welfare import cmd_welfare, intercept_help as welfare_intercept_help, start_welfare_check, end_welfare_check
from .stock import cmd_stock, admin_action as stock_admin_action, enabled as stock_enabled
from .safety_timer import cmd_timer, cmd_back

# "stock offer/water/share" must reach the stock handler whole (the generic parser would
# split at the first "/" and read "stock offer" as the command word).
STOCK_COMMAND_PATTERN = re.compile(r"^\s*stock(?![a-z0-9])\s*[/,]?\s*(.*)$", re.IGNORECASE | re.DOTALL)


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _chunk_lines_by_bytes(lines: list[str], max_bytes: int) -> list[str]:
    if max_bytes < 1:
        return ["\n".join(lines)] if lines else [""]

    chunks: list[str] = []
    current: list[str] = []
    current_bytes = 0

    for line in lines:
        line_bytes = _utf8_len(line)
        extra_bytes = line_bytes + (1 if current else 0)
        if current and current_bytes + extra_bytes > max_bytes:
            chunks.append("\n".join(current))
            current = [line]
            current_bytes = line_bytes
        else:
            if current:
                current_bytes += 1 + line_bytes
                current.append(line)
            else:
                current = [line]
                current_bytes = line_bytes

    if current:
        chunks.append("\n".join(current))

    return chunks


def parse_command_text(text: str) -> tuple[str, str]:
    normalized_text = text.strip()
    sep_positions = [normalized_text.find(sep) for sep in ["/", ","] if sep in normalized_text]
    if sep_positions:
        split_pos = min(sep_positions)
        command_word = normalized_text[:split_pos].strip().lower()
        args = normalized_text[split_pos + 1 :].strip()
        if command_word != "?":
            command_word = command_word.rstrip("?!.,:;")
        return command_word, args
    parts = normalized_text.split(None, 1)
    command_word = parts[0].strip().lower() if parts else ""
    if command_word != "?":
        command_word = command_word.rstrip("?!.,:;")
    args = parts[1].strip() if len(parts) > 1 else ""
    return command_word, args


def is_admin(sender_id):
    """Checks if the sender has admin privileges by looking for an 'ADMIN' tag."""
    with core.subscribers_lock:
        user_data = core.subscribers.get(sender_id, {})
        tags = [tag.upper() for tag in user_data.get("tags", [])]
        return "ADMIN" in tags


TEMP_GROUP_NAME_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,31}$")
TEMP_GROUP_RESERVED_NAMES = {"ALL", "ADMIN", *core.SOS_COMMANDS}


def _normalize_channel_name(raw: str) -> str:
    token = (raw or "").strip()
    if not token:
        return ""
    token = token.split()[0].lstrip("@").upper()
    return token


def _is_valid_channel_name(name: str) -> bool:
    return bool(TEMP_GROUP_NAME_PATTERN.match(name))


def _is_reserved_channel_name(name: str) -> bool:
    return name in TEMP_GROUP_RESERVED_NAMES or name.startswith("SOS")


def _is_known_permanent_tag(tag_name: str) -> bool:
    with core.subscribers_lock:
        for sub_data in core.subscribers.values():
            tags = [str(t).upper() for t in sub_data.get("tags", []) if str(t).strip()]
            if tag_name in tags:
                return True
    return False


def _flag_enabled(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value or "").strip().lower()
    return text in {"1", "true", "yes", "on"}


def _get_sender_subscriber_record(sender_id: str) -> dict[str, Any]:
    sender = str(sender_id or "").strip()
    if not sender:
        return {}
    db_record = gb_db.get_subscriber(sender, case_insensitive=True)
    if isinstance(db_record, dict):
        return db_record
    with core.subscribers_lock:
        direct = core.subscribers.get(sender)
        if isinstance(direct, dict):
            return direct
        sender_upper = sender.upper()
        for node_id, sub_data in core.subscribers.items():
            if str(node_id).upper() == sender_upper and isinstance(sub_data, dict):
                return sub_data
    return {}


def _is_temp_group_name(group_name: str) -> bool:
    return gb_db.get_temp_group(group_name) is not None


def _is_temp_group_locked(group_name: str) -> bool:
    group = gb_db.get_temp_group(group_name)
    return bool(group and group.get("locked"))


def _get_temp_group_ttl_days() -> int:
    try:
        ttl_days = int(getattr(settings, "TEMP_GROUP_TTL_DAYS", 14))
    except Exception:
        ttl_days = 14
    return max(1, ttl_days)


def cleanup_expired_temp_groups(now=None) -> int:
    if isinstance(now, datetime):
        now_ts = int(now.timestamp())
    else:
        now_ts = int(time.time())
    ttl_days = _get_temp_group_ttl_days()
    removed = gb_db.prune_expired_temp_groups(ttl_days, now_ts=now_ts)
    if removed > 0:
        logging.info(f"Pruned {removed} expired temporary group(s) (TTL: {ttl_days} days).")
    return removed


def handle_temp_group_expiry(now: Optional[datetime] = None) -> None:
    cleanup_expired_temp_groups(now)


def _cmd_get_forecast(sender: str, args: str) -> dict[str, Any]:
    return {"response": get_current_forecast_message(with_sun_moon=True), "no_prefix": True}


def _cmd_hello(sender: str, args: str) -> dict[str, Any]:
    server_name = str(getattr(settings, "SERVER_NAME", "GuardianBridge") or "GuardianBridge").strip()
    server_version = str(getattr(settings, "SERVER_VERSION", "v1.6.0") or "v1.6.0").strip()
    if not server_name:
        server_name = "GuardianBridge"
    if not server_version:
        server_version = "v1.6.0"

    now_str = datetime.now(core.local_tz).strftime("%H:%M %m/%d %Z")

    weather_line = current_weather_line(core.load_json(settings.WEATHER_CURRENT_FILE)) or (
        f"{core.PREFIX_WEATHER} Current weather unavailable."
    )

    forecast_line = get_current_forecast_message()
    response_lines = [
        f"{server_name} {server_version}",
        f"Time: {now_str}",
        weather_line,
        forecast_line,
    ]

    max_bytes = max(20, settings.MAX_MESH_TEXT_LEN)
    chunks = _chunk_lines_by_bytes(response_lines, max_bytes)
    return {"responses": chunks, "no_prefix": True}


def _new_subscriber_defaults():
    return {"alerts": True, "weather": True, "scheduled_daily_forecast": True, "blocked": False}


def _set_subscriber_fields(sender: str, **fields):
    """Create the subscriber if needed and set fields, touching only this subscriber's row."""
    def mutate(current):
        data = dict(current) if current else _new_subscriber_defaults()
        data.update(fields)
        return data

    core.update_subscriber(sender, mutate)


def _cmd_subscribe(sender: str, args: str):
    core.update_subscriber(sender, lambda current: current if current else _new_subscriber_defaults())
    with core.subscribers_lock:
        data = dict(core.subscribers.get(sender) or {})
    on = [label for key, label in (("alerts", "alerts"), ("weather", "weather"), ("scheduled_daily_forecast", "forecasts")) if data.get(key)]
    return (
        f"Subscribed ({', '.join(on) or 'no services on'}). "
        "Please send name/Your Name, then phone/1/number and address/your address so responders can find you."
    )


UNSUBSCRIBE_CONFIRM_WORDS = ("yes", "confirm")
NAME_MAX_CHARS = 40


def _cmd_unsubscribe(sender: str, args: str):
    """Deleting a member is permanent, so it needs UNSUBSCRIBE YES."""
    with core.subscribers_lock:
        known = bool(core.subscribers.get(sender))
    if not known:
        core.reload_subscribers(force=True)  # an admin-panel add can lag the cache by up to 30 s
        with core.subscribers_lock:
            known = bool(core.subscribers.get(sender))
    if not known:
        return "You are not subscribed."
    if str(args or "").strip().lower() not in UNSUBSCRIBE_CONFIRM_WORDS:
        return ("This deletes your name, phones, address and tags and stops all messages. "
                "To confirm send: unsubscribe yes. To stop only some, use alerts/weather/forecasts off.")
    core.update_subscriber(sender, lambda current: None)
    return "Unsubscribed and your details deleted. Send subscribe to join again."


def _cmd_set_name(sender: str, args: str):
    user_name = " ".join("".join(ch for ch in str(args or "") if ch.isprintable()).split())[:NAME_MAX_CHARS].strip()
    if not user_name:
        return "Invalid format. Use: name/Your Name"
    _set_subscriber_fields(sender, name=user_name)
    return f"Name set: {user_name}"


def _cmd_set_phone(sender: str, args: str):
    usage = "Invalid format. Use: phone/1/number or phone,1,number"
    if not args:
        return usage

    try:
        if "/" in args:
            phone_index, phone_number = args.split("/", 1)
        elif "," in args:
            phone_index, phone_number = args.split(",", 1)
        else:
            raise ValueError()
        phone_index = phone_index.strip()
        phone_number = phone_number.strip()
        if phone_index not in ["1", "2"] or not phone_number:
            raise ValueError()
    except ValueError:
        return usage

    key = f"phone_{phone_index}"
    _set_subscriber_fields(sender, **{key: phone_number})

    return f"Phone {phone_index} set successfully."


def _parse_address_args(args: str):
    args = args.strip()
    if not args:
        return None

    if "|" in args:
        parts = [p.strip() for p in args.split("|")]
        while len(parts) < 4:
            parts.append("")
        street, city, state, zip_code = parts[:4]
        return {"street": street, "city": city, "state": state, "zip": zip_code}

    if "," in args:
        parts = [p.strip() for p in args.split(",")]
        street = parts[0] if parts else args
        city = parts[1] if len(parts) > 1 else ""
        state_zip = parts[2] if len(parts) > 2 else ""
        state = ""
        zip_code = ""
        if state_zip:
            sz_parts = state_zip.split()
            if sz_parts:
                state = sz_parts[0]
            if len(sz_parts) > 1:
                zip_code = " ".join(sz_parts[1:])
        return {"street": street, "city": city, "state": state, "zip": zip_code}

    return {"street": args, "city": "", "state": "", "zip": ""}


def _cmd_set_address(sender: str, args: str):
    if not args:
        return "Invalid format. Use: address/Street, City, ST ZIP or address,Street, City, ST ZIP"
    address = _parse_address_args(args)
    if not address:
        return "Invalid format. Use: address/Street, City, ST ZIP or address,Street, City, ST ZIP"
    _set_subscriber_fields(sender, address=address)
    return "Address set."


def _cmd_toggle_service(sender: str, args: str):
    parts = args.split()
    if len(parts) != 2:
        return "Invalid command. Usage: alerts|weather|forecasts on|off"
    service, status = parts[0].lower(), parts[1].lower()
    if status not in ["on", "off"]:
        return f"Invalid status '{status}'. Use 'on' or 'off'."
    key_map = {"alerts": "alerts", "weather": "weather", "forecasts": "scheduled_daily_forecast"}
    if service not in key_map:
        return f"Invalid service '{service}'."

    with core.subscribers_lock:
        known = bool(core.subscribers.get(sender))
    if not known:
        # The cache can lag an admin-panel add by up to 30s; check the DB before refusing.
        core.reload_subscribers(force=True)
        with core.subscribers_lock:
            known = bool(core.subscribers.get(sender))
    if not known:
        return "You must be subscribed first. Send 'subscribe'."

    def mutate(current):
        if not current:
            return None  # removed in the meantime; nothing to update
        data = dict(current)
        data[key_map[service]] = status == "on"
        return data

    core.update_subscriber(sender, mutate)
    return f"{service.capitalize()} {status}."


def _cmd_get_status(sender: str, args: str):
    with core.subscribers_lock:
        sub_data = core.subscribers.get(sender)
        if not sub_data:
            return "You are not subscribed."
        name_str = f"Name: {sub_data.get('name')} | " if sub_data.get("name") else ""
        tags_list = sub_data.get("tags", [])
        tags_str = f" | Tags: {', '.join(tags_list)}" if tags_list else ""
        return (
            f"{name_str}Alerts: {'on' if sub_data.get('alerts') else 'off'} | "
            f"Weather: {'on' if sub_data.get('weather') else 'off'} | "
            f"Forecasts: {'on' if sub_data.get('scheduled_daily_forecast') else 'off'}"
            f"{tags_str}"
        )


def _cmd_gateway_status(sender: str, args: str):
    """Anyone can ask how the gateway itself is doing."""
    from .health import status_snapshot

    snap = status_snapshot()
    radio_ok = core.iface is not None and core.check_radio_health(core.iface) is None
    rx = snap["noaa_receiver"]["state"]
    rx_text = {"listening": "on", "absent": "no dongle", "disabled": "off"}.get(rx, rx)
    if rx == "listening" and snap["noaa_receiver"].get("signal") == "none":
        rx_text = "on but hears no station (antenna?)"
    try:
        alerts = sorted(load_active_alert_headlines() or [])
    except Exception:
        alerts = []
    try:
        active_sos = gb_db.count_active_sos_logs()
    except Exception:
        active_sos = "?"
    lines = [
        f"Gateway: radio {'OK' if radio_ok else 'PROBLEM'}, internet {snap['internet']}, NOAA radio {rx_text}.",
        f"Weather alerts: {len(alerts)}. Active SOS: {active_sos}."
        + (" Welfare check open: reply OK or HELP." if snap.get("welfare_open") else ""),
    ]
    for headline in alerts[:2]:
        lines.append(headline[:120])
    if snap["internet"] == "down":
        lines.append("Email is queued until internet returns. SOS and mesh messages still work.")
    prefix_bytes = _utf8_len(f"{core.PREFIX_BOT_RESPONSE} ")
    return {"responses": _chunk_lines_by_bytes(lines, max(20, settings.MAX_MESH_TEXT_LEN - prefix_bytes))}


def _cmd_send_email(sender: str, args: str):
    with core.subscribers_lock:
        sender_data = core.subscribers.get(sender)
        if not sender_data or not sender_data.get("email_send", False):
            return "You are not authorized to send emails."

    if "/" in args:
        parts = args.split("/", 2)
    else:
        parts = [p.strip() for p in args.split(",", 2)] if "," in args else []
    if len(parts) != 3:
        return "Invalid email format. Use: email/to@example.com/subject/body or email,to@example.com,subject,body"
    recipient, subject, body = [p.strip() for p in parts]
    if not (recipient and subject and body):
        return "Invalid email format. All parts are required."
    truncated = False
    if settings.MAX_EMAIL_BODY_LEN > 0 and len(body) > settings.MAX_EMAIL_BODY_LEN:
        body = body[: settings.MAX_EMAIL_BODY_LEN]
        truncated = True
    logging.info(f"Queueing email from {sender} to {recipient}")
    task = {"recipient": recipient, "subject": subject, "body": body, "sender_node": sender}
    queue_email_task(task)
    from .health import internet_state

    later = " It goes out when the internet is back." if internet_state() == "down" else ""
    if truncated:
        return f"Email queued (cut to {settings.MAX_EMAIL_BODY_LEN} characters).{later}"
    return f"Email queued.{later}"


def _cmd_tagsend(sender: str, args: str):
    cleanup_expired_temp_groups()

    sender_data = _get_sender_subscriber_record(sender)
    sender_name = sender_data.get("name", sender)
    can_send_static_tags = _flag_enabled(sender_data.get("node_tag_send", False))

    with core.subscribers_lock:
        blocked_map = {
            node_id: bool(sub_data.get("blocked", False))
            for node_id, sub_data in core.subscribers.items()
        }

    try:
        if "/" in args:
            tags_str, message = args.split("/", 1)
        elif "," in args:
            tags_str, message = args.split(",", 1)
        else:
            raise ValueError()
        if not tags_str or not message:
            raise ValueError()
        target_tags = []
        for raw_tag in tags_str.split():
            tag = _normalize_channel_name(raw_tag)
            if not tag or not _is_valid_channel_name(tag):
                raise ValueError()
            target_tags.append(tag)
        target_tags = list(dict.fromkeys(target_tags))
        if not target_tags:
            raise ValueError()
    except ValueError:
        return "Invalid format. Use: tagsend/tag1 tag2.../message or tagsend,tag1 tag2...,message"

    temp_tags = []
    static_tags = []
    for tag in target_tags:
        if _is_reserved_channel_name(tag) or _is_known_permanent_tag(tag):
            static_tags.append(tag)
        elif _is_temp_group_name(tag):
            temp_tags.append(tag)
        else:
            static_tags.append(tag)

    if static_tags and not can_send_static_tags:
        return "You are not authorized to use the tagsend command."

    recipient_ids = set()
    if static_tags:
        with core.subscribers_lock:
            for node_id, sub_data in core.subscribers.items():
                if sub_data.get("blocked", False):
                    continue
                if any(tag in sub_data.get("tags", []) for tag in static_tags):
                    recipient_ids.add(node_id)

    locked_temp_tags = []
    for temp_tag in temp_tags:
        group = gb_db.get_temp_group(temp_tag)
        if not group:
            continue
        if group.get("locked", False):
            locked_temp_tags.append(temp_tag)
            continue
        gb_db.touch_temp_group(temp_tag)
        for member_id in group.get("members", []):
            if not member_id:
                continue
            if blocked_map.get(member_id, False):
                continue
            recipient_ids.add(member_id)

    if locked_temp_tags and not recipient_ids:
        return f"Temporary group(s) locked: {', '.join(sorted(locked_temp_tags))}. Use tagopen to re-enable."

    if not recipient_ids:
        return f"No users found with tags: {', '.join(target_tags)}"

    formatted_message = f"[{', '.join(target_tags)}] {sender_name}\n{message}"
    primary_tag = target_tags[0] if target_tags else "TAG"
    if isinstance(message, str) and message.startswith("\x07"):
        log_text = "\x07@" + primary_tag + " " + message[1:]
    else:
        log_text = f"@{primary_tag} {message}"
    core.log_channel_message(sender, log_text, is_dm=False)
    for recipient_id in recipient_ids:
        send_meshtastic_message(
            formatted_message,
            destinationId=recipient_id,
            suppress_log=True,
            priority=True,
        )
    if locked_temp_tags:
        return f"Message sent. Skipped locked temporary group(s): {', '.join(sorted(locked_temp_tags))}."
    if _in_group_mode(sender, target_tags):
        return None  # group-mode chat (tagin): a confirmation after every line would double the airtime
    return f"Sent to {len(recipient_ids)} {'person' if len(recipient_ids) == 1 else 'people'}."


def _in_group_mode(sender: str, target_tags) -> bool:
    try:
        channel = (gb_db.get_node_status(sender) or {}).get("active_tag_channel")
    except Exception:
        return False
    return bool(channel) and [str(t).upper() for t in target_tags] == [str(channel).upper()]


# One-message help for slow modem presets (LONG_SLOW etc.), where every extra packet costs
# 7-26 seconds of airtime. "? more" sends the full list.
HELP_ESSENTIALS = [
    "SOS [msg] (SOSM/SOSF/SOSP)",
    "CLEAR cancel | ACK responding",
    "OK = I'm safe",
    "wx | status",
    "name/ phone/1/ address/",
    "alerts|weather on|off",
    "suppress repeats",
    "stock",
    "? more = full list",
]


def _cmd_help(sender: str, args: str) -> dict[str, Any]:
    from . import airtime

    want_full = str(args or "").strip().lower() in ("more", "all", "full")
    hidden = () if stock_enabled() else ("stock",)  # a turned-off feature is not offered
    if not want_full and core.lora_params is not None and airtime.is_slow(core.lora_params):
        return {"responses": ["\n".join(line for line in HELP_ESSENTIALS if line.split()[0] not in hidden)]}
    help_lines = [
        "help",
        "?",
        "hello|hi",
        "subscribe",
        "unsubscribe yes (deletes you)",
        "status",
        "gateway (gateway status)",
        "wx",
        "alerts on|off",
        "suppress (stop repeats of the alerts now active)",
        "unsuppress (repeats back on)",
        "weather on|off",
        "forecasts on|off",
        "name/<name>",
        "phone/1|2/<number>",
        "address/<addr>",
        "email/to/subj/body",
        "tagsend/<tags>/<msg>",
        "tagin/<TAG>",
        "tagout",
        "tagshut/<GROUP> (admin)",
        "tagopen/<GROUP> (admin)",
        "tagkill/<GROUP> (admin)",
        "active",
        "alertstatus",
        "block/<email> (admin)",
        "unblock/<email> (admin)",
        "SOS | SOSP | SOSF | SOSM [msg]",
        "CLEAR | CANCEL | SAFE",
        "ACK | RESPONDING",
        "Y/YES/OK (check-in / welfare)",
        "SOS TEST (test your link)",
        "welfare start|status|end (admin)",
        "stock (community supplies: offer, need, reserve)",
        "timer <min> [note] (check on me) | back",
    ]
    help_lines = [line for line in help_lines if line.split()[0] not in hidden]
    prefix_bytes = _utf8_len(f"{core.PREFIX_BOT_RESPONSE} ")
    max_bytes = max(20, settings.MAX_MESH_TEXT_LEN - prefix_bytes)
    chunks = _chunk_lines_by_bytes(help_lines, max_bytes)
    return {"responses": chunks}


def _cmd_suppress(sender: str, args: str) -> str:
    with core.subscribers_lock:
        sub = dict(core.subscribers.get(sender) or {})
    if not sub.get("alerts"):
        return "You are not getting weather alerts (send ALERTS ON to get them)."
    labels = suppress_alerts_for(sender)
    if not labels:
        return "No weather alert is active now, so there is nothing to suppress."
    return (
        f"Repeats stopped for: {', '.join(labels)}. You will be told when it ends; "
        "new alerts still come. Send UNSUPPRESS to undo."
    )


def _cmd_unsuppress(sender: str, args: str) -> str:
    labels = unsuppress_alerts_for(sender)
    if not labels:
        return "No alert repeats are stopped for you."
    return f"Repeats back on for: {', '.join(labels)} (next within {settings.WEATHER_ALERT_INTERVAL_MINS} min)."


def _cmd_sos_status(sender: str, args: str):
    from .sos import _all_active_sos   # includes an SOS held in memory while the database is down

    with core.sos_log_lock:
        active_sos_events = _all_active_sos()

    if not active_sos_events:
        return "No active SOS alerts at this time."

    response_parts = ["ACTIVE ALERTS:"]
    with core.subscribers_lock:
        for i, sos in enumerate(active_sos_events, 1):
            sender_name = core.subscribers.get(sos["node_id"], {}).get("name", sos["node_id"])
            responding_names = [
                core.subscribers.get(r_id, {}).get("name", r_id) for r_id in sos.get("responding_list", [])
            ]
            responding_str = ", ".join(responding_names) if responding_names else "None"
            label = f"{sos['sos_type']} TEST" if sos.get("drill") else sos["sos_type"]
            # The incident number (the one ACK and the MAP use); a temporary negative id is not shown.
            number = f"#{sos['id']}" if (sos.get("id") or 0) > 0 else f"{i}."
            response_parts.append(f"{number} {label} from {sender_name} (Responding: {responding_str})")

    return "\n".join(response_parts)


def _cmd_block_email(sender: str, args: str):
    if not is_admin(sender):
        return "Access Denied."

    blocklist_path = settings.EMAIL_BLOCKLIST_FILE

    if not args:
        blocked_emails = core.load_json(blocklist_path) or []
        if not blocked_emails:
            return "Email blocklist is empty."
        return "Blocked:\n" + "\n".join(blocked_emails)

    email_to_block = args.strip().lower()
    with core.file_lock(blocklist_path + ".lock"):
        blocked_emails = core.load_json(blocklist_path) or []
        if email_to_block not in blocked_emails:
            blocked_emails.append(email_to_block)
            core.save_json(blocklist_path, blocked_emails)
            return f"Blocked: {email_to_block}"
        return f"{email_to_block} is already blocked."


def _cmd_unblock_email(sender: str, args: str):
    if not is_admin(sender):
        return "Access Denied."

    if not args:
        return "Usage: unblock/email@example.com"

    blocklist_path = settings.EMAIL_BLOCKLIST_FILE
    email_to_unblock = args.strip().lower()

    with core.file_lock(blocklist_path + ".lock"):
        blocked_emails = core.load_json(blocklist_path) or []
        if email_to_unblock in blocked_emails:
            blocked_emails.remove(email_to_unblock)
            core.save_json(blocklist_path, blocked_emails)
            return f"Unblocked: {email_to_unblock}"
        return f"{email_to_unblock} was not on the blocklist."


def _cmd_tagin(sender: str, args: str):
    cleanup_expired_temp_groups()

    tag_to_join = _normalize_channel_name(args)
    if not tag_to_join:
        return "Usage: tagin/TAGNAME"
    if not _is_valid_channel_name(tag_to_join):
        return "Invalid group name. Use 2-32 chars: A-Z, 0-9, _ or -."

    use_permanent_tag_logic = _is_reserved_channel_name(tag_to_join) or _is_known_permanent_tag(tag_to_join)

    if use_permanent_tag_logic:
        with core.subscribers_lock:
            user_tags = [str(t).upper() for t in core.subscribers.get(sender, {}).get("tags", []) if str(t).strip()]
            if tag_to_join not in user_tags:
                return f"You do not have the '{tag_to_join}' tag. Cannot join channel."
    else:
        if _is_temp_group_locked(tag_to_join):
            return f"Temporary group {tag_to_join} is locked. Ask an admin to run tagopen/{tag_to_join}."
        gb_db.add_temp_group_member(tag_to_join, sender)

    with core.node_statuses_lock:
        node_status = gb_db.get_node_status(sender) or {}
        node_status["active_tag_channel"] = tag_to_join
        gb_db.upsert_node_status(sender, node_status)

    if not use_permanent_tag_logic:
        ttl_days = _get_temp_group_ttl_days()
        return (
            f"You are now transmitting to temporary group {tag_to_join}. "
            f"Send 'tagout' to exit. Group expires after {ttl_days} idle day(s)."
        )

    return f"You are now transmitting to {tag_to_join} tagged users. Send 'tagout' to exit."


def _cmd_tagout(sender: str, args: str):
    cleanup_expired_temp_groups()

    active_tag_channel = None
    with core.node_statuses_lock:
        node_status = gb_db.get_node_status(sender) or {}
        active_tag_channel = node_status.get("active_tag_channel")
        if active_tag_channel:
            node_status.pop("active_tag_channel", None)
            if not node_status:
                gb_db.delete_node_status(sender)
            else:
                gb_db.upsert_node_status(sender, node_status)

    if active_tag_channel:
        if _is_temp_group_name(active_tag_channel):
            gb_db.remove_temp_group_member(active_tag_channel, sender)
        return "You have exited the tag."

    return "You are not in a tag."


def _cmd_tagshut(sender: str, args: str):
    cleanup_expired_temp_groups()
    if not is_admin(sender):
        return "Access Denied."
    group_name = _normalize_channel_name(args)
    if not group_name:
        return "Usage: tagshut/GROUPNAME"
    if not _is_temp_group_name(group_name):
        return f"Temporary group '{group_name}' not found."
    gb_db.set_temp_group_locked(group_name, True)
    return f"Temporary group {group_name} is now locked."


def _cmd_tagopen(sender: str, args: str):
    cleanup_expired_temp_groups()
    if not is_admin(sender):
        return "Access Denied."
    group_name = _normalize_channel_name(args)
    if not group_name:
        return "Usage: tagopen/GROUPNAME"
    if not _is_temp_group_name(group_name):
        return f"Temporary group '{group_name}' not found."
    gb_db.set_temp_group_locked(group_name, False)
    return f"Temporary group {group_name} is now open."


def _cmd_tagkill(sender: str, args: str):
    cleanup_expired_temp_groups()
    if not is_admin(sender):
        return "Access Denied."
    group_name = _normalize_channel_name(args)
    if not group_name:
        return "Usage: tagkill/GROUPNAME"
    if not _is_temp_group_name(group_name):
        return f"Temporary group '{group_name}' not found."

    with core.node_statuses_lock:
        node_statuses = gb_db.load_node_statuses_dict() or {}
        updated = False
        for node_id, status in node_statuses.items():
            if status.get("active_tag_channel") == group_name:
                status = dict(status)
                status.pop("active_tag_channel", None)
                node_statuses[node_id] = status
                updated = True
        if updated:
            gb_db.replace_node_statuses(node_statuses)

    gb_db.delete_temp_group(group_name)
    return f"Temporary group {group_name} has been deleted."


COMMAND_HANDLERS: dict[str, Callable[[str, str], Any]] = {
    "help": _cmd_help,
    "hello": _cmd_hello,
    "hi": _cmd_hello,
    "subscribe": _cmd_subscribe,
    "unsubscribe": _cmd_unsubscribe,
    "name": _cmd_set_name,
    "phone": _cmd_set_phone,
    "address": _cmd_set_address,
    "alerts": _cmd_toggle_service,
    "weather": _cmd_toggle_service,
    "forecasts": _cmd_toggle_service,
    "suppress": _cmd_suppress,
    "unsuppress": _cmd_unsuppress,
    "status": _cmd_get_status,
    "email": _cmd_send_email,
    "tagsend": _cmd_tagsend,
    "wx": _cmd_get_forecast,
    "?": _cmd_help,
    "active": _cmd_sos_status,
    "alertstatus": _cmd_sos_status,
    "block": _cmd_block_email,
    "unblock": _cmd_unblock_email,
    "tagin": _cmd_tagin,
    "tagout": _cmd_tagout,
    "tagshut": _cmd_tagshut,
    "tagopen": _cmd_tagopen,
    "tagkill": _cmd_tagkill,
    "gateway": _cmd_gateway_status,
    "gw": _cmd_gateway_status,
    "welfare": cmd_welfare,
    "stock": cmd_stock,
    "timer": cmd_timer,
    "back": cmd_back,
}


def _hint_sos_menu_number(sender: str, command_word: str) -> bool:
    """A bare number in answer to the multi-SOS menu: say how to answer (the only reply to a
    word that is not a command). Only while that menu is open and an SOS is still active."""
    number = command_word.lstrip("#")
    if not number.isdigit():
        return False
    with core.user_interaction_state_lock:
        if core.user_interaction_state.get(sender) != "awaiting_sos_choice":
            return False
    try:
        if not gb_db.count_active_sos_logs():
            return False
    except Exception:
        return False
    send_meshtastic_message(f"{core.PREFIX_BOT_RESPONSE} To answer an SOS send ACK {number} or RESPONDING {number}.",
                            destinationId=sender, wantAck=True, priority=True)
    return True


# A DM to the gateway that is not SOS but sounds like an emergency ("911 house on fire"): the
# admins are told (no reply to the sender: GB never answers words that are not commands).
EMERGENCY_WORDS = re.compile(
    r"\b(911|emergency|mayday|fire|police|ambulance|rescue|injured|hurt|bleeding|trapped|unconscious"
    r"|not breathing|can'?t breathe|heart attack|stroke|overdose|shooting|shot|help me|need help|send help)\b",
    re.IGNORECASE,
)
EMERGENCY_NOTICE_COOLDOWN_MINS = 10   # per sender: a burst of messages is one notice
GREETING_COMMANDS = {"help", "?", "hello", "hi"}   # "help my husband fell": the help reply, and a notice


def _report_possible_emergency(sender: str, text: str) -> bool:
    """Tell the admins about an emergency-sounding message that is not an SOS. Returns True if
    the message matched (the notice itself may be held back by its cooldown)."""
    match = EMERGENCY_WORDS.search(text or "")
    if not match:
        return False
    with core.active_sos_nodes_lock:
        if sender in core.active_sos_nodes:
            return False   # already in an SOS: the responders have it
    try:
        from .health import notify_admins
        from .sos import _best_known_position, _location_text, _name_of

        name = _name_of(sender)
        where = _location_text(*_best_known_position(sender))
        quoted = " ".join(str(text).split())[:160]
        notify_admins(
            f"possible_emergency:{sender}",
            f"Possible emergency: {name}{'' if name == sender else f' ({sender})'} sent \"{quoted}\" to the gateway, "
            f"not an SOS. {'Last known position: ' + where + '.' if where else 'No known position.'} "
            "Contact them; they can send SOS (SOSF fire, SOSM medical, SOSP police).",
            cooldown_mins=EMERGENCY_NOTICE_COOLDOWN_MINS,
        )
        logging.warning(f"Possible emergency words ('{match.group(0)}') from {sender} in a non-SOS message.")
    except Exception as e:
        logging.error(f"Could not report a possible emergency from {sender}: {e}", exc_info=True)
    return True


def handle_meshtastic_command(sender: str, command_text: str) -> None:
    command_word, args = parse_command_text(command_text)
    stock_match = STOCK_COMMAND_PATTERN.match(command_text)
    if stock_match:
        command_word, args = "stock", stock_match.group(1).strip()
    if command_word == "stock" and not stock_enabled():
        return  # community stock turned off: STOCK is an unknown word
    if command_word in ["alerts", "weather", "forecasts"]:
        args = f"{command_word} {args}".strip()
    handler = COMMAND_HANDLERS.get(command_word)
    if not handler or (command_word in GREETING_COMMANDS and args):
        _report_possible_emergency(sender, command_text)
    if not handler:
        _hint_sos_menu_number(sender, command_word)  # every other unknown word: no reply
        return
    if handler:
        logging.info(f"Processing command '{command_word}' with args '{args}' for sender {sender}")
        result = handler(sender, args)
        if result is not None:
            responses = None
            add_bot_prefix = True
            priority = True
            if isinstance(result, dict):
                add_bot_prefix = not result.get("no_prefix")
                # Low-urgency replies (community stock) use the normal queue: SOS goes first.
                priority = result.get("priority", True)
                responses = result.get("responses")
                if responses is None:
                    responses = [result.get("response")]
            else:
                responses = [result]

            for response in responses:
                if response:
                    full_response = f"{core.PREFIX_BOT_RESPONSE} {response}" if add_bot_prefix else response
                    send_meshtastic_message(full_response, destinationId=sender, wantAck=True, priority=priority)


def get_command_handler(text: str) -> Tuple[Callable[..., Any], Tuple[Any, ...]]:
    text_upper = text.upper()

    sos_command = core.match_sos_command(text)
    if sos_command:
        payload = text.lstrip()[len(sos_command):].strip().lstrip(":,/-").strip()
        return handle_sos_alert, (sos_command, payload)

    command_map = {
        **{cmd: (handle_sos_clear, ()) for cmd in core.CLEAR_COMMANDS},
        **{cmd: (handle_sos_action_initial, (text_upper,)) for cmd in core.ACK_COMMANDS.union(core.RESPONDING_COMMANDS)},
        **{cmd: (handle_sos_checkin_response, ()) for cmd in core.CHECKIN_RESPONSES},
    }

    command_word = core.first_command_word(text)
    if command_word in command_map:
        return command_map[command_word]

    return handle_meshtastic_command, (text,)


def command_processor_worker() -> None:
    logging.info("Command processor thread started.")
    while True:
        try:
            core.beat("command processor")
            try:
                queue_item = core.command_queue.get(timeout=15)
            except Empty:
                continue  # idle: the heartbeat above shows the worker is alive
            queued_at = None
            if isinstance(queue_item, dict):
                sender = queue_item.get("sender")
                text = queue_item.get("text")
                queued_at = queue_item.get("queued_at")
            elif isinstance(queue_item, (tuple, list)):
                if len(queue_item) < 2:
                    logging.warning(f"Invalid command queue item ignored: {queue_item}")
                    continue
                sender, text = queue_item[0], queue_item[1]
                if len(queue_item) >= 3:
                    queued_at = queue_item[2]
            else:
                logging.warning(f"Invalid command queue item ignored: {queue_item}")
                continue
            if sender is None:
                break
            text = str(text or "").strip()
            if not text:
                continue
            # HELP in answer to a welfare check raises an SOS: never rate-limited.
            if welfare_intercept_help(sender, text):
                continue

            current_time = time.time()
            if isinstance(queued_at, (int, float)):
                queue_wait_ms = max(0.0, (current_time - float(queued_at)) * 1000.0)
                core.record_latency_sample("command_queue_wait_ms", queue_wait_ms)
                if queue_wait_ms >= core.COMMAND_QUEUE_WAIT_WARN_MS:
                    logging.warning(f"Command queue wait high ({queue_wait_ms:.1f}ms) for sender {sender}.")

            process_start = time.perf_counter()
            # Rate limits use the time the message was received, not when it is processed,
            # so a backlog does not make separate messages look like a burst.
            received_at = float(queued_at) if isinstance(queued_at, (int, float)) else current_time
            urgent = core.is_urgent_command(text)
            if urgent:
                # SOS / CLEAR / ACK / RESPONDING / check-in replies are never rate-limited.
                with core.user_last_command_time_lock:
                    core.user_last_command_time[sender] = received_at
            else:
                with core.user_last_command_time_lock:
                    if received_at - core.user_last_command_time.get(sender, 0) < core.COMMAND_COOLDOWN_SECONDS:
                        logging.warning(f"User {sender} rate-limited. Ignoring command: '{text}'")
                        continue
                    core.user_last_command_time[sender] = received_at

            if not urgent and core.COMMAND_BURST_LIMIT > 0 and core.COMMAND_BURST_WINDOW_SECONDS > 0:
                with core.user_command_history_lock:
                    history = core.user_command_history.get(sender)
                    if history is None:
                        history = []
                        core.user_command_history[sender] = history
                    cutoff = received_at - core.COMMAND_BURST_WINDOW_SECONDS
                    history[:] = [ts for ts in history if ts >= cutoff]
                    if len(history) >= core.COMMAND_BURST_LIMIT:
                        logging.warning(
                            f"User {sender} burst rate-limited. Ignoring command: '{text}'"
                        )
                        continue
                    history.append(received_at)

            # Numbered replies always refer to permanent incident IDs, even after restart.
            if core.first_command_word(text) in core.ACK_COMMANDS | core.RESPONDING_COMMANDS:
                with core.user_interaction_state_lock:
                    core.user_interaction_state.pop(sender, None)

            handler, args = get_command_handler(text)
            handler(sender, *args)
            handler_ms = max(0.0, (time.perf_counter() - process_start) * 1000.0)
            core.record_latency_sample("command_handler_ms", handler_ms)
            if handler_ms >= core.COMMAND_HANDLER_WARN_MS:
                logging.warning(f"Command handler slow ({handler_ms:.1f}ms) for sender {sender}.")

        except Exception as e:
            logging.error(f"Error in command processor thread: {e}", exc_info=True)
            core.record_runtime_error("command_processor_worker", str(e))


def _resolve_auto_backup_dir() -> str:
    base_dir = getattr(settings, "BASE_DIR", "/opt/GuardianBridge")
    return os.path.realpath(
        os.path.abspath(getattr(settings, "AUTO_BACKUP_DIR", os.path.join(base_dir, "AutoBackUp")))
    )


def _path_is_within(path: str, root: str) -> bool:
    path_real = os.path.realpath(os.path.abspath(path))
    root_real = os.path.realpath(os.path.abspath(root))
    try:
        common = os.path.commonpath([path_real, root_real])
    except ValueError:
        return False
    return common == root_real


def _run_local_script(script_filename: str, timeout_seconds: int = 600) -> str:
    base_dir = getattr(settings, "BASE_DIR", "/opt/GuardianBridge")
    script_path = os.path.join(base_dir, script_filename)
    if not os.path.isfile(script_path):
        raise FileNotFoundError(f"Script not found: {script_path}")

    python_exec = sys.executable or "python3"
    result = subprocess.run(
        [python_exec, script_path],
        capture_output=True,
        text=True,
        timeout=max(1, int(timeout_seconds)),
        check=False,
    )
    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()
    output = "\n".join(part for part in [stdout, stderr] if part).strip()
    if result.returncode != 0:
        raise RuntimeError(
            f"{script_filename} failed (exit={result.returncode}): {(output or 'no output')[:800]}"
        )
    return output[:1200]


_background_scripts_lock = threading.Lock()
_background_scripts_running = set()


def _start_background_script(script_filename: str) -> bool:
    """Run a helper script without blocking the command-job queue (admin DMs, SOS clears).

    Returns False if the same script is already running."""
    with _background_scripts_lock:
        if script_filename in _background_scripts_running:
            logging.info(f"{script_filename} is already running; not starting another.")
            return False
        _background_scripts_running.add(script_filename)

    def runner():
        try:
            _run_local_script(script_filename, timeout_seconds=600)
            logging.info(f"Background run of {script_filename} completed.")
        except Exception as e:
            logging.error(f"Background run of {script_filename} failed: {e}")
            core.record_runtime_error(f"script:{script_filename}", str(e))
        finally:
            with _background_scripts_lock:
                _background_scripts_running.discard(script_filename)

    threading.Thread(target=runner, name=f"script-{script_filename}", daemon=True).start()
    logging.info(f"Started {script_filename} in the background.")
    return True


class CommandPayloadError(ValueError):
    def __init__(self, reason: str, details: Optional[dict[str, Any]] = None):
        super().__init__(reason)
        self.reason = str(reason or "Invalid command payload.")
        self.details = details if isinstance(details, dict) else {}


def _raise_command_payload(reason: str, details: Optional[dict[str, Any]] = None) -> None:
    raise CommandPayloadError(reason, details=details)


def _execute_command_payload(command_data: dict[str, Any], source_file: str) -> tuple[str, dict[str, Any]]:
    cmd = command_data.get("command")
    processed_details: dict[str, Any] = {"command": cmd, "source_file": source_file}

    if cmd == "relay":
        recipients, text = command_data.get("recipients", []), command_data.get("text")
        if not all([recipients, text]):
            _raise_command_payload("Missing 'recipients' or 'text' for relay command.", details={"command": cmd})
        for r_id in recipients:
            send_meshtastic_message(f"{core.PREFIX_EMAIL} {text}", destinationId=r_id, wantAck=True)
        processed_details["recipient_count"] = len(recipients)
        return "processed", processed_details

    if cmd == "broadcast":
        text = command_data.get("text")
        if text is None:
            _raise_command_payload("Missing 'text' for broadcast command.", details={"command": cmd})
        send_meshtastic_message(text)
        return "processed", processed_details

    if cmd == "dm":
        dest_id, r_name, text = (
            command_data.get("destinationId"),
            command_data.get("recipient"),
            command_data.get("text"),
        )
        if not all([dest_id, r_name, text]):
            _raise_command_payload("Missing fields for dm command.", details={"command": cmd})
        send_meshtastic_message(
            text=text,
            destinationId=dest_id,
            wantAck=True,
            text_for_log=f"@{r_name} {text}",
            priority=True,
        )
        processed_details["destinationId"] = dest_id
        return "processed", processed_details

    if cmd == "broadcast_subscribers":
        text = command_data.get("text")
        if text is None or not str(text).strip():
            _raise_command_payload("Missing 'text' for broadcast_subscribers command.", details={"command": cmd})
        if isinstance(text, str) and text.startswith("\x07"):
            log_text = "\x07@all " + text[1:]
        else:
            log_text = f"@all {text}"
        core.log_channel_message("GATEWAY", log_text, is_dm=False)

        subscribers = gb_db.load_subscribers_dict() or {}
        recipient_count = 0
        if not subscribers:
            logging.warning("broadcast_subscribers: no subscribers found.")
        for node_id, data in subscribers.items():
            if data.get("blocked", False):
                continue
            send_meshtastic_message(
                text=text,
                destinationId=node_id,
                wantAck=True,
                suppress_log=True,
                priority=True,
            )
            recipient_count += 1
        processed_details["recipient_count"] = recipient_count
        return "processed", processed_details

    if cmd == "tagsend":
        tags, text = command_data.get("tags", []), command_data.get("text")
        if not all([tags, text]):
            _raise_command_payload("Missing 'tags' or 'text' for tagsend command.", details={"command": cmd})
        target_tags = [t.strip().upper() for t in tags.split(",")] if isinstance(tags, str) else tags
        target_tags = [t for t in target_tags if isinstance(t, str) and t.strip()]
        primary_tag = target_tags[0] if target_tags else "TAG"
        text_body = str(text)
        has_bell = text_body.startswith("\x07")
        if has_bell:
            text_body = text_body[1:]
        recipient_text = f"[{primary_tag}] {text_body}"
        if has_bell:
            recipient_text = "\x07" + recipient_text
        if has_bell:
            log_text = "\x07@" + primary_tag + " " + text_body
        else:
            log_text = f"@{primary_tag} {text_body}"
        core.log_channel_message("GATEWAY", log_text, is_dm=False)
        subscribers = gb_db.load_subscribers_dict() or {}
        recipient_ids = {
            node_id
            for node_id, data in subscribers.items()
            if not data.get("blocked", False) and any(t in data.get("tags", []) for t in target_tags)
        }
        for temp_tag in target_tags:
            group = gb_db.get_temp_group(temp_tag)
            if not group:
                continue
            if group.get("locked", False):
                logging.info(f"Skipping locked temporary group {temp_tag} for queued tagsend command.")
                continue
            gb_db.touch_temp_group(temp_tag)
            for member_id in group.get("members", []):
                sub_data = subscribers.get(member_id, {})
                if sub_data.get("blocked", False):
                    continue
                recipient_ids.add(member_id)
        if recipient_ids:
            logging.info(f"Tag-based send to {len(recipient_ids)} recipients for tags: {target_tags}")
            for r_id in recipient_ids:
                send_meshtastic_message(
                    recipient_text,
                    destinationId=r_id,
                    wantAck=True,
                    suppress_log=True,
                    priority=True,
                )
            processed_details["recipient_count"] = len(recipient_ids)
        else:
            logging.warning(f"No subscribers found for tags {target_tags}. Message not sent.")
            processed_details["recipient_count"] = 0
        return "processed", processed_details

    if cmd == "admin_clear_sos":
        node_id = command_data.get("node_id")
        if node_id:
            logging.info(f"Processing admin request to clear SOS for node: {node_id}")
            incident_id = command_data.get("incident_id")
            if type(incident_id) is not int or incident_id <= 0:
                _raise_command_payload("Missing or invalid incident_id for admin_clear_sos.")
            actor = str(command_data.get("requested_by_actor") or "admin")
            if not handle_sos_clear(node_id, admin_clear=True, incident_id=incident_id, actor=actor):
                _raise_command_payload("SOS changed or closed. Refresh before clearing.")
            processed_details["incident_id"] = incident_id
            processed_details["node_id"] = node_id
            return "processed", processed_details
        _raise_command_payload("Missing 'node_id' for admin_clear_sos command.", details={"command": cmd})

    if cmd == "welfare_start":
        actor = str(command_data.get("requested_by_actor") or "panel")
        check_id, count = start_welfare_check(f"MAP:{actor}", str(command_data.get("message") or ""))
        processed_details.update(check_id=check_id, recipients=count)
        return "processed", processed_details

    if cmd == "email_test":
        from .health import admin_email_recipients

        recipients = sorted(admin_email_recipients())
        actor = str(command_data.get("requested_by_actor") or "panel")
        stamp = datetime.now(core.local_tz).strftime("%Y-%m-%d %H:%M %Z")
        for recipient in recipients:
            queue_email_task(
                {
                    "recipient": recipient,
                    "subject": "[GuardianBridge] Test email",
                    "body": f"Test email from GuardianBridge, requested by {actor} at {stamp}.\n\n"
                    "If you received this, gateway notices and SOS emails can reach you. No action needed.",
                    "sender_node": "GuardianBridge",
                    "is_system": True,
                }
            )
        processed_details["recipients"] = len(recipients)
        processed_details["started"] = _start_background_script("email_processor.py") if recipients else False
        return "processed", processed_details

    if cmd == "request_profiles":
        from .profiles import request_profile_updates

        node_ids = command_data.get("node_ids")
        node_ids = [str(n) for n in node_ids] if isinstance(node_ids, list) and node_ids else None
        processed_details["asked"] = request_profile_updates(node_ids, actor=str(command_data.get("requested_by_actor") or "panel"))
        return "processed", processed_details

    if cmd == "stock_admin":
        actor = str(command_data.get("requested_by_actor") or "panel")
        try:
            item_id = int(command_data.get("item_id"))
        except (TypeError, ValueError):
            _raise_command_payload("Missing 'item_id' for stock_admin command.", details={"command": cmd})
        ok, result_message = stock_admin_action(str(command_data.get("op") or ""), item_id, actor)
        processed_details.update(op=command_data.get("op"), item_id=item_id, ok=ok, result=result_message)
        return "processed", processed_details

    if cmd == "mesh_trace":
        from .mesh_insights import request_trace
        ok, result = request_trace(str(command_data.get("node_id") or ""))
        processed_details.update(ok=ok, result=result)
        return "processed", processed_details

    if cmd == "radio":
        from .radio import RadioChangeRefused, handle_command as radio_command

        try:
            result_message = radio_command(command_data)
        except RadioChangeRefused as e:
            # Refused on purpose (lockout guard, bad value): recorded for MAP, not retried.
            processed_details.update(op=command_data.get("op"), ok=False, result=str(e))
            return "processed", processed_details
        processed_details.update(op=command_data.get("op"), ok=True, result=result_message)
        return "processed", processed_details

    if cmd == "welfare_end":
        actor = str(command_data.get("requested_by_actor") or "panel")
        processed_details["summary"] = end_welfare_check(f"MAP:{actor}")
        return "processed", processed_details

    if cmd in ("run_weather_fetcher", "run_email_processor"):
        script = "weather_fetcher.py" if cmd == "run_weather_fetcher" else "email_processor.py"
        started = _start_background_script(script)
        processed_details["background"] = True
        processed_details["started"] = started
        return "processed", processed_details

    if cmd == "maintenance_backup_db":
        auto_backup_dir = _resolve_auto_backup_dir()
        os.makedirs(auto_backup_dir, exist_ok=True)
        backup_path = gb_db.create_db_backup(auto_backup_dir)
        processed_details["backup_path"] = backup_path
        logging.info(f"Processed queued DB backup command: {backup_path}")
        return "processed", processed_details

    if cmd == "maintenance_restore_db":
        raw_source_path = str(command_data.get("source_db_path") or "").strip()
        if not raw_source_path:
            _raise_command_payload("Missing 'source_db_path' for maintenance_restore_db command.", details={"command": cmd})
        source_path = os.path.realpath(os.path.abspath(raw_source_path))
        auto_backup_dir = _resolve_auto_backup_dir()
        if not _path_is_within(source_path, auto_backup_dir):
            _raise_command_payload(
                "source_db_path is outside AutoBackUp directory.",
                details={"command": cmd, "source_db_path": source_path},
            )
        if not os.path.isfile(source_path):
            _raise_command_payload(
                "source_db_path does not exist.",
                details={"command": cmd, "source_db_path": source_path},
            )
        if not source_path.lower().endswith(".db"):
            _raise_command_payload(
                "source_db_path must be a .db file.",
                details={"command": cmd, "source_db_path": source_path},
            )

        os.makedirs(auto_backup_dir, exist_ok=True)
        safety_backup = gb_db.create_db_backup(auto_backup_dir, filename_prefix="guardianbridge_db_pre_restore")
        gb_db.restore_database_from_backup(source_path)
        processed_details["source_db_path"] = source_path
        processed_details["safety_backup_path"] = safety_backup

        cleanup_source = bool(command_data.get("cleanup_source"))
        source_name = os.path.basename(source_path)
        if cleanup_source and source_name.startswith("uploaded_restore_"):
            try:
                os.remove(source_path)
                processed_details["source_deleted"] = True
            except OSError as remove_error:
                processed_details["source_deleted"] = False
                processed_details["source_delete_error"] = str(remove_error)
        logging.info(f"Processed queued DB restore command from: {source_name}")
        return "processed", processed_details

    if cmd == "maintenance_vacuum_db":
        gb_db.vacuum_database()
        logging.info("Processed queued DB vacuum command.")
        return "processed", processed_details

    if command_data.get("sender") and cmd:
        sender_id = command_data.get("sender")
        command_text = command_data.get("command")
        if sender_id and isinstance(command_text, str) and command_text.strip():
            logging.info(f"Processing queued command from {sender_id}: '{command_text}'")
            core.enqueue_command(sender_id, command_text)
            processed_details["sender"] = sender_id
            return "processed", processed_details
        _raise_command_payload("Missing 'sender' or 'command' for queued command.", details={"command": cmd})

    logging.warning(f"Unknown queued command '{cmd}' from {source_file}. Ignoring.")
    return "ignored", processed_details


def _compute_command_retry_delay(attempt_count: int) -> int:
    base_seconds = max(1, int(getattr(settings, "COMMAND_JOB_RETRY_BASE_SECONDS", 2)))
    max_seconds = max(base_seconds, int(getattr(settings, "COMMAND_JOB_RETRY_MAX_SECONDS", 300)))
    exponent = max(0, int(attempt_count) - 1)
    delay = min(max_seconds, base_seconds * (2 ** exponent))
    jitter = random.randint(0, max(1, delay // 3))
    return min(max_seconds, delay + jitter)


# Jobs that ran but whose result could not be recorded yet (database trouble): when the lease
# runs out and the job is claimed again, only the record is retried; the command never runs twice.
# Also kept in a small file (written before the record is tried), so a restart does not forget it.
_executed_unrecorded: Dict[int, tuple] = {}
_executed_loaded = False
EXECUTED_UNRECORDED_FILE = "command_jobs_ran.json"   # in DATA_DIR
STARTED = "started"   # noted before a job runs; still there after a restart = interrupted
PARTIAL = "partial"   # failed partway: {"sent": [[destination, text], ...]}; the retry sends the rest


def _executed_path():
    return os.path.join(settings.DATA_DIR, EXECUTED_UNRECORDED_FILE)


def _load_executed():
    global _executed_loaded
    if _executed_loaded:
        return
    _executed_loaded = True
    try:
        with open(_executed_path()) as f:
            data = json.load(f)
        for job_id, entry in (data or {}).items():
            _executed_unrecorded.setdefault(int(job_id), (entry[0], entry[1]))
        if _executed_unrecorded:
            logging.warning(f"{len(_executed_unrecorded)} command job(s) started or ran before the restart but were not recorded; "
                            "they are recorded (interrupted ones as interrupted), not run again.")
    except FileNotFoundError:
        pass
    except Exception as e:
        logging.error(f"Could not read {_executed_path()}: {e}")


def _save_executed():
    """Write the list to disk (fsync'd). Raises on failure: the caller decides."""
    path = _executed_path()
    if not _executed_unrecorded:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        return
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({str(k): list(v) for k, v in _executed_unrecorded.items()}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _partial_sent(job_id):
    """Messages a job that failed partway already saved for delivery: [[destination, text], ...]."""
    entry = _executed_unrecorded.get(job_id)
    if entry and entry[0] in (PARTIAL, STARTED):
        return [list(k) for k in entry[1].get("sent") or []]
    return []


def _requeued_progress(payload):
    """A dead letter requeued from MAP/MOP carries what it had sent (payload "_already_sent")."""
    sent = payload.get("_already_sent") if isinstance(payload, dict) else None
    if not isinstance(sent, list):
        return []
    return [[str(k[0]), str(k[1])] for k in sent if isinstance(k, (list, tuple)) and len(k) == 2]


def _forget_executed(job_id):
    """The job is finished as failed (dead letter): nothing more to remember for it."""
    if _executed_unrecorded.pop(job_id, None) is not None:
        try:
            _save_executed()
        except Exception as file_error:
            logging.error(f"Could not update {EXECUTED_UNRECORDED_FILE}: {file_error}")


def _record_command_success(job_id, command_id, source_file, status, details):
    with gb_db.write_transaction():
        gb_db.mark_command_job_succeeded(job_id, details=details)
        gb_db.upsert_command_receipt(command_id, source_file=source_file, status=status, details=details)


def process_command_jobs(max_jobs: Optional[int] = None) -> int:
    lease_seconds = max(5, int(getattr(settings, "COMMAND_JOB_LEASE_SECONDS", 30)))
    default_batch = max(1, int(getattr(settings, "COMMAND_JOB_BATCH_SIZE", 20)))
    max_to_process = max(1, int(max_jobs if max_jobs is not None else default_batch))
    processed_count = 0
    had_error = False

    _load_executed()
    for _ in range(max_to_process):
        job = gb_db.claim_next_command_job(lease_seconds=lease_seconds)
        if not job:
            break

        job_id = int(job.get("id") or 0)
        command_id = str(job.get("command_id") or "").strip() or f"job:{job_id}"
        source_file = str(job.get("source_file") or "").strip() or f"db-job:{job_id}"
        attempt_count = int(job.get("attempt_count") or 0)
        max_attempts = max(1, int(job.get("max_attempts") or 1))
        payload = job.get("payload") if isinstance(job.get("payload"), dict) else {}
        processed_count += 1

        try:
            done = _executed_unrecorded.get(job_id)
            if done is None or done[0] == PARTIAL:
                already_sent = list((done or (None, {}))[1].get("sent") or []) or _requeued_progress(payload)
                # Noted on disk before it runs: if the dispatcher stops before the result is
                # recorded, the job is reported as interrupted afterwards, never run twice.
                _executed_unrecorded[job_id] = (STARTED, {"job_id": job_id, "sent": already_sent})
                try:
                    _save_executed()
                except Exception as file_error:
                    # Without the note a crash could run it twice: not run now; the normal retry
                    # rules apply (dead letter after max attempts, visible in MAP). These are panel
                    # and email jobs; mesh commands (SOS, CLEAR, ...) never go through this queue.
                    if done is None:
                        _executed_unrecorded.pop(job_id, None)
                    else:
                        _executed_unrecorded[job_id] = done   # keep what earlier attempts sent
                    raise RuntimeError(f"could not note the job as started ({file_error}); not run, tried again later")
                try:
                    with command_progress(already_sent) as progress:
                        status, details = _execute_command_payload(payload, source_file)
                except BaseException:
                    # Did not complete. Messages it queued are remembered, so a retry sends only
                    # the rest (a relay that reached 3 of 5 members does not repeat those 3).
                    if progress["sent"]:
                        _executed_unrecorded[job_id] = (PARTIAL, {"job_id": job_id, "sent": progress["sent"]})
                    else:
                        _executed_unrecorded.pop(job_id, None)
                    try:
                        _save_executed()
                    except Exception as file_error:
                        if progress["sent"]:
                            # A retry could not tell what went out: it would repeat messages.
                            raise CommandPayloadError(
                                f"failed after sending {len(progress['sent'])} message(s), and the progress "
                                f"could not be saved ({file_error}); not retried, to avoid repeats. "
                                "Requeue sends only the rest.", details={"already_sent": progress["sent"]})
                        logging.error(f"Could not update {EXECUTED_UNRECORDED_FILE}: {file_error}")
                    raise
                details["job_id"] = job_id
                details["attempt_count"] = attempt_count
                _executed_unrecorded[job_id] = (status, details)
            elif done[0] == STARTED:
                # Execution may have stopped before the handler. Preserve it for operator
                # review instead of recording an unexecuted job as successful.
                raise CommandPayloadError(
                    "interrupted by a dispatcher restart; check and requeue if needed",
                    details={"already_sent": _partial_sent(job_id)},
                )
            else:
                status, details = done
                logging.info(f"Command job {command_id} already ran; recording its result only.")
            try:
                _record_command_success(job_id, command_id, source_file, status, details)
                _executed_unrecorded.pop(job_id, None)
                try:
                    _save_executed()
                except Exception as file_error:
                    logging.error(f"Could not update {EXECUTED_UNRECORDED_FILE}: {file_error}")
            except Exception as record_error:
                try:
                    _save_executed()   # survives a restart before the record works
                except Exception as file_error:
                    logging.error(f"Could not save the list of unrecorded command jobs: {file_error}")
                # It ran: never treat this as a failed command (a retry would run it twice).
                had_error = True
                logging.error(f"Command job {command_id} ran but its result could not be recorded yet "
                              f"({record_error}); it is recorded, not run again, when next claimed.")
                core.record_runtime_error("process_command_jobs", str(record_error))
        except CommandPayloadError as payload_error:
            had_error = True
            dead_details = dict(payload_error.details or {})
            dead_details.setdefault("already_sent", _partial_sent(job_id))
            if not dead_details["already_sent"]:
                del dead_details["already_sent"]
            dead_details.setdefault("command", payload.get("command"))
            dead_details["job_id"] = job_id
            dead_details["attempt_count"] = attempt_count
            dead_details["max_attempts"] = max_attempts
            dead_details["payload"] = payload
            gb_db.mark_command_job_failed(job_id, error_message=payload_error.reason, details=dead_details)
            gb_db.add_command_dead_letter(command_id, source_file, payload_error.reason, dead_details)
            gb_db.upsert_command_receipt(
                command_id,
                source_file=source_file,
                status="dead-letter",
                details=dead_details,
            )
            _forget_executed(job_id)
        except Exception as e:
            had_error = True
            retry_details = {
                "command": payload.get("command"),
                "job_id": job_id,
                "attempt_count": attempt_count,
                "max_attempts": max_attempts,
                "payload": payload,
            }
            if attempt_count >= max_attempts:
                reason = "Unhandled exception during processing."
                retry_details["exception"] = str(e)
                already = _partial_sent(job_id)
                if already:
                    # Kept with the dead letter: a requeue from MAP/MOP sends only the rest.
                    retry_details["already_sent"] = already
                    reason += f" {len(already)} message(s) already sent; a requeue sends only the rest."
                _forget_executed(job_id)
                gb_db.mark_command_job_failed(job_id, error_message=str(e), details=retry_details)
                gb_db.add_command_dead_letter(command_id, source_file, reason, retry_details)
                gb_db.upsert_command_receipt(
                    command_id,
                    source_file=source_file,
                    status="dead-letter",
                    details=retry_details,
                )
                logging.error(
                    f"Command job exhausted retries (command_id={command_id}, attempts={attempt_count}/{max_attempts}): {e}",
                    exc_info=True,
                )
            else:
                retry_delay = _compute_command_retry_delay(attempt_count)
                retry_details["retry_delay_seconds"] = retry_delay
                retry_details["exception"] = str(e)
                gb_db.mark_command_job_retry(
                    job_id,
                    retry_delay_seconds=retry_delay,
                    error_message=str(e),
                    details=retry_details,
                )
                gb_db.upsert_command_receipt(
                    command_id,
                    source_file=source_file,
                    status="retrying",
                    details=retry_details,
                )
                logging.warning(
                    f"Command job failed, retry scheduled (command_id={command_id}, attempts={attempt_count}/{max_attempts}, delay={retry_delay}s): {e}"
                )
            core.record_runtime_error("process_command_jobs", str(e))

    if not had_error:
        core.clear_runtime_error("process_command_jobs")

    return processed_count
