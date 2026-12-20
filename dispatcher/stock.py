"""Community stock: members offer spare supplies, post needs, reserve and hand over items.

Everything works as one complete direct message (STOCK RESERVE 12) and, for convenience,
in "stock mode" (send STOCK, then just RESERVE 12, AVAILABLE, EXIT ...). Offers and needs
can be entered step by step (STOCK OFFER, then answer the questions) or in one line
(STOCK OFFER/generator/borrow/North shelter/8h/bring fuel).

Item life cycle (stock_items.status):
  offer: available -> reserved -> claimed [-> returned | lost, borrowed items]
                      reserved -> available (released or reservation expired)
         available -> expired (listing time over) | removed (owner or operator)
         expired / returned -> available again with STOCK RENEW
  need:  open -> fulfilled (the member picked up a matching offer) | expired | removed
         expired -> open again with STOCK RENEW
Reminders: the holder is reminded 30 minutes before a reservation ends; borrower and owner
are told once when a borrowed item is overdue.
Safety rules: SOS, CLEAR, ACK and check-in replies never reach this module (they are routed
first); stock messages use the normal send queue, so an SOS always goes out first; blocked
members are left out of listings, reservations and notices; exact addresses are never
shown, and pickup notes are only given to the person holding the reservation.
"""
import json
import logging
import os
import re
import time
from functools import wraps
from datetime import datetime, timedelta

import gb_db
import settings
from . import core
from .messaging import NoticeRetries, send_meshtastic_message, send_once, transactional_sends

_notices = NoticeRetries()

PREFIX_STOCK = "\U0001F4E6"  # package
OFFER_TYPES = ("share", "borrow", "service")
TYPE_ALIASES = {
    "1": "share", "share": "share", "give": "share", "free": "share", "keep": "share",
    "2": "borrow", "borrow": "borrow", "lend": "borrow", "loan": "borrow",
    "3": "service", "service": "service", "help": "service", "skill": "service", "labor": "service",
}
LIST_PAGE_SIZE = 6
MAX_DESCRIPTION = 60
MAX_LOCATION = 40
MAX_NOTES = 120
MAX_LISTING_HOURS = 30 * 24
MODE_INPUT_MARK = ">"  # messages.py prefixes stock-mode input with this (STOCK/>text)
SKIP_WORDS = {"skip", "-", "none", "no", "n/a", "na", "default"}
EXIT_WORDS = {"exit", "quit", "stop", "done", "end"}
STOP_WORDS = {
    "a", "an", "the", "of", "for", "and", "or", "to", "some", "any", "with", "in", "on", "my",
    "need", "needs", "want", "please", "pack", "box", "boxes", "bag", "bags", "gal", "gallon",
    "gallons", "can", "cans", "bottle", "bottles", "lot", "lots", "set", "pair", "few",
}

MENU = (
    "Stock: OFFER (share something), NEED (ask for something), AVAILABLE, NEEDS, MINE, "
    "RESERVE n, CLAIM n, RELEASE n, RETURN n, REMOVE n, RENEW n, HAVE n (you can help a need), INFO n, EXIT"
)
RESERVATION_REMINDER_SECONDS = 30 * 60


# --- helpers -------------------------------------------------------------------------

def _now():
    return int(time.time())


def _fmt_time(ts):
    if not ts:
        return "-"
    dt = datetime.fromtimestamp(int(ts), core.local_tz)
    today = datetime.now(core.local_tz).date()
    if dt.date() == today:
        return dt.strftime("%H:%M")
    if dt.date() == today + timedelta(days=1):
        return dt.strftime("tomorrow %H:%M")
    return dt.strftime("%a %b %d %H:%M")


def _subscriber(node_id):
    with core.subscribers_lock:
        return dict(core.subscribers.get(node_id) or {})


def _is_member(node_id):
    with core.subscribers_lock:
        data = core.subscribers.get(node_id)
        return data is not None and not data.get("blocked", False)


def _blocked_ids():
    with core.subscribers_lock:
        return {n for n, d in core.subscribers.items() if d.get("blocked", False)}


def _is_admin(node_id):
    tags = _subscriber(node_id).get("tags") or []
    return "ADMIN" in [str(t).upper() for t in tags]


def _name(node_id):
    name = str(_subscriber(node_id).get("name") or "").strip()
    return f"{name} ({node_id})" if name else str(node_id)


def _clean(text, limit):
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    return text[:limit].rstrip()


def _short(text, limit=34):
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "~"


def _max_bytes():
    return max(40, int(getattr(settings, "MAX_MESH_TEXT_LEN", 180)) - 6)


def _chunks(lines):
    from .commands import _chunk_lines_by_bytes

    return _chunk_lines_by_bytes([line for line in lines if line], _max_bytes())


def _notify(node_id, text):
    """Notice to a member: normal (not priority) queue so SOS traffic always goes first."""
    if not node_id or node_id.startswith("MAP:") or node_id in _blocked_ids():
        return
    for chunk in _chunks([text]):
        send_meshtastic_message(f"{PREFIX_STOCK} {chunk}", destinationId=node_id, wantAck=True, priority=False)


def _reply(*lines):
    """Command result for commands.handle_meshtastic_command (sent on the normal queue)."""
    return {"responses": _chunks(list(lines)), "priority": False}


def parse_duration(raw, now_ts=None):
    """'8h', '2d', '30m', '6' (hours), 'tonight', 'tomorrow' -> unix time, or None if not understood."""
    now_ts = int(now_ts if now_ts is not None else time.time())
    text = str(raw or "").strip().lower()
    if not text:
        return None
    now = datetime.fromtimestamp(now_ts, core.local_tz)
    if text in ("tonight", "today"):
        end = now.replace(hour=23, minute=59, second=0, microsecond=0)
        return int(end.timestamp()) if end.timestamp() > now_ts + 600 else now_ts + 3600
    if text == "tomorrow":
        return int((now + timedelta(days=1)).replace(hour=23, minute=59, second=0, microsecond=0).timestamp())
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(m|min|mins|minutes?|h|hr|hrs|hours?|d|day|days|w|wk|weeks?)?", text)
    if not match:
        return None
    amount = float(match.group(1))
    unit = (match.group(2) or "h")[0]
    seconds = amount * {"m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}[unit]
    seconds = min(max(seconds, 600), MAX_LISTING_HOURS * 3600)
    return now_ts + int(seconds)


def _keywords(text):
    words = re.findall(r"[a-z0-9]+", str(text or "").lower())
    out = set()
    for word in words:
        if len(word) < 3 or word in STOP_WORDS or word.isdigit():
            continue
        out.add(word[:-1] if word.endswith("s") and len(word) > 3 else word)
    return out


def matches(need_text, offer_text):
    """Simple keyword match: a significant word of the need appears in the offer."""
    return bool(_keywords(need_text) & _keywords(offer_text))


def restricted_word(text):
    """The first restricted word (STOCK_RESTRICTED_WORDS) found in text, or None."""
    words = set(re.findall(r"[a-z0-9]+", str(text or "").lower()))
    for banned in getattr(settings, "STOCK_RESTRICTED_WORDS", []) or []:
        parts = re.findall(r"[a-z0-9]+", banned)
        if parts and all(part in words or (part + "s") in words for part in parts):
            return banned
    return None


def _item_id(raw):
    match = re.fullmatch(r"#?\s*(\d{1,9})", str(raw or "").strip())
    return int(match.group(1)) if match else None


# --- database ---------------------------------------------------------------------

def _row(conn, item_id):
    row = conn.execute("SELECT * FROM stock_items WHERE id = ?", (int(item_id),)).fetchone()
    return dict(row) if row else None


def _active_reservation(conn, item_id):
    row = conn.execute(
        "SELECT * FROM stock_reservations WHERE stock_item_id = ? AND status IN ('active', 'claimed') ORDER BY id DESC LIMIT 1",
        (int(item_id),),
    ).fetchone()
    return dict(row) if row else None


def _event(conn, item_id, actor, action, details="", now_ts=None):
    conn.execute(
        "INSERT INTO stock_events (stock_item_id, actor, action, details, created_at) VALUES (?, ?, ?, ?, ?)",
        (int(item_id), str(actor), str(action), str(details)[:300], int(now_ts or _now())),
    )


def get_item(item_id):
    gb_db.ensure_db()
    with gb_db._conn() as conn:
        item = _row(conn, item_id)
        if item:
            item["reservation"] = _active_reservation(conn, item_id)
    return item


def create_item(owner, kind, description, offer_type="share", location="", notes="", until=None, now_ts=None):
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    status = "available" if kind == "offer" else "open"
    with gb_db._conn() as conn:
        cur = conn.execute(
            "INSERT INTO stock_items (owner_node_id, kind, description, offer_type, location_label, notes, status, "
            "available_until, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (owner, kind, description, offer_type if kind == "offer" else "", location, notes, status, until, now_ts, now_ts),
        )
        item_id = cur.lastrowid
        _event(conn, item_id, owner, "created", f"{kind}: {description}", now_ts)
    return item_id


def list_items(kind, statuses, search="", exclude_owner=None):
    gb_db.ensure_db()
    blocked = _blocked_ids()
    placeholders = ",".join("?" * len(statuses))
    with gb_db._conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM stock_items WHERE kind = ? AND status IN ({placeholders}) ORDER BY id DESC",
            (kind, *statuses),
        ).fetchall()
    items = [dict(r) for r in rows if r["owner_node_id"] not in blocked and r["owner_node_id"] != exclude_owner]
    if search:
        words = _keywords(search) or {search.lower()}
        items = [i for i in items if words & _keywords(i["description"] + " " + i["location_label"]) or search.lower() in i["description"].lower()]
    return items


# --- stock mode sessions ------------------------------------------------------------

def get_session(node_id, now_ts=None):
    """The member's stock-mode session, or None (none, or timed out)."""
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    with gb_db._conn() as conn:
        row = conn.execute("SELECT * FROM stock_sessions WHERE node_id = ?", (node_id,)).fetchone()
    if not row or row["mode_until"] < now_ts:
        return None
    session = dict(row)
    try:
        session["draft"] = json.loads(session.get("draft_json") or "{}")
    except ValueError:
        session["draft"] = {}
    return session


def _save_session(node_id, step="", draft=None, now_ts=None):
    now_ts = int(now_ts or _now())
    until = now_ts + int(settings.STOCK_MODE_TIMEOUT_MINUTES) * 60
    with gb_db._conn() as conn:
        conn.execute(
            "INSERT INTO stock_sessions (node_id, mode_until, step, draft_json) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(node_id) DO UPDATE SET mode_until = excluded.mode_until, step = excluded.step, draft_json = excluded.draft_json",
            (node_id, until, step, json.dumps(draft or {})),
        )


def _end_session(node_id):
    with gb_db._conn() as conn:
        conn.execute("DELETE FROM stock_sessions WHERE node_id = ?", (node_id,))


def _touch_session(node_id):
    session = get_session(node_id)
    if session:
        _save_session(node_id, session.get("step", ""), session.get("draft"))


# --- on/off switch (MAP > Settings > Community Stock) ---------------------------------
# Turned off, community stock does not exist for members: STOCK is an unknown word, it is
# not in the help, stock mode never captures messages and no notices or expiries run.
# The switch takes effect within a minute, without a restart.

def enabled():
    return bool(getattr(settings, "STOCK_ENABLED", True))


_env_seen = {"mtime": None}


def refresh_enabled_setting(env_path=None):
    """Re-read STOCK_ENABLED from .env when the file changed (MAP saves it). Never raises."""
    path = env_path or os.path.join(getattr(settings, "BASE_DIR", "/opt/GuardianBridge"), ".env")
    try:
        mtime = os.stat(path).st_mtime_ns
    except OSError:
        return
    if mtime == _env_seen["mtime"]:
        return
    try:
        raw = None
        with open(path, encoding="utf-8") as f:
            for line in f:
                key, sep, value = line.strip().partition("=")
                if sep and key.strip() == "STOCK_ENABLED":
                    raw = value.split(" #")[0].strip().strip("'\"")
    except Exception as e:
        logging.error(f"Could not re-read STOCK_ENABLED from {path}: {e}")
        return
    _env_seen["mtime"] = mtime
    value = (raw or "True").strip().lower() in ("true", "1", "t", "yes")  # same rule as settings.py
    if value == enabled():
        return
    settings.STOCK_ENABLED = value
    logging.info(f"Community stock turned {'on' if value else 'off'} (MAP setting).")
    if not value:
        try:  # nobody stays in stock mode; listings and reservations are kept for later
            with gb_db._conn() as conn:
                conn.execute("DELETE FROM stock_sessions")
        except Exception as e:
            logging.error(f"Could not end stock-mode sessions: {e}")


def in_stock_mode(node_id):
    """True while the member is in stock mode (used by message routing). Never raises."""
    if not enabled():
        return None
    try:
        return get_session(node_id)
    except Exception as e:
        logging.error(f"Could not read stock mode for {node_id}: {e}")
        return None


# --- formatting ----------------------------------------------------------------------

def _offer_line(item, viewer=None):
    kind = "" if item["offer_type"] == "share" else f" ({item['offer_type']})"
    place = f" - {_short(item['location_label'], 22)}" if item["location_label"] else ""
    until = f", until {_fmt_time(item['available_until'])}" if item.get("available_until") else ""
    yours = " (yours)" if viewer and item["owner_node_id"] == viewer else ""
    return f"#{item['id']} {_short(item['description'])}{kind}{place}{until}{yours}"


def _need_line(item):
    place = f" - {_short(item['location_label'], 22)}" if item["location_label"] else ""
    return f"#{item['id']} {_short(item['description'])}{place}"


def _page(items, page, formatter, empty, footer_cmd):
    page = max(1, page)
    start = (page - 1) * LIST_PAGE_SIZE
    shown = items[start : start + LIST_PAGE_SIZE]
    if not shown:
        return [empty]
    lines = [formatter(i) for i in shown]
    more = len(items) - start - len(shown)
    if more > 0:
        lines.append(f"{more} more: {footer_cmd} {page + 1}")
    return lines


# --- commands ----------------------------------------------------------------------

def _cmd_available(sender, arg):
    page, search = 1, ""
    if arg.strip().isdigit():
        page = int(arg.strip())
    else:
        search = arg.strip()
    items = list_items("offer", ("available",), search=search)
    title = f"Offers matching '{_short(search, 20)}':" if search else "Available community stock:"
    lines = _page(items, page, lambda i: _offer_line(i, sender), "Nothing on offer right now. Ask with STOCK NEED.", "STOCK AVAILABLE")
    if items and lines and not lines[0].startswith("Nothing"):
        lines = [title] + lines + ["Reserve: STOCK RESERVE n"]
    return _reply(*lines)


def _cmd_needs(sender, arg):
    page = int(arg) if arg.strip().isdigit() else 1
    items = list_items("need", ("open",))
    lines = _page(items, page, _need_line, "No open requests.", "STOCK NEEDS")
    if items:
        lines = ["Community needs (can you help? STOCK OFFER):"] + lines
    return _reply(*lines)


def _cmd_mine(sender, arg):
    gb_db.ensure_db()
    with gb_db._conn() as conn:
        own = [dict(r) for r in conn.execute(
            "SELECT * FROM stock_items WHERE owner_node_id = ? AND (status IN ('available', 'reserved', 'claimed', 'open') "
            "OR (status = 'expired' AND updated_at > ?)) ORDER BY id DESC",
            (sender, _now() - 7 * 86400),
        ).fetchall()]
        held = [dict(r) for r in conn.execute(
            "SELECT i.*, r.status AS res_status, r.expires_at FROM stock_reservations r JOIN stock_items i ON i.id = r.stock_item_id "
            "WHERE r.reserver_node_id = ? AND (r.status = 'active' OR (r.status = 'claimed' AND i.offer_type = 'borrow' AND i.status = 'claimed')) "
            "ORDER BY r.id DESC",
            (sender,),
        ).fetchall()]
    lines = []
    for item in own:
        if item["status"] == "expired":
            lines.append(f"{'Need' if item['kind'] == 'need' else 'Offer'} #{item['id']} {_short(item['description'], 24)}: expired (STOCK RENEW {item['id']})")
        elif item["kind"] == "need":
            lines.append(f"Need #{item['id']} {_short(item['description'], 28)}: open")
        elif item["status"] == "claimed":
            if item["offer_type"] != "borrow":
                continue
            lines.append(f"Lent #{item['id']} {_short(item['description'], 26)}: due {_fmt_time(item['return_by'])}")
        else:
            lines.append(f"Offer #{item['id']} {_short(item['description'], 28)}: {item['status']}")
    for item in held:
        if item["res_status"] == "active":
            lines.append(f"Reserved #{item['id']} {_short(item['description'], 26)} until {_fmt_time(item['expires_at'])}")
        else:
            lines.append(f"Borrowed #{item['id']} {_short(item['description'], 26)}: due {_fmt_time(item['return_by'])}")
    return _reply(*(lines or ["You have no offers, needs or reservations."]))


def _cmd_info(sender, arg):
    item_id = _item_id(arg)
    item = get_item(item_id) if item_id else None
    if not item or item["owner_node_id"] in _blocked_ids():
        return _reply("No such item. See STOCK AVAILABLE.")
    res = item.get("reservation")
    involved = sender == item["owner_node_id"] or (res and res["reserver_node_id"] == sender) or _is_admin(sender)
    if item["kind"] == "need":
        lines = [f"Need #{item['id']}: {item['description']}", f"Where: {item['location_label'] or '-'}",
                 f"Open until {_fmt_time(item['available_until'])}"]
        # Helpers need to know whom to contact; the radio name and node only, never phone or address.
        lines.append(f"From {_name(item['owner_node_id'])}: send them a DM if you can help.")
        return _reply(*lines)
    lines = [f"#{item['id']}: {item['description']} ({item['offer_type']})", f"Where: {item['location_label'] or 'ask the owner'}",
             f"Status: {item['status']}" + (f" until {_fmt_time(item['available_until'])}" if item["status"] == "available" and item["available_until"] else "")]
    if involved:
        lines.append(f"Owner: {_name(item['owner_node_id'])}")
        if res:
            lines.append(f"Held by {_name(res['reserver_node_id'])}" + (f" until {_fmt_time(res['expires_at'])}" if res["status"] == "active" else ""))
        if item["notes"]:
            lines.append(f"Pickup: {item['notes']}")
        if item["return_by"]:
            lines.append(f"Return by {_fmt_time(item['return_by'])}")
    elif item["status"] == "available":
        lines.append(f"Reserve: STOCK RESERVE {item['id']}")
    return _reply(*lines)


def reserve(sender, item_id, now_ts=None):
    """Reserve an offer for sender. Returns (ok, message). Safe against two people at once."""
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    expires = now_ts + int(settings.STOCK_RESERVE_HOURS) * 3600
    blocked = _blocked_ids()
    with transactional_sends(), gb_db._conn() as conn:
        item = _row(conn, item_id)
        if not item or item["kind"] != "offer" or item["owner_node_id"] in blocked:
            return False, f"#{item_id} is not on offer. See STOCK AVAILABLE."
        if item["owner_node_id"] == sender:
            return False, "You cannot reserve your own offer."
        cur = conn.execute(
            "UPDATE stock_items SET status = 'reserved', updated_at = ? WHERE id = ? AND status = 'available' "
            "AND (available_until IS NULL OR available_until > ?)",
            (now_ts, int(item_id), now_ts),
        )
        if cur.rowcount != 1:
            res = _active_reservation(conn, item_id)
            if res and res["reserver_node_id"] == sender and res["status"] == "active":
                return False, f"You already hold #{item_id} until {_fmt_time(res['expires_at'])}."
            return False, f"Sorry, #{item_id} is no longer available ({item['status']})."
        conn.execute(
            "INSERT INTO stock_reservations (stock_item_id, reserver_node_id, status, reserved_at, expires_at) VALUES (?, ?, 'active', ?, ?)",
            (int(item_id), sender, now_ts, expires),
        )
        _event(conn, item_id, sender, "reserved", f"until {expires}", now_ts)
        _notify(item["owner_node_id"], f"#{item_id} {_short(item['description'])} reserved by {_name(sender)} until {_fmt_time(expires)}. They send STOCK CLAIM {item_id} at pickup.")
    lines = [f"#{item_id} {_short(item['description'])} is reserved for you until {_fmt_time(expires)}.",
             f"Owner: {_name(item['owner_node_id'])}. Where: {item['location_label'] or 'ask the owner'}."]
    if item["notes"]:
        lines.append(f"Pickup: {item['notes']}")
    lines.append(f"At pickup send STOCK CLAIM {item_id}. Changed your mind: STOCK RELEASE {item_id}.")
    return True, lines


def _atomic_stock_action(func):
    @wraps(func)
    def wrapped(*args, **kwargs):
        with transactional_sends():
            return func(*args, **kwargs)
    return wrapped


@_atomic_stock_action
def claim(sender, item_id, by_admin=False, now_ts=None):
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    with gb_db._conn() as conn:
        item = _row(conn, item_id)
        res = _active_reservation(conn, item_id) if item else None
        if not item or item["status"] != "reserved" or not res or res["status"] != "active":
            return False, f"#{item_id} is not reserved, so it cannot be claimed. Reserve first: STOCK RESERVE {item_id}."
        if res["reserver_node_id"] != sender and not by_admin:
            return False, f"Only the person holding #{item_id} can claim it."
        return_by = now_ts + int(settings.STOCK_BORROW_DAYS) * 86400 if item["offer_type"] == "borrow" else None
        conn.execute("UPDATE stock_items SET status = 'claimed', return_by = ?, updated_at = ? WHERE id = ?", (return_by, now_ts, int(item_id)))
        conn.execute("UPDATE stock_reservations SET status = 'claimed', claimed_at = ? WHERE id = ?", (now_ts, res["id"]))
        _event(conn, item_id, sender, "claimed", "by operator" if by_admin else "", now_ts)
    holder = res["reserver_node_id"]
    due = f" Return by {_fmt_time(return_by)}; either of you sends STOCK RETURN {item_id} when it is back." if return_by else ""
    by = " (recorded by an operator)" if by_admin else ""
    fulfilled = _fulfil_needs(holder, item, now_ts)
    done = f" Your request {', '.join('#' + str(n) for n in fulfilled)} is marked done." if fulfilled else ""
    _notify(item["owner_node_id"], f"#{item_id} {_short(item['description'])} picked up by {_name(holder)}{by}.{due}")
    if by_admin:
        _notify(holder, f"#{item_id} {_short(item['description'])} marked as picked up by an operator.{due}{done}")
    return True, [f"#{item_id} {_short(item['description'])}: pickup confirmed. Thank you!{due}{done}"]


def _fulfil_needs(holder, offer, now_ts):
    """Close the holder's open requests that this pickup answers (keyword match). Returns their ids."""
    closed = []
    with gb_db._conn() as conn:
        needs = [dict(r) for r in conn.execute(
            "SELECT * FROM stock_items WHERE owner_node_id = ? AND kind = 'need' AND status = 'open'", (holder,)
        ).fetchall()]
        for need in needs:
            if not matches(need["description"], offer["description"]):
                continue
            conn.execute("UPDATE stock_items SET status = 'fulfilled', updated_at = ? WHERE id = ? AND status = 'open'", (now_ts, need["id"]))
            _event(conn, need["id"], holder, "fulfilled", f"by #{offer['id']}", now_ts)
            closed.append(need["id"])
    return closed


@_atomic_stock_action
def mark_lost(sender, item_id, by_admin=False, now_ts=None):
    """Operator: a borrowed item was not returned (closes it; owner and borrower are told)."""
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    if not by_admin:
        return False, "Only an operator can mark an item as not returned."
    with gb_db._conn() as conn:
        item = _row(conn, item_id)
        res = _active_reservation(conn, item_id) if item else None
        if not item or item["status"] != "claimed" or item["offer_type"] != "borrow" or not res:
            return False, f"#{item_id} is not a borrowed item waiting to be returned."
        conn.execute("UPDATE stock_items SET status = 'lost', updated_at = ? WHERE id = ?", (now_ts, int(item_id)))
        conn.execute("UPDATE stock_reservations SET status = 'lost' WHERE id = ?", (res["id"],))
        _event(conn, item_id, sender, "not_returned", "by operator", now_ts)
    desc = _short(item["description"])
    _notify(item["owner_node_id"], f"An operator closed #{item_id} {desc} as not returned. Contact them if you need help.")
    _notify(res["reserver_node_id"], f"An operator closed #{item_id} {desc} as not returned to its owner.")
    return True, [f"#{item_id} {desc} closed as not returned."]


def have(sender, item_id, now_ts=None):
    """A member can help with an open need: the requester is told who (once per helper)."""
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    with transactional_sends(), gb_db._conn() as conn:
        need = _row(conn, item_id)
        if not need or need["kind"] != "need" or need["status"] != "open" or need["owner_node_id"] in _blocked_ids():
            return False, f"#{item_id} is not an open request. See STOCK NEEDS."
        if need["owner_node_id"] == sender:
            return False, "That is your own request."
        already = conn.execute(
            "SELECT 1 FROM stock_events WHERE stock_item_id = ? AND actor = ? AND action = 'help_offered'", (int(item_id), sender)
        ).fetchone()
        if not already:
            _event(conn, item_id, sender, "help_offered", "", now_ts)
            _notify(need["owner_node_id"], f"{_name(sender)} can help with your request #{item_id} ({_short(need['description'], 28)}). DM them to arrange it.")
    where = f" Where: {need['location_label']}." if need["location_label"] else ""
    return True, [f"Told {_name(need['owner_node_id'])} you can help with #{item_id} {_short(need['description'])}.{where} DM them to arrange it."]


def renew(sender, item_id, arg="", now_ts=None):
    """List your expired (or returned) offer, or expired request, again."""
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    until = parse_duration(arg, now_ts) if arg.strip() else None
    if arg.strip() and not until:
        return False, "Give a time like 8h, 2d or tonight, e.g. STOCK RENEW 12 2d."
    with gb_db._conn() as conn:
        item = _row(conn, item_id)
        if not item or item["owner_node_id"] != sender:
            return False, f"#{item_id} is not yours."
        allowed = ("expired", "returned") if item["kind"] == "offer" else ("expired",)
        if item["status"] not in allowed:
            return False, f"#{item_id} is {item['status']}; only expired{' or returned' if item['kind'] == 'offer' else ''} listings can be renewed."
        hours = settings.STOCK_OFFER_HOURS if item["kind"] == "offer" else settings.STOCK_NEED_HOURS
        until = until or now_ts + int(hours) * 3600
        status = "available" if item["kind"] == "offer" else "open"
        conn.execute(
            "UPDATE stock_items SET status = ?, available_until = ?, return_by = NULL, overdue_notified_at = NULL, updated_at = ? WHERE id = ?",
            (status, until, now_ts, int(item_id)),
        )
        _event(conn, item_id, sender, "renewed", f"until {until}", now_ts)
    if item["kind"] == "offer":
        _notify_matching_needs(item_id)
    return True, [f"#{item_id} {_short(item['description'])} is listed again until {_fmt_time(until)}."]


def release(sender, item_id, by_admin=False, reason="released", now_ts=None):
    """Give up (or, for operators and expiry, cancel) a reservation: the item is available again."""
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    with transactional_sends(), gb_db._conn() as conn:
        item = _row(conn, item_id)
        res = _active_reservation(conn, item_id) if item else None
        if not item or not res or res["status"] != "active":
            return False, f"#{item_id} has no reservation to release."
        if res["reserver_node_id"] != sender and not by_admin:
            return False, f"Only the person holding #{item_id} can release it."
        listing_over = item["available_until"] and item["available_until"] <= now_ts
        new_status = "expired" if listing_over else "available"
        res_status = "expired" if reason == "expired" else "released"
        conn.execute("UPDATE stock_items SET status = ?, updated_at = ? WHERE id = ?", (new_status, now_ts, int(item_id)))
        column = "expired_at" if res_status == "expired" else "released_at"
        conn.execute(f"UPDATE stock_reservations SET status = ?, {column} = ? WHERE id = ?", (res_status, now_ts, res["id"]))
        _event(conn, item_id, sender, f"reservation_{reason}", "", now_ts)
        holder = res["reserver_node_id"]
        desc = _short(item["description"])
        again = "It is available again." if new_status == "available" else "Its listing time is over."
        if reason == "expired":
            _notify(holder, f"Your reservation of #{item_id} {desc} expired. {again}")
            _notify(item["owner_node_id"], f"Reservation of #{item_id} {desc} by {_name(holder)} expired. {again}")
        elif by_admin:
            _notify(holder, f"Your reservation of #{item_id} {desc} was cancelled by an operator.")
            _notify(item["owner_node_id"], f"Reservation of #{item_id} {desc} was cancelled by an operator. {again}")
        else:
            _notify(item["owner_node_id"], f"{_name(holder)} released #{item_id} {desc}. {again}")
    if new_status == "available":
        _notify_matching_needs(item_id)
    return True, [f"Reservation of #{item_id} {desc} released."]


@_atomic_stock_action
def mark_returned(sender, item_id, by_admin=False, now_ts=None):
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    with gb_db._conn() as conn:
        item = _row(conn, item_id)
        res = _active_reservation(conn, item_id) if item else None
        if not item or item["status"] != "claimed" or item["offer_type"] != "borrow" or not res:
            return False, f"#{item_id} is not a borrowed item waiting to be returned."
        if sender not in (item["owner_node_id"], res["reserver_node_id"]) and not by_admin:
            return False, f"Only the owner or the borrower can mark #{item_id} returned."
        conn.execute("UPDATE stock_items SET status = 'returned', updated_at = ? WHERE id = ?", (now_ts, int(item_id)))
        conn.execute("UPDATE stock_reservations SET status = 'returned', returned_at = ? WHERE id = ?", (now_ts, res["id"]))
        _event(conn, item_id, sender, "returned", "by operator" if by_admin else "", now_ts)
    desc = _short(item["description"])
    for party in (item["owner_node_id"], res["reserver_node_id"]):
        if party != sender:
            _notify(party, f"#{item_id} {desc} marked returned by {'an operator' if by_admin else _name(sender)}.")
    return True, [f"#{item_id} {desc} marked returned. To lend it again: STOCK OFFER."]


@_atomic_stock_action
def remove(sender, item_id, by_admin=False, now_ts=None):
    gb_db.ensure_db()
    now_ts = int(now_ts or _now())
    with gb_db._conn() as conn:
        item = _row(conn, item_id)
        if not item or item["status"] not in ("available", "reserved", "open"):
            return False, f"#{item_id} cannot be removed (not listed)."
        if item["owner_node_id"] != sender and not by_admin:
            return False, f"#{item_id} is not yours. Only the owner or an operator can remove it."
        res = _active_reservation(conn, item_id)
        conn.execute("UPDATE stock_items SET status = 'removed', updated_at = ? WHERE id = ?", (now_ts, int(item_id)))
        if res and res["status"] == "active":
            conn.execute("UPDATE stock_reservations SET status = 'cancelled', released_at = ? WHERE id = ?", (now_ts, res["id"]))
        _event(conn, item_id, sender, "removed", "by operator" if by_admin else "", now_ts)
    desc = _short(item["description"])
    if res and res["status"] == "active":
        _notify(res["reserver_node_id"], f"#{item_id} {desc} you reserved was withdrawn{' by an operator' if by_admin else ' by the owner'}.")
    if by_admin and item["owner_node_id"] != sender:
        _notify(item["owner_node_id"], f"Your {'request' if item['kind'] == 'need' else 'offer'} #{item_id} {desc} was removed by an operator.")
    return True, [f"#{item_id} {desc} removed."]


# --- offers, needs and matching ------------------------------------------------------

def _matching_offers(need_text, exclude_owner):
    return [o for o in list_items("offer", ("available",), exclude_owner=exclude_owner) if matches(need_text, o["description"])]


def _notify_matching_needs(offer_id, now_ts=None):
    """Tell members with an open need that matches this offer (once per need and offer)."""
    now_ts = int(now_ts or _now())
    offer = get_item(offer_id)
    if not offer or offer["status"] != "available":
        return 0
    told = 0
    for need in list_items("need", ("open",), exclude_owner=offer["owner_node_id"]):
        if matches(need["description"], offer["description"]) and _notify_match(need, offer, now_ts):
            told += 1
    return told


def _match_notified(need_id, offer_id):
    with gb_db._conn() as conn:
        return conn.execute("SELECT 1 FROM stock_matches WHERE need_id = ? AND offer_id = ?", (need_id, offer_id)).fetchone() is not None


def _notify_match(need, offer, now_ts):
    """Tell a need's owner about a matching offer, marked as notified in the same transaction as
    the saved message. Not saved: sent from memory, and the minute check
    (_retry_unsaved_matches) sends it again until it is saved, also after a restart."""
    if _match_notified(need["id"], offer["id"]):
        return False
    text = f"Offer for your request #{need['id']} ({_short(need['description'], 24)}): {_offer_line(offer)}. Reserve: STOCK RESERVE {offer['id']}"

    def record():
        with gb_db._conn() as conn:
            conn.execute("INSERT OR IGNORE INTO stock_matches (need_id, offer_id, notified_at) VALUES (?, ?, ?)",
                         (need["id"], offer["id"], now_ts))
    key = ("match", need["id"], offer["id"])
    if not _notices.ready(key, now_ts):
        return False
    send_once(key, _notices, lambda: _notify(need["owner_node_id"], text), record, now_ts)
    return True


def _retry_unsaved_matches(now_ts):
    """Retry unrecorded matches, limited to three offers for each need."""
    offers = list_items("offer", ("available",))
    if not offers:
        return
    needs = list_items("need", ("open",))
    for need in needs:
        matching = [offer for offer in offers if need["owner_node_id"] != offer["owner_node_id"]
                    and matches(need["description"], offer["description"])]
        for offer in matching[:3]:
            if not _match_notified(need["id"], offer["id"]):
                _notify_match(need, offer, now_ts)


def publish_offer(sender, draft):
    description = _clean(draft.get("description"), MAX_DESCRIPTION)
    if not description:
        return ["An offer needs a description, e.g. STOCK OFFER/10 gal water"]
    banned = restricted_word(f"{description} {draft.get('notes') or ''}")
    if banned:
        return [f"'{banned}' cannot be listed on this gateway. Please talk to an operator."]
    offer_type = TYPE_ALIASES.get(str(draft.get("type") or "share").lower(), "share")
    until = draft.get("until") or (_now() + int(settings.STOCK_OFFER_HOURS) * 3600)
    item_id = create_item(sender, "offer", description, offer_type, _clean(draft.get("location"), MAX_LOCATION),
                          _clean(draft.get("notes"), MAX_NOTES), until)
    told = _notify_matching_needs(item_id)
    lines = [f"Listed #{item_id} {_short(description)} ({offer_type}) until {_fmt_time(until)}.",
             f"You will be told when it is reserved. Remove: STOCK REMOVE {item_id}"]
    if told:
        lines.append(f"{told} member(s) asking for this were told.")
    return lines


def publish_need(sender, draft):
    description = _clean(draft.get("description"), MAX_DESCRIPTION)
    if not description:
        return ["A request needs a description, e.g. STOCK NEED/infant formula"]
    banned = restricted_word(description)
    if banned:
        return [f"'{banned}' cannot be requested on this gateway. Please talk to an operator."]
    until = draft.get("until") or (_now() + int(settings.STOCK_NEED_HOURS) * 3600)
    item_id = create_item(sender, "need", description, "", _clean(draft.get("location"), MAX_LOCATION), "", until)
    lines = [f"Request #{item_id} {_short(description)} posted until {_fmt_time(until)}. You will be told when a match is offered."]
    found = _matching_offers(description, sender)[:3]
    if found:
        for offer in found:
            _notify_match(get_item(item_id), offer, _now())
        lines.append(f"Found {len(found)} matching offer(s); details sent separately.")
    lines.append(f"Got it or no longer needed: STOCK REMOVE {item_id}")
    return lines


OFFER_STEPS = [
    ("description", "What are you offering? e.g. 10 gal water, generator, chainsaw help"),
    ("type", "Type: 1 SHARE (they keep it), 2 BORROW (they return it), 3 SERVICE (your help). SKIP = share"),
    ("location", "Pickup place, in general (e.g. Community Hub, North shelter). No home address. SKIP = ask me"),
    ("until", "Listed for how long? e.g. 8h, 2d, tonight. SKIP = %dh"),
    ("notes", "Pickup notes, only shown to whoever reserves it (e.g. bring fuel, call first). SKIP = none"),
]
NEED_STEPS = [
    ("description", "What do you need? e.g. infant formula, ride to clinic"),
    ("location", "Your general area (e.g. North shelter). No home address. SKIP = none"),
    ("until", "Needed for how long? e.g. 24h, 3d. SKIP = %dh"),
]


def _steps(kind):
    return OFFER_STEPS if kind == "offer" else NEED_STEPS


def _prompt(kind, index):
    field, text = _steps(kind)[index]
    if field == "until":
        text = text % (settings.STOCK_OFFER_HOURS if kind == "offer" else settings.STOCK_NEED_HOURS)
    return f"{text} (EXIT to cancel)"


def _start_wizard(sender, kind, description=""):
    draft = {"kind": kind}
    index = 0
    if description:
        draft["description"] = _clean(description, MAX_DESCRIPTION)
        index = 1
    _save_session(sender, f"{kind}:{index}", draft)
    return _reply(_prompt(kind, index))


def _wizard_answer(sender, session, text):
    kind, _, index = session["step"].partition(":")
    index = int(index or 0)
    steps = _steps(kind)
    if index >= len(steps):
        _save_session(sender)
        return _reply(MENU)
    field = steps[index][0]
    draft = session["draft"]
    answer = text.strip()
    if answer.lower() in EXIT_WORDS:
        _save_session(sender)
        return _reply("Cancelled; nothing was listed. " + MENU)
    if answer.lower() in ("help", "?"):
        return _reply(_prompt(kind, index))
    skip = answer.lower() in SKIP_WORDS
    if field == "description":
        if skip or not _clean(answer, MAX_DESCRIPTION):
            return _reply(_prompt(kind, index))
        banned = restricted_word(answer)
        if banned:
            return _reply(f"'{banned}' cannot be listed on this gateway. Please talk to an operator. {_prompt(kind, index)}")
        draft["description"] = _clean(answer, MAX_DESCRIPTION)
    elif field == "type":
        if not skip:
            offer_type = TYPE_ALIASES.get(answer.lower().split()[0] if answer else "")
            if not offer_type:
                return _reply("Please answer 1, 2 or 3 (share, borrow, service).")
            draft["type"] = offer_type
    elif field == "until":
        if not skip:
            until = parse_duration(answer)
            if not until:
                return _reply("Please give a time like 8h, 2d or tonight (or SKIP).")
            draft["until"] = until
    elif not skip:
        draft[field] = _clean(answer, MAX_LOCATION if field == "location" else MAX_NOTES)
    index += 1
    if index < len(steps):
        _save_session(sender, f"{kind}:{index}", draft)
        return _reply(_prompt(kind, index))
    _save_session(sender)  # stay in stock mode, wizard done
    lines = publish_offer(sender, draft) if kind == "offer" else publish_need(sender, draft)
    return _reply(*lines)


def _one_line(sender, kind, fields):
    """STOCK OFFER/desc/type/location/duration/notes  or  STOCK NEED/desc/location/duration."""
    names = ["description", "type", "location", "until", "notes"] if kind == "offer" else ["description", "location", "until"]
    draft = {}
    for name, value in zip(names, fields):
        value = value.strip()
        if not value or value.lower() in SKIP_WORDS:
            continue
        if name == "until":
            until = parse_duration(value)
            if not until:
                return _reply(f"Did not understand '{_short(value, 12)}' as a time; use e.g. 8h, 2d or tonight.")
            draft["until"] = until
        elif name == "type":
            offer_type = TYPE_ALIASES.get(value.lower())
            if not offer_type:
                return _reply("Type must be share, borrow or service.")
            draft["type"] = offer_type
        else:
            draft[name] = value
    lines = publish_offer(sender, draft) if kind == "offer" else publish_need(sender, draft)
    return _reply(*lines)


# --- entry point -------------------------------------------------------------------

def _cmd_stock(sender, args):
    """Handler for STOCK ... (and stock-mode input, which messaging marks with '>')."""
    if not enabled():
        return None  # turned off: like any unknown word, no answer
    if not _is_member(sender):
        return _reply("Send SUBSCRIBE first to use community stock.")
    args = str(args or "").strip()
    session = get_session(sender)
    if args.startswith(MODE_INPUT_MARK):
        args = args[len(MODE_INPUT_MARK):].strip()
        if session and session.get("step"):
            return _wizard_answer(sender, session, args)
    elif session and session.get("step"):
        _save_session(sender)  # a full STOCK command abandons a half-finished offer or need

    if not args:
        _save_session(sender)
        return _reply("Stock mode on: just send a word below (or STOCK ... from anywhere).", MENU)

    # "offer/x/y", "offer x", "reserve 3", "reserve/3", "reserve #3"
    match = re.match(r"^([A-Za-z?]+)\s*([/,]?)\s*(.*)$", args, re.S)
    sub = (match.group(1) if match else args).lower()
    one_line = bool(match and match.group(2))  # "offer/..." lists at once; "offer ..." asks questions
    rest = (match.group(3) if match else "").strip()
    if session:
        _touch_session(sender)

    if sub in EXIT_WORDS:
        _end_session(sender)
        return _reply("Left stock mode.")
    if sub in ("menu", "help", "?", "stock"):
        return _reply(MENU)
    if sub in ("offer", "need"):
        if one_line or "/" in rest:
            return _one_line(sender, sub, rest.split("/"))
        return _start_wizard(sender, sub, rest)
    if sub in ("available", "avail", "list", "offers"):
        return _cmd_available(sender, rest)
    if sub in ("needs", "requests", "wanted"):
        return _cmd_needs(sender, rest)
    if sub in ("mine", "my"):
        return _cmd_mine(sender, rest)
    if sub == "info":
        return _cmd_info(sender, rest)

    if sub in ("have", "can", "give"):
        item_id = _item_id(rest)
        if not item_id:
            return _reply("Which request? e.g. STOCK HAVE 13 (numbers are in STOCK NEEDS).")
        _, message = have(sender, item_id)
        return _reply(*(message if isinstance(message, list) else [message]))
    if sub in ("renew", "relist", "again"):
        parts = rest.replace("/", " ").split(None, 1)
        item_id = _item_id(parts[0]) if parts else None
        if not item_id:
            return _reply("Which listing? e.g. STOCK RENEW 12 or STOCK RENEW 12 2d (see STOCK MINE).")
        _, message = renew(sender, item_id, parts[1] if len(parts) > 1 else "")
        return _reply(*(message if isinstance(message, list) else [message]))

    actions = {"reserve": reserve, "claim": claim, "got": claim, "release": release, "return": mark_returned,
               "returned": mark_returned, "remove": remove, "delete": remove}
    if sub in actions:
        item_id = _item_id(rest)
        if not item_id:
            return _reply(f"Which item? e.g. STOCK {sub.upper()} 12 (numbers are in STOCK AVAILABLE or STOCK MINE).")
        if sub in ("reserve",):
            _, message = reserve(sender, item_id)
        else:
            admin = _is_admin(sender)
            func = actions[sub]
            # Operators (ADMIN tag) may override: remove any listing, cancel, claim or return.
            _, message = func(sender, item_id, by_admin=admin and not _owns_or_holds(sender, item_id))
        return _reply(*(message if isinstance(message, list) else [message]))
    return _reply("Not a stock command. " + MENU)


def cmd_stock(sender, args):
    try:
        return _cmd_stock(sender, args)
    except Exception as e:
        logging.error(f"Stock action could not be saved: {e}")
        return _reply("That stock change could not be saved. Please try again.")


def _owns_or_holds(sender, item_id):
    item = get_item(item_id)
    if not item:
        return True  # let the normal message explain
    res = item.get("reservation") or {}
    return sender in (item["owner_node_id"], res.get("reserver_node_id"))


def admin_action(op, item_id, actor):
    """Operator override from MAP (via a command job). Returns (ok, message)."""
    funcs = {"remove": remove, "release": release, "claim": claim, "return": mark_returned, "lost": mark_lost}
    if not enabled():
        return False, "community stock is turned off"
    if op not in funcs:
        return False, f"unknown stock action {op!r}"
    # The change and its notices are saved together (one transaction): if a notice cannot be
    # saved, nothing changed and the command job's retry does it all again.
    with transactional_sends():
        ok, message = funcs[op](f"MAP:{actor}", int(item_id), by_admin=True)
    return ok, " ".join(message) if isinstance(message, list) else message


# --- periodic: expiry ----------------------------------------------------------------

# Listings in these states are finished; a give-away is finished once it is handed over.
_FINISHED = ("(status IN ('fulfilled', 'returned', 'expired', 'removed', 'lost') "
             "OR (status = 'claimed' AND COALESCE(offer_type, '') != 'borrow'))")
_last_history_prune = 0


def prune_history(conn, now_ts):
    """Delete listings that finished more than STOCK_HISTORY_DAYS ago, with their reservations,
    events and match records, so the database (and every backup of it) does not grow forever.
    Runs at most once an hour; active listings are never touched."""
    global _last_history_prune
    days = int(getattr(settings, "STOCK_HISTORY_DAYS", 90) or 0)
    if days <= 0 or now_ts - _last_history_prune < 3600:
        return 0
    _last_history_prune = now_ts
    ids = [r[0] for r in conn.execute(
        f"SELECT id FROM stock_items WHERE {_FINISHED} AND updated_at < ?", (now_ts - days * 86400,)).fetchall()]
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        marks = ",".join("?" * len(chunk))
        conn.execute(f"DELETE FROM stock_events WHERE stock_item_id IN ({marks})", chunk)
        conn.execute(f"DELETE FROM stock_reservations WHERE stock_item_id IN ({marks})", chunk)
        conn.execute(f"DELETE FROM stock_matches WHERE need_id IN ({marks}) OR offer_id IN ({marks})", chunk + chunk)
        conn.execute(f"DELETE FROM stock_items WHERE id IN ({marks})", chunk)
    if ids:
        logging.info(f"Stock: removed {len(ids)} finished listing(s) older than {days} days.")
    return len(ids)

def _expire_listing(item, now_ts):
    """Mark a listing expired and tell its owner, in one transaction: the notice is saved with
    the status change, so neither can happen without the other. If the database cannot do that,
    the listing stays as it is and the next run tries again."""
    if item["kind"] == "offer":
        text = f"Your offer #{item['id']} {_short(item['description'])} expired unreserved. List it again: STOCK OFFER"
    else:
        text = f"Your request #{item['id']} {_short(item['description'])} expired. Still need it? STOCK NEED"
    try:
        with transactional_sends():
            with gb_db._conn() as conn:
                cur = conn.execute("UPDATE stock_items SET status = 'expired', updated_at = ? WHERE id = ? AND status = ?",
                                   (now_ts, item["id"], item["status"]))
                if cur.rowcount != 1:
                    return   # changed meanwhile (reserved, removed): nothing to expire
                _event(conn, item["id"], "system", "expired", "", now_ts)
            _notify(item["owner_node_id"], text)
    except Exception as e:
        logging.error(f"Stock: could not expire #{item['id']} yet ({e}); trying again next minute.")


def run_stock_tasks(now=None):
    """Expire reservations and listings, and forget idle stock-mode sessions (every minute).
    Also picks up the MAP on/off switch."""
    refresh_enabled_setting()
    if not enabled():
        return
    gb_db.ensure_db()
    now_ts = int(now.timestamp()) if hasattr(now, "timestamp") else _now()
    with gb_db._conn() as conn:
        due = [r["stock_item_id"] for r in conn.execute(
            "SELECT stock_item_id FROM stock_reservations WHERE status = 'active' AND expires_at <= ?", (now_ts,)
        ).fetchall()]
    for item_id in due:
        try:
            release("system", item_id, by_admin=True, reason="expired", now_ts=now_ts)
        except Exception as e:
            logging.error(f"Stock: could not expire reservation #{item_id} yet ({e}); trying again next minute.")
    with gb_db._conn() as conn:
        listings = [dict(r) for r in conn.execute(
            "SELECT * FROM stock_items WHERE status IN ('available', 'open') AND available_until IS NOT NULL AND available_until <= ?",
            (now_ts,),
        ).fetchall()]
    for item in listings:
        _expire_listing(item, now_ts)
    try:
        _retry_unsaved_matches(now_ts)
    except Exception as e:
        logging.error(f"Stock: could not check for unsent match notices ({e}).")
    with gb_db._conn() as conn:
        conn.execute("DELETE FROM stock_sessions WHERE mode_until < ?", (now_ts - 3600,))
        prune_history(conn, now_ts)
        reminders = [dict(r) for r in conn.execute(
            "SELECT r.*, i.description FROM stock_reservations r JOIN stock_items i ON i.id = r.stock_item_id "
            "WHERE r.status = 'active' AND r.reminded_at IS NULL AND r.expires_at - ? <= ? AND r.expires_at > ? "
            "AND r.expires_at - r.reserved_at >= 3600",
            (now_ts, RESERVATION_REMINDER_SECONDS, now_ts),
        ).fetchall()]
        overdue = [dict(r) for r in conn.execute(
            "SELECT i.*, r.reserver_node_id FROM stock_items i JOIN stock_reservations r ON r.stock_item_id = i.id AND r.status = 'claimed' "
            "WHERE i.status = 'claimed' AND i.offer_type = 'borrow' AND i.return_by IS NOT NULL AND i.return_by <= ? "
            "AND i.overdue_notified_at IS NULL",
            (now_ts,),
        ).fetchall()]
    # Reminders and overdue notices: each sent, then marked once saved for delivery, so a
    # failure part-way leaves the rest (and an unsaved one) to the next run.
    # Each notice is saved together with its mark (messaging.send_once): never lost, never
    # skipped because another one failed.
    for res in reminders:
        def mark_reminded(res=res):
            with gb_db._conn() as conn:
                conn.execute("UPDATE stock_reservations SET reminded_at = ? WHERE id = ? AND reminded_at IS NULL", (now_ts, res["id"]))

        send_once(("stock_reminder", res["id"]), _notices,
                  lambda res=res: _notify(res["reserver_node_id"], f"Reminder: your hold on #{res['stock_item_id']} {_short(res['description'])} ends at {_fmt_time(res['expires_at'])}. "
                                          f"At pickup send STOCK CLAIM {res['stock_item_id']}, or STOCK RELEASE {res['stock_item_id']}."),
                  mark_reminded, now_ts)
    for item in overdue:
        def tell_overdue(item=item):
            _notify(item["reserver_node_id"], f"#{item['id']} {_short(item['description'])} was due back {_fmt_time(item['return_by'])}. Please return it; then either of you sends STOCK RETURN {item['id']}.")
            _notify(item["owner_node_id"], f"#{item['id']} {_short(item['description'])} lent to {_name(item['reserver_node_id'])} is overdue. When it is back: STOCK RETURN {item['id']}.")

        def mark_overdue(item=item):
            with gb_db._conn() as conn:
                cur = conn.execute("UPDATE stock_items SET overdue_notified_at = ? WHERE id = ? AND overdue_notified_at IS NULL",
                                   (now_ts, item["id"]))
                if cur.rowcount == 1:
                    _event(conn, item["id"], "system", "overdue", "", now_ts)

        send_once(("stock_overdue", item["id"]), _notices, tell_overdue, mark_overdue, now_ts)
