import logging
from contextlib import contextmanager
import re
import time
import threading
from datetime import datetime
from queue import Empty
from typing import Any, Dict, Optional


import gb_db
import settings
from . import airtime, core

# Undelivered DMs older than this are dropped instead of retried (stale weather, etc.).
FAILED_DM_MAX_AGE_SECONDS = 12 * 3600
# Minimum time between retry attempts for the same node (nodes may send packets every few seconds).
DM_RETRY_MIN_INTERVAL_SECONDS = 60
# A failed DM waits this long after the failure before it is resent, even if the node is heard
# sooner. A "not delivered" report often means the confirmation was lost on a busy channel, not
# the message; resending at once (the node's own confirmations count as "heard") jammed the
# channel further and gave people duplicates.
DM_RETRY_DELAY_SECONDS = 300
DM_RETRY_DELAY_PRIORITY_SECONDS = 60     # SOS and other priority messages
# Pacing: wait for a DM's confirmation at most this long (very slow presets, long texts).
SEND_PACING_MAX_WAIT_SECONDS = 45.0
# Extra margin on top of the estimated airtime (radio channel-access delays, timing jitter).
SEND_PACING_MARGIN_SECONDS = 1.5
# A failed DM is retried at most this many times (each try is several radio transmissions).
# Without a limit, a node we can hear but that cannot hear us got its queue resent every minute.
FAILED_DM_MAX_ATTEMPTS = 5
# Longest text sent in one radio packet. The radio library refuses more than 233 bytes and
# encrypted direct messages need 16 bytes of that, so longer texts go out as numbered parts.
MESH_TEXT_MAX_BYTES = 200


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def split_mesh_text(text: str, max_bytes: int = MESH_TEXT_MAX_BYTES) -> list:
    """Split text that is too long for one radio packet into parts ending '(1/2)', '(2/2)'.

    Breaks at a space or line break when there is one in the second half of a part, so words
    are not cut; emoji and other multi-byte characters are never split.
    """
    text = str(text)
    if _utf8_len(text) <= max_bytes:
        return [text]
    budget = max_bytes - _utf8_len(" (99/99)")
    parts = []
    rest = text
    while rest:
        if _utf8_len(rest) <= budget:
            parts.append(rest)
            break
        used = cut = 0
        for ch in rest:
            used += _utf8_len(ch)
            if used > budget:
                break
            cut += 1
        cut = max(1, cut)
        brk = max(rest.rfind(" ", 0, cut + 1), rest.rfind("\n", 0, cut + 1))
        if brk > cut // 2:
            piece, rest = rest[:brk], rest[brk + 1:]
        else:
            piece, rest = rest[:cut], rest[cut:]
        parts.append(piece.rstrip())
        rest = rest.lstrip(" ")
    parts = [p for p in parts if p] or [text[:1]]
    total = len(parts)
    return [f"{p} ({i}/{total})" for i, p in enumerate(parts, 1)]


def send_meshtastic_message(text: str, **kwargs: Any) -> None:
    """Queue a message for the sender thread.

    priority=True       -> priority queue (SOS, alerts, admin DMs)
    retry_on_fail=False -> do not queue for retry if delivery fails (routine weather)
    _urgent=True        -> a short direct notice sent on Meshtastic's alert port (urgent phone
                           notification), once: no ACK wait, no retry, dropped if held up. Callers
                           send the full text separately as an ordinary message.
    Text longer than one radio packet is sent as numbered parts.
    """
    _send_parts(text, kwargs)


def _send_part(part: str, kwargs: dict) -> None:
    progress = getattr(_journal_local, "progress", None)
    if progress is None:
        _enqueue_one(part, kwargs)
        return
    # Inside command_progress() (a command job): tracked per radio packet. A packet an earlier
    # attempt saved is skipped; a packet that cannot be saved raises (not queued from memory),
    # so the job is retried from that packet and is never marked done with messages only in memory.
    key = (str(kwargs.get("destinationId") or "^all"), part)
    if progress["skip"].get(key, 0) > 0:
        progress["skip"][key] -= 1
        logging.info(f"Already sent before the command was retried; not sent again (to {key[0]}).")
        return
    _enqueue_one(part, kwargs)
    progress["sent"].append(list(key))


def _send_parts(text: str, kwargs: dict) -> None:
    parts = split_mesh_text(text)
    if len(parts) > 1:
        full_log = kwargs.pop("text_for_log", text)
        for i, part in enumerate(parts):
            part_kwargs = dict(kwargs)
            if i == 0:
                part_kwargs["text_for_log"] = full_log
            else:
                part_kwargs.pop("_urgent", None)   # one notification, not one per part
                part_kwargs["suppress_log"] = True  # the chat log shows the whole text once
            _send_part(part, part_kwargs)
        return
    _send_part(text, kwargs)


_journal_local = threading.local()


def _as_packets(sent):
    """Progress kept before 2026-12-20 (e9008f7) listed whole messages; now it lists radio
    packets. A whole long message becomes its packets, so a retry does not resend them."""
    packets = []
    for destination, text in sent:
        parts = split_mesh_text(text)
        packets += [[destination, part] for part in parts] if len(parts) > 1 else [[destination, text]]
    return packets


@contextmanager
def command_progress(already_sent=()):
    """Within a command job: each radio packet saved for delivery (journaled) is listed in
    progress["sent"] (destination, packet text); a packet that cannot be saved raises;
    the ones in already_sent (from an earlier attempt that failed partway) are skipped, so a retry
    sends only to the recipients that did not get it yet."""
    from collections import Counter
    already_sent = _as_packets(already_sent)
    progress = {"skip": Counter(tuple(k) for k in already_sent), "sent": [list(k) for k in already_sent]}
    _journal_local.progress = progress
    try:
        yield progress
    finally:
        _journal_local.progress = None


def _journal_failures() -> int:
    return getattr(_journal_local, "failures", 0)


class durable_sends:
    """with durable_sends() as sent: ...queue messages...; then sent.ok is True only if every
    message queued in the block on this thread was journaled, so it survives a restart. Callers
    record "done" only then: a notice that is only in memory may be lost by a restart, and is
    better sent again on the next run than never."""

    def __enter__(self):
        self._start = _journal_failures()
        self.ok = False
        return self

    def __exit__(self, *exc):
        self.ok = exc[0] is None and _journal_failures() == self._start
        return False


def note_unsaved() -> None:
    """Something queued on this thread (an admin email, ...) could not be saved: durable_sends()
    and send_once() then treat the notice as not saved."""
    _journal_local.failures = _journal_failures() + 1


@contextmanager
def transactional_sends():
    """Messages queued inside are journaled in the same database transaction as the caller's
    own writes (a "sent" mark, a status change): both are saved, or neither. They reach the send
    queues only after it commits. Anything not saved inside (note_unsaved) rolls it all back."""
    outer = getattr(_journal_local, "batch", None)
    batch = [] if outer is None else outer
    start = _journal_failures()
    batch_len = len(batch)
    progress = getattr(_journal_local, "progress", None)   # inside a command job
    sent_len = len(progress["sent"]) if progress is not None else 0
    _journal_local.batch = batch
    try:
        with gb_db.write_transaction():
            # A savepoint: nested inside another transactional_sends, a failure here undoes only
            # this part (its writes and its saved messages), and the outer one can go on.
            with gb_db._conn() as conn:
                conn.execute("SAVEPOINT gb_sends")
            try:
                yield
                if _journal_failures() != start:
                    raise RuntimeError("a notice could not be saved for delivery")
            except BaseException:
                try:
                    with gb_db._conn() as conn:
                        conn.execute("ROLLBACK TO gb_sends")
                        conn.execute("RELEASE gb_sends")
                except Exception:
                    pass   # the whole transaction rolls back anyway
                raise
            with gb_db._conn() as conn:
                conn.execute("RELEASE gb_sends")
    except BaseException:
        # Not saved: these messages will not be sent, and a command job must not count them.
        del batch[batch_len:]
        if progress is not None:
            del progress["sent"][sent_len:]
        raise
    finally:
        _journal_local.batch = outer
    if outer is None:
        for job in batch:
            (core.send_priority_queue if job.get("_priority") else core.send_queue).put(job)


RETRY_WAITS = (60, 120, 300, 600, 900)   # then every 15 minutes, until it is saved


class NoticeRetries:
    """When a once-only notice could not be saved: it was sent from memory, stays unrecorded, and
    is tried again after a growing wait (RETRY_WAITS), as long as it takes. Never recorded unsaved:
    a restart would lose it. Held in memory: after a restart the notice is simply due again."""

    def __init__(self):
        self._state = {}   # key -> (failures, next attempt, first attempt)

    def ready(self, key, now_ts=None) -> bool:
        entry = self._state.get(key)
        return entry is None or (now_ts if now_ts is not None else time.time()) >= entry[1]

    def waiting(self, key) -> bool:
        """Sent from memory and not saved yet (whether or not the retry is due)."""
        return key in self._state

    def first(self, key, default=None):
        entry = self._state.get(key)
        return entry[2] if entry else default

    def failed(self, key, now_ts=None, first_ts=None) -> None:
        now_ts = now_ts if now_ts is not None else time.time()
        failures, _, first = self._state.get(key, (0, 0, first_ts if first_ts is not None else now_ts))
        wait = RETRY_WAITS[min(failures, len(RETRY_WAITS) - 1)]
        self._state[key] = (failures + 1, now_ts + wait, first)
        logging.error(f"Notice {key} could not be saved for delivery (attempt {failures + 1}); "
                      f"it was sent from memory and is sent again in {wait // 60} min until it is saved.")

    def done(self, key) -> None:
        self._state.pop(key, None)


def send_once(key, retries, send, record, now_ts=None, first_ts=None) -> bool:
    """Send a once-only notice (send()) and mark it done (record()) in one transaction. If the
    database cannot do that, send it from memory now, leave it unmarked and retry later
    (retries: a NoticeRetries). Returns True once it is marked."""
    if not retries.ready(key, now_ts):
        return False
    try:
        with transactional_sends():
            send()
            record()
        retries.done(key)
        return True
    except Exception as e:
        logging.error(f"Notice {key}: could not save it with its record ({e}).")
    retries.failed(key, now_ts, first_ts)
    try:
        send()   # from memory: out now, even if a restart could lose it
    except Exception as e:
        logging.error(f"Notice {key}: could not queue it either ({e}).", exc_info=True)
    return False


def _enqueue_one(text: str, kwargs: Dict[str, Any]) -> None:
    priority = bool(kwargs.pop("priority", False))
    kwargs["_priority"] = priority
    warn_queue_wait = bool(kwargs.pop("warn_queue_wait", True))
    kwargs["_retry_on_fail"] = bool(kwargs.pop("retry_on_fail", True))
    kwargs["text"] = text
    kwargs["_queued_at"] = time.time()
    kwargs["_paced_mark"] = core.paced_seconds()  # see core.paced_seconds: pacing is not "waiting"
    kwargs["_warn_queue_wait"] = warn_queue_wait
    batch = kwargs.pop("_retry_batch", None)
    if batch is None:
        batch = getattr(_journal_local, "batch", None)   # inside transactional_sends()
    if batch is not None:
        # Propagate any failure so the retry transaction rolls back, including earlier parts.
        kwargs["_journal_id"] = gb_db.journal_outgoing_mesh(kwargs, priority, kwargs["_queued_at"])
        batch.append(kwargs)
        return
    try:
        # Journal first, so the message survives a dispatcher restart before it is sent.
        kwargs["_journal_id"] = gb_db.journal_outgoing_mesh(kwargs, priority, kwargs["_queued_at"])
    except Exception as e:
        _journal_local.failures = _journal_failures() + 1
        if getattr(_journal_local, "progress", None) is not None:
            # A command job: not sent from memory (the job is retried and sends it, once, saved).
            raise RuntimeError(f"message could not be saved for delivery ({e}); the command is retried") from e
        logging.error(f"Could not journal outgoing message (it is still queued in memory): {e}")
    if priority:
        core.send_priority_queue.put(kwargs)
    else:
        core.send_queue.put(kwargs)


def send_probe(node_id: str) -> None:
    """Queue an invisible ping that the node's radio acknowledges (proves our receiver works)."""
    send_meshtastic_message(
        "GB rx check",
        destinationId=node_id,
        wantAck=True,
        retry_on_fail=False,
        suppress_log=True,
        warn_queue_wait=False,
        _probe=True,
    )


def _queue_failed_dm(destination_id, text, meta=None, journal_id=None) -> None:
    """Keep an undelivered DM for when the node is next heard.

    meta carries what earlier tries knew: first_queued (kept, so the message still expires
    FAILED_DM_MAX_AGE_SECONDS after it first failed), attempts and priority.
    """
    from .mesh_insights import history_id
    meta = meta if isinstance(meta, dict) else {}
    attempts = int(meta.get("attempts") or 0)
    if attempts >= FAILED_DM_MAX_ATTEMPTS:
        logging.warning(f"Giving up on DM to {destination_id} after {attempts} retries: '{str(text)[:60]}'")
        from .mesh_insights import history_event
        history_event(journal_id, "gave_up")
        core.record_delivery_result("gave_up")
        _forget_journaled(journal_id)
        return
    scope = meta.get("scope")
    with core.dm_queue_lock:
        # An insert or commit failure must leave the original journal row intact.
        with gb_db.retry_transfer():
            # A duplicate NAK after confirmation or timeout must not recreate this attempt.
            if journal_id is not None and not gb_db.journal_contains(journal_id):
                return
            current = gb_db.mesh_message_current(scope, destination_id)
            if current and not gb_db.failed_dm_exists(destination_id, text, scope):
                gb_db.add_failed_dm({
                    "destination_id": destination_id,
                    "text": text,
                    "timestamp": meta.get("first_queued") or datetime.now(core.local_tz).isoformat(),
                    "attempts": attempts,
                    "priority": bool(meta.get("priority")),
                    "scope": scope,
                    "_history_id": history_id(journal_id),
                })
            if journal_id is not None:
                gb_db.delete_outgoing_mesh(journal_id)
        if current:
            with core.pending_dm_lock:
                core.pending_dm_nodes.add(destination_id)


# Pacing is a channel wait, not a delivery deadline. Allow for slow radios and relays.
ACK_TIMEOUT_SECONDS = 180
URGENT_MAX_AGE_SECONDS = 15 * 60   # an urgent notice not sent within this is dropped
JOURNAL_MAX_AGE_SECONDS = 12 * 3600          # messages that are retried until delivered
JOURNAL_ROUTINE_MAX_AGE_SECONDS = 3600       # routine messages (weather) are stale after an hour


def restore_journaled_messages() -> int:
    """Re-queue messages that were waiting when the dispatcher last stopped (call before the sender starts)."""
    try:
        rows = gb_db.load_outgoing_mesh()
    except Exception as e:
        logging.error(f"Could not read the outgoing message journal: {e}")
        return 0
    now = time.time()
    restored = dropped = 0
    for row in rows:
        payload = row["payload"]
        scope = payload.get("_scope", "") if isinstance(payload, dict) else ""
        max_age = (None if isinstance(scope, str) and scope.startswith("sos:") else
                   JOURNAL_MAX_AGE_SECONDS if isinstance(payload, dict) and payload.get("_retry_on_fail", True)
                   else JOURNAL_ROUTINE_MAX_AGE_SECONDS)
        if (not isinstance(payload, dict) or not payload.get("text")
                or (max_age is not None and now - float(row["created_at"] or 0) > max_age)):
            try:
                gb_db.delete_outgoing_mesh(row["id"])
            except Exception:
                pass
            dropped += 1
            continue
        if row.get("ack_deadline") is not None:
            # Already sent: listen for its ACK again; the delivery worker handles the
            # deadline, so it is never sent twice just because of the restart.
            _resume_ack_tracking(row["id"], payload)
            continue
        payload["_journal_id"] = row["id"]
        payload["_warn_queue_wait"] = False
        (core.send_priority_queue if row["priority"] else core.send_queue).put(payload)
        restored += 1
    if dropped:
        core.record_delivery_result("expired", dropped)
    if restored or dropped:
        logging.warning(f"Restored {restored} unsent message(s) from before the restart; dropped {dropped} stale.")
    return restored


def _forget_journaled(journal_id) -> None:
    if journal_id is None:
        return
    try:
        gb_db.delete_outgoing_mesh(journal_id)
    except Exception as e:
        logging.error(f"Could not remove message {journal_id} from the outgoing journal: {e}")


def load_pending_dm_nodes() -> None:
    """Populate the in-memory set of nodes with queued DMs (called at startup)."""
    try:
        node_ids = gb_db.list_failed_dm_node_ids()
    except Exception as e:
        logging.error(f"Could not load pending DM node list: {e}")
        return
    with core.pending_dm_lock:
        core.pending_dm_nodes.clear()
        core.pending_dm_nodes.update(node_ids)
    if node_ids:
        logging.info(f"{len(node_ids)} node(s) have queued DMs awaiting delivery.")


def prune_failed_dms(now=None) -> int:
    """Periodic: drop queued DMs for nodes that have not been heard since they expired."""
    removed = gb_db.prune_failed_dm(FAILED_DM_MAX_AGE_SECONDS)
    if removed:
        core.record_delivery_result("expired", removed)
        logging.info(f"Dropped {removed} queued DM(s) older than {FAILED_DM_MAX_AGE_SECONDS // 3600}h (node not heard).")
        load_pending_dm_nodes()
    return removed


def _keep_waiting_for_destination(packet, callback) -> None:
    """Register callback again for the same packet after a relay's implicit ACK."""
    request_id = (packet.get("decoded") or {}).get("requestId")
    add_handler = getattr(core.iface, "_addResponseHandler", None)
    if request_id is None or add_handler is None:
        logging.warning("Relay ACK without a request id: the destination's own ACK cannot be tracked.")
        return
    try:
        add_handler(request_id, callback, ackPermitted=True)
    except Exception as e:
        logging.error(f"Could not keep waiting for the destination's ACK: {e}")


def _make_delivery_callback(destination_id, text, retry_on_fail, wait_seq=None):
    """ACK/NAK callback. Runs on the radio reader thread: must only hand off, never block.

    retry_on_fail: False, True, or a dict of retry details (see _queue_failed_dm).
    wait_seq: the sender thread's number for this message; when the destination confirms it
    (or the radio gives up), the sender is woken to send the next message.
    """
    def onAckNak(packet):
        try:
            routing = (packet.get("decoded") or {}).get("routing") or {}
            error_reason = routing.get("errorReason", "NONE")
            if error_reason == "NONE":
                local_num = getattr(getattr(core.iface, "localNode", None), "nodeNum", None)
                result = "implicit" if (local_num is not None and packet.get("from") == local_num) else "delivered"
            else:
                result = "failed"
            if result == "implicit":
                # The library removes this handler once any report arrives, so without this
                # the destination's own ACK (or NAK) after a relay would never reach us, and
                # the 180 s deadline would resend a message that was in fact delivered.
                _keep_waiting_for_destination(packet, onAckNak)
            core.delivery_events.put((result, destination_id, text, retry_on_fail, error_reason))
            # "implicit" only means a neighbour relayed it; the destination's own ACK is still
            # to come over the air, so keep the channel free for it.
            if wait_seq is not None and result != "implicit":
                with core.delivery_wait_lock:
                    if core.delivery_wait_seq == wait_seq:
                        core.delivery_wait_event.set()
        except Exception as e:
            logging.error(f"Could not handle the delivery report for {destination_id}: {e}", exc_info=True)
            # never leave the sender waiting out its timeout because of a bad report
            try:
                if wait_seq is not None:
                    with core.delivery_wait_lock:
                        if core.delivery_wait_seq == wait_seq:
                            core.delivery_wait_event.set()
            except Exception:
                pass

    return onAckNak


def _radio_send(kwargs: Dict[str, Any], retry_on_fail, wait_seq=None) -> Optional[bool]:
    with core.radio_io_lock:  # never in the middle of a radio settings change
        scope = kwargs.pop("_scope", None)
        if not scope:
            return _radio_send_locked(kwargs, retry_on_fail, wait_seq)
        with core.mesh_scope_lock:
            try:
                if not gb_db.mesh_message_current(scope, kwargs.get("destinationId")):
                    return None  # cancelled while waiting, no radio or chat log entry
            except Exception as exc:
                # The database could not say whether the incident is still open (e.g. briefly
                # locked). Send it: a possibly outdated SOS message is far better than a lost one
                # (raising here dropped the message until the next dispatcher restart).
                logging.warning(f"Could not check whether {scope} is still current ({exc}); sending anyway.")
            return _radio_send_locked(kwargs, retry_on_fail, wait_seq)


def _radio_send_locked(kwargs: Dict[str, Any], retry_on_fail, wait_seq=None) -> bool:
    """Send via the radio. Direct messages with wantAck get delivery tracking when supported.

    Returns True if the destination's confirmation will be reported (the sender can wait for it).
    """
    iface = core.iface
    destination_id = kwargs.get("destinationId")
    if kwargs.pop("_urgent", False):
        from meshtastic.protobuf import portnums_pb2

        # Wake-up notice only: phone apps show it as an urgent notification. The full alert follows
        # as an ordinary message, so a device or older app that ignores this port loses nothing.
        iface.sendData(
            str(kwargs["text"]).encode("utf-8"),
            destinationId=destination_id,
            portNum=portnums_pb2.PortNum.ALERT_APP,
            wantAck=False,
            channelIndex=kwargs.get("channelIndex", 0),
        )
        return False
    if kwargs.pop("_probe", False):
        from meshtastic.protobuf import portnums_pb2

        # Receive-check ping: private port, so it never shows as a message on the user's radio.
        iface.sendData(
            str(kwargs.get("text") or "probe").encode(),
            destinationId=destination_id,
            portNum=portnums_pb2.PortNum.PRIVATE_APP,
            wantAck=True,
        )
        return False
    if destination_id and kwargs.get("wantAck") and hasattr(iface, "sendData"):
        try:
            from meshtastic.protobuf import portnums_pb2

            text_port = portnums_pb2.PortNum.TEXT_MESSAGE_APP
        except Exception:
            text_port = None
        if text_port is not None:
            if isinstance(retry_on_fail, dict) and retry_on_fail.get("journal_id") is not None:
                # Persist before submission: the reader may report an ACK synchronously.
                try:
                    gb_db.mark_awaiting_ack(retry_on_fail["journal_id"], time.time() + ACK_TIMEOUT_SECONDS)
                except Exception:
                    logging.exception("Could not persist ACK deadline; retaining journal for recovery")
            packet = iface.sendData(
                str(kwargs["text"]).encode("utf-8"),
                destinationId=destination_id,
                portNum=text_port,
                wantAck=True,
                onResponse=_make_delivery_callback(destination_id, kwargs["text"], retry_on_fail, wait_seq),
                onResponseAckPermitted=True,
                channelIndex=kwargs.get("channelIndex", 0),
            )
            _remember_packet_id(retry_on_fail, packet)
            from .mesh_insights import history_event
            history_event(retry_on_fail.get("journal_id") if isinstance(retry_on_fail, dict) else None, "awaiting_ack")
            return True
    iface.sendText(**kwargs)
    return False


def _remember_packet_id(retry_on_fail, packet) -> None:
    """Save the radio packet id so the ACK can still be matched after a dispatcher restart."""
    packet_id = getattr(packet, "id", None)
    if not isinstance(retry_on_fail, dict) or retry_on_fail.get("journal_id") is None or not packet_id:
        return
    try:
        gb_db.set_mesh_packet_id(retry_on_fail["journal_id"], int(packet_id))
    except Exception as e:
        logging.error(f"Could not save the packet id for delivery tracking: {e}")


def _resume_ack_tracking(journal_id, payload) -> bool:
    """After a restart, listen again for the ACK of a message sent before it."""
    packet_id = payload.get("_packet_id")
    add_handler = getattr(core.iface, "_addResponseHandler", None)
    if not packet_id or add_handler is None:
        return False
    meta = {
        "scope": payload.get("_scope"),
        "journal_id": journal_id,
        "priority": bool(payload.get("_priority")),
        "first_queued": payload.get("_first_queued"),
        "attempts": int(payload.get("_attempts") or 0),
    }
    callback = _make_delivery_callback(payload.get("destinationId"), payload.get("text"), meta)
    try:
        add_handler(int(packet_id), callback, ackPermitted=True)
        return True
    except Exception as e:
        logging.error(f"Could not resume delivery tracking for message {journal_id}: {e}")
        return False


def _next_wait_seq() -> int:
    with core.delivery_wait_lock:
        core.delivery_wait_seq += 1
        core.delivery_wait_event.clear()
        return core.delivery_wait_seq


def pacing_wait_seconds(text, tracked: bool) -> float:
    """How long the channel is busy after sending this message (see dispatcher/airtime.py).

    tracked: the destination will confirm (a DM with delivery tracking), so allow for its ACK.
    """
    params = core.lora_params
    if params is None:
        return core.MIN_SEND_INTERVAL_SECONDS
    own = airtime.packet_seconds(_utf8_len(str(text or "")), params)
    wait = own * 1.1 + SEND_PACING_MARGIN_SECONDS
    if tracked:
        # The ACK can come back over up to 3 hops, each a short transmission.
        wait += 3 * airtime.ack_seconds(params)
    return min(SEND_PACING_MAX_WAIT_SECONDS, max(core.MIN_SEND_INTERVAL_SECONDS, wait))


def _pace_after_send(text, tracked: bool, elapsed: float) -> None:
    """Wait until the channel is free for the next message: for a tracked DM, until its
    confirmation arrives (plus a short guard) or the estimated time runs out. The time is
    recorded as deliberate pacing (core.paced_seconds), not as queue waiting."""
    core.pacing_started()
    try:
        _pace_wait(text, tracked, elapsed)
    finally:
        core.pacing_finished()


def _pace_wait(text, tracked: bool, elapsed: float) -> None:
    remaining = pacing_wait_seconds(text, tracked) - elapsed
    if remaining <= 0:
        return
    if tracked and core.lora_params is not None:
        if core.delivery_wait_event.wait(remaining):
            # Confirmed: let the ACK's relays (if any) finish before transmitting again.
            time.sleep(min(remaining, max(core.MIN_SEND_INTERVAL_SECONDS, airtime.ack_seconds(core.lora_params))))
            return
        return
    time.sleep(remaining)


def process_delivery_events(now=None) -> None:
    """Handle ACK/NAK results handed off by the radio thread."""
    while True:
        try:
            result, destination_id, text, retry_on_fail, error_reason = core.delivery_events.get_nowait()
        except Empty:
            break
        meta = retry_on_fail if isinstance(retry_on_fail, dict) else {}
        jid = meta.get("journal_id")
        from .mesh_insights import history_event
        history_event(jid, {"delivered": "destination_ack", "implicit": "relay_heard", "failed": "failed_attempt"}.get(result, result), error_reason)
        if result == "delivered" and destination_id:
            # The destination itself confirmed: it is reachable right now.
            with core.node_last_heard_cache_lock:
                core.node_last_heard_cache[destination_id] = time.time()
            # An earlier try of the same text that was reported as failed has arrived after all.
            try:
                with core.dm_queue_lock, gb_db.retry_transfer():
                    if jid is not None:
                        gb_db.delete_outgoing_mesh(jid)
                    removed = gb_db.delete_failed_dm_matching(destination_id, text, meta.get("scope"))
                if removed:
                    logging.info(f"DM to {destination_id} confirmed; dropped {removed} queued retry copy(ies).")
            except Exception as e:
                logging.error(f"Could not commit delivery confirmation: {e}")
                core.delivery_events.put((result, destination_id, text, retry_on_fail, error_reason))
                return
        if result in ("delivered", "implicit"):
            # Our radio received the ACK (or heard a neighbour relay our packet): its receiver works.
            core.note_radio_rx()
        if result == "failed":
            logging.warning(f"DM to {destination_id} was not delivered ({error_reason}).")
            if retry_on_fail and meta.get("retry_enabled", True):
                try:
                    _queue_failed_dm(destination_id, text, meta, jid)
                except Exception:
                    logging.exception("Could not persist failed DM, retrying on next delivery cycle")
                    core.delivery_events.put((result, destination_id, text, retry_on_fail, error_reason))
                    return

        core.record_delivery_result(result)

    # Drain confirmations before expiring attempts, including those from a previous process.
    for jid, payload in gb_db.expired_mesh_acks(time.time()):
        from .mesh_insights import history_event
        history_event(jid, "ack_timeout")
        _queue_failed_dm(payload["destinationId"], payload["text"], {
            "scope": payload.get("_scope"),
            "priority": payload.get("_priority"),
            "attempts": payload.get("_attempts", 0),
            "first_queued": payload.get("_first_queued"),
        }, jid)
        core.record_delivery_result("timed_out")


def sender_thread_worker() -> None:
    logging.info("Sender thread started.")
    consecutive_radio_failures = 0
    while True:
        try:
            kwargs = core.dequeue_send_job()
            if kwargs is None:
                if core.send_priority_queue.empty() and core.send_queue.empty():
                    break
                continue
            consecutive_radio_failures = _send_one(kwargs, consecutive_radio_failures)
            core.beat("sender")
        except Exception as e:
            logging.error(f"Error in sender thread: {e}", exc_info=True)
            core.record_runtime_error("sender_thread_worker", str(e))


def _is_message_error(e: Exception) -> bool:
    """The radio library refused this one message (too long, bad destination...); the radio
    link itself is fine. Anything else (serial errors, closed port...) is a radio problem.

    (The installed meshtastic library has no common exception class; its own errors are
    MeshInterface.MeshInterfaceError.)
    """
    if isinstance(e, (ValueError, TypeError, UnicodeError)):
        return True
    return type(e).__name__ in ("MeshInterfaceError", "MeshtasticException")


def _send_one(kwargs: Dict[str, Any], consecutive_radio_failures: int) -> int:
    """Send one queued message. Returns the updated count of consecutive radio I/O failures."""
    retry_packet = dict(kwargs)
    first_queued = retry_packet.get("_first_queued") or retry_packet.get("_queued_at") or time.time()
    journal_id = kwargs.pop("_journal_id", None)
    kwargs.pop("_history_id", None)
    queued_at = kwargs.pop("_queued_at", None)
    paced_mark = kwargs.pop("_paced_mark", None)  # never passed on to the radio library
    warn_queue_wait = bool(kwargs.pop("_warn_queue_wait", True))
    retry_on_fail = bool(kwargs.pop("_retry_on_fail", True))
    if kwargs.get("_urgent") and (not isinstance(queued_at, (int, float))
                                  or time.time() - float(queued_at) > URGENT_MAX_AGE_SECONDS):
        _forget_journaled(journal_id)   # held up (e.g. by a restart): no late wake-up; the alert
        return consecutive_radio_failures   # itself is a separate, ordinary message
    retry_meta = {
        "scope": kwargs.get("_scope"),
        "journal_id": journal_id,
        "priority": bool(kwargs.pop("_priority", False)),
        "first_queued": kwargs.pop("_first_queued", None),
        "attempts": int(kwargs.pop("_attempts", 0) or 0),
    }
    if isinstance(queued_at, (int, float)):
        total_wait_ms = max(0.0, (time.time() - float(queued_at)) * 1000.0)
        # Minus the time the sender deliberately waited for the channel to clear meanwhile.
        paced_ms = 0.0
        if isinstance(paced_mark, (int, float)):
            paced_ms = max(0.0, (core.paced_seconds() - float(paced_mark)) * 1000.0)
        queue_wait_ms = max(0.0, total_wait_ms - paced_ms)
        if warn_queue_wait:
            core.record_latency_sample("send_queue_wait_ms", queue_wait_ms)
            if queue_wait_ms >= core.SEND_QUEUE_WAIT_WARN_MS:
                destination_preview = kwargs.get("destinationId")
                logging.warning(
                    f"Send queue wait high ({queue_wait_ms:.1f}ms, plus {paced_ms:.0f}ms of normal radio pacing) "
                    f"for destination {destination_preview or 'Broadcast'}."
                )

    start_monotonic = time.perf_counter()

    text = kwargs.get("text")
    destination_id = kwargs.get("destinationId")
    text_for_log = kwargs.pop("text_for_log", text)
    suppress_log = kwargs.pop("suppress_log", False)

    tracked = False
    retain_broadcast = False
    if core.iface:
        try:
            wait_seq = _next_wait_seq()
            retry_meta["retry_enabled"] = retry_on_fail
            tracked = _radio_send(kwargs, retry_meta, wait_seq)
            if tracked is None:
                _forget_journaled(journal_id)
                return consecutive_radio_failures
            consecutive_radio_failures = 0
            logging.info(f"Sent: '{text}' -> {destination_id or 'Broadcast'}")
            if not tracked:
                from .mesh_insights import history_event
                history_event(journal_id, "radio_accepted", "No destination acknowledgment requested")
        except Exception as e:
            is_radio_io_error = not _is_message_error(e)
            if is_radio_io_error:
                logging.error(f"Radio I/O error sending message to {destination_id or 'Broadcast'}: {e}", exc_info=True)
            else:
                logging.warning(f"Failed to send message to {destination_id or 'Broadcast'}: {e}.")
            from .mesh_insights import history_event
            history_event(journal_id, "send_error", str(e))
            core.record_delivery_result("failed")
            # A message the radio refuses as too big would be refused again: do not retry it.
            if destination_id and retry_on_fail and "too big" not in str(e).lower():
                _queue_failed_dm(destination_id, text, retry_meta, journal_id)
                journal_id = None
            elif not destination_id and retry_on_fail and "too big" not in str(e).lower():
                retain_broadcast = True
            if is_radio_io_error:
                consecutive_radio_failures += 1
                if consecutive_radio_failures >= max(1, int(getattr(settings, "RADIO_MAX_CONSECUTIVE_SEND_FAILURES", 5))):
                    core.fatal_radio_failure(f"{consecutive_radio_failures} consecutive send failures: {e}")
    elif retry_on_fail:
        if destination_id:
            # Radio not available: keep direct messages for delivery once the node is heard again.
            _queue_failed_dm(destination_id, text, retry_meta, journal_id)
            journal_id = None
        else:
            retain_broadcast = True
    if retain_broadcast:
        if time.time() - first_queued >= JOURNAL_MAX_AGE_SECONDS:
            _forget_journaled(journal_id)
            core.record_delivery_result("expired")
            return consecutive_radio_failures
        retry_packet["_first_queued"] = first_queued
        timer = threading.Timer(30, lambda: core.send_queue.put(retry_packet))
        timer.daemon = True
        timer.start()
        if not core.iface:
            return consecutive_radio_failures

    if not (tracked and retry_on_fail) and not retain_broadcast:
        _forget_journaled(journal_id)
    # Chat logging is best-effort and happens after sending: a DB problem must never stop a message.
    if not suppress_log and not retain_broadcast:
        try:
            core.log_channel_message("GATEWAY", text_for_log, is_dm=(destination_id is not None))
        except Exception as e:
            logging.error(f"Could not log outgoing message to chat log: {e}")

    elapsed_send = time.perf_counter() - start_monotonic
    send_exec_ms = max(0.0, elapsed_send * 1000.0)
    core.record_latency_sample("send_exec_ms", send_exec_ms)
    if send_exec_ms >= core.SEND_EXEC_WARN_MS:
        logging.warning(f"Send execution slow ({send_exec_ms:.1f}ms) for destination {destination_id or 'Broadcast'}.")
    _pace_after_send(text, tracked, elapsed_send)
    return consecutive_radio_failures


def broadcast_to_subscribers(
    message: str,
    subscription_key: str,
    *,
    priority: bool = False,
    warn_queue_wait: bool = True,
    retry_on_fail: bool = True,
    exclude=None,
    scope=None,
    urgent: Optional[str] = None,
) -> None:
    """exclude: node ids that must not get this message (e.g. members who sent SUPPRESS).
    urgent: a short notice sent just before the message on the alert port (urgent notification)."""
    exclude = set(exclude or ())
    with core.subscribers_lock:
        current_subscribers = list(core.subscribers.items())
    for sender_id, sub_data in current_subscribers:
        if sender_id in exclude:
            continue
        if sub_data.get(subscription_key, False) and not sub_data.get("blocked", False):
            if urgent:
                send_meshtastic_message(
                    urgent,
                    destinationId=sender_id,
                    wantAck=False,
                    priority=priority,
                    warn_queue_wait=False,
                    retry_on_fail=False,
                    _scope=scope,
                    _urgent=True,
                )
            send_meshtastic_message(
                message,
                destinationId=sender_id,
                wantAck=True,
                priority=priority,
                warn_queue_wait=warn_queue_wait,
                retry_on_fail=retry_on_fail,
                _scope=scope,
            )


def _message_age_seconds(msg: Dict[str, Any]) -> float:
    try:
        sent = datetime.fromisoformat(str(msg.get("timestamp")))
        if sent.tzinfo is None:
            sent = core.local_tz.localize(sent)
        return (datetime.now(core.local_tz) - sent).total_seconds()
    except (TypeError, ValueError):
        return 0.0


def _retry_due(msg: Dict[str, Any], now: float) -> bool:
    """A failed DM is resent only after a pause (see DM_RETRY_DELAY_SECONDS)."""
    delay = DM_RETRY_DELAY_PRIORITY_SECONDS if msg.get("priority") else DM_RETRY_DELAY_SECONDS
    try:
        failed_at = float(msg.get("_created_at") or 0)
    except (TypeError, ValueError):
        failed_at = 0.0
    return now - failed_at >= delay


def retry_queued_messages_for_node(node_id: str) -> None:
    now = time.time()
    batch = []
    with core.dm_queue_lock:
        with gb_db.retry_transfer():
            queued = gb_db.fetch_failed_dm_for_node(node_id)
            messages_for_node, waiting = [], []
            seen_texts = set()
            discard_ids = []
            for msg in queued:
                key = (msg.get("scope"), msg.get("text"))
                if key in seen_texts or not gb_db.mesh_message_current(msg.get("scope"), node_id):
                    discard_ids.append(msg.get("id"))  # duplicate or retired incident
                    continue
                seen_texts.add(key)
                (messages_for_node if _retry_due(msg, now) else waiting).append(msg)
            gb_db.delete_failed_dm([msg["id"] for msg in messages_for_node if "id" in msg] + [i for i in discard_ids if i])
            fresh = [m for m in messages_for_node if _message_age_seconds(m) <= FAILED_DM_MAX_AGE_SECONDS]
            dropped = len(messages_for_node) - len(fresh)
            if dropped:
                core.record_delivery_result("expired", dropped)
                logging.info(f"Dropped {dropped} queued message(s) for {node_id} older than {FAILED_DM_MAX_AGE_SECONDS // 3600}h.")
            if fresh:
                logging.info(f"Node {node_id} is online. Retrying {len(fresh)} queued message(s).")
            for msg in fresh:
                send_meshtastic_message(
                    text=msg["text"],
                    destinationId=msg["destination_id"],
                    wantAck=True,
                    _retry_batch=batch,
                    _scope=msg.get("scope"),
                    priority=bool(msg.get("priority")),  # SOS retries go ahead of routine traffic
                    _history_id=msg.get("_history_id"),
                    _first_queued=msg.get("timestamp"),
                    _attempts=int(msg.get("attempts") or 0) + 1,
                )
        with core.pending_dm_lock:
            if not waiting:
                core.pending_dm_nodes.discard(node_id)
    # A sender must never see a job whose journal transaction could still roll back.
    for job in batch:
        (core.send_priority_queue if job["_priority"] else core.send_queue).put(job)


def _note_heard_fast(node_id: str, allow_retry: bool = True) -> bool:
    """Memory-only part of note_node_heard. Returns True if the node's queued DMs are due a retry.

    allow_retry=False: the packet is a confirmation of our own traffic (ROUTING_APP). It proves the
    node is reachable, but resending right then lands on the same busy channel.
    """
    now = time.time()
    if node_id != core.gateway_node_id:
        # The gateway's own packets (e.g. its telemetry over USB) do not prove the receiver works.
        core.note_radio_rx(now)
    with core.node_last_heard_cache_lock:
        core.node_last_heard_cache[node_id] = now
    if not allow_retry:
        return False
    with core.pending_dm_lock:
        if node_id not in core.pending_dm_nodes:
            return False
        if now - core.last_dm_retry_time.get(node_id, 0) < DM_RETRY_MIN_INTERVAL_SECONDS:
            return False
        core.last_dm_retry_time[node_id] = now
    return True


def note_node_heard(node_id: str) -> None:
    """Called for every packet from a node (text, position, telemetry...)."""
    if not _note_heard_fast(node_id):
        return
    try:
        retry_queued_messages_for_node(node_id)
    except Exception as e:
        logging.error(f"Could not retry queued messages for {node_id}: {e}")


def _handle_position_packet(sender: str, decoded: Dict[str, Any]) -> None:
    with core.active_sos_nodes_lock:
        if sender not in core.active_sos_nodes:
            return
    position = decoded.get("position") or {}
    lat, lon = position.get("latitude"), position.get("longitude")
    if lat is None or lon is None:
        return
    from .sos import handle_sos_position_update

    handle_sos_position_update(sender, lat, lon)


def _report_if_emergency(sender: str, text: str) -> None:
    """Emergency words in a message a capture mode (group chat, stock dialog) takes over."""
    try:
        from .commands import _report_possible_emergency

        _report_possible_emergency(sender, text)
    except Exception as e:
        logging.error(f"Emergency word check failed for {sender}: {e}")


def on_meshtastic_message(packet: Dict[str, Any], interface: Any) -> None:
    """Runs on the radio's reader thread: memory work only, so a slow database can never stop
    packets being read. SOS / CLEAR / ACK / check-in replies are queued for the command worker
    right here; everything needing the database goes to the inbound worker, in arrival order."""
    sender = packet.get("fromId")
    if not sender:
        return
    received_at = time.time()
    decoded = packet.get("decoded") or {}
    portnum = decoded.get("portnum")

    # Any packet proves the node is reachable: update last-heard and retry queued DMs (not on
    # its confirmations of our own messages: see _note_heard_fast).
    if _note_heard_fast(sender, allow_retry=(portnum != "ROUTING_APP")):
        core.inbound_queue.put(("retry", sender))
    if sender != core.gateway_node_id and packet.get("rxTime"):
        from . import clock  # the radio's receive time, by its clock (set from the mesh)

        clock.note_mesh_time(packet.get("rxTime"), received_at)

    if portnum in ("TELEMETRY_APP", "NEIGHBORINFO_APP", "TRACEROUTE_APP"):
        payload = decoded.get("payload")
        if isinstance(payload, bytes) and len(payload) <= 4096:
            core.inbound_queue.put(("mesh_observation", sender, portnum, payload))
        return

    if portnum == "POSITION_APP":
        with core.active_sos_nodes_lock:
            wanted = sender in core.active_sos_nodes
        if wanted:
            core.inbound_queue.put(("position", sender, decoded))
        return

    if portnum != "TEXT_MESSAGE_APP":
        return

    text = (decoded.get("text") or "").strip()
    if not text:
        return

    destination_id = packet.get("toId")
    is_dm_to_gateway = destination_id == core.gateway_node_id

    if is_dm_to_gateway or _is_public_channel_sos(sender, text):
        if not is_dm_to_gateway:
            logging.warning(f"SOS received on the public channel from {sender}; handling as SOS (PUBLIC_CHANNEL_SOS_ENABLED).")
        if not _route_fast(sender, text, received_at):
            core.inbound_queue.put(("route", sender, text, received_at))
    # Chat log after the command is queued: a DB problem must never lose a command.
    core.inbound_queue.put(("log", sender, text, is_dm_to_gateway))


def process_inbound(item) -> None:
    kind = item[0]
    if kind == "route":
        _route_slow(item[1], item[2], item[3])
    elif kind == "log":
        try:
            core.log_channel_message(item[1], item[2], is_dm=item[3])
        except Exception as e:
            logging.error(f"Could not log incoming message from {item[1]}: {e}")
    elif kind == "retry":
        retry_queued_messages_for_node(item[1])
    elif kind == "mesh_observation":
        from .mesh_insights import handle_packet
        handle_packet(item[1], item[2], item[3])
    elif kind == "position":
        _handle_position_packet(item[1], item[2])
    else:
        logging.warning(f"Unknown inbound item ignored: {kind}")


def drain_inbound() -> int:
    """Process everything waiting in the inbound queue now (tests, shutdown)."""
    done = 0
    while True:
        try:
            item = core.inbound_queue.get_nowait()
        except Empty:
            return done
        if item is None:
            continue
        process_inbound(item)
        done += 1


def inbound_worker() -> None:
    logging.info("Inbound worker started.")
    while True:
        core.beat("inbound")
        try:
            item = core.inbound_queue.get(timeout=15)
        except Empty:
            continue
        if item is None:
            break
        try:
            process_inbound(item)
        except Exception as e:
            logging.error(f"Error handling incoming {item[0]} from {item[1] if len(item) > 1 else '?'}: {e}", exc_info=True)
            core.record_runtime_error("inbound_worker", str(e))


def _is_public_channel_sos(sender: str, text: str) -> bool:
    if not getattr(settings, "PUBLIC_CHANNEL_SOS_ENABLED", False):
        return False
    if sender == core.gateway_node_id:
        return False
    return core.match_sos_command(text) is not None


def _route_incoming_command(sender: str, text: str, received_at=None) -> None:
    if not _route_fast(sender, text, received_at):
        _route_slow(sender, text, received_at)


def _route_fast(sender: str, text: str, received_at=None) -> bool:
    """Memory-only routing (radio thread). True if the message was handled (queued or ignored)."""
    with core.subscribers_lock:
        if core.subscribers.get(sender, {}).get("blocked", False):
            logging.info(f"Ignoring command from blocked user: {sender}")
            return True

    if text.startswith(core.BOT_MESSAGE_PREFIXES):
        return True

    # Safety-critical commands go straight to the command queue, with no DB lookups first.
    if core.is_urgent_command(text):
        core.enqueue_command(sender, text, received_at)
        return True
    return False


def _route_slow(sender: str, text: str, received_at=None) -> None:
    """Routing that needs the database (stock mode, tag channels): inbound worker."""
    from .commands import COMMAND_HANDLERS, parse_command_text

    command_word, _ = parse_command_text(text)

    if command_word in ["tagin", "tagout"]:
        core.enqueue_command(sender, text, received_at)
        return

    # Stock mode (after STOCK): plain words go to the stock handler, marked with '>'.
    # Full STOCK commands, other gateway commands and HELP (welfare checks) are not captured.
    from .stock import enabled as stock_enabled, in_stock_mode

    # Turned off, STOCK is routed like any other word (it has no handler then).
    is_stock_command = stock_enabled() and re.match(r"^\s*stock(?![a-z0-9])", text, re.IGNORECASE) is not None
    if not is_stock_command and command_word not in ("help", "?"):

        session = in_stock_mode(sender)
        if session and (session.get("step") or command_word not in COMMAND_HANDLERS):
            _report_if_emergency(sender, text)   # captured by the stock dialog: the admins still hear
            core.enqueue_command(sender, f"stock/>{text}", received_at)
            return
    if is_stock_command:
        core.enqueue_command(sender, text, received_at)
        return

    try:
        sender_status = gb_db.get_node_status(sender) or {}
    except Exception as e:
        logging.error(f"Could not read tag channel for {sender}: {e}")
        sender_status = {}
    active_tag_channel = sender_status.get("active_tag_channel")

    if active_tag_channel and command_word not in COMMAND_HANDLERS:
        _report_if_emergency(sender, text)   # goes to the group; "911 fire" must reach the admins too
        logging.info(f"User {sender} is in tag channel '{active_tag_channel}'. Rerouting message.")
        core.enqueue_command(sender, f"tagsend/{active_tag_channel}/{text}", received_at)
        return

    core.enqueue_command(sender, text, received_at)
