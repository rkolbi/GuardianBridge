"""Bounded mesh observations and delivery history. All writes run off the radio reader."""
import json
import logging
import time

import gb_db

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS mesh_delivery_history (
        id INTEGER PRIMARY KEY, destination TEXT NOT NULL, body TEXT NOT NULL,
        status TEXT NOT NULL, updated REAL NOT NULL, events TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS mesh_delivery_links (journal_id INTEGER PRIMARY KEY, history_id INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS mesh_observations (
        node_id TEXT NOT NULL, kind TEXT NOT NULL, observed REAL NOT NULL,
        data TEXT NOT NULL, PRIMARY KEY(node_id, kind))""",
)

def init_schema(conn):
    for sql in SCHEMA:
        conn.execute(sql)

def history_start(conn, jid, payload, stamp):
    # Exclude private probes and auxiliary alert notifications.
    if payload.get("_probe") or payload.get("_urgent"):
        return
    origin = payload.get("_history_id")
    if isinstance(origin, int) and conn.execute("SELECT 1 FROM mesh_delivery_history WHERE id=?", (origin,)).fetchone():
        conn.execute("INSERT OR REPLACE INTO mesh_delivery_links VALUES (?,?)", (jid, origin))
        history_event(jid, "retry_queued")
        return
    event = [{"status": "queued", "at": stamp}]
    conn.execute("INSERT OR IGNORE INTO mesh_delivery_history VALUES (?, ?, ?, ?, ?, ?)",
                 (jid, str(payload.get("destinationId") or "^all"), str(payload.get("text") or ""),
                  "queued", stamp, json.dumps(event)))
    if jid % 100 == 0:
        conn.execute("DELETE FROM mesh_delivery_history WHERE id NOT IN "
                     "(SELECT id FROM mesh_delivery_history ORDER BY id DESC LIMIT 5000)")
        conn.execute("DELETE FROM mesh_delivery_links WHERE history_id NOT IN (SELECT id FROM mesh_delivery_history)")

def history_id(jid):
    if jid is None:
        return None
    with gb_db._conn() as conn:
        row = conn.execute("SELECT history_id FROM mesh_delivery_links WHERE journal_id=?", (jid,)).fetchone()
        return row[0] if row else jid

def history_event(jid, status, detail=""):
    if jid is None:
        return
    try:
        with gb_db._conn() as conn:
            jid = history_id(jid)
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT events,status FROM mesh_delivery_history WHERE id=?", (jid,)).fetchone()
            if not row:
                return
            if row["status"] == "destination_ack" and status != "destination_ack":
                return
            events = json.loads(row[0])
            stamp = time.time()
            events.append({"status": status, "at": stamp, "detail": str(detail)[:160]})
            conn.execute("UPDATE mesh_delivery_history SET status=?, updated=?, events=? WHERE id=?",
                         (status, stamp, json.dumps(events[-30:]), jid))
    except Exception:
        logging.exception("Could not record mesh delivery history")

def observation(node, kind, data):
    try:
        with gb_db._conn() as conn:
            if kind == "telemetry":
                if not conn.in_transaction:
                    conn.execute("BEGIN IMMEDIATE")
                old = conn.execute("SELECT data FROM mesh_observations WHERE node_id=? AND kind=?", (node, kind)).fetchone()
                previous = json.loads(old[0]) if old else {}
                stamps = previous.get("_observed", {})
                for key in data:
                    if key.endswith("Metrics"):
                        stamps[key] = time.time()
                previous.update(data)
                previous["_observed"] = stamps
                data = previous
            conn.execute("INSERT INTO mesh_observations VALUES (?, ?, ?, ?) "
                         "ON CONFLICT(node_id,kind) DO UPDATE SET observed=excluded.observed,data=excluded.data",
                         (node, kind, time.time(), json.dumps(data, allow_nan=False)))
    except Exception:
        logging.exception("Could not save mesh observation")

def handle_packet(node, port, payload):
    from google.protobuf.json_format import MessageToDict
    from meshtastic.protobuf import mesh_pb2, telemetry_pb2
    types = {"TELEMETRY_APP": telemetry_pb2.Telemetry,
             "NEIGHBORINFO_APP": mesh_pb2.NeighborInfo,
             "TRACEROUTE_APP": mesh_pb2.RouteDiscovery}
    cls = types.get(port)
    if not cls or not isinstance(payload, bytes) or len(payload) > 4096:
        return
    try:
        msg = cls()
        msg.ParseFromString(payload)
        data = MessageToDict(msg)
        kind = {"TELEMETRY_APP": "telemetry", "NEIGHBORINFO_APP": "neighbors",
                "TRACEROUTE_APP": "trace"}[port]
        if kind == "neighbors":
            # Keep the packet sender as the observer. Never trust a claimed node ID.
            data["neighbors"] = data.get("neighbors", [])[:64]
        observation(node, kind, data)
    except Exception:
        logging.exception("Invalid mesh observation from %s", node)

def request_trace(node):
    from . import core
    from meshtastic.protobuf import mesh_pb2, portnums_pb2
    import re
    if not re.fullmatch(r"![0-9a-fA-F]{8}", node):
        return False, "Invalid node ID."
    with core.radio_io_lock:
        if core.iface is None:
            return False, "Mesh radio is disconnected."
        # Persist the throttle before sending so restarts cannot create a burst.
        with gb_db._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT observed FROM mesh_observations WHERE node_id='gateway' AND kind='trace_request'").fetchone()
            now = time.time()
            if row and now - row[0] < 35:
                return False, "Wait at least 35 seconds between trace requests."
            conn.execute("INSERT OR REPLACE INTO mesh_observations VALUES ('gateway','trace_request',?, '{}')", (now,))
        core.iface.sendData(mesh_pb2.RouteDiscovery(), destinationId=node,
                            portNum=portnums_pb2.PortNum.TRACEROUTE_APP,
                            wantResponse=True)
    return True, "Trace requested. Results appear in node details if a response arrives."
