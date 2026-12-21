import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager

import settings


_init_lock = threading.Lock()
_initialized = False


def _get_conn():
    """Open a new private connection (caller closes it)."""
    conn = sqlite3.connect(settings.DB_PATH, timeout=5, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


# One reusable connection per thread. Opening a connection (plus PRAGMAs) for every
# query was the dispatcher's main DB overhead. The cached connection is replaced if
# DB_PATH changes, if the database file is replaced (different inode), or after any
# error, so a broken handle is never reused.
_thread_state = threading.local()


def _db_file_identity(path):
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _drop_thread_conn():
    conn = getattr(_thread_state, "conn", None)
    _thread_state.conn = None
    _thread_state.key = None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def _thread_conn():
    path = settings.DB_PATH
    key = (path, _db_file_identity(path))
    conn = getattr(_thread_state, "conn", None)
    if conn is None or getattr(_thread_state, "key", None) != key or key[1] is None:
        _drop_thread_conn()
        conn = _get_conn()
        _thread_state.conn = conn
        _thread_state.key = (path, _db_file_identity(path))
    return conn


@contextmanager
def _conn():
    depth = getattr(_thread_state, "depth", 0)
    if depth > 0:
        # Nested use on the same thread joins the outer transaction; the outer block commits.
        _thread_state.depth = depth + 1
        try:
            yield _thread_state.conn
        finally:
            _thread_state.depth = depth
        return

    conn = _thread_conn()
    _thread_state.depth = 1
    try:
        yield conn
        conn.commit()
    except BaseException:
        try:
            conn.rollback()
        except Exception:
            pass
        _drop_thread_conn()
        raise
    finally:
        _thread_state.depth = 0


def init_db():
    os.makedirs(os.path.dirname(settings.DB_PATH), exist_ok=True)
    with _conn() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("BEGIN IMMEDIATE")  # serialize migrations across dispatcher and cron
        from dispatcher.mesh_insights import init_schema
        init_schema(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS subscribers (
                node_id TEXT PRIMARY KEY,
                data_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        # Change counter for subscribers. Triggers fire for every writer (dispatcher,
        # map.php, mop.php), so readers can detect any insert/update/delete reliably,
        # including deletes and multiple edits within the same second.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS gb_meta (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute("INSERT OR IGNORE INTO gb_meta (key, value) VALUES ('subscribers_rev', 0)")
        for event in ("INSERT", "UPDATE", "DELETE"):
            conn.execute(
                f"""
                CREATE TRIGGER IF NOT EXISTS subscribers_rev_{event.lower()}
                AFTER {event} ON subscribers
                BEGIN
                    UPDATE gb_meta SET value = value + 1 WHERE key = 'subscribers_rev';
                END
                """
            )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS node_status (
                node_id TEXT PRIMARY KEY,
                data_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                data_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sos_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                data_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                active INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sos_log_active ON sos_log(active)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dispatcher_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                position INTEGER NOT NULL,
                data_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_dispatcher_jobs_position ON dispatcher_jobs(position)")
        # PHP feeds use these counters for ETags and change detection. Triggers
        # cover writes from both the dispatcher and web panels, including deletes
        # and multiple writes in one second.
        for table, key in (("node_status", "node_status_rev"), ("dispatcher_jobs", "dispatcher_jobs_rev")):
            conn.execute("INSERT OR IGNORE INTO gb_meta (key, value) VALUES (?, 0)", (key,))
            for event in ("INSERT", "UPDATE", "DELETE"):
                conn.execute(
                    f"""
                    CREATE TRIGGER IF NOT EXISTS {table}_rev_{event.lower()}
                    AFTER {event} ON {table}
                    BEGIN
                        UPDATE gb_meta SET value = value + 1 WHERE key = '{key}';
                    END
                    """
                )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS outgoing_emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                data_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS outgoing_emails_quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                data_json TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS failed_dm_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                data_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS temp_groups (
                group_name TEXT PRIMARY KEY,
                members_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_activity INTEGER NOT NULL,
                locked INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_temp_groups_last_activity ON temp_groups(last_activity)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS command_receipts (
                command_id TEXT PRIMARY KEY,
                source_file TEXT NOT NULL,
                status TEXT NOT NULL,
                details_json TEXT NOT NULL,
                processed_at INTEGER NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_command_receipts_processed_at ON command_receipts(processed_at)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS command_dead_letters (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                command_id TEXT NOT NULL,
                source_file TEXT NOT NULL,
                reason TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_command_dead_letters_created_at ON command_dead_letters(created_at)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS outgoing_mesh (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                priority INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS welfare_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at INTEGER NOT NULL,
                started_by TEXT NOT NULL,
                message TEXT NOT NULL,
                closed_at INTEGER,
                closed_by TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS welfare_responses (
                check_id INTEGER NOT NULL,
                node_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                sent_at INTEGER NOT NULL,
                responded_at INTEGER,
                reminded_at INTEGER,
                PRIMARY KEY (check_id, node_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS command_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                command_id TEXT NOT NULL UNIQUE,
                source_file TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                attempt_count INTEGER NOT NULL,
                max_attempts INTEGER NOT NULL,
                available_at INTEGER NOT NULL,
                lease_until INTEGER NOT NULL,
                last_error TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                completed_at INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_command_jobs_status_available ON command_jobs(status, available_at, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_command_jobs_lease_until ON command_jobs(lease_until)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_command_jobs_updated_at ON command_jobs(updated_at)")
        # Community stock: offers and needs, reservations, stock-mode sessions, need/offer
        # match notices already sent, and the history of every change (dispatcher/stock.py).
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stock_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_node_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                description TEXT NOT NULL,
                offer_type TEXT NOT NULL DEFAULT 'share',
                location_label TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                available_until INTEGER,
                return_by INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_stock_items_status ON stock_items(kind, status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_stock_items_owner ON stock_items(owner_node_id)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stock_reservations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                stock_item_id INTEGER NOT NULL,
                reserver_node_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                reserved_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                claimed_at INTEGER,
                released_at INTEGER,
                expired_at INTEGER,
                returned_at INTEGER
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_stock_res_item ON stock_reservations(stock_item_id, status)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stock_sessions (
                node_id TEXT PRIMARY KEY,
                mode_until INTEGER NOT NULL,
                step TEXT NOT NULL DEFAULT '',
                draft_json TEXT NOT NULL DEFAULT '{}'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stock_matches (
                need_id INTEGER NOT NULL,
                offer_id INTEGER NOT NULL,
                notified_at INTEGER NOT NULL,
                PRIMARY KEY (need_id, offer_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stock_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                stock_item_id INTEGER NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_stock_events_item ON stock_events(stock_item_id)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS safety_timers (
                node_id TEXT PRIMARY KEY,
                started_at INTEGER NOT NULL,
                due_at INTEGER NOT NULL,
                minutes INTEGER NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                reminded_at INTEGER,
                overdue_at INTEGER,
                sos_at INTEGER
            )
            """
        )
        for table, column, kind in (
            ("welfare_responses", "resolved_at", "INTEGER"),
            ("welfare_responses", "resolved_by", "TEXT"),
            ("outgoing_mesh", "ack_deadline", "REAL"),
        ):
            if column not in {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_mesh_deadline ON outgoing_mesh(ack_deadline)")
        res_cols = {row["name"] for row in conn.execute("PRAGMA table_info(stock_reservations)").fetchall()}
        if "reminded_at" not in res_cols:
            conn.execute("ALTER TABLE stock_reservations ADD COLUMN reminded_at INTEGER")
        item_cols = {row["name"] for row in conn.execute("PRAGMA table_info(stock_items)").fetchall()}
        if "overdue_notified_at" not in item_cols:
            conn.execute("ALTER TABLE stock_items ADD COLUMN overdue_notified_at INTEGER")
        cols = conn.execute("PRAGMA table_info(temp_groups)").fetchall()
        col_names = {row["name"] for row in cols}
        if "locked" not in col_names:
            conn.execute("ALTER TABLE temp_groups ADD COLUMN locked INTEGER NOT NULL DEFAULT 0")


def ensure_db():
    global _initialized
    if _initialized:
        return
    with _init_lock:
        if _initialized:
            return
        init_db()
        _initialized = True


def load_subscribers_dict():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute("SELECT node_id, data_json FROM subscribers").fetchall()
    data = {}
    for row in rows:
        try:
            data[row["node_id"]] = json.loads(row["data_json"])
        except Exception:
            data[row["node_id"]] = {}
    return data


def get_subscriber(node_id, case_insensitive=False):
    ensure_db()
    node_key = str(node_id or "").strip()
    if not node_key:
        return None
    query = "SELECT data_json FROM subscribers WHERE node_id = ? LIMIT 1"
    params = (node_key,)
    if case_insensitive:
        query = "SELECT data_json FROM subscribers WHERE node_id = ? COLLATE NOCASE LIMIT 1"
    with _conn() as conn:
        row = conn.execute(query, params).fetchone()
    if not row:
        return None
    try:
        data = json.loads(row["data_json"])
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def count_subscribers():
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT COUNT(1) AS cnt FROM subscribers").fetchone()
    return int((row["cnt"] if row else 0) or 0)


def upsert_subscriber(node_id, data):
    ensure_db()
    with _conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO subscribers (node_id, data_json, updated_at) VALUES (?, ?, ?)",
            (node_id, json.dumps(data), int(time.time())),
        )


def delete_subscriber(node_id):
    ensure_db()
    with _conn() as conn:
        conn.execute("DELETE FROM subscribers WHERE node_id = ?", (node_id,))


def replace_subscribers(data):
    ensure_db()
    now = int(time.time())
    with _conn() as conn:
        conn.execute("DELETE FROM subscribers")
        for node_id, sub in data.items():
            conn.execute(
                "INSERT OR REPLACE INTO subscribers (node_id, data_json, updated_at) VALUES (?, ?, ?)",
                (node_id, json.dumps(sub), now),
            )


def modify_subscriber(node_id, mutator):
    """Atomically read-modify-write a single subscriber row.

    `mutator` receives the current stored dict (or None if absent) and returns:
      - a dict  -> stored as the new row
      - None    -> row is deleted
    Returns whatever the mutator returned.

    BEGIN IMMEDIATE takes the write lock before reading, so a concurrent edit
    from map.php/mop.php cannot be overwritten with stale data.
    """
    ensure_db()
    conn = _get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT data_json FROM subscribers WHERE node_id = ?", (node_id,)).fetchone()
        current = None
        if row:
            try:
                decoded = json.loads(row["data_json"])
                current = decoded if isinstance(decoded, dict) else {}
            except (TypeError, ValueError):
                current = {}
        result = mutator(current)
        if result is None:
            if row:
                conn.execute("DELETE FROM subscribers WHERE node_id = ?", (node_id,))
        else:
            conn.execute(
                "INSERT OR REPLACE INTO subscribers (node_id, data_json, updated_at) VALUES (?, ?, ?)",
                (node_id, json.dumps(result), int(time.time())),
            )
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_subscribers_revision():
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT value FROM gb_meta WHERE key = 'subscribers_rev'").fetchone()
    return int(row["value"]) if row else 0


def load_node_statuses_dict():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute("SELECT node_id, data_json FROM node_status").fetchall()
    data = {}
    for row in rows:
        try:
            data[row["node_id"]] = json.loads(row["data_json"])
        except Exception:
            data[row["node_id"]] = {}
    return data


def get_node_status(node_id):
    ensure_db()
    with _conn() as conn:
        row = conn.execute(
            "SELECT data_json FROM node_status WHERE node_id = ?",
            (node_id,),
        ).fetchone()
    if not row:
        return None
    try:
        return json.loads(row["data_json"])
    except Exception:
        return None


def upsert_node_status(node_id, data):
    ensure_db()
    with _conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO node_status (node_id, data_json, updated_at) VALUES (?, ?, ?)",
            (node_id, json.dumps(data), int(time.time())),
        )


def delete_node_status(node_id):
    ensure_db()
    with _conn() as conn:
        conn.execute("DELETE FROM node_status WHERE node_id = ?", (node_id,))


def replace_node_statuses(data):
    ensure_db()
    now = int(time.time())
    with _conn() as conn:
        conn.execute("DELETE FROM node_status")
        for node_id, status in data.items():
            conn.execute(
                "INSERT OR REPLACE INTO node_status (node_id, data_json, updated_at) VALUES (?, ?, ?)",
                (node_id, json.dumps(status), now),
            )


def append_chat_log(entry, max_entries=200):
    ensure_db()
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO chat_log (data_json, created_at) VALUES (?, ?)",
            (json.dumps(entry), int(time.time())),
        )
        if max_entries:
            max_rows = max(1, int(max_entries))
            newest_id = int(cur.lastrowid or 0)
            cutoff_id = newest_id - max_rows
            if cutoff_id > 0:
                conn.execute("DELETE FROM chat_log WHERE id <= ?", (cutoff_id,))


def count_active_sos_logs():
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT COUNT(1) AS cnt FROM sos_log WHERE active = 1").fetchone()
    return int((row["cnt"] if row else 0) or 0)


def get_chat_logs(after_id=0, limit=200):
    ensure_db()
    with _conn() as conn:
        last_row = conn.execute("SELECT MAX(id) AS max_id FROM chat_log").fetchone()
        last_id = int(last_row["max_id"] or 0)
        if after_id and after_id > 0:
            rows = conn.execute(
                "SELECT id, data_json FROM chat_log WHERE id > ? ORDER BY id ASC",
                (after_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, data_json FROM chat_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            rows = list(reversed(rows))
    messages = []
    for row in rows:
        try:
            data = json.loads(row["data_json"])
        except Exception:
            data = {}
        data["id"] = row["id"]
        messages.append(data)
    return messages, last_id


def load_sos_logs():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute("SELECT id, data_json, active FROM sos_log ORDER BY id ASC").fetchall()
    entries = []
    for row in rows:
        try:
            data = json.loads(row["data_json"])
        except Exception:
            data = {}
        data["id"] = row["id"]
        data["active"] = bool(row["active"])
        entries.append(data)
    return entries


def load_active_sos_logs():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute("SELECT id, data_json FROM sos_log WHERE active = 1 ORDER BY id ASC").fetchall()
    entries = []
    for row in rows:
        try:
            data = json.loads(row["data_json"])
        except Exception:
            data = {}
        data["id"] = row["id"]
        data["active"] = True
        entries.append(data)
    return entries


def mesh_message_current(scope, node_id):
    """Check the original incident, even when the same node has started a new one."""
    if not scope:
        return True
    kind, _, key = scope.partition(":")
    ensure_db()
    with _conn() as conn:
        if kind == "welfare":
            return conn.execute(
                """SELECT 1 FROM welfare_responses r JOIN welfare_checks c ON c.id = r.check_id
                   WHERE c.id = ? AND c.closed_at IS NULL AND r.node_id = ? AND r.status = 'pending'""",
                (key, node_id),
            ).fetchone() is not None
        if kind == "sos":
            return conn.execute("SELECT 1 FROM sos_log WHERE id = ? AND active = 1", (key,)).fetchone() is not None
        if kind == "sos_menu":
            rows = conn.execute("SELECT id FROM sos_log WHERE active = 1 ORDER BY id")
            return key == ",".join(str(row["id"]) for row in rows)
        if kind == "standdown":
            return conn.execute(
                """SELECT 1 FROM sos_log old WHERE old.id = ? AND old.active = 0
                   AND NOT EXISTS (SELECT 1 FROM sos_log newer WHERE newer.id > old.id
                   AND json_extract(newer.data_json, '$.node_id') = json_extract(old.data_json, '$.node_id'))""",
                (key,),
            ).fetchone() is not None
        return False


def insert_sos_log(entry):
    ensure_db()
    active = 1 if entry.get("active") else 0
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO sos_log (data_json, created_at, active) VALUES (?, ?, ?)",
            (json.dumps(entry), int(time.time()), active),
        )
        return cur.lastrowid


def update_sos_log(entry_id, entry):
    ensure_db()
    active = 1 if entry.get("active") else 0
    with _conn() as conn:
        conn.execute(
            "UPDATE sos_log SET data_json = ?, active = ? WHERE id = ?",
            (json.dumps(entry), active, entry_id),
        )
        if not active and entry.get("cleared_at") and not entry.get("drill"):
            # Preserve the original HELP timestamp and freeze already closed reports.
            conn.execute(
                """UPDATE welfare_responses SET status = 'resolved', resolved_at = ?, resolved_by = ?
                   WHERE node_id = ? AND status = 'help' AND check_id IN
                   (SELECT id FROM welfare_checks WHERE closed_at IS NULL)""",
                (int(time.time()), entry.get("cleared_by"), entry["node_id"]),
            )


def clear_sos_log():
    ensure_db()
    with _conn() as conn:
        conn.execute("DELETE FROM sos_log")


def load_dispatcher_jobs():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT position, data_json FROM dispatcher_jobs ORDER BY position ASC"
        ).fetchall()
    jobs = []
    for row in rows:
        try:
            data = json.loads(row["data_json"])
        except Exception:
            data = {}
        jobs.append(data)
    return jobs


def replace_dispatcher_jobs(jobs):
    ensure_db()
    now = int(time.time())
    with _conn() as conn:
        conn.execute("DELETE FROM dispatcher_jobs")
        for position, job in enumerate(jobs or []):
            conn.execute(
                "INSERT INTO dispatcher_jobs (position, data_json, updated_at) VALUES (?, ?, ?)",
                (position, json.dumps(job), now),
            )


def add_outgoing_email(task):
    ensure_db()
    with _conn() as conn:
        conn.execute(
            "INSERT INTO outgoing_emails (data_json, created_at) VALUES (?, ?)",
            (json.dumps(task), int(time.time())),
        )


def add_outgoing_email_quarantine(task, reason):
    ensure_db()
    with _conn() as conn:
        conn.execute(
            "INSERT INTO outgoing_emails_quarantine (data_json, reason, created_at) VALUES (?, ?, ?)",
            (json.dumps(task), reason, int(time.time())),
        )


def prune_outgoing_email_quarantine(max_rows=500):
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT COUNT(1) AS cnt FROM outgoing_emails_quarantine").fetchone()
        total = int(row["cnt"] or 0)
        if total <= max_rows:
            return
        to_delete = total - max_rows
        conn.execute(
            """
            DELETE FROM outgoing_emails_quarantine
            WHERE id IN (
                SELECT id FROM outgoing_emails_quarantine
                ORDER BY id ASC
                LIMIT ?
            )
            """,
            (to_delete,),
        )


def fetch_outgoing_emails():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id, data_json FROM outgoing_emails ORDER BY id ASC"
        ).fetchall()
    messages = []
    for row in rows:
        try:
            data = json.loads(row["data_json"])
        except Exception:
            data = {}
        data["id"] = row["id"]
        messages.append(data)
    # Stable sort: urgent alerts first, FIFO within each priority.
    messages.sort(key=lambda message: not bool(message.get("is_sos")))
    return messages


def delete_outgoing_emails(ids):
    ensure_db()
    if not ids:
        return
    with _conn() as conn:
        conn.executemany("DELETE FROM outgoing_emails WHERE id = ?", [(i,) for i in ids])


def clear_outgoing_emails():
    ensure_db()
    with _conn() as conn:
        conn.execute("DELETE FROM outgoing_emails")


def count_outgoing_emails():
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT COUNT(1) AS cnt FROM outgoing_emails").fetchone()
    return int(row["cnt"] or 0)


def add_failed_dm(message):
    ensure_db()
    with _conn() as conn:
        conn.execute(
            "INSERT INTO failed_dm_queue (data_json, created_at) VALUES (?, ?)",
            (json.dumps(message), int(time.time())),
        )


def fetch_failed_dm_queue():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id, data_json FROM failed_dm_queue ORDER BY id ASC"
        ).fetchall()
    messages = []
    for row in rows:
        try:
            data = json.loads(row["data_json"])
        except Exception:
            data = {}
        data["id"] = row["id"]
        messages.append(data)
    return messages


def fetch_failed_dm_for_node(node_id):
    ensure_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id, data_json, created_at FROM failed_dm_queue ORDER BY id ASC"
        ).fetchall()
    matched = []
    for row in rows:
        try:
            data = json.loads(row["data_json"])
        except Exception:
            data = {}
        if data.get("destination_id") == node_id:
            data["id"] = row["id"]
            data["_created_at"] = row["created_at"]  # when it (last) failed
            matched.append(data)
    return matched


def failed_dm_exists(node_id, text, scope=None):
    """True if this exact text is already queued for retry to node_id."""
    return any(m.get("text") == text and m.get("scope") == scope for m in fetch_failed_dm_for_node(node_id))


def delete_failed_dm_matching(node_id, text, scope=None):
    """Remove queued retries of this text to node_id (it was confirmed). Returns the count."""
    ids = [m["id"] for m in fetch_failed_dm_for_node(node_id) if m.get("text") == text and m.get("scope") == scope]
    delete_failed_dm(ids)
    return len(ids)


def list_failed_dm_node_ids():
    """Node IDs that currently have queued (undelivered) DMs."""
    ensure_db()
    with _conn() as conn:
        rows = conn.execute("SELECT data_json FROM failed_dm_queue").fetchall()
    node_ids = set()
    for row in rows:
        try:
            dest = json.loads(row["data_json"]).get("destination_id")
        except (TypeError, ValueError, AttributeError):
            continue
        if dest:
            node_ids.add(dest)
    return node_ids


def delete_failed_dm(ids):
    ensure_db()
    if not ids:
        return
    with _conn() as conn:
        conn.executemany("DELETE FROM failed_dm_queue WHERE id = ?", [(i,) for i in ids])


def prune_failed_dm(max_age_seconds):
    """Delete queued DMs older than max_age_seconds. Returns how many were removed."""
    ensure_db()
    cutoff = int(time.time()) - int(max_age_seconds)
    with _conn() as conn:
        cur = conn.execute("DELETE FROM failed_dm_queue WHERE created_at < ?", (cutoff,))
        return cur.rowcount or 0


def clear_failed_dm_queue():
    ensure_db()
    with _conn() as conn:
        conn.execute("DELETE FROM failed_dm_queue")


def count_failed_dm_queue():
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT COUNT(1) AS cnt FROM failed_dm_queue").fetchone()
    return int(row["cnt"] or 0)


def get_temp_group(group_name):
    ensure_db()
    with _conn() as conn:
        row = conn.execute(
            "SELECT group_name, members_json, created_at, last_activity, locked FROM temp_groups WHERE group_name = ?",
            (group_name,),
        ).fetchone()
    if not row:
        return None
    try:
        members = json.loads(row["members_json"])
        if not isinstance(members, list):
            members = []
    except Exception:
        members = []
    return {
        "group_name": row["group_name"],
        "members": members,
        "created_at": int(row["created_at"] or 0),
        "last_activity": int(row["last_activity"] or 0),
        "locked": bool(row["locked"]),
    }


def upsert_temp_group(group_name, members=None, created_at=None, last_activity=None, locked=False):
    ensure_db()
    now = int(time.time())
    members_list = members if isinstance(members, list) else []
    created = int(created_at if created_at is not None else now)
    activity = int(last_activity if last_activity is not None else now)
    locked_int = 1 if locked else 0
    with _conn() as conn:
        conn.execute(
            """
            INSERT INTO temp_groups (group_name, members_json, created_at, last_activity, locked)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(group_name) DO UPDATE SET
                members_json = excluded.members_json,
                last_activity = excluded.last_activity,
                locked = excluded.locked
            """,
            (group_name, json.dumps(members_list), created, activity, locked_int),
        )


def delete_temp_group(group_name):
    ensure_db()
    with _conn() as conn:
        conn.execute("DELETE FROM temp_groups WHERE group_name = ?", (group_name,))


def load_temp_groups():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT group_name, members_json, created_at, last_activity, locked FROM temp_groups ORDER BY group_name ASC"
        ).fetchall()
    groups = []
    for row in rows:
        try:
            members = json.loads(row["members_json"])
            if not isinstance(members, list):
                members = []
        except Exception:
            members = []
        groups.append(
            {
                "group_name": row["group_name"],
                "members": members,
                "created_at": int(row["created_at"] or 0),
                "last_activity": int(row["last_activity"] or 0),
                "locked": bool(row["locked"]),
            }
        )
    return groups


def touch_temp_group(group_name, now_ts=None):
    ensure_db()
    activity = int(now_ts if now_ts is not None else time.time())
    with _conn() as conn:
        conn.execute(
            "UPDATE temp_groups SET last_activity = ? WHERE group_name = ?",
            (activity, group_name),
        )


def add_temp_group_member(group_name, node_id, now_ts=None):
    ensure_db()
    now = int(now_ts if now_ts is not None else time.time())
    group = get_temp_group(group_name)
    if group:
        members = list(dict.fromkeys([str(m) for m in group.get("members", []) if m]))
        if node_id not in members:
            members.append(node_id)
        upsert_temp_group(
            group_name,
            members=members,
            created_at=group.get("created_at", now),
            last_activity=now,
            locked=group.get("locked", False),
        )
    else:
        upsert_temp_group(group_name, members=[node_id], created_at=now, last_activity=now, locked=False)


def remove_temp_group_member(group_name, node_id, now_ts=None):
    ensure_db()
    now = int(now_ts if now_ts is not None else time.time())
    group = get_temp_group(group_name)
    if not group:
        return
    members = [m for m in group.get("members", []) if m and m != node_id]
    upsert_temp_group(
        group_name,
        members=members,
        created_at=group.get("created_at", now),
        last_activity=now,
        locked=group.get("locked", False),
    )


def set_temp_group_locked(group_name, locked=True, now_ts=None):
    ensure_db()
    now = int(now_ts if now_ts is not None else time.time())
    group = get_temp_group(group_name)
    if not group:
        return False
    upsert_temp_group(
        group_name,
        members=group.get("members", []),
        created_at=group.get("created_at", now),
        last_activity=now,
        locked=bool(locked),
    )
    return True


def prune_expired_temp_groups(ttl_days, now_ts=None):
    ensure_db()
    try:
        ttl_days_int = int(ttl_days)
    except Exception:
        ttl_days_int = 0
    if ttl_days_int <= 0:
        return 0
    now = int(now_ts if now_ts is not None else time.time())
    cutoff = now - (ttl_days_int * 86400)
    with _conn() as conn:
        cur = conn.execute("DELETE FROM temp_groups WHERE last_activity < ?", (cutoff,))
        return int(cur.rowcount or 0)


def _normalize_command_job_statuses(statuses):
    if statuses is None:
        return None
    normalized = []
    for status in statuses:
        status_clean = str(status or "").strip().lower()
        if not status_clean:
            continue
        normalized.append(status_clean)
    if not normalized:
        return None
    return tuple(sorted(set(normalized)))


def _generate_command_id(prefix="cmd", now_ts=None):
    now = int(now_ts if now_ts is not None else time.time())
    return f"{prefix}-{now}-{os.urandom(6).hex()}"


def enqueue_command_job(
    command_data,
    source_file="",
    command_id="",
    max_attempts=5,
    available_at=None,
    now_ts=None,
    details=None,
):
    ensure_db()
    if not isinstance(command_data, dict):
        raise ValueError("command_data must be a dict")

    now = int(now_ts if now_ts is not None else time.time())
    source = str(source_file or "").strip()
    provided_id = str(command_id or command_data.get("command_id") or command_data.get("id") or "").strip()
    if not provided_id:
        provided_id = _generate_command_id("cmd", now_ts=now)
    command_id = provided_id

    attempts_max = max(1, int(max_attempts if max_attempts is not None else 5))
    available = int(available_at if available_at is not None else now)
    details_obj = details if isinstance(details, dict) else {}
    payload = dict(command_data)
    payload["command_id"] = command_id

    with _conn() as conn:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO command_jobs
            (
                command_id, source_file, payload_json, status, attempt_count, max_attempts,
                available_at, lease_until, last_error, details_json, created_at, updated_at, completed_at
            )
            VALUES (?, ?, ?, 'queued', 0, ?, ?, 0, '', ?, ?, ?, 0)
            """,
            (
                command_id,
                source,
                json.dumps(payload),
                attempts_max,
                available,
                json.dumps(details_obj),
                now,
                now,
            ),
        )
        row = conn.execute(
            """
            SELECT id, status
            FROM command_jobs
            WHERE command_id = ?
            LIMIT 1
            """,
            (command_id,),
        ).fetchone()

    return {
        "enqueued": bool(cur.rowcount == 1),
        "command_id": command_id,
        "job_id": int(row["id"] if row else 0),
        "status": str(row["status"] if row else ""),
    }


def claim_next_command_job(lease_seconds=30, now_ts=None):
    ensure_db()
    now = int(now_ts if now_ts is not None else time.time())
    lease = max(5, int(lease_seconds if lease_seconds is not None else 30))
    lease_until = now + lease

    with _conn() as conn:
        # Fast path: most polls find nothing. Check without taking the write lock.
        pending = conn.execute(
            """
            SELECT 1 FROM command_jobs
            WHERE (status = 'queued' AND available_at <= ?)
               OR (status = 'running' AND lease_until > 0 AND lease_until <= ?)
            LIMIT 1
            """,
            (now, now),
        ).fetchone()
        if not pending:
            return None
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT
                id, command_id, source_file, payload_json, status, attempt_count, max_attempts,
                available_at, lease_until, last_error, details_json, created_at, updated_at, completed_at
            FROM command_jobs
            WHERE
                (status = 'queued' AND available_at <= ?)
                OR
                (status = 'running' AND lease_until > 0 AND lease_until <= ?)
            ORDER BY id ASC
            LIMIT 1
            """,
            (now, now),
        ).fetchone()
        if not row:
            return None

        row_id = int(row["id"])
        expected_status = str(row["status"])
        if expected_status == "queued":
            cur = conn.execute(
                """
                UPDATE command_jobs
                SET
                    status = 'running',
                    attempt_count = attempt_count + 1,
                    lease_until = ?,
                    updated_at = ?
                WHERE id = ? AND status = 'queued'
                """,
                (lease_until, now, row_id),
            )
        else:
            cur = conn.execute(
                """
                UPDATE command_jobs
                SET
                    status = 'running',
                    attempt_count = attempt_count + 1,
                    lease_until = ?,
                    updated_at = ?
                WHERE id = ? AND status = 'running' AND lease_until <= ?
                """,
                (lease_until, now, row_id, now),
            )
        if cur.rowcount != 1:
            return None

        claimed = conn.execute(
            """
            SELECT
                id, command_id, source_file, payload_json, status, attempt_count, max_attempts,
                available_at, lease_until, last_error, details_json, created_at, updated_at, completed_at
            FROM command_jobs
            WHERE id = ?
            LIMIT 1
            """,
            (row_id,),
        ).fetchone()

    if not claimed:
        return None

    try:
        payload = json.loads(claimed["payload_json"])
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        payload = {}
    try:
        details = json.loads(claimed["details_json"])
        if not isinstance(details, dict):
            details = {}
    except Exception:
        details = {}

    return {
        "id": int(claimed["id"]),
        "command_id": str(claimed["command_id"]),
        "source_file": str(claimed["source_file"]),
        "payload": payload,
        "status": str(claimed["status"]),
        "attempt_count": int(claimed["attempt_count"] or 0),
        "max_attempts": int(claimed["max_attempts"] or 0),
        "available_at": int(claimed["available_at"] or 0),
        "lease_until": int(claimed["lease_until"] or 0),
        "last_error": str(claimed["last_error"] or ""),
        "details": details,
        "created_at": int(claimed["created_at"] or 0),
        "updated_at": int(claimed["updated_at"] or 0),
        "completed_at": int(claimed["completed_at"] or 0),
    }


def mark_command_job_succeeded(job_id, details=None, now_ts=None):
    ensure_db()
    now = int(now_ts if now_ts is not None else time.time())
    details_obj = details if isinstance(details, dict) else {}
    with _conn() as conn:
        cur = conn.execute(
            """
            UPDATE command_jobs
            SET
                status = 'succeeded',
                lease_until = 0,
                last_error = '',
                details_json = ?,
                updated_at = ?,
                completed_at = ?
            WHERE id = ?
            """,
            (json.dumps(details_obj), now, now, int(job_id)),
        )
    return bool(cur.rowcount == 1)


def mark_command_job_retry(job_id, retry_delay_seconds=5, error_message="", details=None, now_ts=None):
    ensure_db()
    now = int(now_ts if now_ts is not None else time.time())
    delay = max(1, int(retry_delay_seconds if retry_delay_seconds is not None else 5))
    available = now + delay
    details_obj = details if isinstance(details, dict) else {}
    with _conn() as conn:
        cur = conn.execute(
            """
            UPDATE command_jobs
            SET
                status = 'queued',
                available_at = ?,
                lease_until = 0,
                last_error = ?,
                details_json = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                available,
                str(error_message or "")[:1000],
                json.dumps(details_obj),
                now,
                int(job_id),
            ),
        )
    return bool(cur.rowcount == 1)


def mark_command_job_failed(job_id, error_message="", details=None, now_ts=None):
    ensure_db()
    now = int(now_ts if now_ts is not None else time.time())
    details_obj = details if isinstance(details, dict) else {}
    with _conn() as conn:
        cur = conn.execute(
            """
            UPDATE command_jobs
            SET
                status = 'failed',
                lease_until = 0,
                available_at = ?,
                last_error = ?,
                details_json = ?,
                updated_at = ?,
                completed_at = ?
            WHERE id = ?
            """,
            (
                now,
                str(error_message or "")[:1000],
                json.dumps(details_obj),
                now,
                now,
                int(job_id),
            ),
        )
    return bool(cur.rowcount == 1)


def list_command_jobs(statuses=None, limit=100):
    ensure_db()
    status_values = _normalize_command_job_statuses(statuses)
    limit_int = max(1, min(5000, int(limit)))
    query = """
        SELECT
            id, command_id, source_file, payload_json, status, attempt_count, max_attempts,
            available_at, lease_until, last_error, details_json, created_at, updated_at, completed_at
        FROM command_jobs
    """
    params = []
    if status_values:
        placeholders = ",".join("?" for _ in status_values)
        query += f" WHERE status IN ({placeholders})"
        params.extend(status_values)
    query += " ORDER BY id ASC LIMIT ?"
    params.append(limit_int)

    with _conn() as conn:
        rows = conn.execute(query, tuple(params)).fetchall()

    jobs = []
    for row in rows:
        try:
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                payload = {}
        except Exception:
            payload = {}
        try:
            details = json.loads(row["details_json"])
            if not isinstance(details, dict):
                details = {}
        except Exception:
            details = {}
        jobs.append(
            {
                "id": int(row["id"] or 0),
                "command_id": str(row["command_id"] or ""),
                "source_file": str(row["source_file"] or ""),
                "payload": payload,
                "status": str(row["status"] or ""),
                "attempt_count": int(row["attempt_count"] or 0),
                "max_attempts": int(row["max_attempts"] or 0),
                "available_at": int(row["available_at"] or 0),
                "lease_until": int(row["lease_until"] or 0),
                "last_error": str(row["last_error"] or ""),
                "details": details,
                "created_at": int(row["created_at"] or 0),
                "updated_at": int(row["updated_at"] or 0),
                "completed_at": int(row["completed_at"] or 0),
            }
        )
    return jobs


def count_command_jobs(statuses=None):
    ensure_db()
    status_values = _normalize_command_job_statuses(statuses)
    query = "SELECT COUNT(1) AS cnt FROM command_jobs"
    params = []
    if status_values:
        placeholders = ",".join("?" for _ in status_values)
        query += f" WHERE status IN ({placeholders})"
        params.extend(status_values)
    with _conn() as conn:
        row = conn.execute(query, tuple(params)).fetchone()
    return int((row["cnt"] if row else 0) or 0)


def oldest_command_job_age(statuses=None, now_ts=None):
    ensure_db()
    now = int(now_ts if now_ts is not None else time.time())
    status_values = _normalize_command_job_statuses(statuses)
    query = "SELECT MIN(created_at) AS oldest_ts FROM command_jobs"
    params = []
    if status_values:
        placeholders = ",".join("?" for _ in status_values)
        query += f" WHERE status IN ({placeholders})"
        params.extend(status_values)
    with _conn() as conn:
        row = conn.execute(query, tuple(params)).fetchone()
    oldest_ts = int((row["oldest_ts"] if row and row["oldest_ts"] is not None else 0) or 0)
    if oldest_ts <= 0:
        return None
    return max(0, now - oldest_ts)


def prune_command_jobs(retention_hours=168, now_ts=None):
    ensure_db()
    try:
        retention_int = int(retention_hours)
    except Exception:
        retention_int = 0
    if retention_int <= 0:
        return 0
    now = int(now_ts if now_ts is not None else time.time())
    cutoff = now - (retention_int * 3600)
    with _conn() as conn:
        cur = conn.execute(
            """
            DELETE FROM command_jobs
            WHERE status IN ('succeeded', 'failed') AND updated_at < ?
            """,
            (cutoff,),
        )
        return int(cur.rowcount or 0)


def get_command_receipt(command_id):
    ensure_db()
    command_id = str(command_id or "").strip()
    if not command_id:
        return None
    with _conn() as conn:
        row = conn.execute(
            """
            SELECT command_id, source_file, status, details_json, processed_at
            FROM command_receipts
            WHERE command_id = ?
            """,
            (command_id,),
        ).fetchone()
    if not row:
        return None
    try:
        details = json.loads(row["details_json"])
        if not isinstance(details, dict):
            details = {}
    except Exception:
        details = {}
    return {
        "command_id": row["command_id"],
        "source_file": row["source_file"],
        "status": row["status"],
        "details": details,
        "processed_at": int(row["processed_at"] or 0),
    }


def has_command_receipt(command_id, statuses=None):
    receipt = get_command_receipt(command_id)
    if not receipt:
        return False
    if statuses is None:
        return True
    allowed = {str(s).strip().lower() for s in statuses if str(s).strip()}
    if not allowed:
        return True
    return str(receipt.get("status", "")).strip().lower() in allowed


def upsert_command_receipt(command_id, source_file="", status="processed", details=None, processed_at=None):
    ensure_db()
    command_id = str(command_id or "").strip()
    if not command_id:
        return False
    source_file = str(source_file or "").strip()
    status = str(status or "processed").strip() or "processed"
    details_obj = details if isinstance(details, dict) else {}
    when = int(processed_at if processed_at is not None else time.time())
    with _conn() as conn:
        conn.execute(
            """
            INSERT INTO command_receipts (command_id, source_file, status, details_json, processed_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(command_id) DO UPDATE SET
                source_file = excluded.source_file,
                status = excluded.status,
                details_json = excluded.details_json,
                processed_at = excluded.processed_at
            """,
            (command_id, source_file, status, json.dumps(details_obj), when),
        )
    return True


def prune_command_receipts(ttl_hours=72, now_ts=None):
    ensure_db()
    try:
        ttl_hours_int = int(ttl_hours)
    except Exception:
        ttl_hours_int = 0
    if ttl_hours_int <= 0:
        return 0
    now = int(now_ts if now_ts is not None else time.time())
    cutoff = now - (ttl_hours_int * 3600)
    with _conn() as conn:
        cur = conn.execute("DELETE FROM command_receipts WHERE processed_at < ?", (cutoff,))
        return int(cur.rowcount or 0)


def add_command_dead_letter(command_id, source_file, reason, details=None, created_at=None):
    ensure_db()
    command_id = str(command_id or "").strip() or "unknown"
    source_file = str(source_file or "").strip()
    reason = str(reason or "").strip() or "unknown"
    details_obj = details if isinstance(details, dict) else {}
    when = int(created_at if created_at is not None else time.time())
    with _conn() as conn:
        conn.execute(
            """
            INSERT INTO command_dead_letters (command_id, source_file, reason, details_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (command_id, source_file, reason, json.dumps(details_obj), when),
        )


def count_command_dead_letters():
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT COUNT(1) AS cnt FROM command_dead_letters").fetchone()
    return int((row["cnt"] if row else 0) or 0)


def create_db_backup(output_dir, filename_prefix="guardianbridge_db", now_ts=None, retries=5):
    ensure_db()
    os.makedirs(output_dir, exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime(now_ts or time.time()))
    filename = f"{filename_prefix}_{timestamp}.db"
    backup_path = os.path.join(output_dir, filename)
    if os.path.exists(backup_path):
        os.remove(backup_path)

    last_error = None
    attempts = max(1, int(retries))
    for attempt in range(attempts):
        src_conn = None
        dst_conn = None
        try:
            src_conn = sqlite3.connect(settings.DB_PATH, timeout=15, check_same_thread=False)
            src_conn.execute("PRAGMA busy_timeout=15000")
            dst_conn = sqlite3.connect(backup_path, timeout=15, check_same_thread=False)
            dst_conn.execute("PRAGMA busy_timeout=15000")
            with dst_conn:
                src_conn.backup(dst_conn)
            # Make the backup a single self-contained file (no -wal/-shm side files).
            dst_conn.execute("PRAGMA journal_mode=DELETE")
            try:
                # Personal data: readable by the service and web panel group only.
                os.chmod(backup_path, 0o640)
            except OSError:
                pass
            return backup_path
        except sqlite3.OperationalError as exc:
            last_error = exc
            if "locked" in str(exc).lower() and attempt < (attempts - 1):
                time.sleep(0.25 * (attempt + 1))
                continue
            raise
        finally:
            if dst_conn is not None:
                dst_conn.close()
            if src_conn is not None:
                src_conn.close()

    raise RuntimeError(f"Unable to create DB backup: {last_error}")


def vacuum_database(retries=5):
    ensure_db()
    attempts = max(1, int(retries))
    last_error = None
    for attempt in range(attempts):
        try:
            with _conn() as conn:
                conn.execute("VACUUM")
            return True
        except sqlite3.OperationalError as exc:
            last_error = exc
            if "locked" in str(exc).lower() and attempt < (attempts - 1):
                time.sleep(0.25 * (attempt + 1))
                continue
            raise
    raise RuntimeError(f"Unable to vacuum database: {last_error}")


def restore_database_from_backup(source_db_path, retries=5):
    ensure_db()
    source = os.path.abspath(str(source_db_path or ""))
    if not source or not os.path.isfile(source):
        raise FileNotFoundError(f"Backup file not found: {source_db_path}")

    attempts = max(1, int(retries))
    last_error = None
    for attempt in range(attempts):
        src_conn = None
        dst_conn = None
        try:
            src_conn = sqlite3.connect(source, timeout=20, check_same_thread=False)
            src_conn.execute("PRAGMA busy_timeout=20000")
            dst_conn = sqlite3.connect(settings.DB_PATH, timeout=20, check_same_thread=False)
            dst_conn.execute("PRAGMA busy_timeout=20000")
            dst_conn.execute("PRAGMA foreign_keys=OFF")
            with dst_conn:
                src_conn.backup(dst_conn)
                dst_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            dst_conn.execute("PRAGMA foreign_keys=ON")
            # Restoring an older backup can remove columns added by this version.
            init_db()
            return True
        except sqlite3.OperationalError as exc:
            last_error = exc
            if "locked" in str(exc).lower() and attempt < (attempts - 1):
                time.sleep(0.5 * (attempt + 1))
                continue
            raise
        finally:
            if dst_conn is not None:
                dst_conn.close()
            if src_conn is not None:
                src_conn.close()

    raise RuntimeError(f"Unable to restore database from backup: {last_error}")


# --- welfare checks ---------------------------------------------------------------

WELFARE_STATUSES = ("pending", "ok", "help")


def create_welfare_check(started_by, message, node_ids, now_ts=None):
    """Open a welfare check for the given nodes. Returns the new check id.

    Any check still open is closed first, so there is only ever one open check.
    """
    ensure_db()
    now_ts = int(now_ts if now_ts is not None else time.time())
    with _conn() as conn:
        conn.execute(
            "UPDATE welfare_checks SET closed_at = ?, closed_by = ? WHERE closed_at IS NULL",
            (now_ts, "superseded"),
        )
        cur = conn.execute(
            "INSERT INTO welfare_checks (started_at, started_by, message) VALUES (?, ?, ?)",
            (now_ts, str(started_by), str(message)),
        )
        check_id = cur.lastrowid
        conn.executemany(
            "INSERT OR IGNORE INTO welfare_responses (check_id, node_id, status, sent_at) VALUES (?, ?, 'pending', ?)",
            [(check_id, str(n), now_ts) for n in node_ids],
        )
    return check_id


def get_open_welfare_check():
    ensure_db()
    with _conn() as conn:
        row = conn.execute(
            "SELECT * FROM welfare_checks WHERE closed_at IS NULL ORDER BY id DESC LIMIT 1"
        ).fetchone()
    return dict(row) if row else None


def get_latest_welfare_check():
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT * FROM welfare_checks ORDER BY id DESC LIMIT 1").fetchone()
    return dict(row) if row else None


def list_welfare_responses(check_id):
    ensure_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT * FROM welfare_responses WHERE check_id = ? ORDER BY node_id", (int(check_id),)
        ).fetchall()
    return [dict(r) for r in rows]


def get_welfare_response(check_id, node_id):
    ensure_db()
    with _conn() as conn:
        row = conn.execute(
            "SELECT * FROM welfare_responses WHERE check_id = ? AND node_id = ?", (int(check_id), str(node_id))
        ).fetchone()
    return dict(row) if row else None


def set_welfare_response(check_id, node_id, status, now_ts=None):
    """Record an answer. 'help' always wins; 'ok' never overwrites 'help'. Returns True if changed."""
    if status not in WELFARE_STATUSES:
        raise ValueError(f"invalid welfare status {status!r}")
    ensure_db()
    now_ts = int(now_ts if now_ts is not None else time.time())
    with _conn() as conn:
        if status == "help":
            cur = conn.execute(
                "UPDATE welfare_responses SET status = 'help', resolved_at = NULL, resolved_by = NULL, responded_at = ? WHERE check_id = ? AND node_id = ? AND status != 'help' AND check_id IN (SELECT id FROM welfare_checks WHERE closed_at IS NULL)",
                (now_ts, int(check_id), str(node_id)),
            )
        else:
            cur = conn.execute(
                "UPDATE welfare_responses SET status = ?, responded_at = ? WHERE check_id = ? AND node_id = ? AND status = 'pending' AND check_id IN (SELECT id FROM welfare_checks WHERE closed_at IS NULL)",
                (status, now_ts, int(check_id), str(node_id)),
            )
        return cur.rowcount > 0


def mark_welfare_reminded(check_id, node_ids, now_ts=None):
    ensure_db()
    now_ts = int(now_ts if now_ts is not None else time.time())
    with _conn() as conn:
        conn.executemany(
            "UPDATE welfare_responses SET reminded_at = ? WHERE check_id = ? AND node_id = ? AND status = 'pending' AND check_id IN (SELECT id FROM welfare_checks WHERE closed_at IS NULL)",
            [(now_ts, int(check_id), str(n)) for n in node_ids],
        )


# --- safety timers (dispatcher/safety_timer.py): "check on me in N minutes" -------------------

SAFETY_TIMER_MARKS = ("reminded_at", "overdue_at", "sos_at")


def set_safety_timer(node_id, minutes, note="", now_ts=None):
    """Start (or restart) a member's safety timer. Returns the due time (Unix seconds)."""
    ensure_db()
    now_ts = int(now_ts if now_ts is not None else time.time())
    due = now_ts + int(minutes) * 60
    with _conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO safety_timers (node_id, started_at, due_at, minutes, note) VALUES (?, ?, ?, ?, ?)",
            (str(node_id), now_ts, due, int(minutes), str(note or "")[:200]),
        )
    return due


def get_safety_timer(node_id):
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT * FROM safety_timers WHERE node_id = ?", (str(node_id),)).fetchone()
    return dict(row) if row else None


def list_safety_timers():
    ensure_db()
    with _conn() as conn:
        rows = conn.execute("SELECT * FROM safety_timers ORDER BY due_at").fetchall()
    return [dict(r) for r in rows]


def end_safety_timer(node_id):
    """Remove a member's timer. Returns True if one was running."""
    ensure_db()
    with _conn() as conn:
        return conn.execute("DELETE FROM safety_timers WHERE node_id = ?", (str(node_id),)).rowcount > 0


def mark_safety_timer(node_id, field, started_at, now_ts=None):
    """Record a step (reminded_at, overdue_at, sos_at) once, for this run of the timer only.
    Returns True if this call recorded it (False: done already, or the timer was restarted/ended)."""
    if field not in SAFETY_TIMER_MARKS:
        raise ValueError(f"invalid safety timer field {field!r}")
    ensure_db()
    now_ts = int(now_ts if now_ts is not None else time.time())
    with _conn() as conn:
        return conn.execute(
            f"UPDATE safety_timers SET {field} = ? WHERE node_id = ? AND started_at = ? AND {field} IS NULL",
            (now_ts, str(node_id), int(started_at)),
        ).rowcount > 0


def claim_safety_timer_sos(node_id, started_at, now_ts, retry_after):
    """Claim this run of the timer for an SOS attempt: sos_at is when the last attempt began. A
    claim older than retry_after seconds while the timer still exists means that attempt never
    finished (it failed, or the dispatcher stopped mid-way): it can be claimed again.
    Returns True if this call claimed it (False: claimed recently, ended, or restarted)."""
    ensure_db()
    now_ts = int(now_ts)
    with _conn() as conn:
        return conn.execute(
            "UPDATE safety_timers SET sos_at = ? WHERE node_id = ? AND started_at = ? "
            "AND (sos_at IS NULL OR sos_at <= ?)",
            (now_ts, str(node_id), int(started_at), now_ts - int(retry_after)),
        ).rowcount > 0


def safety_timer_run_exists(node_id, started_at):
    ensure_db()
    with _conn() as conn:
        return conn.execute("SELECT 1 FROM safety_timers WHERE node_id = ? AND started_at = ?",
                            (str(node_id), int(started_at))).fetchone() is not None


def node_has_active_sos(node_id):
    """An open (saved) SOS from this node, by the database (not the in-memory set)."""
    ensure_db()
    with _conn() as conn:
        return conn.execute("SELECT 1 FROM sos_log WHERE active = 1 AND json_extract(data_json, '$.node_id') = ?",
                            (str(node_id),)).fetchone() is not None


def end_safety_timer_run(node_id, started_at):
    """Remove this run of a member's timer only (not one they started since)."""
    ensure_db()
    with _conn() as conn:
        return conn.execute("DELETE FROM safety_timers WHERE node_id = ? AND started_at = ?",
                            (str(node_id), int(started_at))).rowcount > 0


def close_welfare_check(check_id, closed_by, now_ts=None):
    ensure_db()
    now_ts = int(now_ts if now_ts is not None else time.time())
    with _conn() as conn:
        cur = conn.execute(
            "UPDATE welfare_checks SET closed_at = ?, closed_by = ? WHERE id = ? AND closed_at IS NULL",
            (now_ts, str(closed_by), int(check_id)),
        )
        return cur.rowcount > 0


# --- outgoing mesh message journal ---------------------------------------------------
# Every queued radio message is written here and removed once it has been handled, so
# messages still waiting when the dispatcher stops are sent after it restarts.

@contextmanager
def write_transaction():
    """Nested database helpers share one immediate SQLite transaction. Used inside another
    transaction on the same thread it joins that one (BEGIN twice is an SQLite error)."""
    ensure_db()
    with _conn() as conn:
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        yield


retry_transfer = write_transaction


def journal_outgoing_mesh(payload, priority=False, created_at=None):
    ensure_db()
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO outgoing_mesh (priority, payload_json, created_at) VALUES (?, ?, ?)",
            (1 if priority else 0, json.dumps(payload), float(created_at if created_at is not None else time.time())),
        )
        jid = cur.lastrowid
        from dispatcher.mesh_insights import history_start
        history_start(conn, jid, payload, float(created_at if created_at is not None else time.time()))
        return jid


def delete_outgoing_mesh(journal_id):
    ensure_db()
    with _conn() as conn:
        conn.execute("DELETE FROM outgoing_mesh WHERE id = ?", (int(journal_id),))


def mark_awaiting_ack(journal_id, deadline):
    ensure_db()
    with _conn() as conn:
        conn.execute("UPDATE outgoing_mesh SET ack_deadline = ? WHERE id = ?", (deadline, journal_id))


def set_mesh_packet_id(journal_id, packet_id):
    """Store the radio packet id with a message awaiting its ACK (kept across restarts)."""
    ensure_db()
    with _conn() as conn:
        conn.execute(
            "UPDATE outgoing_mesh SET payload_json = json_set(payload_json, '$._packet_id', ?) WHERE id = ?",
            (int(packet_id), int(journal_id)),
        )


def journal_contains(journal_id):
    ensure_db()
    with _conn() as conn:
        return conn.execute("SELECT 1 FROM outgoing_mesh WHERE id = ?", (journal_id,)).fetchone() is not None


def mesh_ack_count():
    ensure_db()
    with _conn() as conn:
        return conn.execute("SELECT COUNT(*) FROM outgoing_mesh WHERE ack_deadline IS NOT NULL").fetchone()[0]


def expired_mesh_acks(now):
    ensure_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id, payload_json FROM outgoing_mesh WHERE ack_deadline <= ? ORDER BY ack_deadline LIMIT 100",
            (now,),
        ).fetchall()
    return [(row["id"], json.loads(row["payload_json"])) for row in rows]


def load_outgoing_mesh():
    """All journaled messages, priority first, oldest first."""
    ensure_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id, priority, payload_json, created_at, ack_deadline FROM outgoing_mesh ORDER BY priority DESC, id ASC"
        ).fetchall()
    out = []
    for r in rows:
        try:
            payload = json.loads(r["payload_json"])
        except (TypeError, ValueError):
            payload = None
        out.append({"id": r["id"], "priority": bool(r["priority"]), "payload": payload, "ack_deadline": r["ack_deadline"], "created_at": r["created_at"]})
    return out


def count_outgoing_mesh():
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT COUNT(1) AS cnt FROM outgoing_mesh").fetchone()
    return int((row["cnt"] if row else 0) or 0)


def oldest_outgoing_email_ts():
    """created_at (epoch seconds) of the oldest email still waiting to be sent, or None."""
    ensure_db()
    with _conn() as conn:
        row = conn.execute("SELECT MIN(created_at) AS ts FROM outgoing_emails").fetchone()
    return row["ts"] if row and row["ts"] is not None else None
