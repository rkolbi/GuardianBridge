"""Mesh observation and delivery history tests using an isolated SQLite database."""
import json
import sqlite3
from unittest.mock import patch, Mock
import pytest
import gb_db
from dispatcher import mesh_insights as mi

@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(gb_db.settings, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(gb_db, "_initialized", False)
    gb_db._drop_thread_conn()
    gb_db.ensure_db()
    yield
    gb_db._drop_thread_conn()

def test_history_retry_preserves_original(db):
    first = gb_db.journal_outgoing_mesh({"destinationId":"!12345678","text":"hello"})
    mi.history_event(first, "ack_timeout")
    second = gb_db.journal_outgoing_mesh({"destinationId":"!12345678","text":"hello","_history_id":first})
    mi.history_event(second, "destination_ack")
    with gb_db._conn() as c:
        rows = c.execute("SELECT * FROM mesh_delivery_history").fetchall()
        assert len(rows) == 1
        assert rows[0]["status"] == "destination_ack"
        assert [e["status"] for e in json.loads(rows[0]["events"])] == ["queued","ack_timeout","retry_queued","destination_ack"]

def test_real_meshtastic_observations_and_trace(tmp_path):
    # Other test modules replace Meshtastic with stubs in sys.modules.
    import subprocess, sys
    from pathlib import Path
    script = Path(__file__).with_name("mesh_insights_check.py")
    subprocess.run([sys.executable, "-I", "-B", str(script), str(tmp_path)], check=True)

def test_probe_excluded(db):
    jid = gb_db.journal_outgoing_mesh({"text":"probe","_probe":True})
    with gb_db._conn() as c:
        assert c.execute("SELECT 1 FROM mesh_delivery_history WHERE id=?", (jid,)).fetchone() is None

def test_late_attempt_cannot_downgrade_ack(db):
    jid = gb_db.journal_outgoing_mesh({"destinationId":"!12345678","text":"hello"})
    mi.history_event(jid, "destination_ack")
    mi.history_event(jid, "awaiting_ack")
    with gb_db._conn() as c:
        assert c.execute("SELECT status FROM mesh_delivery_history WHERE id=?", (jid,)).fetchone()[0] == "destination_ack"

def test_delivery_health_windows_and_privacy():
    import subprocess
    from pathlib import Path
    helper = Path(__file__).resolve().parents[1] / "www/map-items/mesh_insights.php"
    php = r"""
    require $argv[1];
    function gb_db() {
        static $db;
        if (!$db) {
            $db = new PDO('sqlite::memory:');
            $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
            $db->exec("CREATE TABLE mesh_observations (node_id TEXT, kind TEXT, observed REAL, data TEXT)");
            $db->exec("CREATE TABLE mesh_delivery_history (id INTEGER, status TEXT, updated REAL, events TEXT)");
            $s = $db->prepare("INSERT INTO mesh_delivery_history VALUES (?, ?, ?, '[]')");
            foreach ([[1,'destination_ack',10],[2,'relay_heard',7200],[3,'ack_timeout',90000],
                      [4,'queued',500000],[5,'queued',700000]] as [$id,$status,$age]) {
                $s->execute([$id,$status,time()-$age]);
            }
        }
        return $db;
    }
    function gb_load_subscribers() { return []; }
    function gb_load_node_statuses() { return []; }
    echo json_encode([gb_mesh_insights(true),gb_mesh_insights(false)]);
    """
    result = subprocess.run(["php", "-r", php, str(helper)], capture_output=True, text=True, check=True)
    data, restricted = json.loads(result.stdout)
    assert data["health"]["3600"]["confirmed"] == 1
    assert data["health"]["3600"]["unconfirmed"] == 0
    assert data["health"]["86400"]["unconfirmed"] == 1
    assert data["health"]["604800"]["issue"] == 1
    assert data["health"]["604800"]["pending"] == 1
    assert "history" not in restricted and "health" not in restricted
    assert data["history"][1]["outcome"][1] == "unconfirmed"
