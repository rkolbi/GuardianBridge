"""Exercise the real Meshtastic protobufs in a clean interpreter."""
import json
import sys
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gb_db
from dispatcher import mesh_insights as mi, core
from meshtastic.protobuf import mesh_pb2, telemetry_pb2

gb_db.settings.DB_PATH = str(Path(sys.argv[1]) / "real.db")
gb_db.ensure_db()
t = telemetry_pb2.Telemetry()
t.device_metrics.battery_level = 75
mi.handle_packet("!12345678", "TELEMETRY_APP", t.SerializeToString())
env = telemetry_pb2.Telemetry()
env.environment_metrics.temperature = 21.5
mi.handle_packet("!12345678", "TELEMETRY_APP", env.SerializeToString())
n = mesh_pb2.NeighborInfo()
n.neighbors.add(node_id=0x12345679, snr=3.5)
mi.handle_packet("!12345678", "NEIGHBORINFO_APP", n.SerializeToString())
with gb_db._conn() as c:
    rows = {r["kind"]:json.loads(r["data"]) for r in c.execute("SELECT * FROM mesh_observations")}
assert rows["telemetry"]["deviceMetrics"]["batteryLevel"] == 75
assert rows["telemetry"]["environmentMetrics"]["temperature"] == 21.5
assert "deviceMetrics" in rows["telemetry"]["_observed"]
assert rows["neighbors"]["neighbors"][0]["nodeId"] == 0x12345679
radio = Mock()
with patch.object(core, "iface", radio):
    assert not mi.request_trace("invalid")[0]
    assert mi.request_trace("!12345678")[0]
    assert not mi.request_trace("!12345679")[0]
    assert radio.sendData.call_count == 1
gb_db._drop_thread_conn()
