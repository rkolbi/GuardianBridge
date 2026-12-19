"""Run by tests/test_radio.py in a separate process with the REAL meshtastic protobufs
(the other tests replace meshtastic with stand-ins). Prints one JSON line of results."""
import atexit
import json
import os
import stat
import sys
import shutil
import tempfile
import time

repo = sys.argv[1]
sys.path.insert(0, repo)
tmp = tempfile.mkdtemp(prefix="gb-radio-test-")
atexit.register(shutil.rmtree, tmp, True)
import settings  # noqa: E402

# settings paths point at the live install: redirect everything this test touches.
settings.DATA_DIR = os.path.join(tmp, "data")
settings.AUTO_BACKUP_DIR = os.path.join(tmp, "AutoBackUp")
os.makedirs(settings.DATA_DIR)
os.makedirs(settings.AUTO_BACKUP_DIR)

from meshtastic.protobuf import channel_pb2, localonly_pb2, mesh_pb2  # noqa: E402

from dispatcher import core, radio  # noqa: E402

assert radio.RADIO_STATUS_FILE.startswith(tmp), "status file must not be the live one"


class FakeNode:
    def __init__(self):
        self.localConfig = localonly_pb2.LocalConfig()
        self.moduleConfig = localonly_pb2.LocalModuleConfig()
        self.localConfig.lora.hop_limit = 5
        self.localConfig.lora.tx_enabled = True
        self.localConfig.lora.region = 1
        self.localConfig.security.serial_enabled = True
        self.localConfig.security.private_key = b"\x11" * 32
        self.localConfig.security.public_key = b"\x22" * 32
        primary = channel_pb2.Channel(index=0, role=channel_pb2.Channel.Role.PRIMARY)
        primary.settings.psk = b"\x01"
        secondary = channel_pb2.Channel(index=1, role=channel_pb2.Channel.Role.DISABLED)
        self.channels = [primary, secondary]
        self.writes = []

    def writeConfig(self, name):
        self.writes.append(("config", name))

    def writeChannel(self, i):
        self.writes.append(("channel", i))

    def beginSettingsTransaction(self):
        self.writes.append(("begin",))

    def commitSettingsTransaction(self):
        self.writes.append(("commit",))

    def setOwner(self, long_name=None, short_name=None):
        self.writes.append(("owner", long_name, short_name))
        self.owner = (long_name, short_name)

    def setFixedPosition(self, lat, lon, alt):
        self.writes.append(("position", lat, lon, alt))

    def removeFixedPosition(self):
        self.writes.append(("position_removed",))

    def reboot(self, secs=10):
        self.writes.append(("reboot", secs))


class FakeIface:
    def __init__(self):
        self.localNode = FakeNode()
        self.localNode.owner = ("Server 0001", "0001")
        self.metadata = mesh_pb2.DeviceMetadata(firmware_version="2.5.20.4c97351")

    def getLongName(self):
        return self.localNode.owner[0]

    def getShortName(self):
        return self.localNode.owner[1]

    def getMyNodeInfo(self):
        return {"user": {"hwModel": "HELTEC_V2_1"}, "position": {"latitude": 40.7, "longitude": -74.0}}


notices = []
radio._notify = lambda code, text: notices.append(code)
core.iface = FakeIface()
core.gateway_node_id = "!f00d0001"
core.lora_preset_name = "LONG_SLOW"
node = core.iface.localNode
out = {}


def refused(fn, *args):
    try:
        fn(*args)
    except radio.RadioChangeRefused as e:
        return str(e)
    return None


# status for MAP: no private key, schema with enum options
status = radio.build_status()
out["status_connected"] = status["connected"]
out["status_has_private_key"] = "private_key" in json.dumps(status["config"]["security"])
out["status_public_key"] = "public_key" in status["config"]["security"]
lora_schema = {f["name"]: f for f in status["schema"]["config"]["lora"]}
out["modem_preset_options"] = "LONG_FAST" in lora_schema["modem_preset"].get("options", [])
out["channels"] = len(status["channels"])
radio.export_radio_status(force=True)
out["status_file_mode"] = oct(stat.S_IMODE(os.stat(radio.RADIO_STATUS_FILE).st_mode))

# a LoRa change: written, backed up first (0600), undo window started
msg = radio.apply_section("config", "lora", {"hop_limit": 3}, "tester")
out["lora_applied"] = node.localConfig.lora.hop_limit == 3 and ("config", "lora") in node.writes
out["lora_msg_mentions_undo"] = "Auto-undo" in msg
backups = radio.list_backups()
out["backup_made"] = len(backups) == 1
out["backup_mode"] = oct(stat.S_IMODE(os.stat(os.path.join(settings.AUTO_BACKUP_DIR, backups[0])).st_mode))
out["backup_has_old_hop_limit"] = json.load(open(os.path.join(settings.AUTO_BACKUP_DIR, backups[0])))["config"]["lora"]["hop_limit"] == 5
out["undo_pending"] = radio.pending_undo() is not None
out["second_mesh_change_refused"] = refused(radio.apply_section, "config", "lora", {"hop_limit": 4}, "tester")

# window passes, no other radio heard: restored to hop_limit 5
core.last_radio_rx_ts = None
node.writes.clear()
out["undo_result"] = radio.check_undo(now=time.time() + radio.UNDO_WINDOW_SECONDS + 1)
out["undo_restored"] = node.localConfig.lora.hop_limit == 5 and ("config", "lora") in node.writes
out["undo_in_transaction"] = node.writes[0] == ("begin",) and ("commit",) in node.writes
out["undo_notified"] = "radio_undone" in notices
out["undo_cleared"] = radio.pending_undo() is None

# again, but other radios heard after the change: kept
radio.apply_section("config", "lora", {"hop_limit": 3}, "tester")
core.last_radio_rx_ts = time.time() + 5
out["heard_result"] = radio.check_undo(now=time.time() + radio.UNDO_WINDOW_SECONDS + 10)
out["heard_kept"] = node.localConfig.lora.hop_limit == 3

# Keep button
radio.apply_section("config", "device", {"node_info_broadcast_secs": 7200}, "tester")
out["keep"] = radio.keep_change("tester")
out["keep_cleared"] = radio.pending_undo() is None

# lockout guards: nothing written
node.writes.clear()
out["refuse_serial_off"] = refused(radio.apply_section, "config", "security", {"serial_enabled": False}, "t")
out["refuse_managed"] = refused(radio.apply_section, "config", "security", {"is_managed": True}, "t")
out["refuse_power_saving"] = refused(radio.apply_section, "config", "power", {"is_power_saving": True}, "t")
out["refuse_tx_off"] = refused(radio.apply_section, "config", "lora", {"tx_enabled": False}, "t")
out["refuse_serial_module_console"] = refused(radio.apply_section, "module", "serial", {"enabled": True}, "t")
out["refuse_bad_enum"] = refused(radio.apply_section, "config", "lora", {"modem_preset": "WARP_SPEED"}, "t")
out["refuse_unknown_section"] = refused(radio.apply_section, "config", "sessionkey", {}, "t")
out["nothing_written_when_refused"] = node.writes == []
out["no_undo_after_refusals"] = radio.pending_undo() is None

# private key can't be set from MAP
radio.apply_section("config", "security", {"private_key": "AAAA", "debug_log_api_enabled": True}, "t")
out["private_key_unchanged"] = node.localConfig.security.private_key == b"\x11" * 32
radio.keep_change("t")

# module change: applied, no auto-undo
out["module_msg"] = radio.apply_section("module", "telemetry", {"device_update_interval": 1800}, "t")
out["module_no_undo"] = radio.pending_undo() is None

# channels
out["refuse_primary_demote"] = refused(radio.apply_channel, 0, {"role": "SECONDARY"}, "t")
out["refuse_bad_psk"] = refused(radio.apply_channel, 1, {"role": "SECONDARY", "settings": {"psk": "AAEC"}}, "t")
radio.apply_channel(1, {"role": "SECONDARY", "settings": {"name": "CERT", "psk": "AQIDBAUGBwgJCgsMDQ4PEA=="}}, "t")
out["channel_written"] = node.channels[1].settings.name == "CERT" and ("channel", 1) in node.writes
radio.keep_change("t")

# owner, position
out["refuse_long_owner"] = refused(radio.apply_owner, "x" * 40, "GB", "t")
out["owner_msg"] = radio.apply_owner("GB Gateway", "GBGW", "t")
out["refuse_position"] = refused(radio.apply_position, "0", "0", "0", False, "t")
radio.apply_position("40.71280", "-74.00600", "285", False, "t")
out["position_written"] = ("position", 40.71280, -74.00600, 285) in node.writes

# restore: path traversal refused, a pre-change backup restores
out["refuse_traversal"] = refused(radio.restore_backup, "../../etc/passwd", "t")
oldest = radio.list_backups()[-1]
out["restore_msg"] = radio.restore_backup(oldest, "t")
out["restore_undo_pending"] = radio.pending_undo() is not None
radio.undo_now("t")

# command entry point records the result for MAP
try:
    radio.handle_command({"op": "section", "kind": "config", "section": "power", "values": {"is_power_saving": True}})
    out["handle_refused_raised"] = False
except radio.RadioChangeRefused:
    out["handle_refused_raised"] = True
last = json.load(open(radio.RADIO_LAST_CHANGE_FILE))
out["last_change_recorded"] = last["ok"] is False and "Power saving" in last["message"]
out["reboot"] = radio.handle_command({"op": "reboot"})
out["version_compare"] = radio._version_tuple("v2.7.15.567b8ea") > radio._version_tuple("2.5.20.4c97351")
# after a firmware update: lost settings are written back, admins told once
from dispatcher import firmware  # noqa: E402
assert firmware.STATE_FILE.startswith(tmp)
before = radio.snapshot()
firmware.write_json(os.path.join(tmp, "before.json"), before)
firmware.write_json(firmware.STATE_FILE, {"stage": "done", "result": "updated", "running_version": "2.7.26.54e0d8d",
                                          "settings_check": "pending", "settings_backup": os.path.join(tmp, "before.json"),
                                          "kind": "update"})
out["fw_check_pending"] = radio.settings_check_pending()
node.localConfig.lora.region = 3  # firmware reset the region
node.channels[1].settings.name = ""
notices.clear()
out["fw_result"] = radio.check_after_firmware_update()
fw_state = firmware.read_json(firmware.STATE_FILE)
out["fw_settings_check"] = fw_state["settings_check"]
out["fw_region_restored"] = node.localConfig.lora.region == 1
out["fw_channel_restored"] = node.channels[1].settings.name == "CERT"
out["fw_notified"] = notices.count("radio_firmware") == 1
out["fw_second_call"] = radio.check_after_firmware_update()
out["fw_check_not_pending"] = not radio.settings_check_pending()
firmware.write_json(firmware.STATE_FILE, dict(fw_state, notified=False, settings_check="pending"))
out["fw_ok_when_kept"] = (radio.check_after_firmware_update(), firmware.read_json(firmware.STATE_FILE)["settings_check"])
status = radio.build_status()
out["fw_status_keys"] = all(k in status for k in ("firmware_staged", "firmware_update", "firmware_update_running"))
# once per computer boot: the radio is rebooted on the first start soon after boot, never again
assert radio.BOOT_REBOOT_FILE.startswith(tmp)
boot_file, uptime_file = os.path.join(tmp, "boot_id"), os.path.join(tmp, "uptime")
radio.BOOT_ID_FILE, radio.UPTIME_FILE = boot_file, uptime_file
for path, text in ((boot_file, "boot-a\n"), (uptime_file, "95.2 180.0\n")):
    with open(path, "w") as f:
        f.write(text)
reboots = lambda: [w for w in node.writes if w[0] == "reboot"]  # noqa: E731
node.writes.clear()
out["boot_first_start_reboots"] = radio.reboot_after_server_boot() is True and reboots() == [("reboot", 5)]
out["boot_second_start_no_reboot"] = radio.reboot_after_server_boot() is False and len(reboots()) == 1
with open(boot_file, "w") as f:
    f.write("boot-b\n")
with open(uptime_file, "w") as f:
    f.write("7200.0 1.0\n")  # dispatcher first started 2 h after boot: the radio has been fine
out["boot_late_start_no_reboot"] = radio.reboot_after_server_boot() is False and len(reboots()) == 1
out["boot_late_start_recorded"] = firmware.read_json(radio.BOOT_REBOOT_FILE)["boot_id"] == "boot-b"
with open(boot_file, "w") as f:
    f.write("boot-c\n")
with open(uptime_file, "w") as f:
    f.write("60.0 1.0\n")
settings.RADIO_REBOOT_AFTER_BOOT = 0
out["boot_disabled_no_reboot"] = radio.reboot_after_server_boot() is False and len(reboots()) == 1
settings.RADIO_REBOOT_AFTER_BOOT = 1
real_write = firmware.write_json
firmware.write_json = lambda *a, **k: (_ for _ in ()).throw(OSError("read-only"))
out["boot_unrecordable_no_reboot"] = radio.reboot_after_server_boot() is False and len(reboots()) == 1
firmware.write_json = real_write
print(json.dumps(out))
