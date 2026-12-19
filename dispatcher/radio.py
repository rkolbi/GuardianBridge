"""Gateway radio configuration from MAP's Radio tab.

The dispatcher owns the radio's serial port, so MAP never talks to the radio. It reads
data/radio_status.json (written here from the radio's settings in memory) and queues changes
as command jobs, which are applied here.

Safety:
- A copy of the whole radio configuration is saved before every change
  (AutoBackUp/radio_config_before_*.json), and any of them can be restored from MAP.
- Changes that decide whether the gateway can reach the mesh (LoRa, device, security,
  channels, restore) are undone automatically after UNDO_WINDOW_SECONDS unless an admin
  presses "Keep" or the gateway hears another radio in that time.
- Settings that would lock the dispatcher out of the radio (serial API off, managed mode,
  power saving, transmitter off, serial module taking over the USB console) are refused:
  auto-undo could not reach the radio to put them back.
- The private key is never published to the web panel and cannot be changed from it.
"""

import glob
import json
import logging
import os
import threading
import time
import urllib.request
from datetime import datetime

import settings
from . import core, firmware

RADIO_STATUS_FILE = os.path.join(settings.DATA_DIR, "radio_status.json")
RADIO_UNDO_FILE = os.path.join(settings.DATA_DIR, "radio_undo.json")
RADIO_LAST_CHANGE_FILE = os.path.join(settings.DATA_DIR, "radio_last_change.json")
PRECHANGE_PREFIX = "radio_config_before_"
PRECHANGE_KEEP = 20
UNDO_WINDOW_SECONDS = 10 * 60
FIRMWARE_CHECK_INTERVAL_SECONDS = 24 * 3600
FIRMWARE_RELEASES_URL = "https://api.github.com/repos/meshtastic/firmware/releases/latest"

CONFIG_SECTIONS = ("device", "position", "power", "network", "display", "lora", "bluetooth", "security")
MODULE_SECTIONS = (
    "mqtt", "serial", "external_notification", "store_forward", "range_test", "telemetry", "canned_message",
    "audio", "remote_hardware", "neighbor_info", "ambient_lighting", "detection_sensor", "paxcounter",
)
# Changes to these decide whether the gateway can still reach the mesh: auto-undo applies.
MESH_SECTIONS = {("config", "lora"), ("config", "device"), ("config", "security")}
HIDDEN_FIELDS = {("config", "security", "private_key")}
READ_ONLY_FIELDS = {("config", "security", "public_key")}

radio_lock = threading.RLock()  # one radio change at a time
_state = {"firmware_checked_at": 0.0, "firmware_latest": None, "last_status_text": None}


class RadioChangeRefused(ValueError):
    """The change is not allowed (would lock the dispatcher out, malformed, radio not ready)."""


# --- helpers ---------------------------------------------------------------------------
def _node():
    iface = core.iface
    node = getattr(iface, "localNode", None)
    if iface is None or node is None or getattr(node, "localConfig", None) is None:
        raise RadioChangeRefused("The radio is not connected or its settings are not loaded yet.")
    return iface, node


def _to_dict(message):
    from google.protobuf.json_format import MessageToDict

    return MessageToDict(message, preserving_proto_field_name=True, always_print_fields_with_no_presence=True)


def _parse_into(values, message):
    from google.protobuf.json_format import ParseDict, ParseError

    try:
        ParseDict(values, message)
    except (ParseError, TypeError, ValueError) as e:
        raise RadioChangeRefused(f"Invalid value: {e}") from e


def _section_message(node, kind, section):
    if kind == "config" and section in CONFIG_SECTIONS:
        return getattr(node.localConfig, section)
    if kind == "module" and section in MODULE_SECTIONS:
        return getattr(node.moduleConfig, section)
    raise RadioChangeRefused(f"Unknown radio settings section: {kind}/{section}")


def _field_schema(descriptor):
    from google.protobuf.descriptor import FieldDescriptor as FD

    fields = []
    for f in descriptor.fields:
        if f.label == FD.LABEL_REPEATED or f.type == FD.TYPE_MESSAGE:
            kind = "json"
        elif f.type == FD.TYPE_BOOL:
            kind = "bool"
        elif f.type == FD.TYPE_ENUM:
            kind = "enum"
        elif f.type in (FD.TYPE_FLOAT, FD.TYPE_DOUBLE):
            kind = "float"
        elif f.type == FD.TYPE_STRING:
            kind = "string"
        elif f.type == FD.TYPE_BYTES:
            kind = "bytes"
        else:
            kind = "int"
        entry = {"name": f.name, "type": kind}
        if kind == "enum":
            entry["options"] = [v.name for v in f.enum_type.values]
        fields.append(entry)
    return fields


def blocked_reason(kind, section, message):
    """Why this new section value may not be applied from MAP, or None."""
    if kind == "config" and section == "security":
        if not message.serial_enabled:
            return "Turning off the serial API would cut the dispatcher off from the radio."
        if message.is_managed:
            return "Managed mode locks the radio's settings against the dispatcher."
    if kind == "config" and section == "device":
        if message.is_managed:
            return "Managed mode locks the radio's settings against the dispatcher."
    if kind == "config" and section == "power" and message.is_power_saving:
        return "Power saving puts the radio to sleep and drops the USB connection to the dispatcher."
    if kind == "config" and section == "lora" and not message.tx_enabled:
        return "With the transmitter off the gateway cannot send SOS alerts. Change this at the server if really needed."
    if kind == "module" and section == "serial" and message.enabled:
        if message.override_console_serial_port or not message.rxd or not message.txd:
            return "The serial module would take over the USB port the dispatcher uses (set its own RX/TX pins)."
    return None


# --- snapshots, backups ------------------------------------------------------------------
def snapshot():
    """The radio's whole configuration (the private key included: backups are 0600)."""
    iface, node = _node()
    return {
        "saved_at": datetime.now(core.local_tz).isoformat(),
        "owner": iface.getLongName(),
        "owner_short": iface.getShortName(),
        "config": {s: _to_dict(getattr(node.localConfig, s)) for s in CONFIG_SECTIONS},
        "module_config": {s: _to_dict(getattr(node.moduleConfig, s)) for s in MODULE_SECTIONS},
        "channels": [_to_dict(ch) for ch in (node.channels or [])],
    }


def save_prechange_backup(snap, reason):
    os.makedirs(settings.AUTO_BACKUP_DIR, exist_ok=True)
    stamp = datetime.now(core.local_tz).strftime("%Y%m%d_%H%M%S")
    # Never overwrite an earlier backup (two changes in the same second): it may be the one
    # an undo restores.
    for n in range(100):
        name = f"{PRECHANGE_PREFIX}{stamp}{'' if n == 0 else f'_{n:02d}'}.json"
        path = os.path.join(settings.AUTO_BACKUP_DIR, name)
        if not os.path.exists(path):
            break
    else:
        raise RadioChangeRefused("Too many radio changes in one second.")
    data = dict(snap, reason=reason)
    fd = os.open(f"{path}.tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.replace(f"{path}.tmp", path)
    for old in list_backups()[PRECHANGE_KEEP:]:
        try:
            os.remove(os.path.join(settings.AUTO_BACKUP_DIR, old))
        except OSError:
            pass
    return name


def list_backups():
    """Backup file names, newest first (pre-change copies, then the 6-hourly backup)."""
    names = sorted(
        (os.path.basename(p) for p in glob.glob(os.path.join(settings.AUTO_BACKUP_DIR, f"{PRECHANGE_PREFIX}*.json"))),
        reverse=True,
    )
    return names


def _backup_path(name):
    name = os.path.basename(str(name or ""))
    allowed = set(list_backups()) | {core.RADIO_CONFIG_BACKUP_NAME}
    if name not in allowed:
        raise RadioChangeRefused("Unknown backup file.")
    return os.path.join(settings.AUTO_BACKUP_DIR, name)


def _load_backup(name):
    with open(_backup_path(name)) as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("config"), dict):
        raise RadioChangeRefused("The backup file is not a radio configuration.")
    return data


def apply_snapshot(snap):
    """Write a saved configuration back to the radio (sections that differ only)."""
    iface, node = _node()
    from meshtastic.protobuf import channel_pb2

    planned = []
    for kind, sections, holder in (("config", CONFIG_SECTIONS, node.localConfig), ("module", MODULE_SECTIONS, node.moduleConfig)):
        saved = snap.get("config" if kind == "config" else "module_config") or {}
        for section in sections:
            if not isinstance(saved.get(section), dict):
                continue
            current = getattr(holder, section)
            new = type(current)()
            _parse_into(saved[section], new)
            if kind == "config" and section == "security" and not new.private_key:
                new.private_key = current.private_key  # older backups may lack it
            reason = blocked_reason(kind, section, new)
            if reason:
                raise RadioChangeRefused(f"Backup not applied ({section}): {reason}")
            if new != current:
                planned.append((section, current, new))
    channel_changes = []
    for i, saved in enumerate(snap.get("channels") or []):
        if i >= len(node.channels or []) or not isinstance(saved, dict):
            continue
        new = channel_pb2.Channel()
        _parse_into(saved, new)
        new.index = i
        if new != node.channels[i]:
            channel_changes.append((i, new))
    with radio_lock, core.radio_io_lock:
        if planned:
            node.beginSettingsTransaction()
            for section, current, new in planned:
                current.CopyFrom(new)
                node.writeConfig(section)
            node.commitSettingsTransaction()
        for i, new in channel_changes:
            node.channels[i].CopyFrom(new)
            node.writeChannel(i)
        owner, short = snap.get("owner"), snap.get("owner_short")
        if owner and short and (owner != iface.getLongName() or short != iface.getShortName()):
            node.setOwner(long_name=str(owner), short_name=str(short))
    return [s for s, _, _ in planned] + [f"channel {i}" for i, _ in channel_changes]


# --- auto-undo ---------------------------------------------------------------------------
def _read_json(path):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _start_undo_window(backup_name, description, actor):
    now = time.time()
    core._write_private(RADIO_UNDO_FILE, json.dumps({
        "applied_at": now,
        "deadline": now + UNDO_WINDOW_SECONDS,
        "backup": backup_name,
        "description": description,
        "actor": actor,
    }))


def pending_undo():
    return _read_json(RADIO_UNDO_FILE)


def _clear_undo():
    try:
        os.remove(RADIO_UNDO_FILE)
    except FileNotFoundError:
        pass


def _record_change(actor, description, ok, message):
    core._write_private(RADIO_LAST_CHANGE_FILE, json.dumps({
        "at": datetime.now(core.local_tz).isoformat(), "actor": actor, "description": description,
        "ok": bool(ok), "message": message,
    }))


def _notify(code, text):
    try:
        from .health import notify_admins

        notify_admins(code, text, cooldown_mins=0)
    except Exception as e:
        logging.error(f"Could not notify admins about a radio change: {e}")


def check_undo(now=None):
    """Keep or undo a pending mesh-affecting change once its window has passed."""
    pending = pending_undo()
    if not pending:
        return None
    now = now or time.time()
    if now < float(pending.get("deadline") or 0):
        return None
    heard = core.last_radio_rx_ts
    applied = float(pending.get("applied_at") or 0)
    if heard and heard > applied:
        _clear_undo()
        logging.info("Radio change kept: other radios were heard after it.")
        _record_change("auto", pending.get("description", ""), True, "Kept: other radios were heard after the change.")
        return "kept"
    try:
        changed = apply_snapshot(_load_backup(pending.get("backup")))
    except Exception as e:
        logging.error(f"Automatic undo of the radio change failed: {e}", exc_info=True)
        _record_change("auto", pending.get("description", ""), False, f"Automatic undo FAILED: {e}")
        _notify("radio_undo_failed", f"Radio change NOT undone (error: {str(e)[:80]}). Check the gateway radio.")
        _clear_undo()
        return "failed"
    _clear_undo()
    text = (f"Radio change undone automatically: no other radio heard in {UNDO_WINDOW_SECONDS // 60} min "
            f"and not confirmed ({pending.get('description', '')}).")
    logging.warning(text)
    _record_change("auto", pending.get("description", ""), True, f"Undone automatically ({', '.join(changed) or 'no differences'}).")
    _notify("radio_undone", text)
    return "undone"


# --- changes requested from MAP ------------------------------------------------------------
def _begin_change(description, actor, mesh_affecting):
    if mesh_affecting and pending_undo():
        raise RadioChangeRefused("Another radio change is waiting for Keep or Undo. Decide that one first.")
    snap = snapshot()
    backup = save_prechange_backup(snap, description)
    if mesh_affecting:
        _start_undo_window(backup, description, actor)
    return backup


def apply_section(kind, section, values, actor="panel"):
    if not isinstance(values, dict):
        raise RadioChangeRefused("Settings must be a JSON object.")
    iface, node = _node()
    current = _section_message(node, kind, section)
    for (k, s, field) in HIDDEN_FIELDS | READ_ONLY_FIELDS:
        if k == kind and s == section:
            values.pop(field, None)
    new = type(current)()
    new.CopyFrom(current)
    _parse_into(values, new)
    reason = blocked_reason(kind, section, new)
    if reason:
        raise RadioChangeRefused(reason)
    if new == current:
        return "No change: the radio already has these settings."
    mesh = (kind, section) in MESH_SECTIONS
    description = f"{section} settings"
    backup = _begin_change(description, actor, mesh)
    with radio_lock, core.radio_io_lock:
        current.CopyFrom(new)
        node.writeConfig(section)
    return f"Applied {description} (backup {backup})." + (" Auto-undo in 10 min unless kept." if mesh else "")


def apply_channel(index, values, actor="panel"):
    from meshtastic.protobuf import channel_pb2

    iface, node = _node()
    channels = node.channels or []
    if not isinstance(index, int) or not 0 <= index < len(channels):
        raise RadioChangeRefused("Unknown channel.")
    if not isinstance(values, dict):
        raise RadioChangeRefused("Channel settings must be a JSON object.")
    new = channel_pb2.Channel()
    new.CopyFrom(channels[index])
    _parse_into(values, new)
    new.index = index
    role = channel_pb2.Channel.Role.Name(new.role)
    if index == 0 and role != "PRIMARY":
        raise RadioChangeRefused("Channel 0 must stay the primary channel.")
    if index > 0 and role == "PRIMARY":
        raise RadioChangeRefused("Only channel 0 can be the primary channel.")
    if len(new.settings.psk) not in (0, 1, 16, 32):
        raise RadioChangeRefused("The key (PSK) must be empty, 1 byte (default key), 16 bytes (AES128) or 32 bytes (AES256).")
    if new == channels[index]:
        return "No change: the channel already has these settings."
    description = f"channel {index} ({new.settings.name or 'default'})"
    backup = _begin_change(description, actor, True)
    with radio_lock, core.radio_io_lock:
        channels[index].CopyFrom(new)
        node.writeChannel(index)
    return f"Applied {description} (backup {backup}). Auto-undo in 10 min unless kept."


def apply_owner(long_name, short_name, actor="panel"):
    iface, node = _node()
    long_name, short_name = str(long_name or "").strip(), str(short_name or "").strip()
    if not long_name or len(long_name.encode("utf-8")) > 39:
        raise RadioChangeRefused("The long name must be 1-39 bytes.")
    if not short_name or len(short_name) > 4:
        raise RadioChangeRefused("The short name must be 1-4 characters.")
    if long_name == iface.getLongName() and short_name == iface.getShortName():
        return "No change: the radio already has these names."
    backup = _begin_change("names", actor, False)
    with radio_lock, core.radio_io_lock:
        node.setOwner(long_name=long_name, short_name=short_name)
    return f"Names set to {long_name} / {short_name} (backup {backup})."


def apply_position(lat, lon, alt, remove=False, actor="panel"):
    iface, node = _node()
    if remove:
        backup = _begin_change("fixed position removed", actor, False)
        with radio_lock, core.radio_io_lock:
            node.removeFixedPosition()
        return f"Fixed position removed (backup {backup})."
    try:
        lat, lon, alt = float(lat), float(lon), int(float(alt or 0))
    except (TypeError, ValueError):
        raise RadioChangeRefused("Latitude, longitude and altitude must be numbers.")
    if not (-90 <= lat <= 90 and -180 <= lon <= 180) or (lat == 0 and lon == 0):
        raise RadioChangeRefused("That is not a valid position.")
    backup = _begin_change("fixed position", actor, False)
    with radio_lock, core.radio_io_lock:
        node.setFixedPosition(lat, lon, alt)
    return f"Fixed position set to {lat:.5f}, {lon:.5f}, {alt} m (backup {backup})."


def restore_backup(name, actor="panel"):
    data = _load_backup(name)
    _node()
    backup = _begin_change(f"restore {os.path.basename(name)}", actor, True)
    changed = apply_snapshot(data)
    if not changed:
        _clear_undo()
        return f"Backup {name} matches the radio already; nothing changed."
    return f"Restored {name}: {', '.join(changed)} (backup {backup}). Auto-undo in 10 min unless kept."


_download_thread = None


def start_firmware_download(actor="panel"):
    """Download and check the latest release for this radio, in the background (about 1-3 min)."""
    global _download_thread
    if _download_thread is not None and _download_thread.is_alive():
        return "A firmware download is already running."
    if firmware.update_in_progress():
        raise RadioChangeRefused("A firmware update is running.")
    iface, _ = _node()
    hw_model = str(((iface.getMyNodeInfo() or {}).get("user") or {}).get("hwModel") or "")
    current = str(getattr(getattr(iface, "metadata", None), "firmware_version", "") or "")
    if not hw_model:
        raise RadioChangeRefused("The radio's hardware model is not known yet.")

    def work():
        progress_state = {"state": "downloading", "percent": 0, "hw_model": hw_model, "started_at": firmware.now_iso()}
        firmware.write_json(firmware.STAGED_FILE, progress_state)

        def progress(pct):
            if pct != progress_state["percent"]:
                progress_state["percent"] = pct
                firmware.write_json(firmware.STAGED_FILE, progress_state)

        try:
            staged = firmware.stage_firmware(hw_model, current, progress=progress)
            text = f"Firmware {staged['version']} for {staged['target']} downloaded and checked; ready to install."
            _record_change(actor, "firmware_download", True, text)
        except Exception as e:
            logging.error(f"Firmware download failed: {e}", exc_info=not isinstance(e, firmware.FirmwareError))
            firmware.write_json(firmware.STAGED_FILE, {"state": "failed", "message": str(e)[:300], "hw_model": hw_model,
                                                       "failed_at": firmware.now_iso()})
            _record_change(actor, "firmware_download", False, f"Firmware download failed: {e}")
        export_radio_status(force=True)

    _download_thread = threading.Thread(target=work, name="firmware-download", daemon=True)
    _download_thread.start()
    return "Firmware download started (about 170 MB; a few minutes). Progress shows on the Firmware card."


# Settings that must survive a firmware update; if any changed, the saved settings are written back.
_KEY_SETTINGS = (("config", "lora", "region"), ("config", "lora", "modem_preset"), ("config", "lora", "use_preset"),
                 ("config", "lora", "hop_limit"), ("config", "device", "role"))


def _settings_lost(before, now):
    for kind, section, field in _KEY_SETTINGS:
        if (before.get(kind) or {}).get(section, {}).get(field) != (now.get(kind) or {}).get(section, {}).get(field):
            return f"{section}.{field}"
    if [(c.get("role"), (c.get("settings") or {}).get("name"), (c.get("settings") or {}).get("psk"))
            for c in before.get("channels") or []] != \
            [(c.get("role"), (c.get("settings") or {}).get("name"), (c.get("settings") or {}).get("psk"))
             for c in now.get("channels") or []]:
        return "channels"
    if before.get("owner") != now.get("owner"):
        return "names"
    return None


def check_after_firmware_update():
    """After the updater ran: check the settings survived (restore them if not) and tell admins."""
    state = firmware.read_json(firmware.STATE_FILE)
    if not state or state.get("stage") != "done" or state.get("notified"):
        return None
    result = state.get("result")
    outcome = ""
    if state.get("settings_check") == "pending":
        _node()  # wait until the radio is connected
        before = firmware.read_json(state.get("settings_backup") or "")
        if before:
            lost = _settings_lost(before, snapshot())
            if lost:
                try:
                    changed = apply_snapshot(before)
                    outcome = f" Settings had changed ({lost}); the saved settings were written back ({', '.join(changed)})."
                    state["settings_check"] = "restored"
                except Exception as e:
                    outcome = f" Settings changed ({lost}) and could NOT be written back: {e}. Restore a backup in MAP."
                    state["settings_check"] = "failed"
            else:
                state["settings_check"] = "ok"
                outcome = " Settings kept."
        else:
            state["settings_check"] = "no_backup"
    text = {
        "updated": f"Radio firmware updated to {state.get('running_version')}.",
        "rolled_back": f"Radio firmware put back to {state.get('running_version')}.",
        "restored_previous": f"Radio firmware update FAILED; previous firmware {state.get('running_version')} restored.",
    }.get(result, f"Radio firmware update FAILED: {state.get('message', '')}")
    state["notified"] = True
    state["settings_message"] = outcome.strip()
    firmware.write_json(firmware.STATE_FILE, state)
    logging.warning(text + outcome)
    _record_change(state.get("requested_by") or "updater", f"firmware_{state.get('kind')}",
                   result in ("updated", "rolled_back") and state.get("settings_check") != "failed", text + outcome)
    _notify("radio_firmware", (text + outcome)[:170])
    return result


def settings_check_pending():
    state = firmware.read_json(firmware.STATE_FILE) or {}
    return state.get("stage") == "done" and state.get("settings_check") == "pending"


def reboot_radio(actor="panel"):
    _, node = _node()
    with radio_lock, core.radio_io_lock:
        node.reboot(5)
    return "Radio rebooting in 5 s; the dispatcher reconnects by itself (about 30 s)."


BOOT_REBOOT_FILE = os.path.join(settings.DATA_DIR, "radio_boot_reboot.json")
BOOT_REBOOT_WINDOW_SECONDS = 30 * 60   # only on a start this soon after the computer booted
BOOT_ID_FILE = "/proc/sys/kernel/random/boot_id"
UPTIME_FILE = "/proc/uptime"


def _read_first(path):
    try:
        with open(path) as f:
            return f.read().split()[0].strip()
    except (OSError, IndexError):
        return None


def reboot_after_server_boot():
    """Reboot the radio once per computer boot, on the dispatcher's first start (see
    settings.RADIO_REBOOT_AFTER_BOOT). Returns True if a reboot was sent: the caller then
    exits so systemd starts the dispatcher again on the freshly rebooted radio.

    The boot is recorded BEFORE the reboot is sent, so this can never loop: if the record
    cannot be written, the radio is not rebooted.
    """
    if not int(getattr(settings, "RADIO_REBOOT_AFTER_BOOT", 1) or 0):
        return False
    boot_id = _read_first(BOOT_ID_FILE)
    if not boot_id:
        return False  # not Linux, or /proc unavailable: no way to tell one boot from the next
    done = firmware.read_json(BOOT_REBOOT_FILE) or {}
    if done.get("boot_id") == boot_id:
        return False
    try:
        uptime = float(_read_first(UPTIME_FILE) or "inf")
    except ValueError:
        uptime = float("inf")
    record = {"boot_id": boot_id, "at": datetime.now(core.local_tz).isoformat()}
    if uptime > BOOT_REBOOT_WINDOW_SECONDS:
        # The radio has been on a long while already: nothing to fix, just remember this boot.
        record["rebooted"] = False
        firmware.write_json(BOOT_REBOOT_FILE, record)
        return False
    if firmware.update_in_progress():
        return False
    record["rebooted"] = True
    try:
        firmware.write_json(BOOT_REBOOT_FILE, record)
        if (firmware.read_json(BOOT_REBOOT_FILE) or {}).get("boot_id") != boot_id:
            raise OSError("record not readable after writing")
    except Exception as e:
        logging.error(f"Not rebooting the radio after server start: could not record it ({e}).")
        return False
    _, node = _node()
    with radio_lock, core.radio_io_lock:
        node.reboot(5)
    message = "Radio rebooted once after the server started (RADIO_REBOOT_AFTER_BOOT)."
    logging.warning(message + " The dispatcher restarts and reconnects in about 30 s.")
    try:
        _record_change("dispatcher", "reboot_after_boot", True, message)
    except Exception as e:
        logging.error(f"Could not record the radio reboot: {e}")
    return True


def keep_change(actor="panel"):
    pending = pending_undo()
    if not pending:
        return "No change was waiting."
    _clear_undo()
    return f"Kept: {pending.get('description', '')}."


def undo_now(actor="panel"):
    pending = pending_undo()
    if not pending:
        return "No change was waiting."
    changed = apply_snapshot(_load_backup(pending.get("backup")))
    _clear_undo()
    return f"Undone: {pending.get('description', '')} ({', '.join(changed) or 'no differences'})."


def handle_command(command_data):
    """Command job 'radio' from MAP. Returns the result text; raises RadioChangeRefused."""
    op = str(command_data.get("op") or "")
    actor = str(command_data.get("requested_by_actor") or "panel")
    try:
        if op == "section":
            result = apply_section(str(command_data.get("kind")), str(command_data.get("section")),
                                   command_data.get("values"), actor)
        elif op == "channel":
            result = apply_channel(int(command_data.get("index", -1)), command_data.get("values"), actor)
        elif op == "owner":
            result = apply_owner(command_data.get("long_name"), command_data.get("short_name"), actor)
        elif op == "position":
            result = apply_position(command_data.get("lat"), command_data.get("lon"), command_data.get("alt"),
                                    bool(command_data.get("remove")), actor)
        elif op == "restore":
            result = restore_backup(command_data.get("backup"), actor)
        elif op == "firmware_download":
            result = start_firmware_download(actor)
        elif op == "reboot":
            result = reboot_radio(actor)
        elif op == "keep":
            result = keep_change(actor)
        elif op == "undo":
            result = undo_now(actor)
        else:
            raise RadioChangeRefused(f"Unknown radio operation: {op}")
    except RadioChangeRefused as e:
        logging.warning(f"Radio change from {actor} refused: {e}")
        _record_change(actor, op, False, str(e))
        export_radio_status(force=True)
        raise
    logging.info(f"Radio change by {actor}: {result}")
    _record_change(actor, op, True, result)
    export_radio_status(force=True)
    return result


# --- status for MAP --------------------------------------------------------------------------
def _version_tuple(text):
    parts = []
    for p in str(text or "").lstrip("vV").split(".")[:3]:
        digits = "".join(ch for ch in p if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def check_firmware_release(now=None):
    """Once a day, the latest Meshtastic firmware release that is not a pre-release (needs internet)."""
    now = now or time.time()
    if now - _state["firmware_checked_at"] < FIRMWARE_CHECK_INTERVAL_SECONDS:
        return _state["firmware_latest"]
    _state["firmware_checked_at"] = now
    try:
        req = urllib.request.Request(FIRMWARE_RELEASES_URL, headers={"User-Agent": "GuardianBridge", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read(200000).decode("utf-8"))
        _state["firmware_latest"] = {
            "version": str(data.get("tag_name") or "").lstrip("v"),
            "name": str(data.get("name") or ""),
            "url": str(data.get("html_url") or ""),
            "published_at": str(data.get("published_at") or ""),
            "checked_at": datetime.now(core.local_tz).isoformat(),
        }
    except Exception as e:
        logging.info(f"Could not check for new radio firmware (offline?): {e}")
        _state["firmware_checked_at"] = now - FIRMWARE_CHECK_INTERVAL_SECONDS + 3600  # try again in an hour
    return _state["firmware_latest"]


def build_status():
    iface = core.iface
    node = getattr(iface, "localNode", None)
    status = {"generated_at": datetime.now(core.local_tz).isoformat(), "connected": False}
    if iface is None or node is None or getattr(node, "localConfig", None) is None:
        return status
    from meshtastic.protobuf import channel_pb2

    info = iface.getMyNodeInfo() or {}
    user = info.get("user") or {}
    position = info.get("position") or {}
    metadata = getattr(iface, "metadata", None)
    config = {s: _to_dict(getattr(node.localConfig, s)) for s in CONFIG_SECTIONS}
    for (kind, section, field) in HIDDEN_FIELDS:
        if kind == "config":
            config.get(section, {}).pop(field, None)
    fw_version = str(getattr(metadata, "firmware_version", "") or "")
    latest = _state["firmware_latest"]
    status.update({
        "connected": True,
        "node_id": core.gateway_node_id,
        "long_name": iface.getLongName(),
        "short_name": iface.getShortName(),
        "hw_model": str(user.get("hwModel") or ""),
        "firmware_version": fw_version,
        "firmware_latest": latest,
        "firmware_update_available": bool(latest and fw_version and _version_tuple(latest.get("version")) > _version_tuple(fw_version)),
        "modem_preset": core.lora_preset_name,
        "position": {k: position.get(k) for k in ("latitude", "longitude", "altitude")},
        "config": config,
        "module_config": {s: _to_dict(getattr(node.moduleConfig, s)) for s in MODULE_SECTIONS},
        "channels": [_to_dict(ch) for ch in (node.channels or [])],
        "schema": {
            "config": {s: _field_schema(getattr(node.localConfig, s).DESCRIPTOR) for s in CONFIG_SECTIONS},
            "module": {s: _field_schema(getattr(node.moduleConfig, s).DESCRIPTOR) for s in MODULE_SECTIONS},
            "channel_settings": _field_schema(channel_pb2.ChannelSettings.DESCRIPTOR),
            "channel_roles": [v.name for v in channel_pb2.Channel.Role.DESCRIPTOR.values],
        },
        "mesh_sections": sorted(f"{k}/{s}" for k, s in MESH_SECTIONS),
        "locked_fields": ["config/security/serial_enabled", "config/security/is_managed", "config/device/is_managed",
                          "config/device/serial_enabled", "config/power/is_power_saving", "config/lora/tx_enabled",
                          "config/security/public_key"],
        "undo": pending_undo(),
        "undo_window_seconds": UNDO_WINDOW_SECONDS,
        "last_change": _read_json(RADIO_LAST_CHANGE_FILE),
        "firmware_staged": firmware.read_json(firmware.STAGED_FILE),
        "firmware_update": firmware.read_json(firmware.STATE_FILE),
        "firmware_update_running": firmware.update_in_progress(),
        "backups": list_backups() + ([core.RADIO_CONFIG_BACKUP_NAME]
                                     if os.path.exists(os.path.join(settings.AUTO_BACKUP_DIR, core.RADIO_CONFIG_BACKUP_NAME)) else []),
    })
    return status


def export_radio_status(now=None, force=False):
    """Periodic (and after each change): write data/radio_status.json for MAP."""
    try:
        status = build_status()
        stable = dict(status, generated_at=None)
        text = json.dumps(stable, sort_keys=True, default=str)
        # Rewrite when something changed, and at least every 5 minutes (MAP shows the age).
        if force or text != _state["last_status_text"] or time.time() - _state.get("written_at", 0) > 300:
            core._write_private(RADIO_STATUS_FILE, json.dumps(status, indent=1, sort_keys=True, default=str))
            _state["last_status_text"] = text
            _state["written_at"] = time.time()
    except Exception as e:
        logging.error(f"Could not write radio status for MAP: {e}", exc_info=True)


def run_radio_tasks(now=None):
    """Periodic: auto-undo check, firmware release check (daily), status for MAP."""
    try:
        check_after_firmware_update()
    except RadioChangeRefused:
        pass  # radio not connected yet
    except Exception as e:
        logging.error(f"Check after the firmware update failed: {e}", exc_info=True)
    try:
        check_undo()
    except Exception as e:
        logging.error(f"Radio auto-undo check failed: {e}", exc_info=True)
    try:
        check_firmware_release()
    except Exception as e:
        logging.info(f"Firmware release check failed: {e}")
    export_radio_status()

