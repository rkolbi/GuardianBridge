"""Radio firmware update from MAP's Radio tab (ESP32 radios over their USB serial port).

Two parts share this module:
- The dispatcher downloads and checks a release while it keeps running (stage_firmware):
  the release zip's SHA-256 against GitHub's digest, then the board's app image against the MD5
  in Meshtastic's board manifest (.mt.json), whose partition table is kept as well.
- scripts/radio_firmware_update.py, run by systemd (guardianbridge-radio-update.path/.service)
  with the dispatcher stopped, installs it (run_update): the radio's partition table must match
  the manifest; the current firmware and the settings partitions are read back as backups first;
  only the app partition is written, as Meshtastic's own device-update.sh does, so settings and
  keys stay; the radio must then boot and report the new version, or the old firmware is
  written back.

No step needs the radio to be unplugged: esptool resets it into its bootloader over USB.
This module does not import dispatcher.core, so the updater can use it on its own.
"""

import fcntl
import hashlib
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.request
import zipfile
from datetime import datetime, timezone

import settings

FW_DIR = os.path.join(settings.DATA_DIR, "firmware")
BACKUP_DIR = os.path.join(FW_DIR, "backup")
STAGED_FILE = os.path.join(FW_DIR, "staged.json")
REQUEST_FILE = os.path.join(settings.DATA_DIR, "radio_update_request.json")
RUNNING_FILE = os.path.join(settings.DATA_DIR, "radio_update_running.json")
STATE_FILE = os.path.join(settings.DATA_DIR, "radio_update_state.json")
LOCK_FILE = os.path.join(settings.DATA_DIR, "radio_update.lock")

RELEASES_API = "https://api.github.com/repos/meshtastic/firmware/releases"
ESP32_PLATFORMS = ("esp32", "esp32s3", "esp32c3", "esp32c6")
MAX_ZIP_BYTES = 600 * 1024 * 1024
PARTITION_TABLE_OFFSET = 0x8000
PARTITION_TABLE_SIZE = 0xC00
BACKUPS_KEPT = 3
BOOT_WAIT_SECONDS = 120
RADIO_WAIT_SECONDS = 20  # library wait per connect attempt (its default is 300 s)
MAX_RESUMES = 2


class FirmwareError(RuntimeError):
    """The update cannot go ahead (or a step failed); the message is shown in MAP."""


# --- small helpers ----------------------------------------------------------------------------
def now_iso():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def write_json(path, data, mode=0o640):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True, default=str)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def file_digest(path, algo="md5"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def version_tuple(text):
    parts = []
    for p in str(text or "").lstrip("vV").split(".")[:3]:
        digits = re.match(r"\d+", p)
        if not digits:
            break
        parts.append(int(digits.group(0)))
    return tuple(parts)


def same_version(a, b):
    """Firmware versions match (major.minor.patch, and the build hash when both have one)."""
    ta, tb = version_tuple(a), version_tuple(b)
    if len(ta) < 3 or ta != tb:
        return False
    ha, hb = str(a).lstrip("vV").split(".")[3:4], str(b).lstrip("vV").split(".")[3:4]
    return not (ha and hb) or ha[0].lower() == hb[0].lower()


def board_target_for(hw_model):
    """Meshtastic build name for a hardware model, e.g. HELTEC_V3 -> heltec-v3."""
    override = str(getattr(settings, "RADIO_FIRMWARE_BOARD", "") or "").strip()
    return override or str(hw_model or "").strip().lower().replace("_", "-")


def update_in_progress():
    """True while the updater holds the radio (the lock), or a request waits for it."""
    if os.path.exists(REQUEST_FILE) or os.path.exists(RUNNING_FILE):
        return True
    try:
        fd = os.open(LOCK_FILE, os.O_RDONLY)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except OSError:
        return True
    finally:
        os.close(fd)


# --- download and check (dispatcher) ----------------------------------------------------------------
def _http_json(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "GuardianBridge", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(2_000_000).decode("utf-8"))


def fetch_release(tag=None):
    url = f"{RELEASES_API}/tags/{tag}" if tag else f"{RELEASES_API}/latest"
    release = _http_json(url)
    if release.get("draft") or (release.get("prerelease") and not tag):
        raise FirmwareError("That release is a draft or pre-release.")
    return release


def _asset(release, name):
    for a in release.get("assets") or []:
        if a.get("name") == name:
            return a
    return None


def _download(url, dest, expected_size, sha256, progress=None, timeout=60):
    h = hashlib.sha256()
    done = 0
    req = urllib.request.Request(url, headers={"User-Agent": "GuardianBridge"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            done += len(chunk)
            if done > MAX_ZIP_BYTES:
                raise FirmwareError("Download is larger than expected; stopped.")
            h.update(chunk)
            out.write(chunk)
            if progress and expected_size:
                progress(int(done * 100 / expected_size))
    if expected_size and done != expected_size:
        raise FirmwareError(f"Download incomplete ({done} of {expected_size} bytes).")
    if sha256 and h.hexdigest() != sha256:
        raise FirmwareError("Download is damaged (SHA-256 does not match GitHub's).")
    return h.hexdigest()


def stage_firmware(hw_model, current_version="", tag=None, progress=None, release=None, downloader=None):
    """Download and check a release for this radio. Returns the staged.json content."""
    target = board_target_for(hw_model)
    if not target:
        raise FirmwareError("The radio's hardware model is not known yet.")
    release = release or fetch_release(tag)
    version = str(release.get("tag_name") or "").lstrip("vV")
    index_asset = _asset(release, f"firmware-{version}.json")
    if not index_asset:
        raise FirmwareError(f"Release {version} has no board list.")
    os.makedirs(FW_DIR, exist_ok=True)
    index_path = os.path.join(FW_DIR, "release-index.json.download")
    (downloader or _download)(index_asset["browser_download_url"], index_path, index_asset.get("size"),
                              _sha256_of(index_asset))
    with open(index_path) as f:
        index = json.load(f)
    os.remove(index_path)
    platform = next((t.get("platform") for t in index.get("targets") or [] if t.get("board") == target), None)
    if platform is None:
        raise FirmwareError(f"Release {version} has no firmware for board '{target}'. "
                            "Set RADIO_FIRMWARE_BOARD in .env if the board name differs.")
    if platform not in ESP32_PLATFORMS:
        raise FirmwareError(f"Board '{target}' ({platform}) is not an ESP32 radio; it cannot be updated from here.")
    zip_asset = _asset(release, f"firmware-{platform}-{version}.zip")
    if not zip_asset:
        raise FirmwareError(f"Release {version} has no {platform} firmware package.")
    zip_path = os.path.join(FW_DIR, "release.zip.download")
    try:
        sha = (downloader or _download)(zip_asset["browser_download_url"], zip_path, zip_asset.get("size"),
                                        _sha256_of(zip_asset), progress)
        staged = _extract_board(zip_path, target, hw_model, version, platform)
    finally:
        if os.path.exists(zip_path):
            os.remove(zip_path)
    staged.update({
        "state": "ready", "zip_sha256": sha, "release_url": release.get("html_url", ""),
        "release_name": release.get("name", ""), "staged_at": now_iso(), "from_version": current_version,
    })
    write_json(STAGED_FILE, staged)
    _prune_staged(staged["dir"])
    return staged


def _sha256_of(asset):
    digest = str(asset.get("digest") or "")
    return digest.split(":", 1)[1] if digest.startswith("sha256:") else None


def _extract_board(zip_path, target, hw_model, version, platform):
    with zipfile.ZipFile(zip_path) as z:
        manifest_name = f"firmware-{target}-{version}.mt.json"
        try:
            manifest = json.loads(z.read(manifest_name).decode("utf-8"))
        except KeyError:
            raise FirmwareError(f"The {platform} package has no manifest for '{target}'.")
        slug = str(manifest.get("hwModelSlug") or "")
        if hw_model and slug and slug != hw_model:
            raise FirmwareError(f"Board mismatch: the package is for {slug}, the radio is {hw_model}.")
        app = next((f for f in manifest.get("files") or [] if f.get("part_name") == "app0"), None)
        if not app:
            raise FirmwareError("The manifest names no app image.")
        parts = {p.get("name"): p for p in manifest.get("part") or []}
        app0 = parts.get("app0")
        if not app0:
            raise FirmwareError("The manifest has no app0 partition.")
        app_offset, app_size = int(str(app0["offset"]), 16), int(str(app0["size"]), 16)
        if app_offset != 0x10000:
            raise FirmwareError(f"Unexpected app partition offset {hex(app_offset)}.")
        out_dir = os.path.join(FW_DIR, f"{target}-{version}")
        os.makedirs(out_dir, exist_ok=True)
        bin_path = os.path.join(out_dir, os.path.basename(app["name"]))
        with z.open(app["name"]) as src, open(bin_path, "wb") as dst:  # zipfile checks the CRC
            shutil.copyfileobj(src, dst)
    md5 = file_digest(bin_path, "md5")
    if md5 != str(app.get("md5") or "").lower():
        os.remove(bin_path)
        raise FirmwareError("The app image does not match the manifest's MD5.")
    size = os.path.getsize(bin_path)
    if size > app_size:
        raise FirmwareError("The app image is larger than its partition.")
    with open(bin_path, "rb") as f:
        if f.read(1) != b"\xe9":
            raise FirmwareError("The app image is not an ESP32 image.")
    write_json(os.path.join(out_dir, "manifest.json"), manifest)
    return {
        "version": version, "target": target, "hw_model": hw_model, "mcu": manifest.get("mcu") or platform,
        "dir": out_dir, "bin": bin_path, "md5": md5, "size": size, "app_offset": app_offset, "app_size": app_size,
        "partitions": [{"name": p.get("name"), "offset": int(str(p["offset"]), 16), "size": int(str(p["size"]), 16)}
                       for p in manifest.get("part") or []],
    }


def _prune_staged(keep_dir):
    for name in os.listdir(FW_DIR):
        path = os.path.join(FW_DIR, name)
        if os.path.isdir(path) and path != keep_dir and name != "backup":
            shutil.rmtree(path, ignore_errors=True)


# --- partition table ------------------------------------------------------------------------------------
def parse_partition_table(data):
    """ESP-IDF partition table: 32-byte entries starting with 0xAA 0x50."""
    parts = []
    for i in range(0, len(data) - 31, 32):
        entry = data[i:i + 32]
        if entry[:2] != b"\xaa\x50":
            break
        _, ptype, subtype, offset, size, label, _flags = struct.unpack("<2sBBII16sI", entry)
        parts.append({"name": label.split(b"\0", 1)[0].decode("ascii", "replace"), "type": ptype,
                      "subtype": subtype, "offset": offset, "size": size})
    return parts


def check_layout(radio_parts, staged):
    """The radio's partitions must match the release's (else a full erase install is needed)."""
    mine = {p["name"]: (p["offset"], p["size"]) for p in radio_parts}
    if not mine:
        raise FirmwareError("Could not read the radio's partition table.")
    for p in staged.get("partitions") or []:
        if p["name"] in ("app0", "spiffs", "nvs", "otadata") and mine.get(p["name"]) != (p["offset"], p["size"]):
            raise FirmwareError(
                f"The radio's flash layout differs from this release ({p['name']}). It needs a full install, "
                "which erases settings; that is not done automatically. Use the official flasher.")
    return mine


# --- esptool --------------------------------------------------------------------------------------------
class Esptool:
    """Runs esptool for one radio. GB_ESPTOOL_CMD (JSON list) replaces the command in tests."""

    def __init__(self, port, chip, baud_read=460800, baud_write=115200, on_progress=None):
        self.port, self.chip = port, chip
        self.baud_read, self.baud_write = baud_read, baud_write
        self.on_progress = on_progress or (lambda pct: None)
        override = os.environ.get("GB_ESPTOOL_CMD")
        self.base = json.loads(override) if override else [sys.executable, "-m", "esptool"]

    def _run(self, args, baud, timeout=900):
        cmd = self.base + ["--chip", self.chip, "--port", self.port, "--baud", str(baud),
                           "--before", "default-reset", "--after", "hard-reset"] + args
        logging.info("esptool: %s", " ".join(args))
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        tail, buf, last_pct = [], b"", -1
        deadline = time.time() + timeout
        while True:
            chunk = proc.stdout.read1(4096) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
            if not chunk:
                break
            buf += chunk
            *lines, buf = re.split(rb"[\r\n]", buf)
            for line in lines:
                text = line.decode("utf-8", "replace").strip()
                if not text:
                    continue
                m = re.search(r"(\d{1,3}(?:\.\d+)?)\s*%", text)
                if m:
                    pct = int(float(m.group(1)))
                    if pct != last_pct:
                        last_pct = pct
                        self.on_progress(pct)
                    continue
                tail = (tail + [text])[-12:]
            if time.time() > deadline:
                proc.kill()
                raise FirmwareError("esptool took too long.")
        rc = proc.wait()
        if rc != 0:
            raise FirmwareError("esptool failed: " + " / ".join(tail[-3:]))
        return tail

    def read_flash(self, offset, size, path):
        try:
            return self._run(["read-flash", hex(offset), hex(size), path], self.baud_read)
        except FirmwareError:
            return self._run(["read-flash", hex(offset), hex(size), path], 115200)

    def write_flash(self, offset, path):
        return self._run(["write-flash", hex(offset), path], self.baud_write)


def radio_firmware_version(port, timeout=BOOT_WAIT_SECONDS):
    """Wait for the radio to boot and answer over the serial API; its firmware version, or None."""
    from meshtastic.serial_interface import SerialInterface

    deadline = time.time() + timeout
    while time.time() < deadline:
        iface = None
        try:
            iface = SerialInterface(devPath=port, timeout=RADIO_WAIT_SECONDS)
            for _ in range(20):
                meta = getattr(iface, "metadata", None)
                version = str(getattr(meta, "firmware_version", "") or "")
                if version:
                    return version
                time.sleep(1)
        except Exception as e:
            logging.info(f"Radio not answering yet: {e}")
        finally:
            if iface is not None:
                try:
                    iface.close()
                except Exception:
                    pass
        time.sleep(5)
    return None


def radio_settings_snapshot(port):
    """Settings as the dispatcher's radio backups store them (for the check after the update)."""
    from google.protobuf.json_format import MessageToDict
    from meshtastic.serial_interface import SerialInterface

    iface = SerialInterface(devPath=port, timeout=RADIO_WAIT_SECONDS)
    try:
        node = iface.localNode
        to = lambda m: MessageToDict(m, preserving_proto_field_name=True, always_print_fields_with_no_presence=True)
        return {
            "saved_at": now_iso(), "owner": iface.getLongName(), "owner_short": iface.getShortName(),
            "config": {f.name: to(getattr(node.localConfig, f.name)) for f in node.localConfig.DESCRIPTOR.fields
                       if f.name != "version"},
            "module_config": {f.name: to(getattr(node.moduleConfig, f.name)) for f in node.moduleConfig.DESCRIPTOR.fields
                              if f.name != "version"},
            "channels": [to(ch) for ch in (node.channels or [])],
            "firmware_version": str(getattr(getattr(iface, "metadata", None), "firmware_version", "") or ""),
        }
    finally:
        iface.close()


# --- install (updater) ------------------------------------------------------------------------------------
class Updater:
    def __init__(self, port, esptool_factory=Esptool, version_probe=radio_firmware_version,
                 settings_probe=radio_settings_snapshot):
        self.port = port
        self.esptool_factory = esptool_factory
        self.version_probe = version_probe
        self.settings_probe = settings_probe
        self.state = read_json(STATE_FILE) or {}

    def set_state(self, **values):
        self.state.update(values, updated_at=now_iso())
        write_json(STATE_FILE, self.state)

    def progress(self, stage):
        return lambda pct: self.set_state(stage=stage, percent=pct)

    def run(self, request):
        kind = request.get("kind")
        attempt = int(request.get("attempt") or 0)
        # Resuming after an interruption: if it had started writing, the radio's firmware may be
        # half written, so write again (the backup from that run is kept). Before that the radio
        # was untouched, so start over.
        request["resume_write"] = attempt > 0 and self.state.get("stage") in ("writing", "verifying", "rolling_back")
        keep = {k: self.state.get(k) for k in ("rollback_image", "rollback_version", "rollback_md5", "from_version")}
        self.state = dict(keep, kind=kind, result=None, message="", started_at=now_iso(), percent=0, attempt=attempt,
                          requested_by=request.get("requested_by", ""))
        self.set_state(stage="checking")
        try:
            image, md5, version, chip = self._pick_image(kind)
            self._install(image, md5, version, chip, request)
        except FirmwareError as e:
            logging.error(f"Radio firmware {kind} stopped: {e}")
            if self.state.get("result") is None:
                self.set_state(stage="done", result="failed", message=str(e))
        except Exception as e:  # unexpected: never leave MAP saying "running"
            logging.exception("Radio firmware update crashed")
            if self.state.get("result") is None:
                self.set_state(stage="done", result="failed", message=f"Unexpected error: {e}")
        self.set_state(finished_at=now_iso())
        return self.state

    def _pick_image(self, kind):
        if kind == "update":
            staged = read_json(STAGED_FILE)
            if not staged or staged.get("state") != "ready":
                raise FirmwareError("No checked firmware is downloaded. Press Download first.")
            image = staged["bin"]
            if os.path.dirname(os.path.realpath(image)) != os.path.realpath(staged["dir"]) or \
                    not os.path.realpath(image).startswith(os.path.realpath(FW_DIR) + os.sep):
                raise FirmwareError("Staged image path is not in the firmware folder.")
            self.staged = staged
            return image, staged["md5"], staged["version"], staged["mcu"]
        if kind == "rollback":
            image = self.state.get("rollback_image")
            if not image or not os.path.exists(image):
                raise FirmwareError("No previous firmware is saved.")
            if not os.path.realpath(image).startswith(os.path.realpath(BACKUP_DIR) + os.sep):
                raise FirmwareError("Backup image path is not in the backup folder.")
            self.staged = read_json(os.path.join(BACKUP_DIR, "layout.json")) or {}
            if not self.staged.get("mcu"):
                raise FirmwareError("The saved firmware's chip type is unknown.")
            return image, self.state.get("rollback_md5"), self.state.get("rollback_version"), self.staged["mcu"]
        raise FirmwareError(f"Unknown request: {kind}")

    def _install(self, image, md5, version, chip, request):
        if file_digest(image, "md5") != md5:
            raise FirmwareError("The firmware file changed after it was checked; download it again.")
        tool = self.esptool_factory(self.port, chip, on_progress=lambda pct: None)

        # 1. what is on the radio now (also proves the bootloader answers over USB)
        self.set_state(stage="checking", message="Reading the radio's flash layout")
        table = os.path.join(BACKUP_DIR, "partitions.bin")
        os.makedirs(BACKUP_DIR, exist_ok=True)
        tool.read_flash(PARTITION_TABLE_OFFSET, PARTITION_TABLE_SIZE, table)
        with open(table, "rb") as f:
            radio_parts = parse_partition_table(f.read())
        check_layout(radio_parts, self.staged)
        app_offset, app_size = next((p["offset"], p["size"]) for p in radio_parts if p["name"] == "app0")
        if os.path.getsize(image) > app_size:
            raise FirmwareError("The image does not fit the radio's app partition.")

        # 2. what firmware and settings it has, so both can be put back
        resumed = bool(request.get("resume_write"))
        from_version = request.get("from_version") or self.state.get("from_version") or ""
        if not resumed:
            self.set_state(stage="backing_up", message="Reading the radio's current settings")
            from_version = self._settings_backup() or from_version
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup = os.path.join(BACKUP_DIR, f"app0-{from_version or 'unknown'}-{stamp}.bin")
            self.set_state(stage="backing_up", message="Saving the current firmware", percent=0)
            tool.on_progress = self.progress("backing_up")
            tool.read_flash(app_offset, app_size, backup)
            with open(backup, "rb") as f:
                if f.read(1) != b"\xe9":
                    os.remove(backup)
                    raise FirmwareError("The saved copy of the current firmware is not valid; nothing was changed.")
            settings_img = os.path.join(BACKUP_DIR, f"settings-{stamp}.bin")
            spiffs = next((p for p in radio_parts if p["name"] == "spiffs"), None)
            if spiffs:
                self.set_state(stage="backing_up", message="Saving the settings partition", percent=0)
                tool.read_flash(spiffs["offset"], spiffs["size"], settings_img)
            write_json(os.path.join(BACKUP_DIR, "layout.json"),
                       {"mcu": chip, "partitions": self.staged.get("partitions"), "saved_at": now_iso()})
            self._prune_backups()
            prev = {"rollback_image": backup, "rollback_version": from_version,
                    "rollback_md5": file_digest(backup, "md5")}
        else:
            prev = {k: self.state.get(k) for k in ("rollback_image", "rollback_version", "rollback_md5")}
            if not prev.get("rollback_image") or not os.path.exists(prev["rollback_image"]):
                raise FirmwareError("Interrupted update: the saved firmware is missing. Use the official flasher.")
        self.set_state(from_version=from_version, to_version=version, **({} if request.get("kind") == "rollback" else prev))

        # 3. write the app partition (settings and keys are in other partitions and stay)
        self.set_state(stage="writing", message=f"Writing firmware {version}", percent=0, write_started_at=now_iso())
        tool.on_progress = self.progress("writing")
        try:
            tool.write_flash(app_offset, image)
        except FirmwareError as e:
            logging.error(f"Writing firmware failed, trying once more: {e}")
            tool.write_flash(app_offset, image)

        # 4. it must boot and report the new version
        self.set_state(stage="verifying", message="Waiting for the radio to start", percent=100)
        running = self.version_probe(self.port)
        if running and same_version(running, version):
            self.set_state(stage="done", result="updated" if request.get("kind") == "update" else "rolled_back",
                           running_version=running, settings_check="pending",
                           message=f"Radio is running firmware {running}.")
            return
        # 5. it did not: put the old firmware back
        self._restore_previous(tool, app_offset, prev, running, version)

    def _restore_previous(self, tool, app_offset, prev, running, version):
        why = f"reported {running}" if running else "did not start"
        image = prev.get("rollback_image")
        if not image or not os.path.exists(image):
            self.set_state(stage="done", result="failed", message=f"The radio {why} after the update and no saved firmware "
                           "is available. Use the official flasher.")
            return
        self.set_state(stage="rolling_back", message=f"The radio {why}; writing the previous firmware back", percent=0)
        tool.on_progress = self.progress("rolling_back")
        tool.write_flash(app_offset, image)
        back = self.version_probe(self.port)
        if back:
            self.set_state(stage="done", result="restored_previous", running_version=back, settings_check="pending",
                           message=f"Firmware {version} {why}; the previous firmware ({back}) was put back.")
        else:
            self.set_state(stage="done", result="failed",
                           message=f"Firmware {version} {why}, and the radio did not start after the previous firmware "
                                   "was written back. Use Reinstall previous firmware, or the official flasher.")

    def _settings_backup(self):
        try:
            snap = self.settings_probe(self.port)
        except Exception as e:
            raise FirmwareError(f"Could not read the radio's settings before the update ({e}); nothing was changed.")
        path = os.path.join(BACKUP_DIR, "settings-before-update.json")
        write_json(path, snap, mode=0o600)
        self.set_state(settings_backup=path)
        return snap.get("firmware_version", "")

    def _prune_backups(self):
        for prefix in ("app0-", "settings-2"):
            files = sorted((f for f in os.listdir(BACKUP_DIR) if f.startswith(prefix) and f.endswith(".bin")),
                           key=lambda f: os.path.getmtime(os.path.join(BACKUP_DIR, f)), reverse=True)
            for old in files[BACKUPS_KEPT:]:
                os.remove(os.path.join(BACKUP_DIR, old))


def take_request():
    """Updater: the request to run (a new one, or an interrupted one to finish), or None."""
    request = read_json(REQUEST_FILE)
    if request is not None:
        request["attempt"] = 0
        write_json(RUNNING_FILE, request)
        os.remove(REQUEST_FILE)
        return request
    running = read_json(RUNNING_FILE)
    if running is None:
        return None
    running["attempt"] = int(running.get("attempt") or 0) + 1
    if running["attempt"] > MAX_RESUMES:
        os.remove(RUNNING_FILE)
        state = read_json(STATE_FILE) or {}
        state.update(stage="done", result="failed", updated_at=now_iso(),
                     message="The update was interrupted several times. Use Reinstall previous firmware or the official flasher.")
        write_json(STATE_FILE, state)
        return None
    write_json(RUNNING_FILE, running)
    return running


def finish_request():
    try:
        os.remove(RUNNING_FILE)
    except FileNotFoundError:
        pass
