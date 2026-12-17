"""Radio firmware update (dispatcher/firmware.py, scripts/radio_firmware_update.py) against a
simulated radio flash: tests/fake_esptool.py stands in for esptool."""
import hashlib
import io
import json
import os
import struct
import sys
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dispatcher import firmware  # noqa: E402

FLASH_SIZE = 0x800000
PARTS = [("nvs", 1, 2, 0x9000, 0x5000), ("otadata", 1, 0, 0xE000, 0x2000), ("app0", 0, 0x10, 0x10000, 0x330000),
         ("app1", 0, 0x11, 0x340000, 0x330000), ("spiffs", 1, 0x82, 0x670000, 0x180000),
         ("coredump", 1, 3, 0x7F0000, 0x10000)]


def partition_table(parts=PARTS):
    out = b""
    for name, ptype, sub, off, size in parts:
        out += struct.pack("<2sBBII16sI", b"\xaa\x50", ptype, sub, off, size, name.encode().ljust(16, b"\0"), 0)
    return out + b"\xff" * 32


def image(version, broken=False):
    body = b"\xe9" + f"VERSION={version};{'BROKEN' if broken else 'OK'};".encode()
    return body + bytes(range(256)) * 300


def manifest_parts(parts=PARTS):
    return [{"name": n, "offset": hex(o), "size": hex(s)} for n, _, _, o, s in parts]


class FirmwareTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gb-fw-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        data = self.tmp / "data"
        data.mkdir()
        fw = data / "firmware"
        patches = {
            "FW_DIR": str(fw), "BACKUP_DIR": str(fw / "backup"), "STAGED_FILE": str(fw / "staged.json"),
            "REQUEST_FILE": str(data / "radio_update_request.json"), "RUNNING_FILE": str(data / "radio_update_running.json"),
            "STATE_FILE": str(data / "radio_update_state.json"), "LOCK_FILE": str(data / "radio_update.lock"),
        }
        for k, v in patches.items():
            p = mock.patch.object(firmware, k, v)
            p.start()
            self.addCleanup(p.stop)
        # The updater script creates settings.DATA_DIR: keep it in this test's folder, whatever an
        # earlier test left there (it used to recreate another test's deleted temp folder).
        p = mock.patch.object(firmware.settings, "DATA_DIR", str(data))
        p.start()
        self.addCleanup(p.stop)
        self.flash = self.tmp / "flash.bin"
        with open(self.flash, "wb") as f:
            f.truncate(FLASH_SIZE)
        self.write_flash(0x8000, partition_table())
        self.write_flash(0x10000, image("2.6.11.60ec05e"))
        self.write_flash(0x670000, b"SETTINGS-AND-KEYS" * 100)
        self.esptool_log = self.tmp / "esptool.log"
        self.fail_writes = self.tmp / "fail_writes"
        env = {"GB_ESPTOOL_CMD": json.dumps([sys.executable, str(ROOT / "tests" / "fake_esptool.py")]),
               "FAKE_FLASH": str(self.flash), "FAKE_ESPTOOL_LOG": str(self.esptool_log),
               "FAKE_ESPTOOL_FAIL_WRITES_FILE": str(self.fail_writes)}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)

    def write_flash(self, offset, data):
        with open(self.flash, "r+b") as f:
            f.seek(offset)
            f.write(data)

    def read_flash(self, offset, size):
        with open(self.flash, "rb") as f:
            f.seek(offset)
            return f.read(size)

    def flash_hash(self):
        return hashlib.sha256(self.flash.read_bytes()).hexdigest()

    def probe(self, port, timeout=0):
        """The radio 'boots' the image in app0 unless it is marked broken."""
        head = self.read_flash(0x10000, 64)
        if not head.startswith(b"\xe9VERSION=") or b";BROKEN;" in head:
            return None
        return head.split(b"VERSION=", 1)[1].split(b";", 1)[0].decode()

    def settings_probe(self, port):
        return {"owner": "Server 0001", "config": {"lora": {"region": "US"}}, "channels": [],
                "firmware_version": self.probe(port)}

    def updater(self, **kw):
        kw.setdefault("version_probe", self.probe)
        kw.setdefault("settings_probe", self.settings_probe)
        return firmware.Updater("/dev/ttyFAKE", **kw)

    # a release as GitHub serves it
    def make_release(self, version="2.7.26.54e0d8d", target="heltec-v3", slug="HELTEC_V3", platform="esp32s3",
                     app_bytes=None, md5=None, parts=PARTS):
        app_bytes = app_bytes if app_bytes is not None else image(version)
        mt = {"version": version, "mcu": platform, "hwModelSlug": slug, "platformioTarget": target,
              "files": [{"name": f"firmware-{target}-{version}.bin", "part_name": "app0",
                         "md5": md5 or hashlib.md5(app_bytes).hexdigest(), "bytes": len(app_bytes)},
                        {"name": f"littlefs-{target}-{version}.bin", "part_name": "spiffs", "md5": "x"}],
              "part": manifest_parts(parts)}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(f"firmware-{target}-{version}.mt.json", json.dumps(mt))
            z.writestr(f"firmware-{target}-{version}.bin", app_bytes)
            z.writestr(f"littlefs-{target}-{version}.bin", b"\xff" * 100)
        files = {f"firmware-{version}.json": json.dumps({"version": version, "targets": [{"board": target, "platform": platform}]}).encode(),
                 f"firmware-{platform}-{version}.zip": buf.getvalue()}
        release = {"tag_name": f"v{version}", "html_url": "https://example.invalid/r", "name": "r",
                   "assets": [{"name": n, "browser_download_url": f"https://example.invalid/{n}", "size": len(b),
                               "digest": "sha256:" + hashlib.sha256(b).hexdigest()} for n, b in files.items()]}

        def downloader(url, dest, size, sha, progress=None):
            data = files[url.rsplit("/", 1)[1]]
            if sha and hashlib.sha256(data).hexdigest() != sha:
                raise firmware.FirmwareError("Download is damaged")
            Path(dest).write_bytes(data)
            return hashlib.sha256(data).hexdigest()
        return release, downloader


class StageTests(FirmwareTestBase):
    def test_stage_checks_and_keeps_only_the_app_image(self):
        release, dl = self.make_release()
        staged = firmware.stage_firmware("HELTEC_V3", "2.6.11.60ec05e", release=release, downloader=dl)
        self.assertEqual(staged["state"], "ready")
        self.assertEqual((staged["version"], staged["target"], staged["mcu"]), ("2.7.26.54e0d8d", "heltec-v3", "esp32s3"))
        self.assertTrue(staged["bin"].endswith("firmware-heltec-v3-2.7.26.54e0d8d.bin"))
        self.assertEqual(Path(staged["bin"]).read_bytes(), image("2.7.26.54e0d8d"))
        self.assertFalse(any("littlefs" in f for f in os.listdir(staged["dir"])))  # settings image never kept
        self.assertFalse(any(f.endswith(".download") for f in os.listdir(firmware.FW_DIR)))
        self.assertEqual(firmware.read_json(firmware.STAGED_FILE)["md5"], staged["md5"])

    def test_stage_refusals(self):
        cases = [
            (dict(md5="0" * 32), "MD5"),
            (dict(slug="TBEAM"), "Board mismatch"),
            (dict(platform="nrf52840"), "not an ESP32"),
            (dict(app_bytes=b"\x00not-an-image" * 10), "not an ESP32 image"),
            (dict(target="heltec-v4"), "no firmware for board"),
        ]
        for kw, err in cases:
            release, dl = self.make_release(**kw)
            with self.assertRaises(firmware.FirmwareError, msg=str(kw)) as cm:
                firmware.stage_firmware("HELTEC_V3", release=release, downloader=dl)
            self.assertIn(err, str(cm.exception))
        release, dl = self.make_release()
        release["assets"][1]["digest"] = "sha256:" + "0" * 64
        with self.assertRaises(firmware.FirmwareError):
            firmware.stage_firmware("HELTEC_V3", release=release, downloader=dl)


class UpdateTests(FirmwareTestBase):
    def stage(self, **kw):
        release, dl = self.make_release(**kw)
        return firmware.stage_firmware("HELTEC_V3", "2.6.11.60ec05e", release=release, downloader=dl)

    def test_update_writes_app_only_and_keeps_settings_and_a_backup(self):
        self.stage()
        settings_before = self.read_flash(0x670000, 0x180000)
        state = self.updater().run({"kind": "update", "requested_by": "admin"})
        self.assertEqual(state["result"], "updated", state)
        self.assertEqual(state["running_version"], "2.7.26.54e0d8d")
        self.assertEqual(state["settings_check"], "pending")
        self.assertEqual(self.read_flash(0x670000, 0x180000), settings_before)  # settings partition untouched
        self.assertEqual(self.read_flash(0x340000, 64), b"\0" * 64)  # app1 untouched
        writes = [l for l in self.esptool_log.read_text().splitlines() if l.startswith("write-flash")]
        self.assertEqual(len(writes), 1)
        self.assertTrue(writes[0].startswith("write-flash 0x10000 "))
        backup = Path(state["rollback_image"])
        self.assertTrue(backup.read_bytes().startswith(image("2.6.11.60ec05e")))
        self.assertEqual(state["rollback_version"], "2.6.11.60ec05e")
        self.assertTrue(any(f.startswith("settings-2") for f in os.listdir(firmware.BACKUP_DIR)))
        self.assertEqual(oct(os.stat(firmware.BACKUP_DIR + "/settings-before-update.json").st_mode & 0o777), "0o600")
        # and back again
        state = self.updater().run({"kind": "rollback", "requested_by": "admin"})
        self.assertEqual(state["result"], "rolled_back", state)
        self.assertEqual(self.probe(None), "2.6.11.60ec05e")

    def test_new_firmware_that_does_not_start_is_replaced_by_the_old(self):
        self.stage(app_bytes=image("2.7.26.54e0d8d", broken=True))
        state = self.updater().run({"kind": "update"})
        self.assertEqual(state["result"], "restored_previous", state)
        self.assertEqual(self.probe(None), "2.6.11.60ec05e")
        self.assertIn("did not start", state["message"])

    def test_wrong_version_reported_is_replaced_by_the_old(self):
        self.stage(app_bytes=image("2.5.0.aaaaaaa"))
        state = self.updater().run({"kind": "update"})
        self.assertEqual(state["result"], "restored_previous", state)

    def test_refusals_leave_the_radio_untouched(self):
        before = self.flash_hash()
        state = self.updater().run({"kind": "update"})  # nothing staged
        self.assertEqual(state["result"], "failed")
        staged = self.stage(parts=[p if p[0] != "spiffs" else ("spiffs", 1, 0x82, 0x660000, 0x190000) for p in PARTS])
        state = self.updater().run({"kind": "update"})
        self.assertIn("flash layout differs", state["message"])
        staged = self.stage()
        Path(staged["bin"]).write_bytes(image("9.9.9.bad"))
        state = self.updater().run({"kind": "update"})
        self.assertIn("changed after it was checked", state["message"])
        self.stage()
        state = self.updater(settings_probe=lambda port: (_ for _ in ()).throw(OSError("no answer"))).run({"kind": "update"})
        self.assertIn("nothing was changed", state["message"])
        self.assertEqual(self.flash_hash(), before)
        self.assertFalse(any(l.startswith("write-flash") for l in self.esptool_log.read_text().splitlines()))

    def test_unreadable_current_firmware_stops_before_writing(self):
        self.stage()
        self.write_flash(0x10000, b"\xff" * 64)  # what was read back is not an ESP32 image
        settings = mock.patch.object(self, "settings_probe", lambda port: {"firmware_version": "2.6.11.60ec05e"})
        with settings:
            state = self.updater(settings_probe=self.settings_probe).run({"kind": "update"})
        self.assertIn("not valid; nothing was changed", state["message"])
        self.assertFalse(any(l.startswith("write-flash") for l in self.esptool_log.read_text().splitlines()))

    def test_failed_write_is_retried(self):
        self.stage()
        self.fail_writes.write_text("1")
        state = self.updater().run({"kind": "update"})
        self.assertEqual(state["result"], "updated", state)

    def test_interrupted_update_resumes_and_finishes(self):
        self.stage()
        firmware.write_json(firmware.REQUEST_FILE, {"kind": "update", "requested_by": "admin"})
        req = firmware.take_request()
        self.assertFalse(os.path.exists(firmware.REQUEST_FILE))
        self.assertTrue(os.path.exists(firmware.RUNNING_FILE))
        self.assertTrue(firmware.update_in_progress())
        # simulate a power cut halfway through writing: backup taken, app0 half written
        u = self.updater()

        def cut(tool, offset, path):
            self.write_flash(offset, b"\xe9VERSION=garbage;BROKEN;")
            raise KeyboardInterrupt
        with mock.patch.object(firmware.Esptool, "write_flash", cut):
            with self.assertRaises(KeyboardInterrupt):
                u.run(req)
        self.assertEqual(firmware.read_json(firmware.STATE_FILE)["stage"], "writing")
        # systemd starts the updater again (the running file is still there)
        req = firmware.take_request()
        self.assertEqual(req["attempt"], 1)
        state = self.updater().run(req)
        firmware.finish_request()
        self.assertEqual(state["result"], "updated", state)
        self.assertEqual(state["rollback_version"], "2.6.11.60ec05e")  # the first run's backup
        self.assertTrue(Path(state["rollback_image"]).read_bytes().startswith(image("2.6.11.60ec05e")))
        self.assertEqual(len([f for f in os.listdir(firmware.BACKUP_DIR) if f.startswith("app0-")]), 1)
        self.assertFalse(firmware.update_in_progress())

    def test_resume_gives_up_after_a_few_tries(self):
        firmware.write_json(firmware.RUNNING_FILE, {"kind": "update", "attempt": firmware.MAX_RESUMES})
        self.assertIsNone(firmware.take_request())
        self.assertEqual(firmware.read_json(firmware.STATE_FILE)["result"], "failed")
        self.assertFalse(firmware.update_in_progress())

    def test_rollback_path_must_stay_in_backup_folder(self):
        firmware.write_json(firmware.STATE_FILE, {"rollback_image": "/etc/passwd", "rollback_md5": "x", "rollback_version": "1"})
        state = self.updater().run({"kind": "rollback"})
        self.assertIn("not in the backup folder", state["message"])

    def test_helpers(self):
        self.assertTrue(firmware.same_version("2.7.26.54e0d8d", "v2.7.26.54e0d8d"))
        self.assertTrue(firmware.same_version("2.7.26.54e0d8d", "2.7.26"))
        self.assertFalse(firmware.same_version("2.7.26.54e0d8d", "2.7.26.aaaaaaa"))
        self.assertFalse(firmware.same_version("2.6.11.60ec05e", "2.7.26.54e0d8d"))
        self.assertEqual(firmware.board_target_for("HELTEC_V3"), "heltec-v3")
        parts = firmware.parse_partition_table(partition_table())
        self.assertEqual([p["name"] for p in parts], ["nvs", "otadata", "app0", "app1", "spiffs", "coredump"])
        self.assertEqual(parts[2]["offset"], 0x10000)


class UpdaterScriptTests(FirmwareTestBase):
    def test_script_runs_a_request_with_the_lock_held(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rfu", ROOT / "scripts" / "radio_firmware_update.py")
        rfu = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rfu)
        self.assertEqual(rfu.main(), 0)  # nothing requested
        release, dl = self.make_release()
        firmware.stage_firmware("HELTEC_V3", release=release, downloader=dl)
        firmware.write_json(firmware.REQUEST_FILE, {"kind": "update", "requested_by": "admin"})
        with mock.patch.object(rfu.settings, "MESHTASTIC_PORT", "/dev/ttyFAKE", create=True), \
                mock.patch.object(firmware, "radio_firmware_version", self.probe), \
                mock.patch.object(firmware, "radio_settings_snapshot", self.settings_probe), \
                mock.patch.object(firmware.Updater.__init__, "__defaults__",
                                  (firmware.Esptool, self.probe, self.settings_probe)):
            self.assertEqual(rfu.main(), 0)
        self.assertEqual(firmware.read_json(firmware.STATE_FILE)["result"], "updated")
        self.assertFalse(os.path.exists(firmware.RUNNING_FILE))


if __name__ == "__main__":
    unittest.main()
