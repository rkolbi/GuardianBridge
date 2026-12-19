"""Radio tab back end (dispatcher/radio.py), checked against the real meshtastic protobufs
with a fake radio: backups before changes, auto-undo, lockout guards, no private key."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_real_meshtastic_api as real  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class RadioTabBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        py = real._real_python()
        if py is None:
            raise unittest.SkipTest("real meshtastic library not installed")
        result = subprocess.run([py, "-I", str(ROOT / "tests" / "radio_check_script.py"), str(ROOT)],
                                capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr[-3000:])
        cls.r = json.loads(result.stdout.strip().splitlines()[-1])

    def test_status_for_map(self):
        self.assertTrue(self.r["status_connected"])
        self.assertFalse(self.r["status_has_private_key"])
        self.assertTrue(self.r["status_public_key"])
        self.assertTrue(self.r["modem_preset_options"])
        self.assertEqual(self.r["channels"], 2)
        self.assertEqual(self.r["status_file_mode"], "0o640")

    def test_change_is_backed_up_first_and_undone_if_quiet(self):
        for key in ("lora_applied", "lora_msg_mentions_undo", "backup_made", "backup_has_old_hop_limit",
                    "undo_pending", "undo_restored", "undo_in_transaction", "undo_notified", "undo_cleared"):
            self.assertTrue(self.r[key], key)
        self.assertEqual(self.r["backup_mode"], "0o600")  # holds channel keys
        self.assertEqual(self.r["undo_result"], "undone")
        self.assertIn("waiting for Keep or Undo", self.r["second_mesh_change_refused"])

    def test_change_kept_when_radios_heard_or_confirmed(self):
        self.assertEqual(self.r["heard_result"], "kept")
        self.assertTrue(self.r["heard_kept"])
        self.assertTrue(self.r["keep_cleared"])
        self.assertTrue(self.r["module_no_undo"])  # module settings don't affect reaching the mesh

    def test_lockout_settings_are_refused(self):
        for key in ("refuse_serial_off", "refuse_managed", "refuse_power_saving", "refuse_tx_off",
                    "refuse_serial_module_console", "refuse_bad_enum", "refuse_unknown_section"):
            self.assertTrue(self.r[key], key)
        self.assertTrue(self.r["nothing_written_when_refused"])
        self.assertTrue(self.r["no_undo_after_refusals"])
        self.assertTrue(self.r["private_key_unchanged"])

    def test_channels_owner_position_restore(self):
        self.assertIn("primary", self.r["refuse_primary_demote"])
        self.assertIn("16 bytes", self.r["refuse_bad_psk"])
        self.assertTrue(self.r["channel_written"])
        self.assertTrue(self.r["refuse_long_owner"])
        self.assertIn("GB Gateway", self.r["owner_msg"])
        self.assertTrue(self.r["refuse_position"])
        self.assertTrue(self.r["position_written"])
        self.assertEqual(self.r["refuse_traversal"], "Unknown backup file.")
        self.assertIn("Restored", self.r["restore_msg"])
        self.assertTrue(self.r["restore_undo_pending"])

    def test_settings_checked_after_firmware_update(self):
        self.assertTrue(self.r["fw_check_pending"])
        self.assertEqual(self.r["fw_result"], "updated")
        self.assertEqual(self.r["fw_settings_check"], "restored")
        for key in ("fw_region_restored", "fw_channel_restored", "fw_notified", "fw_check_not_pending", "fw_status_keys"):
            self.assertTrue(self.r[key], key)
        self.assertIsNone(self.r["fw_second_call"])
        self.assertEqual(self.r["fw_ok_when_kept"], ["updated", "ok"])

    def test_command_results_are_recorded(self):
        self.assertTrue(self.r["handle_refused_raised"])
        self.assertTrue(self.r["last_change_recorded"])
        self.assertIn("rebooting", self.r["reboot"])
        self.assertTrue(self.r["version_compare"])

    def test_radio_rebooted_once_per_computer_boot(self):
        # Once per boot, only soon after boot, never in a loop.
        for key in ("boot_first_start_reboots", "boot_second_start_no_reboot", "boot_late_start_no_reboot",
                    "boot_late_start_recorded", "boot_disabled_no_reboot", "boot_unrecordable_no_reboot"):
            self.assertTrue(self.r[key], key)


if __name__ == "__main__":
    unittest.main()
