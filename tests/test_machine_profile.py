"""scripts/machine_profile.sh: the installer recognises the computer it runs on and adapts."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "scripts" / "machine_profile.sh"

OS_RELEASE = {
    "debian": 'ID=debian\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n',
    "ubuntu": 'ID=ubuntu\nID_LIKE=debian\nNAME="Ubuntu"\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n',
    "fedora": 'ID=fedora\nNAME="Fedora Linux"\nVERSION_ID="41"\n',
}


class MachineProfileTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="gb-machine-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def put(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def machine(self, os_id="debian", model=None, dmi=None, ram_mb=4096, rtc=True, root_dev="/dev/nvme0n1p2",
                mmc_type="SD", usb=False, rotational="0", **env):
        shutil.rmtree(self.root, ignore_errors=True)  # a fresh fake computer each time
        self.root.mkdir()
        self.put("etc/os-release", OS_RELEASE[os_id])
        self.put("proc/meminfo", f"MemTotal: {ram_mb * 1024} kB\n")
        if model:
            self.put("proc/device-tree/model", model + "\0")
        if dmi:
            self.put("sys/class/dmi/id/sys_vendor", dmi[0] + "\n")
            self.put("sys/class/dmi/id/product_name", dmi[1] + "\n")
        if rtc:
            (self.root / "sys/class/rtc/rtc0").mkdir(parents=True)
        dev = root_dev.rsplit("/", 1)[1]
        if dev.startswith("mmcblk"):
            self.put(f"sys/block/{dev.split('p')[0]}/device/type", mmc_type + "\n")
        elif dev.startswith("sd"):
            base = dev.rstrip("0123456789")
            target = self.root / ("sys/devices/usb1/" if usb else "sys/devices/ata1/") / base
            (target / "queue").mkdir(parents=True)
            (target / "queue" / "rotational").write_text(rotational + "\n")
            (self.root / "sys/block").mkdir(parents=True, exist_ok=True)
            os.symlink(target, self.root / "sys/block" / base)
        defaults = {"GB_ARCH": "aarch64", "GB_PKG_ARCH": "arm64", "GB_VIRT": "", "GB_TIMESYNC": "systemd-timesyncd",
                    "GB_FREE_MB": "20000", "GB_ROOT_SOURCE": root_dev}
        defaults.update(env)
        script = (f"set -Eeuo pipefail; source '{LIB}'; gb_detect_machine; "
                  "for v in KIND MODEL PI OS DEBIAN_LIKE PREBUILT RAM_MB DISK RTC TIMESYNC; do "
                  "n=MACHINE_$v; printf '%s=%s\\n' $v \"${!n}\"; done; "
                  "for a in \"${MACHINE_ADVICE[@]}\"; do printf 'ADVICE=%s\\n' \"$a\"; done; gb_print_machine >/dev/null")
        out = subprocess.run(["bash", "-c", script], env={**os.environ, "GB_SYSROOT": str(self.root), **defaults},
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        info, advice = {}, []
        for line in out.stdout.splitlines():
            k, _, v = line.partition("=")
            (advice.append(v) if k == "ADVICE" else info.__setitem__(k, v))
        return info, " | ".join(advice)

    def test_raspberry_pi_4_on_an_sd_card(self):
        info, advice = self.machine(model="Raspberry Pi 4 Model B Rev 1.5", rtc=False, root_dev="/dev/mmcblk0p2")
        self.assertEqual((info["KIND"], info["PI"], info["DISK"], info["PREBUILT"]), ("raspberry-pi", "4", "sd-card", "1"))
        self.assertIn("USB SSD", advice)
        self.assertIn("no hardware clock", advice)
        self.assertNotIn("compiled", advice)

    def test_raspberry_pi_5_on_usb_ssd_needs_its_clock_battery(self):
        info, advice = self.machine(model="Raspberry Pi 5 Model B Rev 1.0", root_dev="/dev/sda2", usb=True)
        self.assertEqual((info["PI"], info["DISK"]), ("5", "usb"))
        self.assertIn("clock battery", advice)
        self.assertNotIn("SD card", advice)

    def test_32_bit_raspberry_pi_os_gets_64_bit_advice_and_build_tools(self):
        info, advice = self.machine(model="Raspberry Pi 3 Model B Plus Rev 1.3", GB_ARCH="armv7l", GB_PKG_ARCH="armhf",
                                    root_dev="/dev/mmcblk0p2", ram_mb=906)
        self.assertEqual(info["PREBUILT"], "0")
        self.assertIn("64-bit version is recommended", advice)
        self.assertIn("compiled", advice)
        self.assertIn("906 MB of memory", advice)

    def test_desktop_server_needs_no_advice(self):
        info, advice = self.machine(dmi=("Example Corp", "Tower 3000"), GB_ARCH="x86_64", GB_PKG_ARCH="amd64",
                                    root_dev="/dev/sda1", GB_TIMESYNC="chrony")
        self.assertEqual((info["KIND"], info["MODEL"], info["DISK"], info["PREBUILT"]), ("pc", "Example Corp Tower 3000", "ssd", "1"))
        self.assertEqual(advice, "")

    def test_placeholder_dmi_names_are_dropped_and_hard_disks_recognised(self):
        info, _ = self.machine(dmi=("To be filled by O.E.M.", "To be filled by O.E.M."), GB_PKG_ARCH="amd64",
                               root_dev="/dev/sdb3", rotational="1")
        self.assertEqual((info["MODEL"], info["DISK"]), ("unknown", "hdd"))

    def test_other_single_board_computer_on_emmc_without_clock(self):
        info, advice = self.machine(model="Radxa ROCK 5B", rtc=False, root_dev="/dev/mmcblk1p1", mmc_type="MMC")
        self.assertEqual((info["KIND"], info["DISK"]), ("sbc", "emmc"))
        self.assertIn("no hardware clock", advice)
        self.assertNotIn("SD card", advice)

    def test_virtual_machine_and_missing_time_sync(self):
        info, advice = self.machine(dmi=("QEMU", "Standard PC (Q35 + ICH9, 2009)"), GB_PKG_ARCH="amd64", rtc=False,
                                    root_dev="/dev/vda1", GB_VIRT="kvm", GB_TIMESYNC="", GB_FREE_MB="1500")
        self.assertEqual(info["KIND"], "vm")
        self.assertIn("pass the Meshtastic radio's USB device", advice)
        self.assertIn("installer adds systemd-timesyncd", advice)
        self.assertIn("1500 MB of disk space", advice)
        self.assertNotIn("hardware clock", advice)  # a VM takes its time from the host

    def test_os_family(self):
        self.assertEqual(self.machine(os_id="ubuntu", dmi=("A", "B"), GB_PKG_ARCH="amd64")[0]["DEBIAN_LIKE"], "1")
        info, _ = self.machine(os_id="fedora", dmi=("A", "B"), GB_PKG_ARCH="amd64")
        self.assertEqual((info["DEBIAN_LIKE"], info["OS"]), ("0", "Fedora Linux 41"))

    def test_this_computer_is_detected_without_errors(self):
        script = f"set -Eeuo pipefail; source '{LIB}'; gb_detect_machine; gb_print_machine; gb_print_advice"
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("Computer:", out.stdout)

    def test_installer_uses_it(self):
        text = (ROOT / "scripts" / "install_guardianbridge.sh").read_text()
        self.assertIn('source "$SCRIPT_DIR/machine_profile.sh"', text)
        self.assertIn("if ((MACHINE_PREBUILT == 0)); then", text)
        self.assertNotIn("libssl-dev rustc cargo\n    sqlite3", text)  # build tools no longer unconditional
