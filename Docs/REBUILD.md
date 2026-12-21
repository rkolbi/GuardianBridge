# Rebuilding the GuardianBridge gateway on new hardware

**Version 1.6 · Updated December 20, 2026** · [Deployment guide](Guide%20to%20Deploying%20GuardianBridge.md)

Use this for replacement hardware. Keep the original gateway offline during cutover to prevent two dispatchers from serving the same identity. Check the manifest for missing items. A Git checkout alone does not include member records, credentials or radio keys.

Look for the nightly recovery set on the backup drive
(`/mnt/USB/GuardianBridge-backups`, or wherever `EXTERNAL_BACKUP_DIR` points), written nightly:

| File | What it is |
|------|------------|
| `guardianbridge_db_<date>_<time>.db` | the database: subscribers, SOS log, chat, welfare, stock |
| `env_<date>.txt` | the settings file `.env` (includes the admin password hash and email passwords) |
| `radio_config_<date>.json` | the radio's settings, including channel keys |
| `rebuild_kit_<date>.tar.gz` | the code, web files, system configuration and this checklist |

These files can contain personal and medical data, credentials and channel keys. Verify access on the actual filesystem. Keep an untouched copy of the recovery set.
The daily restore test (MAP, Status tab, Readiness card) shows whether the newest copies were
restorable. Use the newest set whose restore test passed.

## 1. Unpack the kit

```bash
mkdir -p ~/gb-rebuild && cd ~/gb-rebuild
read -rp 'Backup date (YYYYMMDD): ' DAY
DRIVE=/mnt/USB/GuardianBridge-backups
tar -xzf "$DRIVE/rebuild_kit_${DAY}.tar.gz"
cat manifest.txt          # anything listed as missing must be collected by hand
```

The kit contains `code/opt/GuardianBridge` (the program), `code/www` (GuardianBridge's web files)
and `system/` (systemd units, crontab, logrotate and Apache config, permissions, Python packages).

## 2. Base system (Debian / DietPi / Raspberry Pi OS)

Any Debian-family Linux computer works (desktop or server PC, virtual machine, or single-board computer); the installer detects which. On a Raspberry Pi, install the 64-bit system on a USB SSD, not a microSD card (see [the deployment guide](Guide%20to%20Deploying%20GuardianBridge.md#raspberry-pi-use-an-ssd-not-an-sd-card)). A gateway is often rebuilt because its SD card wore out.

```bash
sudo apt install apache2 libapache2-mod-php php-sqlite3 python3 python3-venv sqlite3 acl   # PHP runs inside Apache (mod_php), as on the original gateway
sudo apt install rtl-sdr multimon-ng ffmpeg # only with the NOAA weather radio receiver (ffmpeg: Weather radio button)
sudo groupadd -f guardian
sudo useradd --system --create-home --user-group --groups dialout,guardian,www-data meshweather   # see system/permissions.txt
```

## 3. Program and Python environment

```bash
sudo mkdir -p /opt/GuardianBridge
sudo cp -a code/opt/GuardianBridge/. /opt/GuardianBridge/
sudo python3 -m venv /opt/GuardianBridge/.venv
sudo /opt/GuardianBridge/.venv/bin/pip install -r system/pip-freeze.txt   # the exact versions that ran
sudo mkdir -p /opt/GuardianBridge/data /opt/GuardianBridge/AutoBackUp
```

## 4. Settings, database, permissions

```bash
ls "$DRIVE"/guardianbridge_db_*.db
read -rp 'Verified database filename, including .db: ' DB_FILE
sudo install -o meshweather -g www-data -m 0660 "$DRIVE/env_${DAY}.txt" /opt/GuardianBridge/.env
sudo install -o meshweather -g www-data -m 0660 "$DRIVE/$DB_FILE" /opt/GuardianBridge/data/guardianbridge.db
sudo install -o meshweather -g www-data -m 0600 "$DRIVE/radio_config_${DAY}.json" /opt/GuardianBridge/AutoBackUp/radio_config_backup.json
```

Then set owners, modes and the `data/` ACL as recorded in `system/permissions.txt`
(owner:group, mode, path), for example:

```bash
sudo chown meshweather:www-data /opt/GuardianBridge/.env /opt/GuardianBridge/data /opt/GuardianBridge/AutoBackUp
sudo chmod 660 /opt/GuardianBridge/.env
sudo chown meshweather:www-data /opt/GuardianBridge
sudo chmod 2775 /opt/GuardianBridge
sudo chmod 2770 /opt/GuardianBridge/data /opt/GuardianBridge/AutoBackUp
sudo chown meshweather:www-data /opt/GuardianBridge/data/guardianbridge.db && sudo chmod 660 /opt/GuardianBridge/data/guardianbridge.db
# the ACL section of system/permissions.txt, saved as data.acl:
sudo setfacl --restore=data.acl
sudo install -d -o www-data -g www-data -m 700 /var/lib/guardianbridge /var/lib/guardianbridge/sessions
```

## 5. Web panels (MAP and MOP)

```bash
sudo cp -a code/www/. /var/www/                  # this gateway's web root is /var/www
apache2ctl -M | grep php_module   # mod_php (enabled by libapache2-mod-php); its settings: /etc/php/*/apache2/php.ini
```

The current kit saves the active Apache site as `system/apache-site.conf` (whether the original gateway used `guardianbridge.conf` or `000-default.conf`). Inspect it, then install it under the GuardianBridge site name and enable it:

```bash
sudo install -m 0644 system/apache-site.conf /etc/apache2/sites-available/guardianbridge.conf
sudo a2dissite 000-default.conf
sudo a2ensite guardianbridge.conf
sudo apache2ctl configtest
sudo systemctl reload apache2
```

If an older kit lacks `system/apache-site.conf`, configure Apache for `/var/www` using [deployment step 4](Guide%20to%20Deploying%20GuardianBridge.md#4-deploy-the-web-files). An older kit may instead contain `system/apache-000-default.conf`; inspect it before use.

Map tiles are not in the kit (they are large): re-download them with `map_tile_downloader.py`,
or the map shows without background tiles.

## 6. Services and scheduled jobs

Before starting, review the recovered database offline. Use the read-only checks in the [upgrade checklist](Guide%20to%20Deploying%20GuardianBridge.md). Reconcile active incidents, old email, pending command jobs, radio messages and welfare checks with the shift log. A restored queue can replay messages. Keep the original radio configuration backup separate. Connect the intended radio before enabling the dispatcher.

**After a power loss:** Check the dispatcher heartbeat and radio reception, verify
active incidents with the shift log, and inspect pending queues (saved messages
may replay). Check the system clock and confirm the backup drive is mounted.


Confirm the copied service units use the restored interpreter and account. Merge the crontab with any existing jobs on a repurposed host. The example assumes a fresh host.

```bash
sudo cp -r system/systemd/. /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now guardianbridge.service guardianbridge-radio-update.path guardianbridge-restart.path
sudo systemctl enable --now guardianbridge-noaa.service      # only with the NOAA receiver
sudo crontab -u meshweather system/crontab.meshweather
sudo cp system/logrotate.guardianbridge /etc/logrotate.d/guardianbridge
```

## 7. Radio

Reconnect the NOAA receiver's antenna and RTL-SDR dongle (tested with an RTL-SDR Blog V3), then
confirm `guardianbridge-noaa` is listening to the intended station in MAP > Radio. The restored
`.env` holds the station setting: Auto, or Manual on one of the NOAA channels from 162.400 to
162.550 MHz.

If the connected USB radio is a replacement, open MAP, Radio tab, and restore
the settings from the backup straight away (this restores the channel keys, so the mesh can read
it again). Do it promptly: the gateway saves the connected radio's settings to that same file every
few hours, and with a blank replacement radio that would replace the good copy. If that happened,
copy `radio_config_<date>.json` from the backup drive again (step 4) and restore.

## 8. Check

- Run section 8 of the deployment guide. Verify the automatic SQLite migration and record the activation time using `data/deployment.ok`.
- Confirm the dispatcher and radio are live. Review any DEGRADED reasons. Confirm incident IDs on both panels and reconcile any restored queues.
- Run the restore test by hand:
  `sudo -u meshweather /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/restore_drill.py`
- Send a routine `gateway` DM. Coordinate any test email with administrators first.
- Check that the backup drive is mounted again (`EXTERNAL_BACKUP_DIR`), so nightly copies resume.

![Health lights all green](Images/v1.6/close-lights.png)
*A healthy gateway: all lights green (grey for parts not in use).*
