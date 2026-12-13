# Rebuilding the GuardianBridge gateway on new hardware

Use this when the gateway computer is lost or broken. Everything needed is on the backup drive
(`/mnt/USB/GuardianBridge-backups`, or wherever `EXTERNAL_BACKUP_DIR` points), written nightly:

| File | What it is |
|------|------------|
| `guardianbridge_db_<date>_<time>.db` | the database: subscribers, SOS log, chat, welfare, stock |
| `env_<date>.txt` | the settings file `.env` (includes the admin password hash and email passwords) |
| `radio_config_<date>.json` | the radio's settings, including channel keys |
| `rebuild_kit_<date>.tar.gz` | the code, web files, system configuration and this checklist |

These files hold personal and medical details and secrets: keep them private (they are 0600).
The daily restore test (MAP, Status tab, Readiness card) shows whether the newest copies were
restorable. Use the newest set whose restore test passed.

## 1. Unpack the kit

```bash
mkdir -p ~/gb-rebuild && cd ~/gb-rebuild
tar -xzf /mnt/USB/GuardianBridge-backups/rebuild_kit_<date>.tar.gz
cat manifest.txt          # anything listed as missing must be collected by hand
```

The kit contains `code/opt/GuardianBridge` (the program), `code/www` (GuardianBridge's web files)
and `system/` (systemd units, crontab, logrotate and Apache config, permissions, Python packages).

## 2. Base system (Debian / DietPi / Raspberry Pi OS)

```bash
sudo apt install apache2 libapache2-mod-php php-sqlite3 python3 python3-venv sqlite3 acl   # PHP runs inside Apache (mod_php), as on the original gateway
sudo apt install rtl-sdr multimon-ng ffmpeg # only with the NOAA weather radio receiver (ffmpeg: Weather radio button)
sudo groupadd -f guardian
sudo useradd --system --create-home --groups dialout,guardian meshweather   # see system/permissions.txt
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
sudo cp /mnt/USB/GuardianBridge-backups/env_<date>.txt /opt/GuardianBridge/.env
sudo cp /mnt/USB/GuardianBridge-backups/guardianbridge_db_<date>_<time>.db /opt/GuardianBridge/data/guardianbridge.db
sudo cp /mnt/USB/GuardianBridge-backups/radio_config_<date>.json /opt/GuardianBridge/AutoBackUp/radio_config_backup.json
```

Then set owners, modes and the `data/` ACL as recorded in `system/permissions.txt`
(owner:group, mode, path), for example:

```bash
sudo chown meshweather:www-data /opt/GuardianBridge/.env /opt/GuardianBridge/data /opt/GuardianBridge/AutoBackUp
sudo chmod 660 /opt/GuardianBridge/.env
sudo chmod 2770 /opt/GuardianBridge/data
sudo chown meshweather:www-data /opt/GuardianBridge/data/guardianbridge.db && sudo chmod 660 /opt/GuardianBridge/data/guardianbridge.db
# the ACL section of system/permissions.txt, saved as data.acl:
sudo setfacl --restore=data.acl
sudo install -d -o www-data -g www-data -m 700 /var/lib/guardianbridge /var/lib/guardianbridge/sessions
```

## 5. Web panels (MAP and MOP)

```bash
sudo cp -a code/www/. /var/www/                  # this gateway's web root is /var/www
sudo cp system/apache-000-default.conf /etc/apache2/sites-available/000-default.conf
sudo systemctl reload apache2
apache2ctl -M | grep php_module   # mod_php (enabled by libapache2-mod-php); its settings: /etc/php/*/apache2/php.ini
```

Map tiles are not in the kit (they are large): re-download them with `map_tile_downloader.py`,
or the map shows without background tiles.

## 6. Services and scheduled jobs

```bash
sudo cp -r system/systemd/. /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now guardianbridge.service guardianbridge-radio-update.path guardianbridge-restart.path
sudo systemctl enable --now guardianbridge-noaa.service      # only with the NOAA receiver
sudo crontab -u meshweather system/crontab.meshweather
sudo cp system/logrotate.guardianbridge /etc/logrotate.d/guardianbridge
```

## 7. Radio

Plug in the Meshtastic radio (USB). If it is a replacement radio, open MAP, Radio tab, and restore
the settings from the backup straight away (this restores the channel keys, so the mesh can read
it again). Do it promptly: the gateway saves the connected radio's settings to that same file every
few hours, and with a blank replacement radio that would replace the good copy. If that happened,
copy `radio_config_<date>.json` from the backup drive again (step 4) and restore.

## 8. Check

- MAP, Status tab: dispatcher running, radio connected, Readiness card green.
- Run the restore test by hand:
  `sudo -u meshweather /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/restore_drill.py`
- Send a test message from a radio and a test email to admins (Readiness card).
- Check that the backup drive is mounted again (`EXTERNAL_BACKUP_DIR`), so nightly copies resume.

![Health lights all green](Images/v1.6/close-lights.png)
*A healthy gateway: all lights green (grey for parts not in use).*
