# GuardianBridge Deployment Guide (Current 1.6)

This document is the current deployment reference for GuardianBridge 1.6.

For full feature and operations documentation, use:
- `/opt/GuardianBridge/README.md`
- `/opt/GuardianBridge/Docs/ARCHITECTURE.md`

## 1. Prerequisites

- Linux host (Debian/Raspberry Pi OS recommended)
- Python 3.9+
- Meshtastic radio connected via USB
- Apache or Nginx with PHP and SQLite support
- `php-sqlite3` package installed

## 2. Install GuardianBridge

```bash
git clone <repo-url> ~/guardian-bridge
sudo mv ~/guardian-bridge /opt/GuardianBridge
sudo mkdir -p /opt/GuardianBridge/data
sudo chown -R <app_user>:<app_group> /opt/GuardianBridge
cd /opt/GuardianBridge
pip3 install -r requirements.txt
```

## 3. Configure Environment

```bash
cp .env.example .env
nano .env
```

Set at minimum:
- `ADMIN_USERNAME`
- `ADMIN_PASSWORD_HASH`
- email/IMAP/SMTP settings
- GPS and broadcast settings

Generate admin hash:
```bash
php -r "echo password_hash('YourPassword', PASSWORD_DEFAULT) . PHP_EOL;"
```

## 4. Deploy Web Files

```bash
sudo cp /opt/GuardianBridge/www/map.php /var/www/html/map.php
sudo cp /opt/GuardianBridge/www/mop.php /var/www/html/mop.php
sudo cp /opt/GuardianBridge/www/db.php /var/www/html/db.php
sudo cp -r /opt/GuardianBridge/www/map-items /var/www/html/map-items
sudo ln -sf /var/www/html/map.php /var/www/html/index.php
```

## 5. Permissions (Critical)

GuardianBridge uses SQLite WAL mode. The DB file and DB directory must be writable by both the dispatcher user and web server group.

Recommended baseline:
```bash
sudo usermod -a -G www-data <app_user>
sudo chown -R <app_user>:www-data /opt/GuardianBridge
sudo find /opt/GuardianBridge -type d -exec chmod 2775 {} \;
sudo find /opt/GuardianBridge -type f -exec chmod 664 {} \;
# Settings: the web server group must read AND write .env (MAP > Settings saves it).
sudo chmod 660 /opt/GuardianBridge/.env
# Member data (database, contact details): closed to other local accounts.
sudo chmod 2770 /opt/GuardianBridge/data
```

MAP saves settings by writing a new `.env` next to the old one and swapping it in (a power
cut can never leave a half-written file), so the web server group also needs write access to
`/opt/GuardianBridge` itself (the `2775` above). After a save, `.env` belongs to `www-data`;
that is expected. Do not make `data/` readable by others again: the folder's `2770` is what
keeps other local accounts out, whatever the files' own permissions are.

After group changes, log out/in or reboot.
Do not run weather/email cron jobs as `root`; those jobs must run as `<app_user>` to avoid SQLite readonly write failures.

## 6. Create Service

`/etc/systemd/system/guardianbridge.service`:

```ini
[Unit]
Description=GuardianBridge System
After=network.target

[Service]
Type=simple
User=<app_user>
Group=<app_group>
WorkingDirectory=/opt/GuardianBridge
ExecStart=/usr/bin/python3 /opt/GuardianBridge/meshtastic_dispatcher.py
UMask=0002
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable/start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable guardianbridge.service
sudo systemctl start guardianbridge.service
```

### Run from a pinned Python environment (recommended)

```bash
cd /opt/GuardianBridge
sudo python3 -m venv .venv
sudo .venv/bin/pip install -r requirements-lock.txt
sudo mkdir -p /etc/systemd/system/guardianbridge.service.d
sudo cp scripts/systemd/guardianbridge-venv.conf /etc/systemd/system/guardianbridge.service.d/20-venv.conf
sudo cp scripts/systemd/guardianbridge-reliability.conf /etc/systemd/system/guardianbridge.service.d/10-reliability.conf
sudo cp scripts/systemd/guardianbridge-watchdog.conf /etc/systemd/system/guardianbridge.service.d/30-watchdog.conf
sudo systemctl daemon-reload && sudo systemctl restart guardianbridge
```
Keep `.venv` owned by root so the service account cannot change its packages. Operators'
day-to-day guide: `Docs/OPERATOR_RUNBOOK.md`.

## 7. Cron Jobs

Install cron entries for the same user that runs `guardianbridge.service`:
```bash
sudo -u <app_user> crontab -e
```

```bash
*/5 * * * * umask 0002; /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/weather_fetcher.py >> /opt/GuardianBridge/data/cron.log 2>&1
*/5 * * * * umask 0002; /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/email_processor.py >> /opt/GuardianBridge/data/cron.log 2>&1
```
Do not place these entries in root's crontab. Use the project's own Python (`.venv`, created
above) as shown, so an operating-system update cannot change the libraries these jobs use.
`scripts/crontab.meshweather` holds the complete set.

Optional: copy backups to a second drive every night (default destination
`/mnt/USB/GuardianBridge-backups`, set with `EXTERNAL_BACKUP_DIR`). The script refuses to
write if the drive is not mounted:
```bash
30 3 * * * /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/copy_backups_to_usb.py >> /opt/GuardianBridge/data/cron.log 2>&1
```
The copies include `.env` and the radio configuration (channel keys), so the folder is
created private (0700) to the service user.

## 7a. NOAA Weather Radio Receiver (works without internet)

With an RTL-SDR dongle and an antenna, GuardianBridge decodes NOAA Weather Radio SAME
alerts and sends them to alert subscribers even when the internet is down. If NWS
(internet) reports the same event, it is sent only once.

```bash
sudo apt install rtl-sdr multimon-ng ffmpeg   # ffmpeg: the MAP/MOP Weather radio button
# Only one program may use the dongle: retire any older decoder service first, e.g.
#   sudo systemctl disable --now sdr-decoder.service && sudo systemctl mask sdr-decoder.service
sudo cp /opt/GuardianBridge/scripts/systemd/guardianbridge-noaa.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now guardianbridge-noaa.service
journalctl -u guardianbridge-noaa.service -f
```

The service runs fine with no dongle attached: it waits and starts listening when one is
plugged in (the DVB-T kernel driver `dvb_usb_rtl28xxu` must be blacklisted). Settings in
MAP > Radio, last card "NOAA Weather Radio receiver (RTL-SDR)" (own Save NOAA Settings button):
- NOAA Station **Auto / Manual** (`NOAA_FREQUENCY_MODE`): Auto scans and uses the strongest
  station; Manual always uses `NOAA_FREQUENCY_MHZ`, which must be one of the 7 NOAA channels
  (162.400 to 162.550 in 25 kHz steps). Choose Manual with your county's assigned transmitter
  when the strongest station is not it. **Scan now** shows every channel's signal strength.
  These settings apply within about 10 seconds; the receiver does not need a restart.
  The service runs from `.venv` (create it first, section 6).
- `SAME_FIPS_CODES`: your county codes, e.g. `019163` (blank = accept everything heard).
- `NOAA_AUDIO_ENABLED` (`.env` only, default True): the MAP/MOP **Weather radio** button (live
  station audio, encoded by `ffmpeg` only while someone listens).
- `NOAA_SIGNAL_CHECK` (`.env` only, default True): warn (amber NOAA light, one admin notice) when
  the receiver hears only static for 15 minutes, e.g. antenna knocked over.
  With both `False`, `rtl_fm` feeds the decoder directly as before. Restart `guardianbridge-noaa`
  after changing either.

Check reception: the receiver logs the station's Required Weekly Test, and admins are told if
no weekly test has been heard for 8 days. Decode a recorded line by hand with
`echo "ZCZC-WXR-TOR-019163+0030-3451030-KDVN/NWS-" | python3 noaa_same_receiver.py --parse`.

![NOAA receiver card](Images/v1.6/close-radio-noaa.png)
*Choose the station and county codes in MAP > Radio > NOAA Weather Radio receiver (the stations near the gateway are listed with the counties they serve).*

## 7b. Admin Notices

Admins (subscribers tagged `ADMIN`) get short mesh DMs and emails when the gateway restarts
(with the reason), loses or regains internet, the NOAA receiver goes on/offline, DMs fail,
commands back up, disk runs low, or an error occurs, plus a daily status message
(`ADMIN_HEARTBEAT_TIME`, default 08:00). Extra addresses: `ADMIN_ALERT_EMAILS`. Emails raised
while the internet is down are sent when it returns. When internet is lost or restored,
alert subscribers are also told once.

## 8. Validation

```bash
sudo systemctl status guardianbridge.service
journalctl -u guardianbridge.service -f
ls -lh /opt/GuardianBridge/data/guardianbridge.db
```

Web checks:
- MAP: `http://<host>/map.php`
- MOP: `http://<host>/mop.php`

<img src="Images/v1.6/close-map-login.png" alt="MAP sign-in" width="300"> <img src="Images/v1.6/close-mop-login.png" alt="MOP sign-in" width="300">

*Both sign-in pages. MOP lists the subscribers that have a password set (MAP > Users > More... > Login Password).*

![Health lights](Images/v1.6/close-lights.png)
*After signing in to MAP, the health lights should be green (grey for parts not in use, such as the NOAA receiver without a dongle).*

Post-install readonly-DB check:
```bash
SERVICE_USER="$(systemctl show guardianbridge.service -p User --value)"
sudo -u "$SERVICE_USER" crontab -l
sudo crontab -l | egrep 'weather_fetcher|email_processor' || true
sudo journalctl -u guardianbridge.service --since "-30 min" | grep -i "attempt to write a readonly database" || true
```

## 9. Notes

- MAP/MOP web actions are queued through SQLite command jobs.
- The legacy `data/commands/` file queue is not used since 1.4.
- Restart dispatcher after `.env` changes.

