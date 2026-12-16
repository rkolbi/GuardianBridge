# Deploying GuardianBridge 1.6

**December 15, 2026** · [System guide](README.md) · [Operator runbook](OPERATOR_RUNBOOK.md) · [Rebuild](REBUILD.md)

For a running gateway, use **Upgrading an existing installation** below. Sections 1–7 describe a new Debian-style installation. The examples assume the service account `meshweather`, web group `www-data`, a reviewed source tree and a web document root of `/var/www`. Substitute the configured document root on other hosts.

## Fresh-install script

From a reviewed checkout on a fresh Debian-style host with Python 3.11 or newer, run:

```bash
sudo bash scripts/install_guardianbridge.sh
```

The installer installs OS packages and the pinned Python environment, prompts for the MAP administrator password and gateway coordinates, creates the service account and database, configures Apache at `/var/www`, and installs systemd services and cron jobs. It also installs the NOAA RTL-SDR tools, USB permissions and receiver service by default; the service waits if no dongle is attached. It refuses to replace an existing GuardianBridge installation. Use `--env-file /path/to/configured.env` for unattended setup; the file must include `ADMIN_USERNAME`, a PHP `ADMIN_PASSWORD_HASH`, `LATITUDE`, and `LONGITUDE`. Use `--no-start` to connect the radios before starting services. Email cron runs only when credentials are configured. External USB backup jobs require a mounted drive and separate setup in section 7. Finish with the validation in section 8.

If the installer stops partway through, rerun it from the **same source checkout** with `sudo bash scripts/install_guardianbridge.sh --resume`. Add `--env-file /path/to/configured.env` if the first run stopped before writing `.env` and you need unattended setup. Resume repeats package installation and refreshes managed application and web files, while keeping an existing `.env`, database, and backups. It will refuse to overwrite a crontab that differs from the installer template. The root-owned progress marker at `/var/lib/guardianbridge-installer/in-progress` is moved to `completed` only after installation succeeds; an existing installation without that marker cannot use `--resume`.

## Upgrading an existing installation

1. Record the current service user, interpreter, settings, enabled units, web root and installed version. Check the dispatcher heartbeat, radio state and firmware update status.
2. Arrange a maintenance window. Check for active SOS incidents or drills, an open welfare check, unsent radio packets, pending receipts, retries, email and command jobs. Wait for them to finish. A preflight pass does not require zero pending work.
3. Save a verified SQLite backup using MAP database maintenance or the backup tool. Keep private copies of the current source, deployed panel files, service configuration, radio settings and `.env`. Record the rollback paths.
4. Validate the release in a separate checkout. Compare the archive to its trusted checksum and check the manifest’s `file_sha256` entries against extracted files under `GuardianBridge/`. The release package and a USB rebuild kit serve different purposes.
5. Recheck queues immediately before the change. Pause scheduled writers and panel actions during the cutover. Install the reviewed code, scripts, help and matching web files. Preserve local settings, the database, backups, map tiles and unrelated sites. Use the configured service interpreter. Install updated dependencies before restarting.
6. Restart `guardianbridge.service` during the agreed window. Restart the optional receiver only when its files or startup settings changed. Refresh open MAP and MOP tabs. Old clearance forms lack an incident ID and are rejected by the updated dispatcher.
7. Complete section 8. After activation, record the installation time with `sudo -u meshweather touch /opt/GuardianBridge/data/deployment.ok`. The panels use the marker’s modification time. A routine restart leaves it unchanged. Resume scheduled jobs and confirm that the queues are draining.

### Database changes

The December 15 revision uses the existing 1.6 version label. Initialization adds nullable `outgoing_mesh.ack_deadline`, `welfare_responses.resolved_at` and `welfare_responses.resolved_by`, plus the `idx_mesh_deadline` index. Existing rows are retained. Old messages without a scope cannot be tied reliably to an incident. Review pending work before upgrading.

Use these read-only checks before and after a change. Check the panel’s in-memory queues and service health as well.

```bash
cd /opt/GuardianBridge
systemctl show guardianbridge.service -p User -p ExecStart -p ActiveState
sqlite3 -readonly data/guardianbridge.db <<'SQL'
SELECT 'active SOS', count(*) FROM sos_log WHERE active = 1;
SELECT 'open welfare', count(*) FROM welfare_checks WHERE closed_at IS NULL;
SELECT 'radio journal', count(*) FROM outgoing_mesh;
SELECT 'retry', count(*) FROM failed_dm_queue;
SELECT 'email', count(*) FROM outgoing_emails;
SELECT 'commands', count(*) FROM command_jobs WHERE status NOT IN ('succeeded','failed');
SQL
```

If an older installation lacks a table, reconcile its queue format before continuing. If activation fails, keep a copy of the current database and logs. Revert the matched code and web files together. Restoring an older database can lose new records or replay older messages. Follow [runbook section 8](OPERATOR_RUNBOOK.md) for a separate database recovery decision.

## 1. Prerequisites

Install Git, Python with virtual environments, SQLite CLI, PHP with SQLite, a configured web server and USB access for the Meshtastic device. The supplied service files use `meshweather`. On a clean host with Apache, a typical starting point is:

```bash
sudo apt install git python3 python3-venv sqlite3 apache2 libapache2-mod-php php-sqlite3
id meshweather || sudo useradd --system --create-home --user-group meshweather
sudo usermod -a -G dialout,www-data meshweather
```

## 2. Install GuardianBridge

From a clean, reviewed checkout, confirm the target is new before copying. Use the dedicated virtual environment for the service and helpers. Keep the existing interpreter on an upgrade unless you have tested the replacement.

```bash
test -f meshtastic_dispatcher.py && test ! -e /opt/GuardianBridge || exit 1
sudo cp -a . /opt/GuardianBridge
cd /opt/GuardianBridge
sudo python3 -m venv .venv
sudo .venv/bin/python -m pip install -r requirements-lock.txt
```

## 3. Configure the environment

For a new installation create the settings file once. Preserve an existing `.env`. Add `ADMIN_USERNAME` and `ADMIN_PASSWORD_HASH` if absent from the example. Enter the generated hash as a single literal value. Configure location, weather, optional SMTP/IMAP and admin notifications. Avoid putting a real password in command history.

```bash
test -e .env || sudo install -o meshweather -g www-data -m 0660 .env.example .env
read -rs -p 'New MAP password: ' GB_PASSWORD
printf '\n'
printf '%s' "$GB_PASSWORD" | php -r 'echo password_hash(stream_get_contents(STDIN), PASSWORD_DEFAULT), PHP_EOL;'
unset GB_PASSWORD
sudoedit /opt/GuardianBridge/.env
```

## 4. Deploy the web files

Check the web server’s document root first. Keep the panel entry points, PHP helpers and `map-items` together. Copy the contents of the asset directory to avoid an accidental nested `map-items/map-items` directory.

```bash
cd /opt/GuardianBridge
WEB_ROOT=/var/www
sudo install -d "$WEB_ROOT/map-items"
sudo install -m 0644 www/map.php www/mop.php www/db.php www/gb_session.php www/gb_login_guard.php "$WEB_ROOT/"
sudo cp -R www/map-items/. "$WEB_ROOT/map-items/"
sudo install -d -o www-data -g www-data -m 0700 /var/lib/guardianbridge /var/lib/guardianbridge/sessions
```

MAP loads `/opt/GuardianBridge/Docs/help_about.html` directly. Keep that file readable by the web server. Leave the site’s existing index and unrelated files in place.

## 5. Shared storage and permissions

The dispatcher and PHP need write access to the SQLite directory for WAL files. MAP saves settings by replacing `.env` in the project directory. Its web group therefore needs access to that directory. Scope permission changes to the required paths and preserve the virtual environment’s executable bits.

```bash
cd /opt/GuardianBridge
sudo chown meshweather:www-data .
sudo chmod 2775 .
sudo install -d -o meshweather -g www-data -m 2770 data AutoBackUp
sudo chown meshweather:www-data .env
sudo chmod 0660 .env
```

Check the service account’s access to the radio and the web user’s access to the database after initialization. Apply group changes to new sessions before testing. Never place `.env`, `data/` or backup directories under the document root.

## 6. Configure systemd

Create `/etc/systemd/system/guardianbridge.service` for a new installation.

```ini
[Unit]
Description=GuardianBridge dispatcher
After=network.target

[Service]
Type=simple
User=meshweather
Group=meshweather
WorkingDirectory=/opt/GuardianBridge
ExecStart=/opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/meshtastic_dispatcher.py
UMask=0002
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Install the reliability and watchdog drop-ins. The two path units support panel requests for dispatcher restart and radio firmware updates. Review the account and paths in each service before enabling those features.

```bash
cd /opt/GuardianBridge
sudo mkdir -p /etc/systemd/system/guardianbridge.service.d
sudo cp scripts/systemd/guardianbridge-reliability.conf /etc/systemd/system/guardianbridge.service.d/10-reliability.conf
sudo cp scripts/systemd/guardianbridge-watchdog.conf /etc/systemd/system/guardianbridge.service.d/30-watchdog.conf
sudo cp scripts/systemd/guardianbridge-{restart,radio-update}.{service,path} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now guardianbridge.service guardianbridge-restart.path guardianbridge-radio-update.path
```

## 7. Scheduled jobs and external backup

Review `scripts/crontab.meshweather` and merge the applicable lines into `sudo crontab -u meshweather -e`. Preserve unrelated jobs. Avoid duplicate copies in other crontabs.

| Default local schedule | Job |
|---|---|
| Every 5 minutes | Weather fetch and email processing |
| Daily 03:30 | Copy the latest verified database, settings, radio backup and rebuild kit to the external drive |
| Daily 04:15 | Restore backups into scratch storage and validate them |
| Sunday 04:45 | Refresh the NOAA station list |

The dispatcher creates local backups every six hours by default and retains 56. The external destination defaults to `/mnt/USB/GuardianBridge-backups` with 30-day retention. Configure `EXTERNAL_BACKUP_DIR` and verify the drive is mounted and writable by the job account. A source checkout on the drive is not a recovery set. Confirm the latest successful restore test as well as the last verified copy.

## 7a. NOAA Weather Radio Receiver (works without internet)

With an RTL-SDR dongle and an antenna, GuardianBridge decodes NOAA Weather Radio SAME
alerts and sends them to alert subscribers even when the internet is down. Cross-source suppression compares the event, affected areas and issue minute. Incomplete matching data can produce separate alerts.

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
  The service runs from `.venv` (create it first, section 2).
- `SAME_FIPS_CODES`: your county codes, e.g. `019163` (blank = accept everything heard).
- `NOAA_AUDIO_ENABLED` (`.env` only, default True): the MAP/MOP **Weather radio** button (live
  station audio, encoded by `ffmpeg` only while someone listens).
- `NOAA_SIGNAL_CHECK` (`.env` only, default True): warn (amber NOAA light, one admin notice) when
  the receiver hears only static for 15 minutes, e.g. antenna knocked over.
  With both `False`, `rtl_fm` feeds the decoder directly as before. Restart `guardianbridge-noaa`
  after changing either.

Check reception: a Required Weekly Test (RWT) for the configured SAME county codes is sent
to alert subscribers as "NOAA Weather Radio Weekly Test Received. This is only a NOAA test."
The receiver also records the last test heard, and admins are told if no weekly test has
been heard for 8 days. Other test codes are logged without a subscriber alert. Decode a recorded line by hand with
`echo "ZCZC-WXR-TOR-019163+0030-3451030-KDVN/NWS-" | .venv/bin/python noaa_same_receiver.py --parse`.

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

Run from the project directory using the configured environment and web root.

```bash
cd /opt/GuardianBridge
.venv/bin/python scripts/healthcheck_guardianbridge.py
.venv/bin/python scripts/pre_release_preflight.py --web-root /var/www
sqlite3 -readonly data/guardianbridge.db 'PRAGMA integrity_check; PRAGMA table_info(outgoing_mesh); PRAGMA table_info(welfare_responses); PRAGMA index_list(outgoing_mesh);'
```

Look for `ok`, the migration fields and the deadline index. Confirm a fresh dispatcher heartbeat, connected radio and current queue counts. Compare the deployed files with the source and check the backup drive and restore test. Use a routine `gateway` DM for a functional check. An admin’s `SOS TEST` initiates a drill.

```bash
sudo systemctl status guardianbridge.service
journalctl -u guardianbridge.service -n 50 --no-pager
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
