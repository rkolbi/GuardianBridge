# GuardianBridge 1.6 · System guide

**Vigil · December 15, 2026** · [Quick reference](Docs/QUICK_REFERENCE.md) · [Operator runbook](Docs/OPERATOR_RUNBOOK.md) · [Deployment](Docs/Guide%20to%20Deploying%20GuardianBridge.md) · [Rebuild](Docs/REBUILD.md) · [Architecture](Docs/ARCHITECTURE.md) · [Features](Docs/FEATURES.md) · [Settings](Docs/SETTINGS.md) · [Release notes](UPDATES.md)

![MOP operator screen](Docs/Images/v1.6/mop-home.png)
MOP, the operator screen: live map and nodes, the SOS and its responder, and the gateway's status at a glance.

![MAP Status](Docs/Images/v1.6/map-status.png)
MAP, the admin panel: health lights, active weather alerts and the Status dashboard. (Demo data: see section 11.)

## Why GuardianBridge is Essential for Your Community

GuardianBridge connects a local Meshtastic network to volunteer responders, weather alerts and email. Mesh delivery depends on radio coverage, power and a running gateway. Internet loss can interrupt email and online weather updates while local radio traffic continues. A radio receipt alone cannot tell you whether a person has responded.

## Table of Contents

  1. What is GuardianBridge?
  2. System Philosophy
  3. Core Capabilities
  4. Features and Panels (full guide: Docs/FEATURES.md)
  5. Installation & Setup
  6. System Architecture
  7. File Structure
  8. Troubleshooting
  9. Project Roadmap
  10. Appendix: Screenshots
  11. License

## 1\. What is GuardianBridge?

GuardianBridge is a complete, self-contained communication gateway system. It leverages the power of LoRa (Long Range) mesh networking through the Meshtastic platform to create an independent, resilient communication network that your community builds and owns.

### The Power of LoRa and Meshtastic

Meshtastic is an open-source project that uses inexpensive LoRa radios for long-range, off-grid communication. It is designed for scenarios where traditional communication infrastructure is unavailable or unreliable.

  * **Mesh Network Resilience**: Every node in the network acts as a mini-repeater, letting messages hop across devices to route around obstacles or signal failures. This creates a self-healing mesh that routes messages around obstacles or failed nodes, ensuring every member of the group can receive messages.
  * **Decentralized and Off-Grid**: The network operates without any reliance on cell towers, internet providers, or a dedicated central router. This makes it ideal for communication in remote areas or during emergencies.
  * **Accessible & Low-Power**: The system is designed to run 24/7 on affordable, low-power hardware like a Raspberry Pi. A typical Meshtastic node can be built from low-cost components, making it easy to build and expand a community network.
  * **User-Friendly App**: The free Meshtastic app for Android and iOS connects to the LoRa modules via Bluetooth and provides a familiar text-messaging-like interface, making it easy for anyone to use.
  * **Encrypted Communication**: Messages sent over the network are encrypted to ensure privacy and security.

## 2\. System Philosophy

This project is built on three core principles:

1.  **Resilience over Speed**: The system is designed to be fault-tolerant. Its modular architecture ensures that a failure in one component (like fetching email) will not crash the core radio dispatcher. This makes it reliable for long-term, unattended operation in potentially unstable conditions.
2.  **Modularity and Simplicity**: Each major function is handled by a separate, simple script. This makes the system easier to understand, maintain, and extend while preserving clear boundaries between components.
3.  **Efficiency for Low-Power Devices**: The gateway is optimized to run 24/7 on single-board computers like the Raspberry Pi. Queue-backed processing, adaptive polling, and bounded retries minimize unnecessary CPU cycles and disk I/O.

## 3\. Core Capabilities

GuardianBridge provides a rich set of automated and on-demand features to keep your community safe and informed.

  * **Automated Weather & Forecasts**: Receive periodic updates on current weather conditions and scheduled daily forecasts directly on your Meshtastic device.
  * **Critical NWS Alerts**: Get timely, automated alerts from the National Weather Service, including warnings for tornadoes, floods, and other severe events.
  * **Two-Way Email Gateway**: A user can send an email from the mesh with a simple command. Conversely, an external user can send an email to the gateway's address, and the message is relayed to the intended mesh user.
  * **Email-Based Broadcasts**: Authorized administrators can send network-wide broadcast messages simply by sending an email with the subject line `broadcast` or `!broadcast` (for an audible alert).
  * **Tag-Based Group Messaging**: Assign tags (e.g., `CERT`, `MEDICAL`) to users to create logical groups. Admins and authorized users can then send targeted messages to these groups via email or from their node.
  * **Low-Latency Chat Updates**: MAP and MOP use an event-stream chat path with automatic polling fallback for browsers or environments where streaming is unavailable.
  * **Flexible Scheduled Broadcasts**: The administrator can configure custom, recurring messages or one-time event announcements to be broadcast on a fine-grained schedule using the Admin Panel.
  * **Operator/Admin Audit Trail**: High-impact web actions are recorded in an SQLite-backed audit log (actor, panel, action, target, timestamp, and details), shown in MAP/MOP with role-scoped visibility, exportable as JSON/CSV, and bounded by retention controls.
  * **User Self-Service**: Users can subscribe, unsubscribe, register a name, and toggle individual broadcast types using simple direct messages to the gateway.
  * **SOS Emergency Alert System**: Users can trigger an alert (general, police, fire, medical) and admins can manage the response, including remote clearance.
  * **Multi-Incident SOS Coordination**: When multiple incidents are active, responders can use the incident ID shown on the alert (for example, `RESPONDING 42` for #42) and MAP/MOP group responders under the selected incident for clear command visibility.
  * **Personalized SOS Profiles**: Subscriber records support emergency point-of-contact/next-of-kin details and an SOS notify list (email addresses, node IDs, or usernames) to fan out alerts to trusted contacts.
  * **Satellite-Resilient**: When the gateway server is connected to a satellite internet provider like Starlink, it remains resilient to local terrestrial infrastructure damage, as satellite internet often stays online when cable and cellular go dark.

## 4\. Features and Panels

The full guide to every feature, mesh command and panel tab is in **[Docs/FEATURES.md](Docs/FEATURES.md)**: SOS handling and escalation, welfare checks, weather and NOAA Weather Radio alerts, the email relay, temporary groups, community stock, radio management, and each tab of MAP and MOP. MAP and MOP tabs refresh themselves while they are open; a card you are typing in or about to confirm is left alone until you finish.

For quick lookups during an incident use the [quick reference](Docs/QUICK_REFERENCE.md); for procedures use the [operator runbook](Docs/OPERATOR_RUNBOOK.md).

## 5\. Installation & Setup

This section summarizes the installation and links to the complete deployment procedure.

### Prerequisites

  * A Debian-family Linux computer (Debian, Ubuntu, Raspberry Pi OS, DietPi, Armbian) with Python 3.11 or newer: a desktop or server PC, a virtual machine, or a single-board computer such as a Raspberry Pi. The installer detects which and adapts.
  * A clock that survives power cuts: desktop and server PCs have one; on a single-board computer fit a clock battery or module (see [Keep the clock right](Docs/Guide%20to%20Deploying%20GuardianBridge.md#keep-the-clock-right)).
  * On a Raspberry Pi: a USB SSD as the system drive instead of a microSD card, which wears out and corrupts more easily under the gateway's constant writes (see the [deployment guide](Docs/Guide%20to%20Deploying%20GuardianBridge.md#raspberry-pi-use-an-ssd-not-an-sd-card)).
  * A Meshtastic device (e.g., Heltec ESP32) connected via USB.
  * A web server with PHP support (Apache2 or Nginx + PHP-FPM).
  * PHP SQLite support (`php-sqlite3` on Debian/Ubuntu) for the admin panel database access.
  * For email relay, an email account for the gateway (a Gmail account with a 16-digit App Password is recommended).

### Installation sequence

On a fresh Debian-style host with Python 3.11 or newer, run `sudo bash scripts/install_guardianbridge.sh` from a reviewed checkout. It installs OS and pinned Python dependencies before configuring the app, Apache, the NOAA RTL-SDR receiver, services and scheduled jobs. If the install fails, rerun the same checkout with `--resume`; it preserves the generated `.env`, database, and backups. See the [deployment guide](Docs/Guide%20to%20Deploying%20GuardianBridge.md) for options, validation and the manual procedure. Use the following checklist to review a new installation.

1. Install the source under `/opt/GuardianBridge`, create a dedicated service account and build the pinned `.venv`. Use the same interpreter for the dispatcher and scheduled helpers.
2. Create `.env` from `.env.example` only for a new installation. Set the administrator username and password hash, location and optional email settings.
3. Install the contents of `www/` in the configured document root. Include `db.php`, `gb_session.php`, `gb_login_guard.php`, both panel entry points and the complete `map-items/` tree. Keep the database, backups and credentials outside the web root.
4. Start the dispatcher, install the jobs in `scripts/crontab.meshweather` for the service account, and check both panels. The dispatcher initializes SQLite automatically.

5. Review the optional settings (rate limits, server identity, temporary groups, audit retention and the rest) in the [settings reference](Docs/SETTINGS.md). It lists every setting with its default and says which ones MAP can change.

### Maintenance and release checks

Before planned maintenance, verify the SOS and welfare lists are clear and that radio, retry, email and command queues have drained. Check that a firmware update is not running. Use the actual web root below. This gateway uses `/var/www`.

```bash
cd /opt/GuardianBridge
systemctl status guardianbridge.service --no-pager
.venv/bin/python scripts/healthcheck_guardianbridge.py
.venv/bin/python scripts/pre_release_preflight.py --web-root /var/www
```

Preflight returns 0 for a pass, 1 for warnings and 2 for a failure. Examine warnings before proceeding. A passing preflight alone does not establish that the queues are empty.

**Release package.** Run `.venv/bin/python scripts/build_release_artifact.py` from the project root. The archive in `releases/` includes source and documentation. Its checksum covers the archive. The manifest’s `file_sha256` maps relative paths to the SHA-256 hashes of the archived files. Keep a separate verified database backup and copies of the configuration.

**Recovery.** The [rebuild guide](Docs/REBUILD.md) covers replacement hardware. For database-only recovery, review [runbook section 8](Docs/OPERATOR_RUNBOOK.md). The rollback helper restores SQLite and can manage the dispatcher. It does not restore application code, web assets, credentials or radio settings.

**Upgrades.** The December 15 update adds three nullable columns and a deadline index. Back up first, then update the dispatcher and panel files together. Refresh open tabs after deployment. See the [upgrade checklist](Docs/Guide%20to%20Deploying%20GuardianBridge.md) for the activation marker and migration checks.

### Post-Install Validation Checklist (Recommended)

After initial install (or after any user/permission changes), run:

```bash
SERVICE_USER="$(systemctl show guardianbridge.service -p User --value)"
sudo -u "$SERVICE_USER" crontab -l
sudo crontab -l | egrep 'weather_fetcher|email_processor' || true
sudo journalctl -u guardianbridge.service --since "-30 min" | grep -i "attempt to write a readonly database" || true
```

Then sign in to both panels and check the health lights are green (grey for parts you do not use):

<img src="Docs/Images/v1.6/close-map-login.png" alt="MAP sign-in" width="320"> <img src="Docs/Images/v1.6/close-mop-login.png" alt="MOP sign-in" width="320">

![Health lights](Docs/Images/v1.6/close-lights.png)
*All green: dispatcher, radio, mesh, internet, NOAA receiver, email, weather and backups.*

### Optional: Run Tests

The tests need no radio. Run them in an isolated working copy with the project’s dependencies. Some tests bind temporary local sockets. PHP with SQLite and Node.js enable the panel checks.
```bash
.venv/bin/python -m unittest discover -s tests -v
```
`tests/test_real_meshtastic_api.py` also checks the code against the installed meshtastic library, so run the tests after upgrading it.

## 6\. System Architecture

The system's stability comes from its modular design, where tasks are separated into distinct, independent scripts. SQLite is the primary state and queue backbone, which helps isolate faults in one subsystem (like email fetching) from crashing another.

For a developer-focused module map and data flow notes, see [the architecture guide](Docs/ARCHITECTURE.md).

  * **`meshtastic_dispatcher.py`**: The core service that runs persistently. It listens for commands from users, sends messages, manages all scheduled broadcasts (weather, alerts, custom), and processes queued command jobs from SQLite (`command_jobs`) with retries/leases. It also handles SOS alerts, requests location updates, and retries failed direct messages from a queue.
  * **`weather_fetcher.py`**: A cron job that fetches data from the NWS API (current conditions, forecasts, alerts) and saves it to JSON files in the `data/` directory for the dispatcher to read and display. It tries the nearest few observation stations (`WEATHER_MAX_STATIONS`) and remembers the gateway's NWS grid point and station list for a day in `data/nws_points_cache.json`, so a weather service outage costs few requests.
  * **`noaa_audio.py`**: Live audio for the Weather radio button. The receiver passes `rtl_fm`'s audio through it to `multimon-ng` (alerts first, never delayed) and, only while someone listens, to `ffmpeg` (MP3) and a Unix socket `data/noaa_audio.sock`, which `map-items/api_noaa_audio.php` streams to signed-in browsers.
  * **`noaa_same_receiver.py`**: The NOAA Weather Radio receiver service (`guardianbridge-noaa`). It finds or uses the configured station, decodes SAME alerts with `rtl_fm` and `multimon-ng`, and writes `data/same_alerts.json` and `data/same_receiver_status.json`. It re-reads its settings from `.env` every 10 seconds.
  * **`email_processor.py`**: A cron job that handles both sending and receiving emails. It reads outgoing requests from the SQLite `outgoing_emails` table and enqueues incoming relay/broadcast work as SQLite command jobs for the dispatcher. It uses a 4-tier logic to find the intended mesh recipient.
  * **Admin Panel (`map.php`)**: The full web interface. When an admin performs an action like sending a broadcast or a DM, PHP enqueues a command job in SQLite instead of writing command files. It also reads live data from the API endpoints in `www/map-items/` to render the map and node lists.
  * **Mesh Operator Panel (`mop.php`)**: An operator-focused console that consumes the same API endpoints for live map/node data and emphasizes rapid response workflows (SOS banner, persistent SOS popup, compact overlays).
  * **The `data/` Directory**: This folder stores runtime files and state. SQLite (`guardianbridge.db`) is the primary queue/state store.

## 7\. File Structure

All files are located within the `/opt/GuardianBridge/` directory.

```
/opt/GuardianBridge/
|-- meshtastic_dispatcher.py  # Main service, always running
|-- dispatcher/               # Dispatcher package (core, commands, sos, weather, messaging)
|-- email_processor.py        # Handles email I/O (cron job)
|-- weather_fetcher.py        # Fetches NWS data (cron job)
|-- noaa_same_receiver.py     # NOAA Weather Radio receiver (service guardianbridge-noaa)
|-- noaa_audio.py             # Live station audio for the Weather radio button
|-- .venv/                    # Pinned Python used by the services, cron jobs and scripts
|-- scripts/                  # Backups, USB copy, health check, systemd units, crontab
|-- settings.py               # Loads settings from .env
|-- requirements.txt          # Python dependencies
|-- .env                      # User-specific secrets and settings
|-- www/                      # Web UI and API endpoints
|   |-- map.php               # Admin Panel
|   |-- db.php                # Shared database and readiness helpers
|   |-- gb_session.php        # Panel session handling
|   |-- gb_login_guard.php    # Sign-in controls
|   |-- mop.php               # Mesh Operator Panel (MOP)
|   `-- map-items/            # API endpoints, JS/CSS assets, map tiles
`-- data/                     # Directory for all runtime data
    |-- guardianbridge.db     # SQLite DB: subscribers, node_status, chat_log, sos_log, temp_groups
    |-- email_rate_limit.json # Inbound email rate limit state
    |-- weather_current.json  # Latest weather observation from NWS
    |-- weather_forecast.json # Latest multi-day forecast from NWS
    |-- nws_alerts.json       # Current active NWS alerts
    |-- same_alerts.json      # Alerts decoded from NOAA Weather Radio
    |-- same_receiver_status.json # Receiver state, station, mode and last channel scan
    |-- dispatcher_state.json # Stores last-sent times for scheduled broadcasts
    |-- deployment.ok         # Optional installation timestamp marker
    |-- external_backup.ok    # Last successful configured external DB copy
    |-- restore_drill.json    # Latest restore test and last successful test
    |-- dispatcher_status.json # Health status for the web panel
    `-- *.lastrun             # Files indicating cron jobs ran
```
## 8\. Troubleshooting

**DEGRADED** lists the affected functions. Check heartbeat freshness first. If the dispatcher is stale, current queue counts are unknown. A disconnected radio, no recent reception, email failures, internet loss, an unavailable backup drive or a failed restore test each need a different response. Consult [the operator runbook](Docs/OPERATOR_RUNBOOK.md).

**Weather alerts** show source, issue time and expiration. An event can end at a different time from the alert message. Open the alert for details. Missing times display as unknown.

  * **Gateway is not responding** (examples use the service account `meshweather`): Check the service status with `sudo systemctl status guardianbridge.service`. Look at the logs with `journalctl -u guardianbridge.service -f` for errors. Ensure the Meshtastic device is powered and connected.
  * **Weather is not updating**: Run `sudo -u meshweather /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/weather_fetcher.py` manually and check for errors. Check that the `data/weather_fetcher.lastrun` file has a recent timestamp. Ensure your `LATITUDE` and `LONGITUDE` in the `.env` file are correct.
  * **Emails are not being sent/received**: Run `sudo -u meshweather /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/email_processor.py` manually. Check for authentication errors and ensure you are using a correct App Password for Gmail. Check the `data/email_processor.lastrun` file timestamp.
  * **Broadcast email failed**: If you receive a rejection email, check the subscriber record in `guardianbridge.db` (the `subscribers` table) to ensure your email address is listed and the `"emailbroadcast": true` flag is set. You can also verify this in the Admin Panel.
  * **Admin Panel shows "failed to write" or "not readable" errors**: This is almost always a file permissions issue. Ensure the web server user (`www-data`) and dispatcher user both have write access to `/opt/GuardianBridge/data` and `guardianbridge.db`.
  * **SQLite reports a read-only database.** Check the service account, web group, scheduled jobs and write access to the database directory and sidecar files. Follow the permissions section of the deployment guide. Keep the database, WAL and SHM together. Deleting a WAL can discard committed changes.

  * **A user is blocked/unblocked, but it doesn't take effect immediately**: The dispatcher reloads subscribers automatically (about every 30 seconds). Allow a reload cycle before considering maintenance.
  * **"The system clock may be wrong" under MAP's lights**: the gateway's clock is not synchronized with an internet time server and disagrees with the mesh radio or with its own last activity (typical after a power cut on a computer without a clock battery). It clears by itself once the internet returns. Until then, times shown may be off. See [Keep the clock right](Docs/Guide%20to%20Deploying%20GuardianBridge.md#keep-the-clock-right).
  * **Settings changed in panel but not taking effect**: You must restart the main dispatcher service after saving changes to the `.env` file: `sudo systemctl restart guardianbridge.service`. NOAA Weather Radio receiver settings (station Auto/Manual, frequency) are the exception: they apply within about 10 seconds without a restart.
  * **SOS alert not clearing or not being received by responders**: Verify the node's `sos` status in the `node_status` table and the SOS entries in the `sos_log` table inside `guardianbridge.db`. Ensure responders have the correct tags assigned in the `subscribers` table. Check dispatcher logs for errors during SOS processing or message sending. If an admin clear command was used, verify it was queued and processed in SQLite `command_jobs`.


**What the panels show when the internet is down**: the Internet and Email lights turn red, the readiness card says since when and that SOS and the mesh still work (email waits in the queue), and the NOAA receiver keeps alerts coming in by radio.

![Lights with internet down](Docs/Images/v1.6/close-lights-internetdown.png)
*Internet DOWN and Email Failing; everything that does not need the internet stays green.*

![Readiness card with internet down](Docs/Images/v1.6/close-readiness-internetdown.png)
*The readiness card while the internet is down.*

### Network performance and delivery

Compare the waiting queue with messages awaiting acknowledgment. A growing waiting queue can indicate a burst of traffic. When receipts alone accumulate, check last-heard times and radio reception. Long texts use multiple packets. Keep routine broadcasts short and allow time for confirmation on slow presets. The dispatcher estimates airtime independently of the 180-second delivery timeout.

## 9\. Project Roadmap

This project is in active development. Future enhancements being considered include:

  * **Canned Status Messages**: Implementing quick commands for users to broadcast their status (e.g., "I'm OK," "Need Assistance," "Have Supplies") for rapid community check-ins during an emergency.

## 10\. Appendix: Screenshots

These v1.6 “Vigil” screenshots predate the December 15 changes to incident labels and readiness counters. They show a demo gateway: every member, node ID, phone number and message is made up, and positions are masked (the map shows no real place).

### MAP (Admin Panel)

#### Status

![MAP Status](Docs/Images/v1.6/map-status.png)

Health lights for every part of the gateway, the active weather alerts, System Health, Emergency Readiness (internet, NOAA receiver, responders, radio, email, backups), Weather & Alerts, System Metrics and Waiting Queues.

#### SOS

![MAP SOS](Docs/Images/v1.6/map-sos.png)

SOS Incident Command: the active SOS with who has acknowledged and who is responding, responder coverage per SOS type, and SOS history with printable incident reports.

#### Nodes

![MAP Nodes](Docs/Images/v1.6/map-nodes.png)

The mesh map (with the SOS in red and responders labelled) and the live node list with last contact, signal, hops, role and a Map It button per node.

#### Chat

![MAP Chat](Docs/Images/v1.6/map-chat.png)

Channel traffic in real time; send to the channel, to a tag (@SOSM, @OP, ...) or to one member, with filters for DMs and server messages.

#### Welfare

![MAP Welfare](Docs/Images/v1.6/map-welfare.png)

A welfare check after a disaster: who answered OK, who needs help and who has not answered, with their last known location; plus the paper roster and Join Kit.

#### Users

![MAP Users](Docs/Images/v1.6/map-users.png)

Members with role, phone, tags and last heard; Missing Contact Details lists anyone who still needs a name, phone or address.

#### Stock

![MAP Stock](Docs/Images/v1.6/map-stock.png)

Community stock: offers, reservations, borrowed items and needs that members post with the STOCK command.

#### Broadcasts

![MAP Broadcasts](Docs/Images/v1.6/map-broadcasts.png)

Scheduled broadcasts with their days, interval and time window.

#### Actions

![MAP Actions](Docs/Images/v1.6/map-actions.png)

Manual actions and every queue: outgoing email and its quarantine, queued direct messages, command dead letters, blocked senders and the audit log.

#### Radio

![MAP Radio](Docs/Images/v1.6/map-radio.png)

The gateway radio: node, firmware and one-click update, names and position, backups and channels, then every radio setting by section (the NOAA Weather Radio receiver card is at the bottom).

#### Settings

![MAP Settings](Docs/Images/v1.6/map-settings.png)

Dispatcher restart, database maintenance and backups, admin sign-in, then every gateway setting in plain-language groups.

#### Help/About

![MAP Help/About](Docs/Images/v1.6/map-help.png)

The built-in help: is it working, commands, how SOS is routed, emergency tools, the weather radio and more.

### MOP (Mesh Operator Panel)

#### Operator screen

![MOP Operator screen](Docs/Images/v1.6/mop-home.png)

Map, live nodes with the SOS and its responder at the top, the SOS card, and the status panel (system health, readiness, stock, welfare check, weather).

#### Chat panel

![MOP Chat panel](Docs/Images/v1.6/mop-chat.png)

The same channel traffic and sending as MAP, over the operator screen.

#### Stock panel

![MOP Stock panel](Docs/Images/v1.6/mop-stock.png)

Community stock, with the same actions as MAP.

#### Users panel

![MOP Users panel](Docs/Images/v1.6/mop-users.png)

Members and their details for the operator.

## 11\. License

GuardianBridge v1.6 "Vigil". Copyright (C) 2025-2026 Robert Kolbasowski.

GuardianBridge is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. It is distributed in the hope that it will be
useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the full license text in [`LICENSE`](LICENSE).

Bundled web assets (Leaflet, Tailwind CSS, the Inter font) keep their own licenses: see
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
