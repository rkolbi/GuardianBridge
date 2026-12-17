# GuardianBridge Architecture

**December 15, 2026** · [Deployment](Guide%20to%20Deploying%20GuardianBridge.md) · [Runbook](OPERATOR_RUNBOOK.md)

## Overview

GuardianBridge is split into a core dispatcher package and supporting scripts. The dispatcher owns Meshtastic I/O, command handling, SOS workflows, and scheduled broadcasts. Supporting scripts (email processor, weather fetcher) are isolated and exchange state through SQLite (`data/guardianbridge.db`) plus JSON status/cache files in `data/`.

## Module Map

`dispatcher/core.py`
- Main entrypoint, global state, periodic tasks, and status updates.

`dispatcher/commands.py`
- Command parsing and user/admin command handlers.

`dispatcher/sos.py`
- SOS workflow, responder coordination, escalations, and SOS log updates.

`dispatcher/weather.py`
- Weather formatting, forecasts, alert broadcasts, and scheduled messages. Reminders repeat
  only alerts already sent and not within one interval of their last send
  (`alert_sent_at` in dispatcher_state).

`dispatcher/messaging.py`
- Meshtastic send queue, retries, and message routing.
- Threads: the radio library's reader thread calls `on_meshtastic_message`, which does memory
  work only: last-heard, and SOS / CLEAR / ACK / check-in replies straight onto the command
  queue. Everything needing the database (other routing, chat log, queued-DM retries, SOS
  position updates) goes to the `inbound` worker in arrival order. The command worker runs
  commands; the sender thread sends (priority queue first). All are watched by the main loop.
- Texts over 200 bytes are sent as numbered parts ending `(1/2)`: the radio refuses more
  than 233 bytes and encrypted DMs need 16 of them.
- Undelivered DMs (`failed_dm_queue`) are retried when the node is next heard (not on its
  ACKs of our own traffic), no sooner than 5 min after the failure (1 min for priority), at
  most 5 times; they keep their priority, expire 12 h after the first failure, are queued once
  per destination, text and scope, and are dropped if a later try is confirmed.
- Sends are paced by airtime (`dispatcher/airtime.py`, modem preset read from the radio at
  connect): after a tracked DM the sender waits for its ACK or the estimated time for the
  packet plus the ACK. A radio cannot listen while it transmits, so sending faster made
  delivered messages look failed (lost ACKs) on LONG_SLOW.

`dispatcher/email_queue.py`
- Outgoing email task creation for standard and SOS notifications.

`dispatcher/health.py`, `dispatcher/welfare.py`, `dispatcher/profiles.py`
- Readiness/health checks and admin notices, welfare checks, missing contact details.

`dispatcher/stock.py`
- Community stock (STOCK command): offers, needs, reservations, pickups, borrowed-item returns,
  keyword matching of needs to offers, expiry (periodic task `run_stock_tasks`, every minute).
  Tables `stock_items`, `stock_reservations`, `stock_sessions` (stock mode and step-by-step
  entry, separate from tag channels), `stock_matches`, `stock_events` (history). Reserving is a
  conditional UPDATE, so two members cannot hold the same item. Message routing
  (`messaging._route_incoming_command`) sends stock-mode input as `stock/>text`, after the
  urgent SOS/CLEAR/ACK/check-in path. Panel operator actions arrive as `stock_admin` command jobs.
- Panels: `www/map-items/api_get_stock.php` (JSON for MAP and MOP, login required),
  `www/map-items/api_stock_action.php` (POST with CSRF token; queues `stock_admin`, writes the
  audit log) and `www/map-items/stock_view.js` (the shared live view; builds the page with text
  nodes only, so member-written text is never parsed as HTML).

`noaa_same_receiver.py` (service `guardianbridge-noaa`)
- NOAA Weather Radio SAME decoder: every NWR-SAME event code, originators, partial-county
  location codes (PSSCCC), area names from `nwr_stations.py`. Station mode Auto (scan, strongest)
  or Manual (`NOAA_FREQUENCY_MODE`, `NOAA_FREQUENCY_MHZ`, a channel fine-tuned up to 0.010 MHz
  in 0.001 steps), with `SAME_FIPS_CODES` re-read from `.env` every 10 s; MAP's
  "Scan now" writes `data/noaa_scan_request`. Writes `same_alerts.json` (read by
  `dispatcher/weather.py`) and `same_receiver_status.json` (read by `dispatcher/health.py`).
- `noaa_audio.py` (in the receiver, `NOAA_AUDIO_ENABLED` / `NOAA_SIGNAL_CHECK`): `relay()` copies `rtl_fm` -> `multimon-ng`
  with blocking writes exactly like the direct pipe, then offers whole samples to `AudioTap.feed()`,
  which never blocks (drops instead). `AudioTap` serves `data/noaa_audio.sock` (0660, group www-data,
  up to 8 listeners, slow ones dropped) and runs `ffmpeg` (voice filter + noise reduction, MP3 32k)
  only while someone listens; a failed encoder is retried after 30 s. It refuses a socket another
  receiver serves and recreates its own if removed. `www/map-items/api_noaa_audio.php` (MAP/MOP
  session) gives the button's status JSON and streams the socket as audio/mpeg.
  `SignalMonitor` takes an 8 s sample a minute (same non-blocking feed) and scores the envelope
  variation (std/mean of 50 ms RMS): static 0.02-0.06, a station 0.20+. 15 min with every sample
  below 0.10 = `signal: "none"` in `same_receiver_status.json`; one sample from 0.15 = `"heard"`.
  `dispatcher/health.py` passes it (and `mode`) into the health snapshot: amber NOAA light, readiness
  text, `gateway` reply, daily message, admin notice `noaa_no_signal` / `noaa_signal_back`.
- Weather alert popup: `weather_fetcher.py` saves each NWS alert's full text in `nws_alerts.json`
  (`description`, `instruction`, `area`, `nws_headline`, `sent`/`effective`/`onset`, `urgency`,
  `certainty`, `response`, `sender`; text fields capped at 8,000 characters). The dispatcher reads only
  `headline`, `event` and `source`. `www/map-items/weather_alerts.php` gives every active alert a
  16-hex `key` (sha1 of source and alert id); `api_weather_alert.php?key=` (MAP/MOP session) returns
  that alert's details, and `wx_alert_popup.js` (both panels) opens them for any `[data-wx-alert]`
  element, inserting alert text only as text.

`nwr_stations.py`, `nwr_stations.json`, `scripts/update_nwr_stations.py`
- The NWS NOAA Weather Radio station listing (all transmitters in the U.S. States and Districts
  and Territories sections, from weather.gov's ccl-data.js): shipped copy plus a weekly refresh
  into `data/nwr_stations.json` (checked before replacing). MAP: Radio > NOAA Weather Radio receiver
  (nearest stations) and `map.php?view=nwr_stations`; helpers in `www/map-items/nwr_stations.php`.

`dispatcher/radio.py`
- MAP's Radio tab. Writes `data/radio_status.json` (all settings without the private key, a
  field schema, firmware, pending undo, last result, backups) every 30 s when it changes.
  Applies `radio` command jobs (`op`: section, channel, owner, position, restore, reboot, keep,
  undo; queued with one attempt) under `core.radio_io_lock`, which the sender also holds.
  Saves `AutoBackUp/radio_config_before_*.json` (0600) before each change. LoRa/device/security/
  channel changes and restores write `data/radio_undo.json`; after 10 minutes the backup is
  restored unless kept or `core.last_radio_rx_ts` is newer than the change. Lockout settings are
  refused in `blocked_reason`. Firmware release check: GitHub API, daily, offline-tolerant.

`dispatcher/firmware.py`, `scripts/radio_firmware_update.py`
- Radio firmware update (ESP32 radios). `firmware_download` (radio job) stages the board's app
  image in `data/firmware/` after checking the release zip's SHA-256 (GitHub digest) and the
  image's MD5 (board `.mt.json`). MAP writes `data/radio_update_request.json`;
  `guardianbridge-radio-update.path` starts the `.service`, which stops the dispatcher, runs the
  updater (holds `data/radio_update.lock`; the dispatcher waits for it before connecting), and
  starts the dispatcher again. Updater: partition table must match the manifest; settings
  snapshot, app0 and settings partition read back to `data/firmware/backup/`; `esptool
  write-flash 0x10000` only; radio must boot and report the version, else the old app0 is written
  back. Progress/result in `data/radio_update_state.json` (MAP's Firmware card, `www/map-items/radio_fw_card.php`,
  is fetched with the rest of the Radio tab from `api_radio_tab.php` every 3 s and swaps the card in place until the dispatcher reports the result); `radio_update_running.json` lets an
  interrupted run resume (at most twice). After restart the dispatcher compares key settings
  with the snapshot and restores them if needed (`radio.check_after_firmware_update`).

`scripts/dispatcher_restart.py`
- MAP Settings > Restart dispatcher writes `data/dispatcher_restart_request.json`;
  `guardianbridge-restart.path` starts `guardianbridge-restart.service`, whose unprivileged
  script refuses during an active SOS, a firmware update, or within 3 minutes of the last restart
  (`data/dispatcher_restart_state.json`); only if allowed does the fixed privileged
  `ExecStartPost` restart guardianbridge.

`www/map.php` (MAP) and its parts
- map.php keeps login, shared helpers, the POST/redirect flow and the page frame. Each tab's markup
  is in `www/map-items/map_tabs/<tab>.php`, its form actions in `www/map-items/map_actions/*.php`,
  and the page script in `www/map-items/map_script.php`, all required by map.php in place (same
  variables). Each part returns 404 unless map.php defined `GB_MAP` first.

`www/mop.php` (MOP) and its parts
- Same layout as MAP: panel dialogs in `www/map-items/mop_panels/`, form and background actions in
  `www/map-items/mop_actions/`, page styles in `mop_style.php`, script in `mop_script.php`; each part
  returns 404 unless mop.php defined `GB_MOP`. Sign-in lockout for both panels: `www/gb_login_guard.php`.

`scripts/copy_backups_to_usb.py`, `scripts/restore_drill.py`
- Nightly (03:30) copy to the backup drive: newest verified DB backup, `.env`, radio settings and a
  rebuild kit (Docs/REBUILD.md). Daily (04:15) restore drill of both copies; result on the Readiness card.

`scripts/build_map_css.mjs`
- Builds `www/map-items/map.css`, the Tailwind CSS MAP uses, ahead of time (MAP no longer loads
  the 400 KB Tailwind runtime). Rerun after adding classes; a panel test fails until you do.

`scripts/build_panel_js.py`, `panel_src/`
- MAP's and MOP's page scripts (`www/map-items/map_app.js`, `mop_app.js`) are each one large function,
  kept as smaller files by topic in `panel_src/map_app/` and `panel_src/mop_app/` and joined by this
  script. Edit the parts, never the built files, then rerun it; a panel test fails until you do.

`gb_db.py`
- SQLite access layer for high-traffic data.

## Data Flow

1. `meshtastic_dispatcher.py` starts the dispatcher, initializes Meshtastic, and launches periodic tasks.
2. Incoming messages are routed to command handlers or tag channels in `dispatcher/messaging.py`.
3. Commands are parsed and processed in `dispatcher/commands.py`.
4. SOS workflows are handled in `dispatcher/sos.py`.
5. Weather and alert broadcasts are handled in `dispatcher/weather.py`.
6. Status and metrics are written to `data/dispatcher_status.json` for the admin panel.

## Incident and welfare state

The dispatcher uses the SQLite `sos_log.id` as the incident ID. An `active` summary row is only a display position. The alert and multi-incident responder menu carry the permanent number. `ACK 42` and `RESPONDING 42` resolve by ID, then recheck the selected incident under the SOS lock. A bare command acts on a single incident or presents a menu when several are active.

A real SOS from a drill sender retires the drill and inserts a new incident in the same write transaction. The new record starts without acknowledgments. The drill timer also checks the original ID before clearing.

Both panel feeds include `incident_id`. The form submits that ID with `node_id`. The PHP action adds the signed-in actor and enqueues `admin_clear_sos`. The dispatcher rejects missing, invalid and obsolete IDs. Queue acceptance alone cannot establish closure.

Welfare replies and reminder updates are conditional on an open check. Clearing a real SOS marks an open HELP response `resolved` and saves `resolved_at` and `resolved_by` alongside `responded_at`. A new request can set HELP again. Closed checks are excluded from these updates.

## Mesh delivery and restart recovery

1. Each packet is journaled before entering a priority or normal queue when storage is available. If the initial write fails, the sender still attempts in-memory delivery.
2. The sender rechecks the original scope under the shared scope lock before submitting to the radio. Closed SOS alerts, superseded menus and answered or closed welfare prompts become ineligible. An already transmitted packet cannot be recalled.
3. For tracked, retryable DMs, the journal records an absolute `ack_deadline` before radio submission. The 180-second deadline is independent of airtime pacing. A local relay report is provisional.
4. The delivery worker processes destination confirmations before checking deadlines. A confirmation deletes the journal entry and matching failed copy. Negative reports and timeouts transfer eligible messages to the retry queue in a transaction. Duplicate failure reports for a removed attempt are ignored.
5. On restart, eligible unsent rows are requeued. Pending confirmations retain their deadlines. A qualifying contact after the delay transfers retries back into the journal before publication to the sender. Lost confirmations can cause duplicates.

Retry identity includes destination, text and scope. Retry age, attempt count and priority survive transfers. The system cannot infer incident IDs for legacy unscoped rows. A receipt confirms radio delivery only.

## Status and backup evidence

The panels use `data/dispatcher_status.json`. Current gauges include `health.unsent_messages`, `metrics.awaiting_ack` and `metrics.failed_dm_queue`. Per-process `metrics.dm_delivery` counts delivery outcomes, including negative reports, timeouts, expiration and exhausted retries. The UI treats heartbeats older than 120 seconds as stale.

The readiness display reads the deployment marker’s modification time and the configured `SERVER_VERSION`. The external copy job records a verified database copy using `LATEST.txt` on the drive and `data/external_backup.ok` for the configured destination. The restore drill retains the last successful timestamp across later failures. A release manifest’s `file_sha256` entries cover archived file bytes.

## Database layout · 1.6

SQLite is used for runtime state in `data/guardianbridge.db`:

- `subscribers` (JSON per row)
- `node_status` (JSON per row)
- `chat_log` (JSON per row)
- `sos_log` (JSON per row, with `active` index)
- `dispatcher_jobs` (JSON per row, ordered by `position`)
- `outgoing_emails` (JSON per row)
- `outgoing_emails_quarantine` (JSON per row, pruned by retention limit)
- `failed_dm_queue` (JSON per row: text, first-failure time, attempts, priority; retried when the
  node is heard, at most 5 times, pruned after 12 h)
- `outgoing_mesh` (unsent packets and pending receipts, with an index on nullable `ack_deadline`)
- `temp_groups` (temporary tag-group membership/lifecycle)
- `command_jobs` (queued command payloads with lease/retry status)
- `command_receipts` (duplicate-suppression receipt history)
- `command_dead_letters` (invalid/exhausted command payloads)
- `audit_log` (MAP/MOP high-impact action trail)
- `login_failures` (web authentication rate-limit state)
- `welfare_checks`, `welfare_responses` (welfare check rounds and each member's answer)
- `stock_items`, `stock_reservations`, `stock_sessions`, `stock_matches`, `stock_events`
  (community stock: listings, holds, stock-mode sessions, need/offer notices sent, history)
- `gb_meta` (internal bookkeeping such as the subscribers revision)

`node_status` rows are kept for 30 days after a node was last heard, even when the gateway
radio's own node list (about 100 nodes) no longer has it.

JSON remains in use for caches and status files such as `dispatcher_state.json`, `dispatcher_status.json`, `weather_*.json`, and `nws_alerts.json`.

## Optional normalization roadmap

If query volume grows or tag/permission lookups become bottlenecks, consider normalizing:

- `subscribers` table with explicit columns for name/email/phones/address
- `subscriber_tags` join table
- `subscriber_permissions` table

This enables indexed queries like:

```
SELECT s.name, s.email
FROM subscribers s
JOIN subscriber_tags t ON s.node_id = t.node_id
WHERE t.tag = 'SOSM' AND s.blocked = 0;
```

## Adding New Commands

1. Add handler to `dispatcher/commands.py`
2. Register in `COMMAND_HANDLERS`
3. Update help text
4. Add tests in `tests/` (see `tests/test_dispatcher_review.py` for the shared setup) and run
   `.venv/bin/python -m unittest discover -v`
