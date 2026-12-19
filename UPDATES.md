## GuardianBridge v1.6 "Vigil"

### December 15, 2026 · Reliability and operations

The configured version remains **v1.6.0**. This update adds nullable SQLite columns `outgoing_mesh.ack_deadline`, `welfare_responses.resolved_at` and `welfare_responses.resolved_by`, plus an index on the deadline. Initialization upgrades existing databases automatically. Follow the [upgrade checklist](Docs/Guide%20to%20Deploying%20GuardianBridge.md) and refresh both panels after rollout.

- A real SOS during a drill creates a separate incident. Numbered responder commands use incident IDs. Panel clearance requests include the original incident ID and actor. Old selections cannot follow a reordered list.
- Pending mesh confirmations survive restart. Retry transfers are transactional. An implicit relay receipt leaves confirmation pending. Closed alerts and obsolete welfare questions are filtered before transmission.
- Closed welfare checks reject late responses and reminders. An open check distinguishes a resolved HELP request from a personal OK.
- MAP and MOP show queue counts, delivery outcomes, reasons for degraded operation, deployment information and backup evidence. Weather alerts include source, issue time and expiration.
- Release manifests now include a SHA-256 digest for every archived file. The [quick reference](Docs/QUICK_REFERENCE.md) covers incident selection and welfare replies.

### December 18, 2026 · Replies, panels and radio start-up

No database changes. Restart the dispatcher (check for an active SOS first) and refresh both panels.

- Every member command now answers. `name/...` keeps the full name (up to 40 characters). `unsubscribe` asks first and deletes only after `unsubscribe yes`. Turning a service on or off, queuing an email and `tagsend` all confirm. A queued email says when it waits for the internet.
- Words that are not commands get no reply, so a phone's autocorrect never sets one off. One exception: a bare number sent while that person's list of several active SOS alerts is open, with an SOS still active, gets "To answer an SOS send ACK n or RESPONDING n."
- **Fix:** MAP showed every node as role CLIENT, and the dispatcher stored no node positions. The dispatcher read role and position from the wrong place in the radio library's node data (`user.role`, `position`). The SOS position request now waits its turn for the radio's serial link like every other write.
- New setting `RADIO_REBOOT_AFTER_BOOT` (on by default): the gateway radio is rebooted once when the dispatcher first starts within 30 minutes of the computer booting. After a power-off, the USB radio cold-started with the computer, and other radios' delivery confirmations failed until it was rebooted. It happens at most once per boot, and only if the boot can be recorded first, so it can never loop. Startup takes about 30 s longer.
- MAP: one Metrics & Queues card, compact queue lists on Actions, Add-new forms inside their cards, a red clear-SOS button, and "Not reported" for a missing role. MOP has MAP's look.

### December 17, 2026 · Refinements

No database or service changes; nothing to restart.

- **Fix:** MAP could list a weather warning twice that members are sent once. When NOAA Weather Radio and NWS report the same warning, the dispatcher sends it once even if the radio names part of a county (NWS names the whole county) or the issue times straddle a minute. MAP now uses the same rule, and also reads times without a time zone in the gateway's zone, as the dispatcher does. A new test feeds both the same alert files (known cases plus 150 random sets) and requires the same result.
- New tests for mesh commands (phone, address, active SOS list, email blocklist, tag channels and temporary groups) and for the actions MAP and MOP queue (relay, direct message, broadcast, tag send, SOS clear, welfare check, radio change, vacuum). Command coverage rose from 66% to 86%.
- `.env.example` lists, commented out, the settings MAP > Settings cannot change. A test keeps `Docs/SETTINGS.md` listing every setting the code reads.

### December 17, 2026 · Second review

No database changes. Update the Python packages (`.venv/bin/pip install -r requirements-lock.txt`), then restart the dispatcher and the NOAA receiver (check for an active SOS first).

- **Fix:** the USB backup copy removed every copy older than 30 days even on nights it saved nothing new. If backups had failed for a month, the drive would have lost its last good database copy. The newest database copy on the drive is now always kept, and old copies are removed only after a night that saved a verified new one.
- **Fix:** MAP showed the gateway itself as last heard months ago: a radio never hears itself, so its record froze when first saved. While the radio is connected, the gateway now counts as heard (refreshed every 5 minutes).
- The clock check needs only 2 radio times within 6 hours (was 3 within 30 minutes), so it works on a quiet mesh. Radio times from before the system clock was changed are dropped.
- MAP and MOP tell browsers never to show them inside another site's frame (a hidden frame could trick a signed-in admin into clicking). They also send `nosniff` and a same-origin referrer policy.
- Security updates: certifi 2026.11.20, idna 3.22, python-dotenv 1.2.4, requests 2.34.2, urllib3 2.8.1, Pygments 2.21.0 (now listed in the lock file; it was installed unlisted), and pytz 2026.6 time-zone data. soupsieve stays at 2.10: the fixed versions need Python 3.11.5 or newer (Debian 12 has 3.11.2), and GuardianBridge never uses the CSS selectors those flaws affect.
- MAP's and MOP's page scripts (3,100 and 3,800 lines) are kept as about a dozen files each in `panel_src/` and built with `scripts/build_panel_js.py`; the browser gets the same file as before.
- New tests: personal SOS contacts (`sos_notify`: emails, node IDs, user names, drills), a full weather fetch run (alerts first, failures keep the last good data) and the USB backup copy.

### December 17, 2026 · Clock and installer review

- **Fix:** a clock corrected by a time server (a computer without a clock battery that booted offline after a power cut) made the dispatcher's watchdog think every worker had hung, so it restarted and logged a fault. The watchdog and the "radio hears nothing" check now time intervals with a clock that never jumps.
- **MAP warns when the clock may be wrong:** "The system clock may be wrong" appears under the health lights when the clock is not synchronized and either the gateway radio's clock (set from the mesh) disagrees by 10 minutes or more, or the clock is earlier than the gateway's last recorded activity. An offline but correct clock (a desktop or server with its clock battery) does not trigger it.
- **The installer detects the computer:** Raspberry Pi model, other single-board computers, desktop or server PCs, virtual machines and containers; the operating system, processor type, memory, free space, system drive and clock. It stops on unsupported systems, installs compiler tools only where needed (not on x86-64 or ARM64, saving several hundred MB on a Pi), adds a time-sync service when none is present, and prints advice for that computer (SD card, clock battery, 32-bit OS, virtual machine USB pass-through, low memory or disk).
- Docs: **Keep the clock right** in the deployment guide; the 64-bit Raspberry Pi OS is recommended.
- The manual backup tool closes its database connections; the tests no longer leave an empty folder in the system temp folder.

### December 17, 2026 · Small-computer footprint

No database changes. Install the new service files (`sudo systemctl daemon-reload`), then restart the dispatcher and the NOAA receiver (check for an active SOS first).

- Finished community stock listings and their history are deleted 90 days after they finished (`STOCK_HISTORY_DAYS`, 0 keeps them). Items still out on loan are kept.
- Automatic backups are kept in tiers: the newest 8 (2 days at one every 6 hours), then one per day for 14 days (`AUTO_BACKUP_RECENT`, `AUTO_BACKUP_DAILY_DAYS`). About 20 files instead of 56, with the same 14-day reach. The nightly USB copy (one per day, 30 days) is unchanged.
- Automatic backups together use at most 500 MB (`AUTO_BACKUP_MAX_MB`); the oldest go first and the newest is always kept. A backup is skipped, with a warning, when it would leave less than 200 MB free for the live database.
- The dispatcher is capped at 256 MB and the NOAA receiver at 128 MB of memory (they normally use about 50 and 30 MB). A service that reaches its cap is restarted instead of starving the whole computer. When memory runs short, the kernel stops other programs before them.
- The docs now recommend a USB SSD instead of a microSD card on a Raspberry Pi ([deployment guide](Docs/Guide%20to%20Deploying%20GuardianBridge.md#raspberry-pi-use-an-ssd-not-an-sd-card)).
- The installer limits Apache to about one worker per 80 MB of RAM and caps the system log, for Raspberry Pi installs.
- MAP and MOP chat show the @tag buttons (SOS, ADMIN, ...) again. When no subscriber had changed since the December 15 update, a newly opened panel never received the subscriber list, so only "Channel" appeared; the same fix makes a new install show its nodes and broadcasts on first load.
- Tests remove the temporary folders they create. On systems where `/tmp` is in RAM, repeated test runs had filled memory and swap.

### December 16, 2026 · Review refinements

No database changes. Deploy the dispatcher, weather job and web files together, restart the dispatcher (check for an active SOS first), then reload MAP and MOP once.

- Routine admin notices (daily summary, startup, "working again") are now logged as information, so real warnings stand out in the log.
- The weather job tries only the nearest 5 observation stations (`WEATHER_MAX_STATIONS`) and remembers the NWS grid point and station list for a day. During a weather service outage it used to try every station (27 here) every 5 minutes, and it now keeps working from the saved list if the lookup fails.
- `scripts/clear_all_data.sh` refuses to run while GuardianBridge is running; deleting the database under a running dispatcher lost data. The Windows versions of the script are removed.
- MAP and MOP load their page script as cacheable files (`map_app.js`, `mop_app.js`) instead of sending about 360 KB again with every page load.
- Removed unused files: `SAME_parser.py` (replaced by the NOAA receiver in 1.5), `scripts/cleanup_legacy_json.py` and `scripts/reset_github_history_1_4.bat`. Unused imports are removed, and a test now keeps them out.
- The release package now includes `LICENSE`, `UPDATES.md`, `CONTRIBUTING.md` and `.env.example`.
- New [settings reference](Docs/SETTINGS.md) lists every setting with its default; 22 were documented nowhere before. A test keeps it complete.
- The README is an overview again. The feature and panel guide moved, unchanged, to [Docs/FEATURES.md](Docs/FEATURES.md). `Docs/README.md` is now an index of the guides instead of a second copy of the README.

### December 16, 2026 · Panels update without refreshing

No database or service changes: only web files. After rollout, reload MAP and MOP once.

- MAP Status, SOS, Welfare, Users, Actions and Broadcasts, and the MOP Actions panel, refresh their cards about every 15 seconds while the tab is open. Hidden browser tabs don't ask. An unchanged card costs one small request with no reply body.
- A card is never replaced while you are typing in it, have changed a field, are selecting text, have just clicked in it, or have a confirmation open. It catches up a few seconds later.
- Delete and clear buttons on refreshed cards still ask first, and show the current count.
- The Welfare tab no longer reloads the whole page every minute.
- The NOAA receiver status (Radio tab) now updates with the rest of that tab. The NOAA settings fields are never replaced.
- When the sign-in expires, updates stop and the existing "Session expired" warning shows. A sign-in page never replaces the cards.

### December 16, 2026 · Review fixes

- After a relay's implicit receipt, GuardianBridge keeps listening for the destination's own ACK or NAK. Before this, the library dropped the listener, so relayed messages timed out after 180 s and were sent again.
- The radio packet id is stored with each message awaiting an ACK, so a confirmation that arrives after a dispatcher restart is still matched and the message is not resent.
- A busy database no longer stops the dispatcher status file from being written.
- `ACK OK` or `RESPONDING now` count as a plain ACK or RESPONDING. A number after the command still selects the incident.
- NWS and NOAA Weather Radio copies of one warning match when the radio names part of a county or rounds the issue time down to the minute.
- The installer refuses a web root that already holds other sites.

### Original 1.6 release

Live NOAA listening requires `ffmpeg`. When upgrading the receiver from 1.5, install it and apply the service steps in the deployment guide. GuardianBridge is distributed under the GNU GPL v3 or later. See [LICENSE](LICENSE).

### NOAA Weather Radio: listen live, and know it hears a station
- MAP/MOP: "Weather radio" button plays the NOAA Weather Radio station the receiver is tuned to
  (MP3 32 kbps, voice filter and noise reduction for listeners only, sign-in required, up to 8
  listeners). The receiver's relay feeds the SAME decoder first and never waits for listeners;
  a failed encoder is retried after 30 s (no restart storm); the receiver guards its audio socket
  (never taken over or deleted by another process, recreated if removed). Needs ffmpeg;
  NOAA_AUDIO_ENABLED=False turns it off. Quick off/on clicks can no longer leave a second,
  unstoppable player.
- NOAA "No station heard": the receiver checks that it hears a station, not just static (antenna
  knocked over, loose cable). After 15 minutes of static only: amber NOAA light ("No station"),
  readiness cards, Radio tab, `gateway` reply and daily message say so, and admins get one notice
  (and one when it is heard again). Calibrated on this gateway's dongle: static 0.02-0.06, the
  station 0.20+ (envelope variation, independent of gain). NOAA_SIGNAL_CHECK=False turns it off;
  with it and NOAA_AUDIO_ENABLED both off, rtl_fm feeds the decoder directly.
- MAP readiness card shows the NOAA mode "(auto)" / "(manual)" again (it was never passed on).

### Weather alerts and delivery
- Members: SUPPRESS stops the repeats of the weather alerts active now, for that member only;
  new alerts still reach them, and when a suppressed alert ends they get one "Ended: ..."
  message. An NWS re-issue (new headline) counts as a new alert. UNSUPPRESS turns the repeats
  back on. Kept across restarts.
- MAP: every active weather alert (NWS and NOAA Weather Radio) is shown under the health lights
  on all tabs, most severe first, with its end time in the gateway's time zone; the block is
  hidden when there are none and updates without a reload. Expired alerts are no longer shown
  anywhere; the Status tab lists all active alerts and MOP shows the first with "(+N more)".
- Status: the "send queue wait" warning no longer counts the time the gateway deliberately
  waits for the radio channel to clear (delivery pacing), and needs at least 5 messages, so one
  message queued behind a long alert (e.g. after a restart) no longer raises it. Plain wording.

### Panels
- Weather alerts: click an active alert (MAP's alert list under the lights, the Status tab's Weather &
  Alerts card, or MOP's status panel) for its full text in a popup: severity, urgency, certainty,
  issued/begins/ends, area, issuing office, the NWS description (what, where, when, impacts) and what
  to do. NOAA Weather Radio (SAME) alerts show what the radio sends (event, area, station, county
  codes, times). `weather_fetcher.py` now keeps each NWS alert's full text (capped at 8,000
  characters a field); new endpoint `api_weather_alert.php` (MAP or MOP sign-in), script
  `wx_alert_popup.js`.
- MAP: opened straight on the Chat tab (reload, bookmark, back from a form), chat now loads and
  updates; before, it stayed empty until another tab was opened.
- MOP: an open panel (Chat, Users, Stock, ...) no longer sits under the SOS cards or the warning
  banners: SOS cards shrink to their title line at the top while a panel is open.
- MAP/MOP: while the dispatcher is stopped, its last readings (radio connected, readiness,
  metrics) show as "not known"/grey, never as current green; metrics show "—" for no data.
- MAP on phones: one-line title bar and a 4 x 2 grid of health lights (content starts ~300 px
  higher); node, SOS, user, broadcast, welfare and stock tables show each row as a card.
- Settings: grouped sections with plain labels (the .env name shown small), a Save bar that
  stays in view with the number of unsaved changes; the backup interval is set in one place
  (Database Maintenance) only.
- Radio tab: readable field and section names (Key (PSK), LoRa, MQTT, ...); firmware says
  "newest stable release" and when the radio runs a newer pre-release. Help and the runbook
  describe the health lights and the Nodes tab.
- MAP Status tab: System Metrics and Waiting Queues side by side, in the same two columns as the
  cards above (metrics under Weather & Alerts, queues under Emergency Readiness).
- MAP tabs in working order: incident (Status, SOS, Nodes, Chat), people (Welfare, Users, Stock,
  Broadcasts), admin (Actions, Radio, Settings, Help/About). Bookmarks like map.php#sos still work.
- MOP: the flashing SOS banner shows again. It was drawn under the map (its layout came from a
  style sheet MOP no longer loads), so an operator saw the SOS cards and beeps but not the banner
  with Acknowledge and Mute. It now sits on top, with the panels and map controls moved below it,
  and on phones the buttons go on their own row.
- MOP: with several SOS on a short screen, the cards covered each other's title rows and went off
  the top of the screen. They now always fit: they cover the status panel when there is no room
  above it, and a long card scrolls.
- MAP: welfare check times (started, answered) and the printed roster, SOS and welfare reports
  were in UTC (the web server's zone), hours off the gateway's clock. They now use the gateway's
  time zone, like the rest of the panels.
- MAP on phones: the title no longer runs under the Weather radio and Logout buttons.
- "1 minutes ago" and similar now read "1 minute ago".

### Docs and license
- Docs: Weather radio, active alerts under the health lights and SUPPRESS/UNSUPPRESS in README,
  Help, runbook and architecture; ffmpeg in the install steps; the NOAA station is set in
  MAP > Radio (README still said Settings); Docs/README.md again matches README.md.
- `LICENSE`: the full GNU General Public License v3 text, as the source file headers state; the
  MAP footer says so instead of "All Rights Reserved".
- Version v1.6.0 "Vigil" (MAP/MOP footer, `gateway`/hello reply via SERVER_VERSION).
- README: new screenshots of every MAP tab and the MOP screen and panels (`Docs/Images/v1.6/`),
  taken from a demo gateway: made-up members and node IDs, masked positions, no real map area.
- Docs: close-up screenshots next to the text they explain: health lights (all green, internet
  down, no NOAA station), readiness card, NOAA receiver card, Weather radio button, welfare check
  and report, Join Kit, paper roster, missing contact details, stock, chat, user and broadcast
  editors, SOS tab, MOP during an SOS (desktop and phone), sign-in pages, radio, dispatcher and
  database cards. In README, the operator runbook, the deployment guide (now titled 1.6), REBUILD
  and about.md, whose sign-in and user-editor pictures showed the wrong screens.
- README: a complete reference of the commands members can send from a radio, checked against
  the code: every command and alias, an example of each, and what it does and how to use it,
  grouped as emergency, welfare check, joining, weather, groups, email and community stock
  (each stock action now has its own row). It also says which commands answer only on error,
  the rate limits (never for SOS replies), and that `unsubscribe` deletes the member's details.
  The User & Admin Guides now sit in section 4, right after community stock, with a note to
  print or save them for members and the go-bag; the Join Kit and paper roster pictures are
  gone from README (still in the operator runbook). Later sections are renumbered 7 to 12.
- Meshtastic Python library 2.7.3 -> 2.7.11 (matches radio firmware 2.7.x; if connecting to the
  radio fails, the library now closes the serial port instead of leaving it open). Only this
  package changes: `.venv/bin/pip install -r requirements-lock.txt`, then restart the dispatcher.
  Airtime pacing now knows the presets the new library names: LONG_TURBO (SF11, 500 kHz, 4/8);
  LITE_FAST/SLOW and NARROW_FAST/SLOW are timed as LONG_FAST, as the firmware runs them for now.
- SOS: the request for the sender's fresh position no longer waits for the answer. It used to
  hold up the SOS alert (and every other command) until the position came back, for up to 20 s,
  and with meshtastic 2.7.11 up to 300 s. The answer is still relayed to responders when it
  arrives. The library's wait for the radio is set back to 20 s (2.7.11 made it 300 s), so a
  stuck radio is still noticed quickly at start-up and during firmware checks.


## GuardianBridge v1.5

Reliability and disaster-operations release (December 2026). Upgrading from 1.4: copy the
files, then restart the dispatcher once (`sudo systemctl restart guardianbridge.service`);
it adds the new database tables and columns itself. See `Docs/OPERATOR_RUNBOOK.md`.

### Reliability and disaster operations
- Dispatcher: persistent mesh send queue, systemd watchdog, deaf-radio detection, SOS fallback
  to all SOS responders and admins, admin notices by mesh and email, internet loss handling.
- NOAA Weather Radio receiver (`guardianbridge-noaa`): alerts without internet. Station is
  Auto (strongest) or Manual (typed frequency, checked against the 7 NOAA channels), with a
  "Scan now" signal table in MAP; changes apply within 10 seconds without a restart. See
  "NOAA Weather Radio" below for the station list and SAME codes.
- Operations: SOS drills (`SOS TEST`), welfare checks, `gateway` status command, Readiness
  card, Join Kit, missing contact details, email health and test, operator runbook
  (`Docs/OPERATOR_RUNBOOK.md`).
- Panels: MOP stale-data and alarm banners, test alarm, responder status; printable SOS and
  welfare reports and a paper roster for the go-bag; 12-hour logins; backups before deletes.
- Services, cron jobs and scripts run from `/opt/GuardianBridge/.venv`
  (`scripts/crontab.meshweather`, `scripts/systemd/`).
- The old `sdr-decoder.service` test decoder (fixed 162.525 MHz) and `SAME_parser.py` are
  superseded by `guardianbridge-noaa`; mask the old service so it cannot take the dongle.

### Community stock
- New `STOCK` command: members offer supplies, tools or help (share, borrow or service), post
  needs, reserve (held `STOCK_RESERVE_HOURS`, default 4), confirm pickup, release and return
  borrowed items; step-by-step entry or one message; optional stock mode for short commands.
- Needs are matched to new offers by keyword and the requester is told once.
- Privacy: no addresses, phones or owner names in listings; pickup notes only to the holder;
  blocked members excluded. Safety: SOS/CLEAR/ACK/check-in/HELP are never captured by stock
  mode, and stock messages use the normal send queue.
- MAP: Stock tab with operator overrides (via `stock_admin` command jobs) and history;
  Settings > Community Stock. Restart the dispatcher once to create the new tables.
- Refinements: reminder 30 minutes before a reservation ends; one overdue notice to borrower
  and owner; pickup closes the member's matching request; `STOCK HAVE n` (offer help for a
  need); `STOCK RENEW n [time]`; "(yours)" on your own offers; operators can close a borrowed
  item as not returned; `STOCK_RESTRICTED_WORDS` refuses listings with those words.
- Live stock view shared by MAP (Stock tab) and MOP (Stock button and status summary):
  search, filters, "needs attention", operator actions with audit log.

### Hardening and dispatcher review
- Hardening: MAP settings and SOS email instructions are saved atomically (temp file + rename,
  permissions kept; line breaks stripped from setting values); the IMAP connection has a 30 s
  timeout so a link drop can't stall email intake; panel login cookie is HttpOnly + SameSite=Lax
  with PHP strict session ids; the live database is no longer readable by other local accounts.
- Dispatcher review fixes: send errors are classified correctly (the installed meshtastic
  library has no MeshtasticException, so every failed send used to crash the error handler and
  lose the message); texts too long for one packet are sent as numbered parts (long SOS, tag
  and email messages were refused by the radio); undelivered DMs are retried at most 5 times,
  keep their priority and expire 12 h after the first failure, and old ones are pruned; node
  records are kept when the radio's node list forgets a node (30 days); old weather readings
  are sent as "Last reading ... (as of 9:00 AM)"; the radio thread no longer touches the
  database (new inbound worker); a test checks the code against the real meshtastic library.

### MAP refinements
- After any MAP action the page reloads on the same tab, so refreshing the browser can no longer
  repeat it (a broadcast, a stand-down, a delete). Every tab can be opened or bookmarked as
  `map.php#users`, `#settings` and so on.
- Users tab: search (name, node, phone, email, tag), filters (admins, SOS responders, missing
  contact details, not heard in 7 days, never heard, blocked), tag filter, sortable columns
  and a Last Heard column.
- Settings: the System Metrics and queue lists moved to the Status tab (always open) with plain
  labels; the restart note says which settings apply without a restart; leaving the tab or the
  page with unsaved settings asks first.
- Status: Readiness rows wrap as normal text instead of squeezing into columns.
- New **SOS tab** (after Status) with a red active-SOS count: live incident list with STAND DOWN
  (moved from Actions, now refreshing while open), responder coverage, SOS history with
  printable reports and "Delete closed records", and links to the SOS settings. The red alert
  banner opens it. The SOS history had stopped showing in MAP (it was found by card position,
  and the cards had moved); it is back.
- New **Radio tab** (after Users): the gateway radio's names, position, hardware, firmware (with
  the latest Meshtastic release, checked daily, and a step-by-step update guide; flashing is
  done at the server), channels, and every device and module setting, as a form or as JSON.
  A full copy of the radio's settings is saved before every change (latest 20 kept) and can be
  restored from the tab. Changes to LoRa, device, security, channels or a restore are undone
  automatically after 10 minutes unless an admin presses "Keep this change" or the gateway
  hears another radio, and admins are told when that happens. Settings that would cut the
  dispatcher off from the radio (serial API off, managed mode, power saving, transmitter off,
  serial module on the USB console) are refused; the private key is never shown.
- Radio firmware updates from the Radio tab, with no other software and no unplugging
  (ESP32 radios such as the Heltec V3). Download fetches the release and checks it against
  GitHub's SHA-256 and the board manifest's MD5 while the gateway keeps working. Install stops
  the dispatcher, checks the radio's flash layout matches the release, saves the current
  firmware and settings, writes only the firmware part over USB with esptool (settings and
  keys stay), and requires the radio to start with the new version, or writes the old firmware
  back. The dispatcher then checks region, preset, channels and names and writes the saved
  settings back if any changed; admins get the result. Refused while an SOS is active.
  "Reinstall previous firmware" puts the last version back. An update interrupted by a power
  cut finishes when the server starts again. New: `scripts/radio_firmware_update.py`,
  `scripts/systemd/guardianbridge-radio-update.path` and `.service`, `esptool` in the venv.

### Delivery on slow presets
- False "not delivered" reports fixed: messages went out 0.6 s apart while one full message
  takes about 13 s on LONG_SLOW, so the gateway was still transmitting when receipts came back
  and missed them. Sends are now paced by airtime for the radio's modem preset, and after a
  direct message the gateway waits for its receipt (or the estimated time) before the next.
- Retries wait 5 minutes after a failure (1 minute for SOS and other priority messages), are
  not triggered by the radio's own receipts, are queued once per text, and are dropped if a
  later try was confirmed. Fewer duplicates on people's radios.
- A new weather alert is no longer sent twice (once as new, once as a reminder in the same
  minute); reminders skip alerts sent within the last interval.
- Admin delivery notice: only for messages still unconfirmed after 30 minutes (or given up),
  says they may have arrived, and waits for a quiet channel.
- `?` on slow presets (LONG_SLOW, LONG_MODERATE) is one message; `? more` gives the full list.

### NOAA Weather Radio
- Settings live in MAP > Radio, last card "NOAA Weather Radio receiver (RTL-SDR)", with their
  own **Save NOAA Settings** (Settings' Save Settings no longer touches them).
- Station: Auto or one of the 7 channels (162.400-162.550 MHz, WX1-WX7), fine-tuned in
  0.001 MHz steps up to 0.010 MHz off the channel for dongles that are slightly off frequency.
- NWS station list (all U.S. states, districts and territories, from weather.gov's
  station listing) saved on the gateway as `nwr_stations.json`, refreshed weekly by
  `scripts/update_nwr_stations.py` (a failed download keeps the old list). MAP shows the 8
  nearest transmitters (distance, power, status, counties served) and the full list by state
  at `map.php?view=nwr_stations`, printable, with a link to the NWS listing.
- SAME Location Codes: every county is shown with its code as a tick box, in the nearby table
  and on the state pages (Apply there changes only that page's codes). Partial-county codes
  (first digit 1-9) are understood.
- Every SAME message is decoded: all NWS event codes, originators, and the areas named
  ("Tornado Warning for Kings County, NY until ...").

### Backups, locks and rebuild
- Cron jobs and the dispatcher use `flock` locks, which cannot stay stuck after a crash; cron
  jobs have run-time limits (email 20 min) so a hung job cannot block the next ones.
- Daily 04:15 restore test (`scripts/restore_drill.py`) opens the newest backup and checks it;
  the result is a row on MAP's Readiness card.
- Nightly rebuild kit on the backup drive (code, web files, system configuration) with
  `Docs/REBUILD.md`, the checklist for rebuilding the gateway on new hardware.

### Panels (later refinements)
- MAP: "page stopped updating" banner; Readiness card shows the gateway radio's health; Radio
  tab updates in place; Settings > Restart dispatcher (refused during an SOS or a firmware
  update); usable on phones; prebuilt CSS instead of the 400 KB Tailwind runtime.
- MOP: refreshing never repeats an action and results show in their panel; amber banner
  explains planned gateway downtime (firmware update, restart); one shared sign-in lockout.
- Community stock can be turned off (MAP Settings > Community Stock): then STOCK is an
  unknown word, absent from help and the join kit, and the Stock tab/button are hidden.

- MAP health lights: a strip under the title on every tab with Dispatcher, Radio, Mesh, Internet
  (UP/DOWN), NOAA Weather Radio, Email, Weather and Backups; click a light for its details. The map
  and live node list moved from Status to their own **Nodes** tab (with a node count).

### Email reliability
- Queued outgoing email (SOS alerts among it) is sent before new email is read, and every SMTP
  connection has a 60 s timeout, so a slow mail server cannot hold SOS email up.
- An incoming email that fails part-way stays unread and is tried again next run (up to 3
  times, then logged and skipped) instead of being lost.
- One outgoing email the mail server refuses no longer holds up the rest of the queue: the
  others still go out; an email refused for good (or that cannot be built) is tried 3 runs,
  then moved to the quarantine (Actions tab) and admins are told; one refused for now waits;
  a lost connection still stops the run with the whole queue kept.
- MAP: "Map It" (Nodes and SOS tabs) opens the Nodes tab with the map centred on that node.
- MAP/MOP result messages are plain text, escaped once where shown: names with & or ' read
  correctly everywhere (the NOAA page and some errors showed them escaped twice).
- A backup upload that is too large says so, with the limit and what to do instead (the
  restore form shows the limit); before, "error code 1", or a security-token error above 8 MB.
- A delivery report (ACK) the dispatcher cannot read is logged, and the sender is woken anyway.
- REBUILD.md installs Apache's PHP module (mod_php), as on the original gateway, not php-fpm.


## GuardianBridge v1.4


### Highlights
- SQLite is now the authoritative runtime datastore for web and dispatcher state.
- MAP/MOP command actions are queued through `command_jobs` in SQLite.
- Dead-letter handling uses SQLite-backed `command_dead_letters`.
- Web auth and queue operations include safer failure handling for transient DB issues.
- Dispatcher and UI polling paths were tuned for responsiveness and lower queue latency.

### Operational Notes
- Primary runtime DB: `/opt/GuardianBridge/data/guardianbridge.db`
- Restart dispatcher after `.env` changes:
  - `sudo systemctl restart guardianbridge.service`
