# GuardianBridge Operator Runbook

**Vigil 1.6 · Updated December 20, 2026** · [Printable radio reference](QUICK_REFERENCE.md)

Record your site details in a private local copy of this runbook. Confirm them locally before printing and keep the completed copy with the server. This guide helps an operator maintain the system during an emergency.

| | |
|---|---|
| Server | `<server-name>`, `<server-address>` |
| Admin panel (MAP) | `http://<server-address>/map.php` |
| Operator panel (MOP) | `http://<server-address>/mop.php` |
| Gateway radio | Record the connection, node ID and preset locally |
| Internet | Record the local connection type. The gateway can operate without internet |
| Power | Record the backup-power arrangement locally |

---

## 1. Is it working? (30 seconds)

Use the checks together. Each covers a different part of the system.

1. **From any radio:** send `gateway` as a direct message to the gateway. The answer shows
   radio, internet, NOAA receiver, active alerts and active SOS.
2. **MAP health lights** (under the title on every tab) are green, or amber/grey only for
   things you expect (for example no NOAA dongle). **MAP > Status:** "Dispatcher Service is
   ACTIVE" and "Radio: connected" are green; the **Emergency Readiness** card shows internet,
   NOAA receiver, responders and backups.
3. **Admins' daily message:** every day at 08:00 admins get "Daily OK ..." by mesh and email.
   If it is missing, check `ADMIN_HEARTBEAT_TIME`, the admin tag and delivery routes. The notice can be disabled.

![Health lights all green](Images/v1.6/close-lights.png)
*All lights green, and the weather alerts in effect below them. Click an alert for its full text: what, where, when, impacts and what to do.*

![Emergency Readiness card](Images/v1.6/close-readiness.png)
*MAP > Status > Emergency Readiness. Amber lines here are things to look at (a few DMs not confirmed, an open welfare check), not failures.*

Admins (subscribers tagged `ADMIN`) are also told automatically, by mesh and email, when
the gateway restarts (and why), internet is lost/restored, the NOAA receiver goes on/offline,
messages fail, disk is low, an error happens, or no SOS responder has been heard for 6 hours.

---

### Reading Emergency Readiness

**DEGRADED** names the affected services. If the heartbeat is stale, first confirm the dispatcher is running. A last-known green value cannot confirm present service. Check the version and deployment time when handing over after an update.

| Reading | Operator action |
|---|---|
| Radio disconnected or no recent reception | Check the gateway connection, antenna and last-heard data. Verify with a routine `gateway` DM. |
| Internet offline or email errors | Check mesh and NOAA reception separately. Inspect email backlog before resending. |
| USB unavailable | Check the configured mount and last verified copy. The source checkout in `Scanned/GB` is separate from the backup folder. |
| Restore test failed | Review the latest failure and the last successful time. Preserve the known-good backup set. |
| Weather alert | Compare source, issue time, event end and message expiry. Open the alert for details. |

## 2. Quick fixes

Log in on the server (keyboard and screen, or `ssh` from the LAN), then:

| Problem | Do this |
|---|---|
| Gateway not answering | Check heartbeat, radio and logs first. For a planned restart, follow the maintenance checklist below. |
| See what it is doing | `journalctl -u guardianbridge -n 100 --no-pager` |
| Watch live | `journalctl -u guardianbridge -f` (Ctrl+C to stop) |
| Radio unplugged or reset | Reconnect it. The service retries automatically; confirm the Radio light and a routine `gateway` reply after it reconnects. |
| Service status | `systemctl status guardianbridge guardianbridge-noaa` |
| Server rebooted / power returned | Nothing to do: everything starts automatically. Admins get a "Gateway started" message: "after a normal stop" (restart, update or reboot), "after: <reason>" (it restarted itself), or "with no recorded stop" (power loss or crash). |

**After a power loss:** Check the dispatcher heartbeat and radio reception, verify
active incidents with the shift log, and inspect pending queues (saved messages
may replay). Check the system clock and confirm the backup drive is mounted.


The dispatcher **restarts itself** if it crashes, loses the radio, or stops responding
(systemd watchdog, within about 2 minutes). The dispatcher restores eligible unsent messages and retains pending confirmation deadlines. Repeated restarts are reported to admins in one message.

If the radio hears no other radio for 2 hours, the gateway sends invisible test pings to
two subscribers' radios. If none answers, admins are told **"Gateway radio may not be
receiving"**: check the antenna connection first, then swap the radio (section 7).

---

## 3. Commands for users (send as a direct message to the gateway)

| Send | What it does |
|---|---|
| `SOS` / `SOSM` (medical) / `SOSF` (fire) / `SOSP` (police) + optional text | Emergency alert to responders, with location |
| `CLEAR` (or `SAFE`, `CANCEL`) | End your SOS |
| `Y` / `OK` | Answer an SOS check-in or a welfare check |
| `SOS TEST` | With no active SOS, non-admins get a link test. Admins start a drill. |
| `gateway` | Gateway status |
| `ACK 42` / `RESPONDING 42` | Acknowledge / respond to incident #42 |
| `wx` | Current forecast |
| `status` | Your own subscription settings |
| `alerts on/off`, `weather on/off`, `forecasts on/off` | Choose what you receive |
| `timer 60 [note]` / `back` | Safety timer: sends a reminder before expiry, alerts admins when overdue, then raises an SOS after the configured delay. `back` ends a running timer; if an SOS is already open, send `CLEAR` when safe. |
| `suppress` / `unsuppress` | Stop / restart the repeats of the weather alerts active now (new alerts and an "ended" message still come) |
| `stock` | Community supplies: offer, ask for, reserve and pick up (section 5d) |
| `?` | Command list (one-message summary on LONG_SLOW; `? more` for all) |

**Use `?` for help.** During an open welfare check, a participant’s `HELP` or `HELP ME` raises a real SOS.

**Choose by incident ID.** If the alert shows [#42], send `ACK 42` or `RESPONDING 42`. The `active` list uses row positions. Ignore those numbers when replying. With several incidents open, bare `ACK` displays the ID menu. With one incident it acts immediately. After a closure or restart, check the current ID again.

**Delivery.** The gateway splits long texts into numbered parts. Waiting messages have yet to be sent. Tracked messages remain in the journal while awaiting a destination receipt, including across a restart. A failure or 180-second timeout moves eligible messages to pending retry. They wait for the next qualifying contact after a minimum of 60 seconds for priority messages or 300 seconds for others. The limit is five retries and 12 hours from first failure. A missing receipt can mean the reply was lost. Check with the recipient before manually duplicating a message.

**Counters.** Confirmed counts radio receipts. Failed attempts and timeouts can include multiple attempts for one message. Expired means too old. Gave up means the retry limit was reached. These totals reset when the dispatcher starts. A human responder’s ACK is separate.

**SOS facts:** an SOS goes to responders tagged for that type. If none are tagged, it goes to
all SOS responders and admins. If no assigned responder has been heard in six hours, the gateway widens the group. If nobody is reachable, or nobody acknowledges or responds within five minutes, alert subscribers receive a wider alert. Locations are sent as plain coordinates
(`40.71278, -74.00597`) that work on any GPS or paper map, plus a map link.

---

## 4. When the internet is down

* SOS, check-ins, direct messages and group messages **keep working** (they never need internet).
* Users are told once: "GuardianBridge lost internet ... SOS and mesh messages still work."
* Fresh NWS and FEMA alerts stop. **NOAA Weather Radio alerts keep coming** if the RTL-SDR dongle
  and antenna are plugged in (MAP Readiness card shows "NOAA Weather Radio: listening").
* Email in and out is queued and sent when the internet returns.
* Weather updates still go out on schedule with the last reading, labelled with its time:
  "Last reading: 45°F, 53%RH (as of 9:00 AM)".
* Nothing needs to be done. Users and admins are told when the internet is back.
* If MAP shows **"The system clock may be wrong"** (after a power cut, on a computer without a
  clock battery), message and SOS times are off until the internet returns; it then clears by
  itself. Write the real time in the shift log next to anything important.

![Lights with internet down](Images/v1.6/close-lights-internetdown.png)
*What MAP shows: Internet DOWN and Email Failing (red); radio, mesh and NOAA receiver stay green.*

![Readiness card with internet down](Images/v1.6/close-readiness-internetdown.png)
*The readiness card says since when, and that SOS and mesh still work.*

---

## 4a. Operator screen (MOP) checklist, every shift

1. Log in to MOP and click **Test SOS alarm**: you must hear three beeps. If an amber banner says
   sound is blocked or off, click the page or **Turn sound on**.
2. No **red banner** at the bottom. A red banner means the screen is not updating: fix the
   network or log in again before relying on it.
3. Set the device to never sleep and keep it plugged in.
4. Verify the sender and ID before using **STAND DOWN #ID**. A queued clearance is a request. Check the refreshed panel for closure. If the incident changed, confirm the new situation separately.
5. Hand over with the printable reports: MAP > SOS > **Report** next to each SOS, and
   MAP > Welfare > **Print report**.

![MOP during an SOS](Images/v1.6/close-mop-newsos.png)
*An SOS on MOP: the flashing banner at the top (Acknowledge stops the beeps on this screen), the senders in red in the node list and on the map, and one card per SOS on the right with the person's details and a Map button.*

---

## 4b. NOAA Weather Radio station

MAP > Radio > **NOAA Weather Radio receiver (RTL-SDR)**, the last card of the Radio tab. It has its
own **Save NOAA Settings** button (Settings' Save Settings never changes it):

The receiver is an RTL-SDR dongle (tested with an **RTL-SDR Blog V3**) tuned to one NOAA Weather Radio channel between **162.400 and 162.550 MHz**. Confirm the displayed station and SAME county codes during each shift; a replacement receiver may need a different gain or frequency correction setting.

* **Station frequency**: **Auto** scans the 7 NOAA channels and listens to the strongest. The
  strongest is not always your area's assigned transmitter (the one that sends your county's
  warnings), so pick its channel instead: 162.400, 162.425, 162.450, 162.475, 162.500, 162.525
  or 162.550 MHz (WX2, WX4, WX5, WX3, WX6, WX7, WX1).
* **Fine-tuning**: with a channel chosen, **-0.001** / **+0.001** move the frequency in 0.001 MHz
  steps, at most 0.010 MHz from the channel. Use it when a nearby station is weak or garbled
  although the antenna is fine: cheap dongles are often slightly off frequency.
* **Stations near this gateway** lists the 8 nearest transmitters from the NWS station listing
  (https://www.weather.gov/nwr/station_listing): call sign, site, frequency, distance, power,
  status (normal / degraded / out of service) and the counties each serves with their SAME
  codes. Your assigned station is the one whose counties include yours; "use" picks it.
  **All stations by state** opens the whole listing (all U.S. states, districts and territories)
  to read or print. The list is saved on the gateway, so it works without internet, and is
  refreshed every Sunday (`scripts/update_nwr_stations.py`; a failed download keeps the old list).
* **SAME Location Codes**: tick your county in *Stations near this gateway* (then Save NOAA Settings),
  or in *All stations by state* (then **Apply** there; it changes only the codes shown on that
  page, so codes from other states stay). The field can also be typed (e.g. 036061). A code starting with
  1-9 is part of a county (partial county alerting): 836061 = south New York County. A whole-county
  code takes alerts for every part; a part code takes alerts for that part and the whole county.
* **Scan now** measures all 7 channels (about 30 seconds); reload the Radio tab to see the signal
  table, strongest first, with the likely station for each. "use this" picks that channel: then
  **Save NOAA Settings**. With a station chosen, a scan only reports; the station does not change.
* Every SAME message is decoded: all NWS event codes (https://www.weather.gov/nwr/eventcodes), the
  national EAS codes, and newer codes by their last letter (Warning, Watch, Emergency, Statement).
  Alerts name their area ("Tornado Warning for New York County, NY (south) until ...").
* Changes apply within about 10 seconds; no restart. The Readiness card shows the station and
  "(auto)" or "(manual)".
* Check: when the local station sends its weekly test, alert subscribers receive
  "NOAA Weather Radio Weekly Test Received. This is only a NOAA test." for matching county codes,
  and the Readiness card's "last weekly test" updates. If not, try the next-strongest channel or move the antenna.
* **"No station" (amber NOAA light)**: only static heard for 5 minutes; radio alerts will not
  arrive. Check the antenna (vertical, clear of metal) and its cable, listen with the Weather
  radio button, then **Scan now**. Admins get one notice, and another when the station is back.
* **Damaged alert headers** (NOAA card: "Alert headers damaged by static"): static spoiled the
  copies of an alert header so that no two matched. The receiver reads it anyway when it can
  (comparing the copies character by character, or one complete copy that passes strict checks)
  and sends the alert as usual. When it cannot, admins get "NOAA radio heard an alert it could not
  read": check weather.gov or another weather radio, and the antenna. Damaged weekly tests are only
  logged. Each one is in `journalctl -u guardianbridge-noaa` with the copies heard.
* **"NOAA receiver audio stopped N times in the last hour"**: the dongle stopped sending audio
  (or the decoder hung) for 30 seconds and the receiver restarted it each time. Reseat the
  dongle, try another USB port or a powered hub, check the cable; `journalctl -u guardianbridge-noaa`
  shows "No audio from the receiver".
* **Audio figures**: `journalctl -u guardianbridge-noaa | grep "Audio last hour"` shows each
  hour's level, clipping and headers heard. "Audio clipping" warnings mean the audio is too loud
  and header tones may distort: set a lower `NOAA_SDR_GAIN`, check `NOAA_SDR_PPM`, or try another station.
* **Urgent phone notifications**: a new life-threatening warning (`MESH_URGENT_ALERTS=critical`)
  is preceded by "⚠️ URGENT: <event>. Details follow." on Meshtastic's alert port. Members who get
  no urgent notification should update the Meshtastic app (Android 2.6.15 or later) and allow its
  alert notifications in the phone's settings. The full alert arrives as an ordinary message either way.
* **Listen live**: the **Weather radio** button (MAP header, next to Logout; MOP operator bar,
  next to Log Off) plays the station in the browser. Green = playing; amber = no audio, hover
  for why. After a reload click it again (browsers need a click before sound). It never affects
  alert decoding. If the voice is buried in hiss, check the antenna (vertical, clear of metal).
* Only the `guardianbridge-noaa` service may use the dongle. An older test service,
  `sdr-decoder`, has been retired (masked); do not re-enable it.

![NOAA receiver card](Images/v1.6/close-radio-noaa.png)
*The NOAA Weather Radio receiver card (MAP > Radio, last card).*

![NOAA light amber, No station](Images/v1.6/close-lights-nostation.png)
*"No station": only static for 5 minutes. Check the antenna.*

![Weather radio button playing](Images/v1.6/close-weather-radio.png)
*Weather radio playing (green).*

---

## 5. After a disaster: welfare check

1. **MAP > Welfare > Start Welfare Check** (or an admin sends `welfare start` from a radio).
2. Eligible subscribers other than the initiating radio receive the default question unless a custom one was supplied: "Welfare check: are you OK? Reply OK if you are safe, or HELP if
   you need help."
3. Replies appear in **MAP > Welfare** with last-known location. `HELP` starts a normal SOS.
4. People who have not answered get one reminder after 30 minutes.
5. **End Welfare Check** (or `welfare end`) sends the summary to admins by mesh and email.
   From a radio, `welfare status` gives the current count at any time.
6. A cleared SOS changes HELP to **HELP RESOLVED** on an open check. Review the original response time, resolution time and actor. A subsequent HELP can raise another incident.
7. The check closes automatically after 24 hours by default. Closed responses and reminder times are frozen. An open SOS remains active until separately cleared. After closure, use `SOS` for a new request. An old welfare prompt can already have reached the radio.

![Welfare tab, open check](Images/v1.6/close-welfare.png)
*MAP > Welfare during a check: who needs help, who has not answered, who is OK, with last-known location.*

![Welfare check report](Images/v1.6/close-welfare-report.png)
*Print report: the welfare check report for the hand-over or the record.*

---

## 5a. Bringing in new users

MAP > Welfare > **Print Join Kit for new users** opens a one-page printout with the channel QR
code, the gateway's name and node, and the command card. Hand it out at community meetings so
people are on the mesh before they need it. The QR code lets anyone join this channel: keep
printed copies within the community.

![Join Kit printout](Images/v1.6/close-joinkit.png)
*The Join Kit printout.*

**Paper roster (go-bag copy).** MAP > Welfare > **Print paper roster** prints everyone's
phones, email, address, home and last radio coordinates, emergency contact and notes, the
responders for each SOS type (and which types have nobody), the mesh channel settings and
what to do if the gateway is down. If the server or power is lost, this is the only list
you have: reprint it after each community meeting or whenever people or details change, and
keep it private (it holds personal and medical information).

![Paper roster printout](Images/v1.6/close-roster.png)
*The paper roster (here with made-up people; positions masked).*

---

## 5b. Keep contact details complete

MAP > Users > **Missing Contact Details** lists everyone responders could not find: no name,
phone, address or location. Click **Ask all to complete** after each community meeting; each
person gets one radio message with the exact commands to send (never more than once a day).

![Missing contact details card](Images/v1.6/close-profile-gaps.png)
*Member 12 has no phone or address on file; Ask sends them one message listing what to send.*

## 5c. Email check

The Readiness card shows email sending and incoming-email status. Click **Send test email to
admins** after changing email settings and once a month; every admin should get it within a few
minutes. If email fails for 15 minutes, admins are told **by mesh** (email may be what is broken).

---

## 5d. Community stock (sharing supplies)

Members share spare supplies, tools and help over the mesh; operators watch it in
**MAP > Stock**.

| Member sends | What happens |
|---|---|
| `STOCK` | Menu, and stock mode: for 10 minutes plain words work (`AVAILABLE`, `RESERVE 12`, `EXIT`) |
| `STOCK OFFER` | Step-by-step: what, type (share / borrow / service), general pickup place, how long, pickup notes |
| `STOCK OFFER/10 gal water/share/Community Hub/8h/bring jugs` | The same in one message (missing parts use defaults) |
| `STOCK NEED/infant formula/East shelter` | Post a request; the member is told when a matching offer appears |
| `STOCK AVAILABLE` (or `STOCK AVAILABLE water`), `STOCK NEEDS`, `STOCK MINE`, `STOCK INFO 12` | Lists, 6 per message (`STOCK AVAILABLE 2` for more) |
| `STOCK RESERVE 12` | Holds the item for 4 hours; the owner is told; the holder gets the owner and pickup notes |
| `STOCK CLAIM 12` | Holder confirms pickup. Borrowed items are due back in 7 days |
| `STOCK RELEASE 12` / `STOCK RETURN 12` / `STOCK REMOVE 12` | Give up a reservation / borrowed item is back / withdraw your listing |
| `STOCK HAVE 13` | "I can help" with an open need: the requester gets your name to DM you |
| `STOCK RENEW 12` (or `STOCK RENEW 12 2d`) | List your expired (or returned) offer, or expired need, again |

* **Safety:** SOS, CLEAR, ACK, OK, HELP, TIMER and BACK work in stock mode. Stock messages
  queue behind SOS traffic. Member radio offer lists show a general pickup place without home
  addresses, phone numbers, owner names or pickup notes. The holder receives the owner's name
  and pickup notes after reserving. A member's `STOCK INFO` for a need shows the requester's
  radio name and node ID so they can arrange help. Signed-in MAP/MOP operators can view listing details,
  including names and notes. Blocked members are left out.
* **Automatic:** the holder is reminded 30 minutes before a reservation ends; reservations
  not picked up and old listings expire by themselves; borrower and owner are told once when
  a borrowed item is overdue; picking up an item closes the member's matching request.
  Everyone involved is told.
* **Operators:** MAP > Stock and MOP > **Stock** show the same live view (refreshes every 30 s):
  offers, reservations (amber when ending within 30 minutes), borrowed items (red when
  overdue), open needs and recent history (90 days by default), with search, a filter and "Needs
  attention only". Mark picked up, cancel a reservation, mark returned, close a borrowed item
  as **not returned**, or remove an unsafe or misleading listing; the people involved are told
  by mesh and the action is in the audit log. The MOP status panel shows a one-line summary
  with overdue items and reservations ending soon. Admins (ADMIN tag) can also act from a
  radio, e.g. `STOCK REMOVE 12`.
* **Settings:** MAP > Settings > Community Stock controls on/off, hold time, listing times,
  borrow days, stock-mode timeout and words that may not be listed. Turning Stock off takes
  effect within about a minute and preserves listings for later. Restart the dispatcher after
  changing the other stock settings.

![MAP Stock tab](Images/v1.6/close-stock.png)
*MAP > Stock: an offer reserved for pickup and two open needs.*

---

## 6. Monthly drill (15 minutes)

Check that the sender has no active incident. Review configured contacts and notify participants before testing. If the drill sender needs real help, send a normal SOS without the TEST or DRILL keyword. The drill closes and a new live incident opens with a new ID. Responders must acknowledge the new incident. Never send CLEAR merely to finish the superseded drill.

1. An admin sends `SOS TEST` to the gateway. Every message is marked **[TEST]**; the public is
   never alerted (escalations go to responders and admins only); no SOS marker appears on the map.
2. Responders answer with `ACK` or `RESPONDING` as they would for real.
3. The admin sends `CLEAR` (the drill also ends by itself after 30 minutes).
4. The admin gets the **drill result** by mesh and email: who answered and how fast, who did not,
   and who had not been heard before the drill. Follow up with anyone who did not answer
   (dead battery, out of range, wrong channel).

Ask ordinary users to try `SOS TEST` now and then: it only tells them the gateway hears them.

---

## 7. Replace the gateway radio (spare radio)

Backups of the radio's settings (including channel keys, keep them private):
`/opt/GuardianBridge/AutoBackUp/radio_config_backup.json` (every 6 h) and
`/mnt/USB/GuardianBridge-backups/radio_config_YYYYMMDD.json` (nightly).

1. `sudo systemctl stop guardianbridge`
2. Unplug the old radio, plug in the spare (same model if possible), then find its port:
   `ls /dev/serial/by-id/`
3. Load the settings onto the spare:
   `sudo /opt/GuardianBridge/.venv/bin/meshtastic --port /dev/serial/by-id/<NEW-PORT> --configure /opt/GuardianBridge/AutoBackUp/radio_config_backup.json`
   (If it stops with an error about `security`, copy the file, delete its `"security"` block,
   and run the command again with the copy.)
4. If the port name changed, edit `/opt/GuardianBridge/.env`, line
   `MESHTASTIC_PORT=/dev/serial/by-id/<NEW-PORT>`
5. `sudo systemctl start guardianbridge` and send `gateway` from a radio.
6. **The spare has a different node ID.** Tell users (or update their favorites) so they direct
   message the new gateway node.

This procedure has not yet been tried with a real spare radio: do it once as a drill.

### Turning community stock off

MAP, Settings, Community Stock: untick "Members can share supplies with the STOCK command" and save.
Within a minute the feature is gone for everyone, with no restart: STOCK is treated like any unknown
word (no reply), it is left out of `?` and the join kit, nobody stays in stock mode, no stock notices or
expiries run, and MAP's Stock tab, MOP's Stock button and summary and the stock pages disappear.
Listings, reservations and history stay in the database and return when it is turned on again.

### Rebuilding on new hardware

The nightly copy to the backup drive includes `rebuild_kit_<date>.tar.gz` (code, web files, system
configuration, Python package list) next to the database, `.env` and radio settings. The steps are
in `Docs/REBUILD.md` (also inside every kit).

### Backup restore test (daily)

At 04:15 `scripts/restore_drill.py` restores the newest database backup from AutoBackUp and from the
backup drive into a private scratch folder and checks them (integrity, all tables, subscribers present,
age), plus the drive's `.env` and radio settings copies. The result is the "Backup restore test" line
on MAP's Readiness card: red if a check failed or the test has not run for 2 days; amber if a copy was
made before an upgrade added tables (the next nightly copy fixes it). Run it by hand:
`sudo -u meshweather /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/restore_drill.py`.

### Before planned maintenance

Check for active incidents, open welfare checks, queued commands, outgoing email, waiting mesh messages, outstanding receipts and pending retries. Wait for outstanding work to finish. Check for an ongoing firmware update. Save and verify backups. Review the [deployment checklist](Guide%20to%20Deploying%20GuardianBridge.md) before installing files.

### Restarting the dispatcher from MAP

Settings tab, top: **Restart dispatcher** (after changing settings, or if it misbehaves).
Radio messages pause for about 30 seconds; waiting messages are kept. Refused while an SOS is
active, during a radio firmware update, or within 3 minutes of the last restart. A server-side restart bypasses these panel checks. Confirm the maintenance checklist first.

![Dispatcher service card](Images/v1.6/close-dispatcher-card.png)
*With an SOS active, the button explains why a restart is held back.*

During a radio firmware update or a restart from MAP, MOP shows an amber "planned" notice
(what is happening, who started it, roughly when it is back) instead of the red "Gateway service
is not running" warning.

### Changing the radio's settings (MAP, Radio tab)

- Change one section at a time and press its Apply button; the result shows at the top of the
  tab within a few seconds. Many settings make the radio restart (about 30 s offline).
- After a change to LoRa, device, security, a channel, or a restore, a red box asks you to
  **Keep this change**. If nobody presses it within 10 minutes and the gateway has heard no other
  radio, the old settings are put back by themselves and admins get a message. On a quiet mesh,
  send any message from your own radio after the change, or press Keep once you have checked.
- Every change saves a copy first; "Backups" restores any of the last 20.
- Changing the channel name or key cuts off every member until their radios match: share the
  new Join Kit first.
- Firmware (Firmware card): **Download** (the gateway keeps working), then **Install** in a
  quiet period. The gateway is off the mesh for about 10 minutes; do not unplug the radio or
  the server. If the radio does not start with the new firmware, the old one goes back by
  itself. Admins get a message with the result. **Reinstall previous firmware** undoes an
  update. Install is refused while an SOS is active.
- If something goes wrong: `journalctl -u guardianbridge-radio-update` shows each step. Saved
  firmware and settings images are in `/opt/GuardianBridge/data/firmware/backup/`.

![Radio tab top cards](Images/v1.6/close-radio-top.png)
*MAP > Radio: the gateway radio, firmware, names and position, and the settings backups (restore any of the last 20).*

---

## 8. Backups and restore

| What | Where | When |
|---|---|---|
| Database | `/opt/GuardianBridge/AutoBackUp/` (newest 8, then one per day for 14 days) | every 6 hours |
| Radio settings | `/opt/GuardianBridge/AutoBackUp/radio_config_backup.json` | verified every 6 hours by the dispatcher |
| Database, radio settings, `.env` | `/mnt/USB/GuardianBridge-backups/` (30 days) | nightly 03:30 |
| Rebuild kit | External backup directory, `rebuild_kit_YYYYMMDD.tar.gz` | Nightly with USB copy |
| Restore test | `data/restore_drill.json` | 04:15 in the supplied crontab |

These are default schedules. Protect the backups, which can contain personal data, credentials and channel keys. A verified copy and a successful restore test are separate checks.

**Database recovery**

1. Identify the approved recovery point and preserve the current database with a SQLite-aware backup. Pause other writers, including scheduled jobs and panel activity. A restore can bring back older incident states and queued messages.
2. In MAP > Settings > Database Maintenance, review the chosen backup. For command-line recovery, first preview the selected file with the rollback helper. Replace the sample filename.

```bash
cd /opt/GuardianBridge
.venv/bin/python scripts/rollback_guardianbridge.py --list-backups
.venv/bin/python scripts/rollback_guardianbridge.py --backup-file AutoBackUp/guardianbridge_db_YYYYMMDD_HHMMSS.db --dry-run
```

3. Verify the selected path, safety snapshot and service-control plan. For an approved restore, repeat the preview command without `--dry-run` and review the prompt. The account needs permission to manage the service and write the database. Do not delete WAL or SHM files by hand.
4. Verify SQLite integrity, the dispatcher heartbeat, the radio and the restored incident and queue states. Reconcile older records with the shift log before resuming normal operation. For replacement hardware, follow [REBUILD.md](REBUILD.md).

![Database maintenance card](Images/v1.6/close-db-maintenance.png)

**Starting over with empty data** (for example, before handing a test gateway to a community): `scripts/clear_all_data.sh` removes everything in `data/`, including the database, after copying it to `AutoBackUp/data_reset_<time>/`. It refuses while GuardianBridge is running, so stop the services and pause the `meshweather` cron jobs first. Preview with `--dry-run`, then run it again with `--yes`. Subscribers, incidents, chat and queued messages are all removed; `.env` and the radio's own settings are kept.

```bash
sudo systemctl stop guardianbridge guardianbridge-noaa
sudo crontab -u meshweather -e      # comment out the jobs for now
sudo -u meshweather bash /opt/GuardianBridge/scripts/clear_all_data.sh --dry-run
sudo -u meshweather bash /opt/GuardianBridge/scripts/clear_all_data.sh --yes
```

## 9. Where things are

| | |
|---|---|
| Program | `/opt/GuardianBridge` (runs from its own Python, `/opt/GuardianBridge/.venv`) |
| Settings | MAP > Settings, or `/opt/GuardianBridge/.env` (restart `guardianbridge` after editing; NOAA receiver settings apply by themselves within 10 seconds) |
| Web panels | Apache serves `/var/www/map.php` and `/var/www/mop.php`; updated pages take effect within 60 seconds, no restart |
| Services | `guardianbridge` (dispatcher), `guardianbridge-noaa` (NOAA radio receiver) |
| Scheduled jobs | `sudo crontab -u meshweather -l` (weather every 5 min, NWS alerts the minutes in between, email every 5 min, USB backup 03:30; all run with `/opt/GuardianBridge/.venv/bin/python`) |
| Logs | `journalctl -u guardianbridge`, `journalctl -u guardianbridge-noaa`, `/opt/GuardianBridge/data/cron.log` |
| NOAA receiver settings | MAP > Radio, last card: NOAA Weather Radio receiver (on/off, station, county SAME codes) |

---

## 10. Contacts

| Role | Name | How to reach |
|---|---|---|
| System owner | | |
| Backup operator | | |
| SOS responders | see MAP > Users (tags SOS, SOSM, SOSF, SOSP) | |
