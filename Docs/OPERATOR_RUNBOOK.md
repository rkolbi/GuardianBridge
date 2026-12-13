# GuardianBridge Operator Runbook

Print this and keep it next to the server. It is written so that someone who did not
build the system can keep it running during an emergency.

| | |
|---|---|
| Server | `dygad`, `192.168.1.42` (DietPi Linux) |
| Admin panel (MAP) | `http://192.168.1.42/map.php` |
| Operator panel (MOP) | `http://192.168.1.42/mop.php` |
| Gateway radio | USB, node `!849b9610`, preset LONG_SLOW |
| Internet | Starlink (the gateway works without it, see section 4) |
| Power | Battery backup, 24 h+ (the server cannot see the battery level) |

---

## 1. Is it working? (30 seconds)

Any **one** of these is enough:

1. **From any radio:** send `gateway` as a direct message to the gateway. The answer shows
   radio, internet, NOAA receiver, active alerts and active SOS.
2. **MAP health lights** (under the title on every tab) are green, or amber/grey only for
   things you expect (for example no NOAA dongle). **MAP > Status:** "Dispatcher Service is
   ACTIVE" and "Radio: connected" are green; the **Emergency Readiness** card shows internet,
   NOAA receiver, responders and backups.
3. **Admins' daily message:** every day at 08:00 admins get "Daily OK ..." by mesh and email.
   **No daily message = something is wrong.**

![Health lights all green](Images/v1.6/close-lights.png)
*All lights green, and the weather alerts in effect below them. Click an alert for its full text: what, where, when, impacts and what to do.*

![Emergency Readiness card](Images/v1.6/close-readiness.png)
*MAP > Status > Emergency Readiness. Amber lines here are things to look at (a few DMs not confirmed, an open welfare check), not failures.*

Admins (subscribers tagged `ADMIN`) are also told automatically, by mesh and email, when
the gateway restarts (and why), internet is lost/restored, the NOAA receiver goes on/offline,
messages fail, disk is low, an error happens, or no SOS responder has been heard for 6 hours.

---

## 2. Quick fixes

Log in on the server (keyboard and screen, or `ssh` from the LAN), then:

| Problem | Do this |
|---|---|
| Gateway not answering | `sudo systemctl restart guardianbridge` then wait 30 s and send `gateway` |
| See what it is doing | `journalctl -u guardianbridge -n 100 --no-pager` |
| Watch live | `journalctl -u guardianbridge -f` (Ctrl+C to stop) |
| Radio unplugged or reset | Plug it back in. The service retries by itself every few seconds; no action needed. |
| Service status | `systemctl status guardianbridge guardianbridge-noaa` |
| Server rebooted / power returned | Nothing to do: everything starts automatically. Admins get a "Gateway started" message. |

The dispatcher **restarts itself** if it crashes, loses the radio, or stops responding
(systemd watchdog, within about 2 minutes). Messages that were waiting to be sent are sent
after the restart. Repeated restarts are reported to admins in one message.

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
| `SOS TEST` | Test your link: confirms the gateway hears you. Nobody is alerted. |
| `gateway` | Gateway status |

Long messages are fine: anything too long for one radio packet arrives as numbered parts
ending "(1/2)", "(2/2)". Direct messages that cannot be delivered are resent when the radio
is next heard, a few minutes later (up to 5 times, for up to 12 hours).

"Not delivered" usually means the gateway missed the radio's receipt, not the message: on a
busy channel the message often arrived anyway. Admins get a notice only when messages stay
unconfirmed for 30 minutes ("No delivery confirmation for 30+ min ... may have arrived").
| `wx` | Current forecast |
| `status` | Your own subscription settings |
| `alerts on/off`, `weather on/off`, `forecasts on/off` | Choose what you receive |
| `suppress` / `unsuppress` | Stop / restart the repeats of the weather alerts active now (new alerts and an "ended" message still come) |
| `stock` | Community supplies: offer, ask for, reserve and pick up (section 5d) |
| `help` or `?` | Command list (one-message summary on LONG_SLOW; `? more` for all) |

**Responders:** `ACK` (seen it), `RESPONDING` (on my way), `active` (list active SOS).

**SOS facts:** an SOS goes to responders tagged for that type. If none are tagged, it goes to
all SOS responders and admins. If no responder has been heard in 6 hours, or nobody ACKs
within 5 minutes, it goes to everyone. Locations are sent as plain coordinates
(`36.58777, -92.05063`) that work on any GPS or paper map, plus a map link.

---

## 4. When the internet is down

* SOS, check-ins, direct messages and group messages **keep working** (they never need internet).
* Users are told once: "GuardianBridge lost internet ... SOS and mesh messages still work."
* NWS weather alerts stop. **NOAA Weather Radio alerts keep coming** if the RTL-SDR dongle
  and antenna are plugged in (MAP Readiness card shows "NOAA Weather Radio: listening").
* Email in and out is queued and sent when the internet returns.
* Weather updates still go out on schedule with the last reading, labelled with its time:
  "Last reading: 45°F, 53%RH (as of 9:00 AM)".
* Nothing needs to be done. Users and admins are told when the internet is back.

![Lights with internet down](Images/v1.6/close-lights-internetdown.png)
*What MAP shows: Internet DOWN and Email Failing (red); radio, mesh and NOAA receiver stay green.*

![Readiness card with internet down](Images/v1.6/close-readiness-internetdown.png)
*The readiness card says since when, and that SOS and mesh still work.*

---

## 4b. NOAA Weather Radio station

MAP > Radio > **NOAA Weather Radio receiver (RTL-SDR)**, the last card of the Radio tab. It has its
own **Save NOAA Settings** button (Settings' Save Settings never changes it):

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
  page, so codes from other states stay). The field can also be typed (e.g. 029091). A code starting with
  1-9 is part of a county (partial county alerting): 829091 = south Howell County. A whole-county
  code takes alerts for every part; a part code takes alerts for that part and the whole county.
* **Scan now** measures all 7 channels (about 30 seconds); reload the Radio tab to see the signal
  table, strongest first, with the likely station for each. "use this" picks that channel: then
  **Save NOAA Settings**. With a station chosen, a scan only reports; the station does not change.
* Every SAME message is decoded: all NWS event codes (https://www.weather.gov/nwr/eventcodes), the
  national EAS codes, and newer codes by their last letter (Warning, Watch, Emergency, Statement).
  Alerts name their area ("Tornado Warning for Howell County, MO (south) until ...").
* Changes apply within about 10 seconds; no restart. The Readiness card shows the station and
  "(auto)" or "(manual)".
* Check: on the weekly test (normally Wednesday 11:00 to 12:00) the Readiness card's "last
  weekly test" updates. If not, try the next-strongest channel or move the antenna.
* **"No station" (amber NOAA light)**: only static heard for 15 minutes; radio alerts will not
  arrive. Check the antenna (vertical, clear of metal) and its cable, listen with the Weather
  radio button, then **Scan now**. Admins get one notice, and another when the station is back.
* **Listen live**: the **Weather radio** button (MAP header, next to Logout; MOP operator bar,
  next to Log Off) plays the station in the browser. Green = playing; amber = no audio, hover
  for why. After a reload click it again (browsers need a click before sound). It never affects
  alert decoding. If the voice is buried in hiss, check the antenna (vertical, clear of metal).
* Only the `guardianbridge-noaa` service may use the dongle. An older test service,
  `sdr-decoder`, has been retired (masked); do not re-enable it.

![NOAA receiver card](Images/v1.6/close-radio-noaa.png)
*The NOAA Weather Radio receiver card (MAP > Radio, last card).*

![NOAA light amber, No station](Images/v1.6/close-lights-nostation.png)
*"No station": only static for 15 minutes. Check the antenna.*

![Weather radio button playing](Images/v1.6/close-weather-radio.png)
*Weather radio playing (green).*

---

## 5. After a disaster: welfare check

1. **MAP > Welfare > Start Welfare Check** (or an admin sends `welfare start` from a radio).
2. Every subscriber gets: "Welfare check: are you OK? Reply OK if you are safe, or HELP if
   you need help."
3. Replies appear in **MAP > Welfare** with last-known location. `HELP` starts a normal SOS.
4. People who have not answered get one reminder after 30 minutes.
5. **End Welfare Check** (or `welfare end`) sends the summary to admins by mesh and email.
   From a radio, `welfare status` gives the current count at any time.

![Welfare tab, open check](Images/v1.6/close-welfare.png)
*MAP > Welfare during a check: who needs help, who has not answered, who is OK, with last-known location.*

![Welfare check report](Images/v1.6/close-welfare-report.png)
*Print report: the welfare check report for the hand-over or the record.*

---

## 4a. Operator screen (MOP) checklist, every shift

1. Log in to MOP and click **Test SOS alarm**: you must hear three beeps. If an amber banner says
   sound is blocked or off, click the page or **Turn sound on**.
2. No **red banner** at the bottom. A red banner means the screen is not updating: fix the
   network or log in again before relying on it.
3. Set the device to never sleep and keep it plugged in.
4. Hand over with the printable reports: MAP > SOS > **Report** next to each SOS, and
   MAP > Welfare > **Print report**.

![MOP during an SOS](Images/v1.6/close-mop-newsos.png)
*An SOS on MOP: the flashing banner at the top (Acknowledge stops the beeps on this screen), the senders in red in the node list and on the map, and one card per SOS on the right with the person's details and a Map button.*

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

* **Safety:** SOS, CLEAR, ACK, OK and HELP always work, also in stock mode. Stock messages
  queue behind SOS traffic. Listings never show home addresses, phones or owners' names;
  pickup notes go only to the person holding the reservation. Blocked members are left out.
* **Automatic:** the holder is reminded 30 minutes before a reservation ends; reservations
  not picked up and old listings expire by themselves; borrower and owner are told once when
  a borrowed item is overdue; picking up an item closes the member's matching request.
  Everyone involved is told.
* **Operators:** MAP > Stock and MOP > **Stock** show the same live view (refreshes every 30 s):
  offers, reservations (amber when ending within 30 minutes), borrowed items (red when
  overdue), open needs and the history of every change, with search, a filter and "Needs
  attention only". Mark picked up, cancel a reservation, mark returned, close a borrowed item
  as **not returned**, or remove an unsafe or misleading listing; the people involved are told
  by mesh and the action is in the audit log. The MOP status panel shows a one-line summary
  with overdue items and reservations ending soon. Admins (ADMIN tag) can also act from a
  radio, e.g. `STOCK REMOVE 12`.
* **Settings:** MAP > Settings > Community Stock (on/off, hold time, listing times, borrow
  days, stock-mode timeout, and words that may not be listed, e.g. `firearm, ammunition,
  prescription`). Restart the dispatcher after changing them.

![MAP Stock tab](Images/v1.6/close-stock.png)
*MAP > Stock: an offer reserved for pickup and two open needs.*

---

## 6. Monthly drill (15 minutes)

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

### Restarting the dispatcher from MAP

Settings tab, top: **Restart dispatcher** (after changing settings, or if it misbehaves).
Radio messages pause for about 30 seconds; waiting messages are kept. Refused while an SOS is
active, during a radio firmware update, or within 3 minutes of the last restart. At the server:
`sudo systemctl restart guardianbridge` (always works).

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
| Database | `/opt/GuardianBridge/AutoBackUp/` (last 56 kept) | every 6 hours |
| Database, radio settings, `.env` | `/mnt/USB/GuardianBridge-backups/` (30 days) | nightly 03:30 |
| Code + DB before each change | `/opt/GuardianBridge-rollback-*/` | at each update |

The backups contain names, phone numbers, addresses and medical notes: they are readable
only by the service. **Restore the database:** MAP > Settings > Database Maintenance > Restore
(choose a backup), or copy a backup file back with the service stopped:

![Database maintenance card](Images/v1.6/close-db-maintenance.png)
*MAP > Settings > Database Maintenance: Backup DB, Restore DB (newest backup or a chosen one) and the automatic backup interval.*

```
sudo systemctl stop guardianbridge
sudo -u meshweather cp /opt/GuardianBridge/AutoBackUp/guardianbridge_db_<DATE>.db /opt/GuardianBridge/data/guardianbridge.db
sudo rm -f /opt/GuardianBridge/data/guardianbridge.db-wal /opt/GuardianBridge/data/guardianbridge.db-shm
sudo systemctl start guardianbridge
```

---

## 9. Where things are

| | |
|---|---|
| Program | `/opt/GuardianBridge` (runs from its own Python, `/opt/GuardianBridge/.venv`) |
| Settings | MAP > Settings, or `/opt/GuardianBridge/.env` (restart `guardianbridge` after editing; NOAA receiver settings apply by themselves within 10 seconds) |
| Web panels | Apache serves `/var/www/map.php` and `/var/www/mop.php`; updated pages take effect within 60 seconds, no restart |
| Services | `guardianbridge` (dispatcher), `guardianbridge-noaa` (NOAA radio receiver) |
| Scheduled jobs | `sudo crontab -u meshweather -l` (weather every 5 min, email every 5 min, USB backup 03:30; all run with `/opt/GuardianBridge/.venv/bin/python`) |
| Logs | `journalctl -u guardianbridge`, `journalctl -u guardianbridge-noaa`, `/opt/GuardianBridge/data/cron.log` |
| NOAA receiver settings | MAP > Radio, last card: NOAA Weather Radio receiver (on/off, station, county SAME codes) |

---

## 10. Contacts

| Role | Name | How to reach |
|---|---|---|
| System owner | | |
| Backup operator | | |
| SOS responders | see MAP > Users (tags SOS, SOSM, SOSF, SOSP) | |
