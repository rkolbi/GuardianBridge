# GuardianBridge features and panels

How each part of GuardianBridge works, from the mesh commands to every tab of MAP and MOP. For a short overview see the [README](../README.md); for day-to-day operation see the [operator runbook](OPERATOR_RUNBOOK.md) and the [quick reference](QUICK_REFERENCE.md). Every setting mentioned here is listed in the [settings reference](SETTINGS.md).

## Functionality deep-dive

### Weather and NWS alerts

The `weather_fetcher.py` script uses your configured `LATITUDE` and `LONGITUDE` to find the nearest NWS grid point and observation station. It fetches data and saves it locally. This minimizes external API calls and allows the gateway to function even if the internet connection is temporarily lost, broadcasting the last known data, labelled with its time once it is more than 2 hours old ("Last reading: 45°F, 53%RH (as of 9:00 AM)"), so an old reading is never presented as current. The `meshtastic_dispatcher.py` checks these files at intervals defined in the `.env` file and broadcasts to all subscribed users. For each NWS alert it keeps the full text (description, instructions, area, times, urgency and certainty, issuing office) for the panels' alert popup; the radio messages members get stay short.

### Local emergency alerts (FEMA IPAWS)

County and state emergency managers send evacuation orders, shelter-in-place orders, civil emergencies, boil-water notices, AMBER alerts and similar through FEMA's IPAWS, not through the National Weather Service, so the NWS alerts never include them (NOAA Weather Radio carries only those NWS relays). GuardianBridge reads FEMA's public alert feed every minute and sends real alerts for your `SAME_FIPS_CODES` like any other alert (deduplicated against the radio; life-threatening ones get the urgent notice). Tests, exercises and NWS's own alerts are skipped. They show in MAP/MOP with their full text, marked "Local emergency officials (FEMA IPAWS)". Needs internet and `SAME_FIPS_CODES`; `FEMA_ALERTS_ENABLED=False` turns it off.

**Test and exercise alerts**: NWS also lists alerts marked Test, Exercise, System or Draft (several a day nationwide). Only real ("Actual") ones are kept and sent.

### NOAA Weather Radio (no internet needed)

With an RTL-SDR dongle (tested with an **RTL-SDR Blog V3**) and antenna, `noaa_same_receiver.py` (service `guardianbridge-noaa`). The receiver decodes NOAA Weather Radio SAME alerts for the configured county codes (`SAME_FIPS_CODES`) and sends them to alert subscribers, even when internet is down. Other compatible RTL-SDR dongles can be used on another installation. An event reported by both NWS and the radio is normally sent once when its event, area and issue time match. In MAP > Radio (last card, NOAA Weather Radio receiver) the station is **Auto** (strongest of the seven channels) or **Manual** (a chosen channel, fine-tunable in 0.001 MHz steps); **Scan now** lists every channel's signal strength. Station changes apply within about 10 seconds without a restart. Admins are told if no weekly test has been heard for 8 days. A received Required Weekly Test (RWT) for the configured SAME county codes goes to alert subscribers as "NOAA Weather Radio Weekly Test Received. This is only a NOAA test." Other test codes are logged only.

![MAP Radio tab, NOAA Weather Radio receiver card](Images/v1.6/close-radio-noaa.png)
*MAP > Radio, NOAA Weather Radio receiver: station choice and fine-tuning, the last test heard, Scan now, the stations near the gateway with the counties they serve, and the SAME county codes.*

**Weather radio button** (MAP header next to Logout, MOP operator bar next to Log Off): plays the station the receiver is tuned to, live in the browser (sign-in required, up to 8 listeners, a few seconds behind). Listeners get a voice filter and noise reduction; the alert decoder always gets the untouched audio, and listening never delays it. Green = playing; amber = no audio, with the reason on hover (no dongle, scanning, receiver stopped). After a page reload, click it again (browsers need a click before sound). Needs `ffmpeg`; turn it off with `NOAA_AUDIO_ENABLED=False` in `.env` and restart `guardianbridge-noaa`.

![Weather radio button playing](Images/v1.6/close-weather-radio.png)
*The Weather radio button in the MAP header, green while it plays (for example "Weather radio 162.550 ON"; NOAA channels run from 162.400 to 162.550 MHz).*

**No station heard**: the receiver also checks that it hears a station at all. A knocked-over antenna or loose cable leaves it "listening" to pure static, and radio alerts would silently stop. After 5 minutes of static only, the NOAA light turns amber ("No station"), the readiness cards and the `gateway` reply say so, and admins get one notice (and one when the station is heard again). Static has a flat loudness; a station's voice rises and falls, which does not depend on gain. `NOAA_SIGNAL_CHECK=False` turns it off.

![NOAA light amber: No station](Images/v1.6/close-lights-nostation.png)
*Static only for 5 minutes: the NOAA light turns amber, "No station".*

**Urgent notifications for life-threatening warnings**: a new tornado, severe thunderstorm, flash flood, extreme wind, tsunami, evacuation or civil danger warning (from NWS or the radio) is preceded by a short notice ("⚠️ URGENT: Tornado Warning. Details follow.") on Meshtastic's alert port, which the Meshtastic phone app shows as an urgent notification (Android app 2.6.15 or later; it can break through Do Not Disturb), where an ordinary message may go unnoticed on a silenced phone. The full alert then follows as an ordinary message, delivered and confirmed exactly as before, so a device or older app that ignores the alert port loses nothing. The notice is sent once (no retry), and dropped if held up 15 minutes (e.g. by a restart) so nobody is woken late. Watches, statements, tests and reminders get no notice. `MESH_URGENT_ALERTS`: `critical` (default), `all` (every warning) or `off`.

**Receiver stuck**: if no audio reaches the decoder for 30 seconds (a dongle that stops sending after a USB hiccup, or a hung decoder), the receiver restarts it. Before, it waited silently while its status still looked fine. Admins are told when it happens 3 times in an hour (check the dongle, cable and USB port).

**Audio figures**: once an hour the receiver logs the audio level, how much of it was clipped (too loud: distorts the header tones), and how many header copies, decoded headers and damaged headers it heard. More than 1% clipped over an hour is logged as a warning.

**Alert headers damaged by static**: each alert header is sent 3 times, and the decoder (multimon-ng) reports it only when two copies match exactly, so static on two copies could lose an alert without a trace. The receiver now also gets every copy it heard and, when no pair matched, compares them character by character or uses one complete copy that passes strict checks, so the alert still goes out. When nothing can be read, admins are told to check weather.gov; the NOAA card on the Radio tab shows how many damaged headers were heard. Short callsigns padded with spaces (`WXL57   `) are read as well.

![Readiness card: no station heard](Images/v1.6/close-readiness-nostation.png)
*The readiness card says what to check: "listening, but NO STATION HEARD (only static: check the antenna)".*

### Disaster operations

* **Welfare check**: ask eligible subscribers "Are you OK?"; results (OK / HELP / resolved / no answer) appear with last-known location, HELP raises an SOS, and admins get the summary.
* **Safety timer**: a member going out (checking on a neighbour, clearing a road, fetching supplies) sends `timer 90 <note>`. Unless they send `back` in time, they are reminded 10 minutes before the end, the admins get a notice with the note and last known position when it runs out, and 15 minutes later an SOS is raised for them, so responders and MOP take over. `back` cancels a running timer; after an SOS is open, the member must send `CLEAR` when safe. Running timers show on the member's row in MAP and MOP ("⏱ back by 3:45 PM", red "⏱ TIMER RAN OUT"). `SAFETY_TIMER_REMIND_MINS`, `SAFETY_TIMER_SOS_AFTER_MINS` (0 = admins only).
* **Emergency words that are not an SOS**: a direct message to the gateway such as "911 house on fire", "my neighbor is hurt" or "help my husband fell" (emergency, 911, fire, police, ambulance, rescue, hurt, injured, trapped, bleeding, can't breathe and similar) tells the admins at once (mesh and email), with the message and the sender's last known position. The sender gets no reply (GB does not answer words that are not commands). Nothing is sent for someone already in an SOS.
* **Drills**: With no open incident for the sender, an admin’s `SOS TEST` starts a labeled drill. For a non-admin it checks the link.
* **Radio tab** (MAP): view and change every setting of the gateway radio, with a backup before each change and auto-undo of mesh-affecting changes unless confirmed; download and install new firmware over USB (ESP32 radios), with automatic fallback to the old firmware.
* **Readiness card** (MAP Status): radio, internet, NOAA receiver, responders per SOS type, email, backups.
* **Admin notices** by mesh and email: restarts, internet lost/restored, receiver on/offline, failing email, deaf radio.
* **Community stock**: members offer spare supplies, tools or help, post needs, reserve offers and confirm pickup with `STOCK` commands; borrowed items are tracked until returned, reservations and listings expire automatically, and operators manage it in MAP > Stock.
* **Message delivery**: direct messages ask for a delivery receipt. Undelivered ones are kept and resent when the radio is next heard, a few minutes after the failure (up to 5 times, for up to 12 hours; SOS messages keep their priority). Messages are spaced to suit the radio's modem preset (on LONG_SLOW one full message takes about 13 seconds on air), and admins are told only about messages still unconfirmed after 30 minutes. Texts too long for one radio packet (about 200 bytes) are sent as numbered parts ending "(1/2)", "(2/2)". After restart, the dispatcher restores eligible unsent messages and honors outstanding confirmation deadlines.
* **Printouts**: Join Kit (channel QR and command card for new users), **paper roster** (everyone's contact details, coordinates and responders, for the go-bag), and SOS / welfare incident reports.

![MAP Welfare tab with an open check](Images/v1.6/close-welfare.png)
*An open welfare check: one HELP (which raised an SOS), two not answered yet, three OK, each with when they were last heard and where.*

![Emergency Readiness card](Images/v1.6/close-readiness.png)
*The readiness card on MAP > Status: what would let you down in an emergency, at a glance.*

![MAP Stock tab](Images/v1.6/close-stock.png)
*Community stock: an offer reserved for pickup and two open needs, with the operator actions.*

### User & Admin Guides

> **Print or save this section.** It lists every command members can send from a radio, with an example of each, and the email features for authorized users. Keep a printed copy in the go-bag and next to the gateway, and give one to each member (or save it on their phone): during an emergency there may be no internet to look it up, and the gateway does not answer unknown words.

#### End-User Guide (Commands Sent from a Radio)

Every command below is sent as a **direct message to the gateway node** (in the Meshtastic app, open the gateway in the node list and message it). Ordinary commands require a DM. Public-channel SOS recognition is optional and disabled by default (`PUBLIC_CHANNEL_SOS_ENABLED`).

**How commands are read**

* Upper or lower case does not matter: `SOS`, `sos` and `Sos` are the same.
* For numbered SOS replies use a space, as in `ACK 42`. Many other command words can be followed by `/`, `,` or a space: `name/Alice`, `name,Alice` and `name Alice` all work. Commands with several parts use `/` or `,` between the parts (`phone/1/555-0101` or `phone,1,555-0101`). Spaces after a separator are fine.
* Recognized commands normally return a reply with the bot prefix when processed. Settings confirm what was set ("Name set: Alice Smith", "Alerts off."), `email` says it is queued and `tagsend` says how many people were addressed. A missing reply may mean radio delivery failed; check before repeating a time-sensitive command. Ordinary messages in group mode (`tagin`) are sent without a separate confirmation each time. Words that are not commands get no reply (by design: the gateway never answers ordinary chat).
* A message that is not a command gets no reply (a typo or ordinary chat is not answered), unless you are in group mode (`tagin`) or stock mode (`stock`); see below. One exception: a bare number (`2`) in answer to the multiple-SOS list gets "To answer an SOS send ACK 2 or RESPONDING 2."
* Send one command at a time: a second routine command within 1 second, or more than 8 in 30 seconds, is ignored (`COMMAND_COOLDOWN_SECONDS`, `COMMAND_BURST_LIMIT`, `COMMAND_BURST_WINDOW_SECONDS`). **SOS, CLEAR, ACK, RESPONDING, OK/Y/YES, TIMER and BACK are never limited.**
* *Admin only* means the sender must have the `ADMIN` tag (MAP > Users). Anyone else gets "Access Denied."
* Times below are defaults. Check the deployed settings before assuming local intervals.

##### Emergency (SOS)

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `SOS [message]` | `SOS tree on the house, need help getting out` | General emergency. Everything after `SOS` is your message (`SOS: fire` and `sos fire` work too). It goes to the responders tagged `SOS` with your name, phone, address and last known position with a map link. The gateway also asks your radio for a fresh position and passes it on when it arrives. You get a confirmation, then a message each time a responder acknowledges or is on the way. If nobody tagged for that type has been heard recently, it goes to all SOS responders and admins; if nobody at all can be reached, to alert subscribers. Sending `SOS` again while yours is active **updates** it: your new message goes to the responders, and it counts as a check-in. |
| `SOSM [message]` | `SOSM fell on the stairs, ankle hurt` | Medical emergency: as `SOS`, sent to responders tagged `SOSM`. |
| `SOSF [message]` | `SOSF smoke from the shed` | Fire: as `SOS`, sent to responders tagged `SOSF`. |
| `SOSP [message]` | `SOSP someone trying car doors on Elm St` | Police / security: as `SOS`, sent to responders tagged `SOSP`. |
| `CLEAR`, `CANCEL` or `SAFE` | `SAFE` | Ends **your** active SOS when you are safe. Responders are told to stand down. If you have no active SOS: "You have no active alert to clear." |
| `Y`, `YES` or `OK` | `Y` | Check-in answer. While your SOS is active and you have sent nothing for 5 minutes, the gateway asks "[CHECK-IN] Are you OK? Please reply Y if you are." After 3 unanswered check-ins, responders are told you are **UNRESPONSIVE**. A check-in answer (or a new SOS message) resets this. Outside an SOS, `OK` answers a welfare check (see below). |
| `ACK [n]` | `ACK` or `ACK 2` | For responders: "I have seen this SOS." It is logged, and the person in trouble is told you acknowledged. If several SOS are active, the gateway replies with a numbered list: answer `ACK 2` for incident #2. IDs stay fixed when other incidents close. An expired ID is rejected. If nobody acknowledges or responds within 5 minutes, the alert widens to alert subscribers. |
| `RESPONDING [n]` | `RESPONDING` or `RESPONDING 2` | For responders: "I am on my way." The person in trouble and the other responders are told. With several active SOS, use the number from the list, as for `ACK`. |
| `active` or `alertstatus` | `active` | Lists active alerts by position, sender and responders. Use the #ID on the original alert or responder menu for replies. "No active SOS alerts at this time." if none. |
| `SOS TEST` | `SOS TEST` (also `SOSM TEST`, `SOS DRILL`) | **Non-admins with no active SOS:** tests your link. The gateway answers "SOS test OK: the gateway heard you" and how many responders a real SOS of that type would reach. Nobody is alerted. **Admins with no active SOS:** runs a drill marked [TEST]. Check personal notification contacts first. Both panels identify drills. End it with `CLEAR` (it ends by itself after 30 minutes); the admin then gets the drill result: who answered, how fast, and who did not. |

##### Welfare check (after a disaster)

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `OK`, `Y` or `YES` | `OK` | Your answer to a welfare check ("are you OK?"): you are marked safe. |
| `HELP` or `HELP ME` | `HELP` | As a participant in an open welfare check, you are marked as needing help and **an SOS is raised for you**. At any other time, `help` shows the command list. |
| `welfare start [question]` | `welfare start Storm check: are you OK?` | *Admin only.* Asks every subscriber (except you) the question, or "Welfare check: are you OK? Reply OK if you are safe, or HELP if you need help." if you give none. If your question does not mention OK, that instruction is added. People who have not answered after 30 minutes get one reminder. Answers appear in MAP > Welfare. |
| `welfare status` or `welfare` | `welfare status` | *Admin only.* Counts so far include OK, need help, resolved and no answer, with names. With no check open, the result of the last one. |
| `welfare end` | `welfare end` (also `welfare stop`, `welfare close`) | *Admin only.* Closes the check; admins get the summary by mesh and email. |

##### Choosing the right incident

Suppose the first line of `active` reads “#42 SOS from Ann” and Ann’s alert shows **[#42]**. Send `ACK 42` to acknowledge or `RESPONDING 42` when you are on the way. The **42** is the incident ID. Use the ID after **#**, even when an earlier incident has closed. With several incidents open, bare `ACK` returns the ID menu. With one open, bare `ACK` acknowledges it immediately. If an ID is rejected, refresh the panel and verify the sender before replying.

A real SOS during a drill closes the drill and starts a separate live incident. Responders must acknowledge the new incident. MAP and MOP bind clearance to the displayed incident ID, so an outdated request cannot clear a replacement alert.

##### Reading the delivery counters

| Readiness field | What it counts |
|---|---|
| Waiting | Journaled radio messages awaiting a send attempt |
| Awaiting ACK | Tracked attempts awaiting destination confirmation |
| Pending retry | Failed direct messages held for a later contact |
| Confirmed | Destination radio confirmations since dispatcher startup |
| Failed attempts / timed out | Send failures or negative reports / elapsed confirmation deadlines |
| Expired / gave up | Messages dropped for age / attempts that reached the retry limit |

Counts since startup reset on restart. Several attempts can belong to one message. A relay confirmation is provisional. A responder’s `ACK 42` is a separate human action.

Tracked, retryable mesh messages remain in the SQLite journal until confirmation or failure. After 180 seconds without a destination confirmation they enter the retry queue for the next eligible contact. The default minimum retry delay after failure is one minute for priority traffic and five minutes for routine traffic. A lost confirmation can cause duplicate delivery. The readiness panels show current queues and delivery outcomes since dispatcher startup. A deployment can record its activation date by touching `data/deployment.ok` after installation.

Clearing a real SOS during an open welfare check changes that person's HELP response to **HELP RESOLVED** and retains the original response time. The panels and report record when it was resolved and by whom. Clearance is separate from a personal OK. A new HELP can reopen the request. Closed reports retain the responses recorded at closure.

GuardianBridge checks queued mesh alerts and welfare prompts against their original incident before transmission. Clearing an SOS cancels outstanding alerts for that incident. Answering or closing a welfare check cancels outstanding questions and reminders. Messages already handed to the radio cannot be recalled.

##### Joining and your details

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `subscribe` | `subscribe` | Registers you with the gateway, with weather alerts, current weather and daily forecasts turned on. The reply asks for your name, phone and address. Setting your name, phone or address also registers you. |
| `name/<name>` | `name/Alice` | Your name as responders and the panels see it. A full name works (`name/Alice Smith`), up to 40 characters. Reply: "Name set: Alice Smith". |
| `phone/<1 or 2>/<number>` | `phone/1/555-0101` or `phone/2/555-0199` | Sets phone 1 or phone 2 (responders call these). Reply: "Phone 1 set successfully." |
| `address/<street>, <city>, <ST ZIP>` | `address/123 Main St, Anytown, LA 70001` | Your home address, so responders can find you. The four parts can also be separated with `\|`: `address/123 Main St\|Anytown\|LA\|70001`. Reply: "Address set." |
| `status` | `status` | Shows your name, whether alerts, weather and forecasts are on, and your tags (for example `SOSM` if you are a medical responder). |
| `unsubscribe yes` | `unsubscribe yes` | **Removes you from the gateway entirely**: your name, phones, address, tags and settings are deleted and you get no more messages. `unsubscribe` alone only explains this and asks you to send `unsubscribe yes`; nothing is deleted. To stop only some messages, use `alerts off`, `weather off` or `forecasts off` instead. Reply: "Unsubscribed...". |

##### Weather and information

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `wx` | `wx` | The forecast for now (or the next period). |
| `hello` or `hi` | `hello` | Gateway name and version, local time, current weather and the forecast. |
| `gateway` or `gw` | `gateway` | Is the gateway working? Radio OK or problem, internet up or down, NOAA weather radio receiver (on, off, no dongle, or "hears no station (antenna?)"), number of weather alerts and active SOS, and the first two alert headlines. If the internet is down it adds that email is queued and SOS and mesh messages still work. |
| `help` or `?` | `?` | Use `?` for the command list. Bare `HELP` can raise an SOS during a welfare check. On slow radio presets (LONG_SLOW and similar) a one-message summary to save airtime. |
| `? more` | `? more` (also `? all`, `? full`) | The full command list on any preset. |
| `alerts on` / `alerts off` | `alerts off` | Subscriptions to applicable NWS and FEMA alerts, plus NOAA Weather Radio alerts and its matching weekly test when the receiver is installed. Needs `subscribe` first. Reply: "Alerts off." |
| `suppress` | `suppress` | Stops the **repeats** of the weather alerts in effect now, for you only. New alerts still come, and you get one message when a suppressed alert ends. |
| `unsuppress` | `unsuppress` | Turns those repeats back on. |
| `timer <minutes> [note]` | `timer 90 clearing the creek road` | **Safety timer:** "check on me". If you have not sent `back` in time, the admins are alerted, and 15 minutes later an SOS is raised for you. A reminder comes 10 minutes before it ends. `timer` alone shows the time left; sending it again resets it; `timer off` or `back` ends it; your own SOS ends it too. |
| `back` | `back` | Ends a running safety timer ("I'm safe"). If an SOS has already opened, the reply points you to `CLEAR`; BACK does not close that SOS. |
| `weather on` / `weather off` | `weather off` | The regular current-weather messages. Needs `subscribe` first. Reply: "Weather off." |
| `forecasts on` / `forecasts off` | `forecasts on` | The scheduled daily forecasts. Needs `subscribe` first. Reply: "Forecasts on." |

##### Groups

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `tagsend/<groups>/<message>` | `tagsend/CERT MEDICAL/Meeting at 1800` | Sends a message to everyone in one or more groups (several group names separated by spaces). They receive "[CERT, MEDICAL] YourName" and the message. Permanent groups (tags set in MAP > Users) need the **Node Tag Send** permission; temporary groups (see `tagin`) are open to their members. Reply: "Sent to 3 people." (no reply for messages sent in group mode). |
| `tagin/<group>` | `tagin/TEAMUP` | **Group mode:** from now on every ordinary message you send to the gateway goes to that group, until `tagout`. Commands still work as usual. For a permanent tag (or a name starting with SOS) you must have that tag. Any other name creates or joins a **temporary group**: 2 to 32 letters, digits, `_` or `-`; it is deleted after 14 days with no messages. |
| `tagout` | `tagout` | Leaves group mode (and the temporary group); your messages are normal again. |
| `tagshut/<group>` | `tagshut/TEAMUP` | *Admin only.* Locks a temporary group: nobody can join or send to it until it is reopened. |
| `tagopen/<group>` | `tagopen/TEAMUP` | *Admin only.* Reopens a locked temporary group. |
| `tagkill/<group>` | `tagkill/TEAMUP` | *Admin only.* Deletes a temporary group at once and takes everyone out of it. |

##### Email

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `email/<to>/<subject>/<message>` | `email/friend@example.com/Status/We are safe at the shelter` | Sends an email from the gateway. Needs the **Email Send** permission (MAP > Users). The email says it came from you and how to reply; replies come back to your radio. Without internet it waits in the queue and goes when the internet returns. Very long messages are shortened (`MAX_EMAIL_BODY_LEN`; you are told). Reply: "Email queued.", adding that it goes out when the internet is back if it is down. |
| `block/<address>` | `block/spam@example.com` | *Admin only.* Emails from this address are no longer passed to the mesh. `block` alone lists the blocked addresses. |
| `unblock/<address>` | `unblock/spam@example.com` | *Admin only.* Takes an address off the block list. |

##### Community stock (sharing supplies)

Members offer spare supplies, tools or help, ask for what they need, and reserve and pick up items. Needs `subscribe` first. If an admin has turned community stock off, `stock` gets no reply. Items are referred to by number (`#12`), shown in every list.

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `stock` | `stock` | The stock menu, and **stock mode**: for the next 10 minutes you can leave out the word `stock` (send `available`, `reserve 12`, ...). Send `exit` to leave stock mode. |
| `stock offer` | `stock offer` | Offer something, step by step: the gateway asks what it is, the type, a general pickup place, how long it is on offer and pickup notes. Answer `skip` to use the default; `exit` stops without listing anything. |
| `stock offer/<what>/<type>/<place>/<how long>/<notes>` | `stock offer/10 gal water/share/Community Hub/8h/bring jugs` | The same in one message. Leave a part out with `-` (`stock offer/tarp/borrow/-/2d`); missing parts use the defaults (share, on offer for 24 hours). Types: **share** (give it away; also `give`, `free`), **borrow** (lend it; returned within 7 days; also `lend`, `loan`), **service** (help or a skill; also `help`, `skill`, `labor`). How long: `30m`, `8h`, `2d`, `1w`, `tonight`, `tomorrow`, or a number of hours. Member radio offer lists show the general place without the owner's name or pickup notes. The holder receives those details after reserving; signed-in MAP/MOP operators can also see them. |
| `stock need` | `stock need` | Ask for something, step by step (what, where, how long). `skip` and `exit` work as for `stock offer`. |
| `stock need/<what>/<place>/<how long>` | `stock need/infant formula/East shelter/3d` | The same in one message (default: open for 72 hours). You are told when a matching offer is listed, and when someone says they can help. |
| `stock available [word or page]` | `stock available`, `stock available water`, `stock available 2` | What is on offer now, newest first, 6 per page; with a word, only matching offers. Also `stock avail`, `stock list`, `stock offers`. |
| `stock needs [page]` | `stock needs` | What people are asking for. Also `stock requests`, `stock wanted`. |
| `stock mine` | `stock mine` | Your offers, requests, reservations and borrowed items, with their state and due times. |
| `stock info <n>` | `stock info 12` | Details of item 12. For an offer, only its owner, holder and admins see pickup notes. For a need, members see the requester's radio name and node ID so they can offer help by DM. |
| `stock reserve <n>` | `stock reserve 12` | Holds offer 12 for you for 4 hours and sends you the pickup notes. You are reminded 30 minutes before the hold ends; then the item becomes available again. |
| `stock claim <n>` | `stock claim 12` (also `stock got 12`) | The person holding the reservation confirms they picked the item up (an admin can do it for them). A borrowed item is then due back within 7 days; picking something up closes your matching request. |
| `stock release <n>` | `stock release 12` | Gives up your reservation: the item is available to others again. |
| `stock return <n>` | `stock return 12` (also `stock returned 12`) | A borrowed item has been returned. Owner and borrower are told once if it is overdue. |
| `stock remove <n>` | `stock remove 12` (also `stock delete 12`) | Removes your own listing. Admins can remove any listing (for example an unsafe one); the people involved are told. |
| `stock renew <n> [how long]` | `stock renew 12 2d` (also `stock relist`, `stock again`) | Puts your expired or ending listing back up, for the default time or the time given. |
| `stock have <n>` | `stock have 13` (also `stock can 13`, `stock give 13`) | You can help with request 13: the person asking is told who you are so you can arrange it. |
| `exit` | `exit` (in stock mode) | Leaves stock mode (also `quit`, `stop`, `done`, `end`). |

Admins (`ADMIN` tag) can also act on anyone's listing from a radio: `stock remove`, `stock release`, `stock claim` and `stock return` with the item number. Everything is also in MAP > Stock and MOP > Stock.


#### Authorized User Guide (Using Email Features)

##### Sending a Message to a Mesh User (Email Relay)

To send a message from your email account to a specific user on the Meshtastic network, compose a new email and include the user's Node ID or registered name in the subject line.

  * **To:** `your-gateway-email@example.com`
  * **Subject:** `For !a1b2c3d4, Meeting Update`
  * The body of your email will be delivered to the user.

##### Sending a Message to a Tag Group

To send a message to a group of users based on their assigned tags, compose a new email with the word `Tag` followed by the tag names in the subject line.

  * **To:** `your-gateway-email@example.com`
  * **Subject:** `Tag CERT MEDICAL`
  * The body of your email will be delivered to all users with either the `CERT` or `MEDICAL` tag. You will receive an email confirming that your message was relayed.

##### Sending a Network-Wide Broadcast (Admins Only)

If you have been granted broadcast permission, you can send a message to all users on the network directly from your email client.

  * **To:** `your-gateway-email@example.com`
  * **Standard Broadcast Subject:** `Broadcast`
  * **Alert Broadcast Subject:** `!broadcast` or `broadcast!` (This prepends an audible bell character to the message).
  * The body of your email will be sent to every node. You will receive an email confirming that your broadcast was sent or informing you if you are not authorized.


#### Two-Way Email Gateway

  * **Sending (Mesh -\> Email)**: A user sends a DM to the gateway: `email/recipient@example.com/Subject/Body`. The dispatcher enqueues this task in the SQLite `outgoing_emails` table. The `email_processor.py` cron job picks it up, sends the email, and includes a helpful footer explaining how to reply.
  * **Receiving (Email -\> Mesh)**: A person sends an email to the gateway's address. The system uses a 4-tier logic to find the recipient:
    1.  It first checks the subject line for a node ID (e.g., `!a1b2c3d4`) or registered name.
    2.  If not found, it checks the full "To:" header for a node ID.
    3.  If not found, it checks the email body for the "sent the following message:" watermark from a previous reply.
    4.  As a last resort, it scans the entire email body for any node ID.
        The `email_processor.py` script then removes quoted reply text where it can and enqueues a command job in SQLite (`command_jobs`). The dispatcher processes that queue with retry/backoff, leasing, duplicate suppression via receipt IDs, and dead-letter capture for invalid payloads.
  * **Broadcast (Email -\> Mesh)**: An authorized admin sends an email to the gateway's address with the subject `broadcast`. The system verifies the sender's permissions, prefixes the message with "FM [Admin Name]:", and broadcasts it to the entire network. A confirmation or rejection email is automatically sent back to the sender. If the subject is `!broadcast` or `broadcast!`, an audible bell character is prepended to the message for an alert.

#### Tag-Based Group Messaging

Tags provide targeted communication to groups such as `CERT` and `MEDICAL`. An administrator assigns permanent tags in the web panel and controls who may use them.

  * **Email to Tag Group**: An authorized user can send a message to all members of one or more groups by sending an email to the gateway address with a subject like `Tag CERT MEDICAL`. The system finds all users who have either the `CERT` or `MEDICAL` tag and relays the email body to them.
  * **Node to Tag Group (Permanent Tags)**: A user with the "Node Tag Send" permission (granted by an admin) can send a message directly from their device to permanent tag groups using the `tagsend` command.
  * **Temporary Groups (Open Access)**: Any user can use `tagin/GROUPNAME` to create or join a temporary group channel (for non-reserved names). Messages sent to those temporary groups are allowed without `node_tag_send` permission. Temporary groups are auto-pruned after `TEMP_GROUP_TTL_DAYS` of inactivity (default: 14 days). Admins can manage temporary-group lifecycle with `tagshut`, `tagopen`, and `tagkill`.

![MAP Chat tab](Images/v1.6/close-chat.png)
*MAP > Chat: the channel, with one-click targets for the admin, operator and responder tag groups (@ADMIN, @OP, @SOS, @SOSF, @SOSM, @SOSP).*

![MAP user editor](Images/v1.6/close-user-edit.png)
*The user editor (MAP > Users > More...): contact details, address coordinates, tags (here SOSM: a medical responder), SOS notify list, login password and permissions.*

#### Flexible Scheduled Broadcasts

Custom broadcasts are stored in the SQLite `dispatcher_jobs` table, managed by the web panel. The dispatcher checks jobs every minute and evaluates each job's rules (`days`, `start_time`, `stop_time`, `interval_mins`) to see if a broadcast is due. It tracks the `last_sent` timestamp within the database to ensure it respects the specified interval.

![Broadcast job editor](Images/v1.6/close-broadcast-edit.png)
*A scheduled broadcast: every Monday, Wednesday and Friday at 6:30 PM.*

#### SOS Emergency Alert System

A comprehensive SOS system allows users to signal for help and administrators to manage the response.

  * **User Commands**: Users trigger alerts by sending `SOS` (general), `SOSP` (police), `SOSF` (fire), or `SOSM` (medical) as a Direct Message to the gateway. To cancel, they send `CLEAR`, `CANCEL`, or `SAFE`.
  * **Backend Automation**: Upon receiving an SOS, the `meshtastic_dispatcher.py` immediately requests a fresh location update from the user's node. The event is logged in the `sos_log` table inside `guardianbridge.db` (SQLite) for persistent record-keeping. The alert is relayed as a high-priority DM to subscribed users with corresponding "responder" tags, including the sender's name and last known location with a map link.
  * **Immediate Sender Feedback**: The gateway queues a confirmation for the sender, then follow-up updates as acknowledgers/responders join the incident.
  * **Multi-Incident Responder Selection**: If multiple alerts are active and a responder sends `ACK` or `RESPONDING` without a number, the gateway returns permanent incident IDs and accepts `ACK <id>` / `RESPONDING <id>` to bind the responder to a specific incident.
  * **Escalation Safety Nets**: Active check-in logic can escalate incidents to **UNRESPONSIVE** if the sender stops responding, and no-response escalation can rebroadcast alerts if tagged responders do not acknowledge in time.
  * **Personal Notify Fan-Out**: Each user can define an SOS notify list (emails, node IDs, usernames) that receives their SOS in addition to official responder tags.
  * **Active Status**: A user's active SOS status is recorded in the `node_status` table inside `guardianbridge.db`, persisting even if the node goes offline.
  * **Admin Clearance**: Administrators can remotely clear an active SOS using **Clear SOS #ID** or **STAND DOWN #ID**. Confirm the sender and ID. A queued command is only a request. Verify closure on the refreshed incident list. This sends a "STAND DOWN" message to responders and clears the SOS status.


![MAP SOS tab](Images/v1.6/close-sos-incident.png)
*MAP > SOS: the live incident (a medical SOS with its message, and Medic 1 responding), responder coverage per SOS type, and the SOS history with printable reports.*

![MOP with two active SOS](Images/v1.6/close-mop-newsos.png)
*MOP during two SOS: the flashing banner (Actions, Mute 5m, Sound, Acknowledge), both senders highlighted in the node list and on the map, and the new SOS card open with the person's details. Nobody has acknowledged it after 6 minutes, so the card warns to contact responders directly.*

![SOS incident report](Images/v1.6/close-sos-report.png)
*The printable SOS incident report: summary, timeline and a review section.*

## The Admin & Operator Panels (MAP and MOP)
GuardianBridge ships with two complementary web UIs:

* **Admin Panel (`map.php`)**: The full administrative dashboard for configuration, user management, and system operations.
* **Mesh Operator Panel (`mop.php`)**: A live, operator-focused console with a compact overlay layout optimized for monitoring incidents, chat, and map activity.

#### Admin Panel (map.php) Functional Guide by Tab

* **Health lights**: A strip under the title on every tab, one light per part of the gateway: Dispatcher, Radio, Mesh (last heard another radio), Internet (UP/DOWN), NOAA Weather Radio, Email, Weather and Backups. Green is fine, amber needs a look, red is a problem, grey is not in use or not known (for example while the dispatcher is stopped). Hover for details; click a light to open the tab that explains it. Below the lights, active NWS, FEMA and NOAA Weather Radio alerts appear with their source and end time, most severe first. **Click an alert** (here, in the Status tab's Weather & Alerts card, or in MOP's status panel) for the details available from its source. NWS and FEMA can supply full descriptions and instructions. A NOAA Weather Radio SAME header carries the event, area, originator, county codes and times; an NWS copy may provide more detail when internet is available.
* **Status Tab**: Your main dashboard for monitoring the gateway's health: System Health, Emergency Readiness (internet, NOAA receiver, SOS responders, radio, email, backups and restore test), Weather & Alerts, and the System Metrics and Waiting Queues cards.
  * **Nodes Tab**: The mesh map and the live node list (the tab shows how many nodes are listed). They refresh from `api_get_nodes.php` with adaptive backoff under failures (base interval from `POLLING_INTERVAL_MS`). Nodes with an active SOS are highlighted with a distinct red icon on the map and in the node list. The map uses mesh GPS coordinates by default, or **address coordinates** when a user has enabled "Use address coordinates for map display" (with automatic fallback if address coords are missing/invalid).
  * **Chat Tab**: Provides a real-time interface for monitoring and participating in mesh network conversations. It uses event-stream updates first and falls back to interval polling (`CHAT_POLLING_INTERVAL_MS`) when needed. You can broadcast messages to the main channel or send Direct Messages (DMs) to a specific user. Filters allow you to selectively show or hide Direct Messages and system-generated server messages. Clicking a user's Node ID opens a dedicated DM chat modal for private conversations.
  * **SOS Tab**: Everything for an emergency in one place. A red count on the tab shows active SOS. The live incident list (radios sending or responding, with STAND DOWN, Map It and an admin clear button) refreshes while the tab is open; responder coverage per SOS type; SOS history (latest 10) with printable reports and "Delete closed records" (active SOS kept, backup first); links to the SOS settings. Clicking the red alert banner opens this tab.
  * **Actions Tab**: Allows you to perform manual tasks like forcing an immediate weather fetch or email processing cycle. You can view and clear the outgoing email queue, inspect/export the outgoing email quarantine, view the failed direct message queue, and manage command dead-letters (requeue or delete rows). The Actions tab also shows a recent audit activity feed with JSON/CSV export controls.
  * **Broadcasts Tab**: Create recurring messages (for example, a weekday morning update) or one-time announcements for a specific date and time range.
  * **Users Tab**: Provides full control over subscribers. You can edit user names, full names, phone numbers, email, addresses, notes, emergency point-of-contact/next-of-kin details, and SOS notify lists. You can also set **address latitude/longitude** and enable **"Use address coordinates for map display"** for that user. Subscriptions (alerts, weather, forecast) and advanced permissions (email send/receive/broadcast, node tag send) are managed here. You can manage assigned tags and set a "blocked" status to ignore all commands from a specific user. The tab displays both the assigned role and the live reported role from the node's radio, highlighting discrepancies.
  * **Settings Tab**: Allows for easy editing of the system's core configuration file (`.env`) and provides SQLite maintenance actions (integrity check, WAL checkpoint, audit prune, backup, restore, vacuum). Backup/Restore/VACUUM are queued and executed by the dispatcher through SQLite command jobs (no web-side `systemctl` control required). This is where you can change GPS coordinates, email credentials, broadcast intervals, rate limits, weather data staleness (e.g., `WEATHER_DATA_MAX_AGE_MINUTES`), temporary group inactivity TTL (`TEMP_GROUP_TTL_DAYS`), outgoing email quarantine retention, and audit retention controls (`AUDIT_RETENTION_DAYS`, `AUDIT_MAX_ROWS`). **Remember to restart the dispatcher service after saving `.env` changes.**
  * **Welfare Tab**: Start/end welfare checks and print their report; print the Join Kit and the paper roster.
  * **Stock Tab**: Community stock, live (refreshes every 30 s): offers, reservations, borrowed items (overdue highlighted), open requests and activity history, with search, filters and operator actions (mark picked up, cancel reservation, mark returned, not returned, remove). MOP has the same view (Stock button) and a summary in its status panel.
  * **Help/About Tab**: Contains this detailed system documentation and version information.


![Health lights and weather alerts](Images/v1.6/close-lights.png)
*The health lights and the active weather alerts, at the top of every MAP tab.*

![Weather alert details popup](Images/v1.6/close-wx-popup.png)
*Click an alert for the full National Weather Service text: severity, urgency, certainty, times, area, details and what to do.*

![Missing contact details card](Images/v1.6/close-profile-gaps.png)
*MAP > Users: members whose contact details responders would need are missing, with Ask to send them one message listing what to send.*

![MAP Radio tab top cards](Images/v1.6/close-radio-top.png)
*MAP > Radio: the gateway radio, its firmware, names and position, and the settings backups.*

![Dispatcher service card](Images/v1.6/close-dispatcher-card.png)
*MAP > Settings: the dispatcher service. Restart is held back while an SOS is active.*

![Database maintenance card](Images/v1.6/close-db-maintenance.png)
*MAP > Settings: database maintenance, restore source and the automatic backup interval.*

#### Mesh Operator Panel (mop.php) Overview

* **Operator Login**: Uses subscriber accounts that have a password hash set. After login, the operator console is optimized for live monitoring and incident response.
* **Weather radio**: The operator bar has the same Weather radio button as MAP (live audio of the NOAA station; see NOAA Weather Radio above).
* **Map + Node List**: A live map and compact node list update on the polling interval. The map respects the same coordinate rules as the admin panel: mesh GPS by default, address coords when enabled (with fallback).
* **System Health Overlay**: A fixed panel on the lower-right shows dispatcher/radio status, latest exception details, dispatcher alert feed, queue/dead-letter signals, and last weather/email runs, plus current weather and the active weather alerts (click one for its full text).
* **SOS Banner & Audio**: A flashing SOS banner appears at the top for unacknowledged alerts, with actions to open the Actions panel, mute audio for 5 minutes, toggle sound, and acknowledge. Optional SOS audio beeps continue until muted/acknowledged.
* **Persistent SOS Popup**: A right-side card appears when an SOS is received, showing the SOS message and full person details (one card per SOS; + / - opens or folds it). It sits above the System Health panel, or over it when the screen is too short, so every card's title row stays on screen. It stays visible until the operator closes it. A **Map** button centers the map on the preferred coordinates for that node.
* **Chat & DMs**: The chat modal supports filtering (DMs and server messages) and uses event-stream updates with automatic polling fallback. Operators can send channel messages, DMs, and bell alerts, and open a dedicated DM chat by clicking a user.
* **User Info Popup**: Clicking a username in chat reveals a detailed profile, including mesh coordinates (if available) and address coordinates (if configured).
* **Actions, Broadcasts, Users Modals**: MOP includes the same operational tools as the admin panel (manual actions, queues/quarantine, SOS incident command, broadcast scheduling, and subscriber management). The Actions modal includes the same recent audit activity feed plus JSON/CSV export; operators without admin-level privileges see a role-scoped view. Address coordinates and the "Use address coordinates for map display" toggle are available in the user editor.


<img src="Images/v1.6/close-mop-phone-sos.png" alt="MOP on a phone during an SOS" width="300"> <img src="Images/v1.6/close-map-phone.png" alt="MAP on a phone" width="300">

*Both panels work on a phone: MOP during an SOS (left) and the MAP Status tab (right).*
