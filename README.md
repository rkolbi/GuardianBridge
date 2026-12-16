# GuardianBridge 1.6 · System guide

**Vigil · December 15, 2026** · [Quick reference](Docs/QUICK_REFERENCE.md) · [Operator runbook](Docs/OPERATOR_RUNBOOK.md) · [Deployment](Docs/Guide%20to%20Deploying%20GuardianBridge.md) · [Rebuild](Docs/REBUILD.md) · [Architecture](Docs/ARCHITECTURE.md) · [Release notes](UPDATES.md)

MOP, the operator screen: live map and nodes, the SOS and its responder, and the gateway's status at a glance.

MAP, the admin panel: health lights, active weather alerts and the Status dashboard. (Demo data: see section 11.)

## Why GuardianBridge is Essential for Your Community

GuardianBridge connects a local Meshtastic network to volunteer responders, weather alerts and email. Mesh delivery depends on radio coverage, power and a running gateway. Internet loss can interrupt email and online weather updates while local radio traffic continues. A radio receipt alone cannot tell you whether a person has responded.

## Table of Contents

  1. What is GuardianBridge?
  2. System Philosophy
  3. Core Capabilities
  4. Functionality Deep-Dive
  5. The Admin & Operator Panels
  6. Installation & Setup
  7. System Architecture
  8. File Structure
  9. Troubleshooting
  10. Project Roadmap
  11. Appendix: Screenshots
  12. License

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

## 4\. Functionality Deep-Dive

#### Weather & NWS Alerts

The `weather_fetcher.py` script uses your configured `LATITUDE` and `LONGITUDE` to find the nearest NWS grid point and observation station. It fetches data and saves it locally. This minimizes external API calls and allows the gateway to function even if the internet connection is temporarily lost, broadcasting the last known data, labelled with its time once it is more than 2 hours old ("Last reading: 45°F, 53%RH (as of 9:00 AM)"), so an old reading is never presented as current. The `meshtastic_dispatcher.py` checks these files at intervals defined in the `.env` file and broadcasts to all subscribed users. For each NWS alert it keeps the full text (description, instructions, area, times, urgency and certainty, issuing office) for the panels' alert popup; the radio messages members get stay short.

#### NOAA Weather Radio (no internet needed)

With an RTL-SDR dongle and antenna, `noaa_same_receiver.py` (service `guardianbridge-noaa`) decodes NOAA Weather Radio SAME alerts for your county codes (`SAME_FIPS_CODES`) and sends them to alert subscribers, even when the internet is down. An event reported by both NWS and the radio is sent once. In MAP > Radio (last card, NOAA Weather Radio receiver) the station is **Auto** (strongest of the 7 channels) or **Manual** (a channel you choose, e.g. your county's assigned transmitter, fine-tunable in 0.001 MHz steps); **Scan now** lists every channel's signal strength. Station changes apply within about 10 seconds without a restart. Admins are told if no weekly test has been heard for 8 days. A received Required Weekly Test (RWT) for the configured SAME county codes goes to alert subscribers as "NOAA Weather Radio Weekly Test Received. This is only a NOAA test." Other test codes are logged only.

*MAP > Radio, NOAA Weather Radio receiver: station choice and fine-tuning, the last test heard, Scan now, the stations near the gateway with the counties they serve, and the SAME county codes.*

**Weather radio button** (MAP header next to Logout, MOP operator bar next to Log Off): plays the station the receiver is tuned to, live in the browser (sign-in required, up to 8 listeners, a few seconds behind). Listeners get a voice filter and noise reduction; the alert decoder always gets the untouched audio, and listening never delays it. Green = playing; amber = no audio, with the reason on hover (no dongle, scanning, receiver stopped). After a page reload, click it again (browsers need a click before sound). Needs `ffmpeg`; turn it off with `NOAA_AUDIO_ENABLED=False` in `.env` and restart `guardianbridge-noaa`.

*The Weather radio button in the MAP header, green while it plays ("Weather radio 162.525 ON").*

**No station heard**: the receiver also checks that it hears a station at all. A knocked-over antenna or loose cable leaves it "listening" to pure static, and radio alerts would silently stop. After 15 minutes of static only, the NOAA light turns amber ("No station"), the readiness cards and the `gateway` reply say so, and admins get one notice (and one when the station is heard again). Static has a flat loudness; a station's voice rises and falls, which does not depend on gain. `NOAA_SIGNAL_CHECK=False` turns it off.

*Static only for 15 minutes: the NOAA light turns amber, "No station".*

*The readiness card says what to check: "listening, but NO STATION HEARD (only static: check the antenna)".*

#### Disaster Operations

* **Welfare check**: ask eligible subscribers "Are you OK?"; results (OK / HELP / resolved / no answer) appear with last-known location, HELP raises an SOS, and admins get the summary.
* **Drills**: With no open incident for the sender, an admin’s `SOS TEST` starts a labeled drill. For a non-admin it checks the link.
* **Radio tab** (MAP): view and change every setting of the gateway radio, with a backup before each change and auto-undo of mesh-affecting changes unless confirmed; download and install new firmware over USB (ESP32 radios), with automatic fallback to the old firmware.
* **Readiness card** (MAP Status): radio, internet, NOAA receiver, responders per SOS type, email, backups.
* **Admin notices** by mesh and email: restarts, internet lost/restored, receiver on/offline, failing email, deaf radio.
* **Community stock**: members offer spare supplies, tools or help, post needs, reserve offers and confirm pickup with `STOCK` commands; borrowed items are tracked until returned, reservations and listings expire automatically, and operators manage it in MAP > Stock.
* **Message delivery**: direct messages ask for a delivery receipt. Undelivered ones are kept and resent when the radio is next heard, a few minutes after the failure (up to 5 times, for up to 12 hours; SOS messages keep their priority). Messages are spaced to suit the radio's modem preset (on LONG_SLOW one full message takes about 13 seconds on air), and admins are told only about messages still unconfirmed after 30 minutes. Texts too long for one radio packet (about 200 bytes) are sent as numbered parts ending "(1/2)", "(2/2)". After restart, the dispatcher restores eligible unsent messages and honors outstanding confirmation deadlines.
* **Printouts**: Join Kit (channel QR and command card for new users), **paper roster** (everyone's contact details, coordinates and responders, for the go-bag), and SOS / welfare incident reports.

*An open welfare check: one HELP (which raised an SOS), two not answered yet, three OK, each with when they were last heard and where.*

*The readiness card on MAP > Status: what would let you down in an emergency, at a glance.*

*Community stock: an offer reserved for pickup and two open needs, with the operator actions.*

### User & Admin Guides

> **Print or save this section.** It lists every command members can send from a radio, with an example of each, and the email features for authorized users. Keep a printed copy in the go-bag and next to the gateway, and give one to each member (or save it on their phone): during an emergency there may be no internet to look it up, and the gateway does not answer unknown words.

#### End-User Guide (Commands Sent from a Radio)

Every command below is sent as a **direct message to the gateway node** (in the Meshtastic app, open the gateway in the node list and message it). Ordinary commands require a DM. Public-channel SOS recognition is optional and disabled by default (`PUBLIC_CHANNEL_SOS_ENABLED`).

**How commands are read**

* Upper or lower case does not matter: `SOS`, `sos` and `Sos` are the same.
* For numbered SOS replies use a space, as in `ACK 42`. Many other command words can be followed by `/`, `,` or a space: `name/Alice`, `name,Alice` and `name Alice` all work. Commands with several parts use `/` or `,` between the parts (`phone/1/555-0101` or `phone,1,555-0101`). Spaces after a separator are fine.
* Replies from the gateway start with the bot prefix. Commands that only change a setting (`name`, `unsubscribe`, `alerts`/`weather`/`forecasts on|off`, a sent `email` or `tagsend`) **give no reply when they work**: send `status` to check. A reply only comes if something was wrong.
* A message that is not a command gets no reply, unless you are in group mode (`tagin`) or stock mode (`stock`); see below.
* Send one command at a time: a second command within 1 second, or more than 8 in 30 seconds, is ignored (`COMMAND_COOLDOWN_SECONDS`, `COMMAND_BURST_LIMIT`, `COMMAND_BURST_WINDOW_SECONDS`). **SOS, CLEAR, ACK, RESPONDING and OK/Y/YES are never limited.**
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

Suppose the first line of `active` reads “1. SOS from Ann” and Ann’s alert shows **[#42]**. Send `ACK 42` to acknowledge or `RESPONDING 42` when you are on the way. The **1** is a list position. Use the ID after **#**, even when an earlier incident has closed. With several incidents open, bare `ACK` returns the ID menu. With one open, bare `ACK` acknowledges it immediately. If an ID is rejected, refresh the panel and verify the sender before replying.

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
| `name/<name>` | `name/Alice` | Your name as responders and the panels see it. **One word only**: only the first word is kept (`name/Alice Smith` saves "Alice"); MAP > Users can hold a full name. No reply. |
| `phone/<1 or 2>/<number>` | `phone/1/555-0101` or `phone/2/555-0199` | Sets phone 1 or phone 2 (responders call these). Reply: "Phone 1 set successfully." |
| `address/<street>, <city>, <ST ZIP>` | `address/123 Main St, Anytown, LA 70001` | Your home address, so responders can find you. The four parts can also be separated with `\|`: `address/123 Main St\|Anytown\|LA\|70001`. Reply: "Address set." |
| `status` | `status` | Shows your name, whether alerts, weather and forecasts are on, and your tags (for example `SOSM` if you are a medical responder). |
| `unsubscribe` | `unsubscribe` | **Removes you from the gateway entirely**: your name, phones, address, tags and settings are deleted and you get no more messages. To stop only some messages, use `alerts off`, `weather off` or `forecasts off` instead. No reply. |

##### Weather and information

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `wx` | `wx` | The forecast for now (or the next period). |
| `hello` or `hi` | `hello` | Gateway name and version, local time, current weather and the forecast. |
| `gateway` or `gw` | `gateway` | Is the gateway working? Radio OK or problem, internet up or down, NOAA weather radio receiver (on, off, no dongle, or "hears no station (antenna?)"), number of weather alerts and active SOS, and the first two alert headlines. If the internet is down it adds that email is queued and SOS and mesh messages still work. |
| `help` or `?` | `?` | Use `?` for the command list. Bare `HELP` can raise an SOS during a welfare check. On slow radio presets (LONG_SLOW and similar) a one-message summary to save airtime. |
| `? more` | `? more` (also `? all`, `? full`) | The full command list on any preset. |
| `alerts on` / `alerts off` | `alerts off` | Severe weather alerts (from NWS and, without internet, from the NOAA weather radio receiver). Needs `subscribe` first. No reply. |
| `suppress` | `suppress` | Stops the **repeats** of the weather alerts in effect now, for you only. New alerts still come, and you get one message when a suppressed alert ends. |
| `unsuppress` | `unsuppress` | Turns those repeats back on. |
| `weather on` / `weather off` | `weather off` | The regular current-weather messages. Needs `subscribe` first. No reply. |
| `forecasts on` / `forecasts off` | `forecasts on` | The scheduled daily forecasts. Needs `subscribe` first. No reply. |

##### Groups

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `tagsend/<groups>/<message>` | `tagsend/CERT MEDICAL/Meeting at 1800` | Sends a message to everyone in one or more groups (several group names separated by spaces). They receive "[CERT, MEDICAL] YourName" and the message. Permanent groups (tags set in MAP > Users) need the **Node Tag Send** permission; temporary groups (see `tagin`) are open to their members. No reply when sent. |
| `tagin/<group>` | `tagin/TEAMUP` | **Group mode:** from now on every ordinary message you send to the gateway goes to that group, until `tagout`. Commands still work as usual. For a permanent tag (or a name starting with SOS) you must have that tag. Any other name creates or joins a **temporary group**: 2 to 32 letters, digits, `_` or `-`; it is deleted after 14 days with no messages. |
| `tagout` | `tagout` | Leaves group mode (and the temporary group); your messages are normal again. |
| `tagshut/<group>` | `tagshut/TEAMUP` | *Admin only.* Locks a temporary group: nobody can join or send to it until it is reopened. |
| `tagopen/<group>` | `tagopen/TEAMUP` | *Admin only.* Reopens a locked temporary group. |
| `tagkill/<group>` | `tagkill/TEAMUP` | *Admin only.* Deletes a temporary group at once and takes everyone out of it. |

##### Email

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `email/<to>/<subject>/<message>` | `email/friend@example.com/Status/We are safe at the shelter` | Sends an email from the gateway. Needs the **Email Send** permission (MAP > Users). The email says it came from you and how to reply; replies come back to your radio. Without internet it waits in the queue and goes when the internet returns. Very long messages are shortened (`MAX_EMAIL_BODY_LEN`; you are told). No reply when queued. |
| `block/<address>` | `block/spam@example.com` | *Admin only.* Emails from this address are no longer passed to the mesh. `block` alone lists the blocked addresses. |
| `unblock/<address>` | `unblock/spam@example.com` | *Admin only.* Takes an address off the block list. |

##### Community stock (sharing supplies)

Members offer spare supplies, tools or help, ask for what they need, and reserve and pick up items. Needs `subscribe` first. If an admin has turned community stock off, `stock` gets no reply. Items are referred to by number (`#12`), shown in every list.

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `stock` | `stock` | The stock menu, and **stock mode**: for the next 10 minutes you can leave out the word `stock` (send `available`, `reserve 12`, ...). Send `exit` to leave stock mode. |
| `stock offer` | `stock offer` | Offer something, step by step: the gateway asks what it is, the type, a general pickup place, how long it is on offer and pickup notes. Answer `skip` to use the default; `exit` stops without listing anything. |
| `stock offer/<what>/<type>/<place>/<how long>/<notes>` | `stock offer/10 gal water/share/Community Hub/8h/bring jugs` | The same in one message. Leave a part out with `-` (`stock offer/tarp/borrow/-/2d`); missing parts use the defaults (share, on offer for 24 hours). Types: **share** (give it away; also `give`, `free`), **borrow** (lend it; returned within 7 days; also `lend`, `loan`), **service** (help or a skill; also `help`, `skill`, `labor`). How long: `30m`, `8h`, `2d`, `1w`, `tonight`, `tomorrow`, or a number of hours. Pickup notes go only to the person who reserves it; listings never show your address or name. |
| `stock need` | `stock need` | Ask for something, step by step (what, where, how long). `skip` and `exit` work as for `stock offer`. |
| `stock need/<what>/<place>/<how long>` | `stock need/infant formula/East shelter/3d` | The same in one message (default: open for 72 hours). You are told when a matching offer is listed, and when someone says they can help. |
| `stock available [word or page]` | `stock available`, `stock available water`, `stock available 2` | What is on offer now, newest first, 6 per page; with a word, only matching offers. Also `stock avail`, `stock list`, `stock offers`. |
| `stock needs [page]` | `stock needs` | What people are asking for. Also `stock requests`, `stock wanted`. |
| `stock mine` | `stock mine` | Your offers, requests, reservations and borrowed items, with their state and due times. |
| `stock info <n>` | `stock info 12` | Details of item 12. The owner, the person holding it and admins see the pickup details. |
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

  * **Sending (Mesh -\> Email)**: A user sends a DM to the gateway: `email/recipient@domain.com/Subject/Body`. The dispatcher enqueues this task in the SQLite `outgoing_emails` table. The `email_processor.py` cron job picks it up, sends the email, and includes a helpful footer explaining how to reply.
  * **Receiving (Email -\> Mesh)**: A person sends an email to the gateway's address. The system uses a 4-tier logic to find the recipient:
    1.  It first checks the subject line for a node ID (e.g., `!a1b2c3d4`) or registered name.
    2.  If not found, it checks the full "To:" header for a node ID.
    3.  If not found, it checks the email body for the "sent the following message:" watermark from a previous reply.
    4.  As a last resort, it scans the entire email body for any node ID.
        The `email_processor.py` script then intelligently strips the original message from the reply and enqueues a command job in SQLite (`command_jobs`). The dispatcher processes that queue with retry/backoff, leasing, duplicate suppression via receipt IDs, and dead-letter capture for invalid payloads.
  * **Broadcast (Email -\> Mesh)**: An authorized admin sends an email to the gateway's address with the subject `broadcast`. The system verifies the sender's permissions, prefixes the message with "FM [Admin Name]:", and broadcasts it to the entire network. A confirmation or rejection email is automatically sent back to the sender. If the subject is `!broadcast` or `broadcast!`, an audible bell character is prepended to the message for an alert.

#### Tag-Based Group Messaging

This powerful feature allows for targeted communication to specific groups. Tags (e.g., `CERT`, `MEDICAL`) are assigned to users by an administrator in the web panel. This provides a secure way to manage group membership.

  * **Email to Tag Group**: An authorized user can send a message to all members of one or more groups by sending an email to the gateway address with a subject like `Tag CERT MEDICAL`. The system finds all users who have either the `CERT` or `MEDICAL` tag and relays the email body to them.
  * **Node to Tag Group (Permanent Tags)**: A user with the "Node Tag Send" permission (granted by an admin) can send a message directly from their device to permanent tag groups using the `tagsend` command.
  * **Temporary Groups (Open Access)**: Any user can use `tagin/GROUPNAME` to create or join a temporary group channel (for non-reserved names). Messages sent to those temporary groups are allowed without `node_tag_send` permission. Temporary groups are auto-pruned after `TEMP_GROUP_TTL_DAYS` of inactivity (default: 14 days). Admins can manage temporary-group lifecycle with `tagshut`, `tagopen`, and `tagkill`.

*MAP > Chat: the channel, with one-click targets for the admin, operator and responder tag groups (@ADMIN, @OP, @SOS, @SOSF, @SOSM, @SOSP).*

*The user editor (MAP > Users > More...): contact details, address coordinates, tags (here SOSM: a medical responder), SOS notify list, login password and permissions.*

#### Flexible Scheduled Broadcasts

Custom broadcasts are stored in the SQLite `dispatcher_jobs` table, managed by the web panel. The dispatcher checks jobs every minute and evaluates each job's rules (`days`, `start_time`, `stop_time`, `interval_mins`) to see if a broadcast is due. It tracks the `last_sent` timestamp within the database to ensure it respects the specified interval.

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


*MAP > SOS: the live incident (a medical SOS with its message, and Medic 1 responding), responder coverage per SOS type, and the SOS history with printable reports.*

*MOP during two SOS: the flashing banner (Actions, Mute 5m, Sound, Acknowledge), both senders highlighted in the node list and on the map, and the new SOS card open with the person's details. Nobody has acknowledged it after 6 minutes, so the card warns to contact responders directly.*

*The printable SOS incident report: summary, timeline and a review section.*

## 5\. The Admin & Operator Panels
GuardianBridge ships with two complementary web UIs:

* **Admin Panel (`map.php`)**: The full administrative dashboard for configuration, user management, and system operations.
* **Mesh Operator Panel (`mop.php`)**: A live, operator-focused console with a compact overlay layout optimized for monitoring incidents, chat, and map activity.

#### Admin Panel (map.php) Functional Guide by Tab

* **Health lights**: A strip under the title on every tab, one light per part of the gateway: Dispatcher, Radio, Mesh (last heard another radio), Internet (UP/DOWN), NOAA Weather Radio, Email, Weather and Backups. Green is fine, amber needs a look, red is a problem, grey is not in use or not known (for example while the dispatcher is stopped). Hover for details; click a light to open the tab that explains it. The lights update with the page and dim if the page stops updating. Below the lights, every weather alert in effect now (NWS and NOAA Weather Radio, the same list members are sent), most severe first, with its end time. **Click an alert** (here, in the Status tab's Weather & Alerts card, or in MOP's status panel) for its full text: severity, urgency and certainty, when it was issued, begins and ends, the area, the National Weather Service's description (what, where, when, impacts) and what to do. A NOAA Weather Radio (SAME) alert only carries the event, area, originating station, county codes and times, so that is what it shows; when the internet is up, NWS lists the same alert with its full text.
* **Status Tab**: Your main dashboard for monitoring the gateway's health: System Health, Emergency Readiness (internet, NOAA receiver, SOS responders, radio, email, backups and restore test), Weather & Alerts, and the System Metrics and Waiting Queues cards.
  * **Nodes Tab**: The mesh map and the live node list (the tab shows how many nodes are listed). They refresh from `api_get_nodes.php` with adaptive backoff under failures (base interval from `POLLING_INTERVAL_MS`). Nodes with an active SOS are highlighted with a distinct red icon on the map and in the node list. The map uses mesh GPS coordinates by default, or **address coordinates** when a user has enabled "Use address coordinates for map display" (with automatic fallback if address coords are missing/invalid).
  * **Chat Tab**: Provides a real-time interface for monitoring and participating in mesh network conversations. It uses event-stream updates first and falls back to interval polling (`CHAT_POLLING_INTERVAL_MS`) when needed. You can broadcast messages to the main channel or send Direct Messages (DMs) to a specific user. Filters allow you to selectively show or hide Direct Messages and system-generated server messages. Clicking a user's Node ID opens a dedicated DM chat modal for private conversations.
  * **SOS Tab**: Everything for an emergency in one place. A red count on the tab shows active SOS. The live incident list (radios sending or responding, with STAND DOWN, Map It and an admin clear button) refreshes while the tab is open; responder coverage per SOS type; SOS history (latest 10) with printable reports and "Delete closed records" (active SOS kept, backup first); links to the SOS settings. Clicking the red alert banner opens this tab.
  * **Actions Tab**: Allows you to perform manual tasks like forcing an immediate weather fetch or email processing cycle. You can view and clear the outgoing email queue, inspect/export the outgoing email quarantine, view the failed direct message queue, and manage command dead-letters (requeue or delete rows). The Actions tab also shows a recent audit activity feed with JSON/CSV export controls.
  * **Broadcasts Tab**: A powerful interface for managing custom, automated messages. You can create recurring jobs (e.g., a "Good Morning" message every weekday) or one-time announcements for a specific date and time range.
  * **Users Tab**: Provides full control over subscribers. You can edit user names, full names, phone numbers, email, addresses, notes, emergency point-of-contact/next-of-kin details, and SOS notify lists. You can also set **address latitude/longitude** and enable **"Use address coordinates for map display"** for that user. Subscriptions (alerts, weather, forecast) and advanced permissions (email send/receive/broadcast, node tag send) are managed here. You can manage assigned tags and set a "blocked" status to ignore all commands from a specific user. The tab displays both the assigned role and the live reported role from the node's radio, highlighting discrepancies.
  * **Settings Tab**: Allows for easy editing of the system's core configuration file (`.env`) and provides SQLite maintenance actions (integrity check, WAL checkpoint, audit prune, backup, restore, vacuum). Backup/Restore/VACUUM are queued and executed by the dispatcher through SQLite command jobs (no web-side `systemctl` control required). This is where you can change GPS coordinates, email credentials, broadcast intervals, rate limits, weather data staleness (e.g., `WEATHER_DATA_MAX_AGE_MINUTES`), temporary group inactivity TTL (`TEMP_GROUP_TTL_DAYS`), outgoing email quarantine retention, and audit retention controls (`AUDIT_RETENTION_DAYS`, `AUDIT_MAX_ROWS`). **Remember to restart the dispatcher service after saving `.env` changes.**
  * **Welfare Tab**: Start/end welfare checks and print their report; print the Join Kit and the paper roster.
  * **Stock Tab**: Community stock, live (refreshes every 30 s): offers, reservations, borrowed items (overdue highlighted), open requests and activity history, with search, filters and operator actions (mark picked up, cancel reservation, mark returned, not returned, remove). MOP has the same view (Stock button) and a summary in its status panel.
  * **Help/About Tab**: Contains this detailed system documentation and version information.


*The health lights and the active weather alerts, at the top of every MAP tab.*

*Click an alert for the full National Weather Service text: severity, urgency, certainty, times, area, details and what to do.*

*MAP > Users: members whose contact details responders would need are missing, with Ask to send them one message listing what to send.*

*MAP > Radio: the gateway radio, its firmware, names and position, and the settings backups.*

*MAP > Settings: the dispatcher service. Restart is held back while an SOS is active.*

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



*Both panels work on a phone: MOP during an SOS (left) and the MAP Status tab (right).*

## 6\. Installation & Setup

This section summarizes the installation and links to the complete deployment procedure.

### Prerequisites

  * A Linux server with Git and Python compatible with the pinned environment. This installation uses Python 3.11.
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

5.  **Optional rate limiting settings (in `.env`):**
    * `COMMAND_BURST_LIMIT` and `COMMAND_BURST_WINDOW_SECONDS` control command bursts per sender.
    * `COMMAND_COOLDOWN_SECONDS` sets the minimum delay between accepted commands from the same sender (`0` disables cooldown).
    * `MIN_SEND_INTERVAL_SECONDS` sets minimum spacing between outbound mesh sends (lower = faster, higher = safer under heavy RF congestion).
    * `EMAIL_RATE_LIMIT_MAX` and `EMAIL_RATE_LIMIT_WINDOW_SECONDS` control inbound email bursts per sender.
    * Set a limit to `0` to disable that limiter.
    * `COMMAND_RECEIPT_TTL_HOURS` controls how long command receipts are retained for duplicate suppression.
6.  **Optional server identity settings (in `.env`):**
    * `SERVER_NAME` sets the name returned by the `hello`/`hi` mesh command.
    * `SERVER_VERSION` sets the version string returned by the `hello`/`hi` mesh command.
7.  **Temporary group expiry setting (in `.env`):**
    * `TEMP_GROUP_TTL_DAYS` controls how long temporary groups persist after last activity (`tagin`, `tagout`, or send). Default is `14`.
8.  **Audit retention settings (in `.env`):**
    * `AUDIT_RETENTION_DAYS` deletes audit rows older than this many days (`0` disables age pruning; default `90`).
    * `AUDIT_MAX_ROWS` caps the number of retained audit rows and prunes oldest entries when exceeded (`0` disables count pruning; default `50000`).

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


*All green: dispatcher, radio, mesh, internet, NOAA receiver, email, weather and backups.*

### Optional: Run Tests

The tests need no radio. Run them in an isolated working copy with the project’s dependencies. Some tests bind temporary local sockets. PHP with SQLite and Node.js enable the panel checks.
```bash
.venv/bin/python -m unittest discover -s tests -v
```
`tests/test_real_meshtastic_api.py` also checks the code against the installed meshtastic library, so run the tests after upgrading it.

## 7\. System Architecture

The system's stability comes from its modular design, where tasks are separated into distinct, independent scripts. SQLite is the primary state and queue backbone, which helps isolate faults in one subsystem (like email fetching) from crashing another.

For a developer-focused module map and data flow notes, see [the architecture guide](Docs/ARCHITECTURE.md).

  * **`meshtastic_dispatcher.py`**: The core service that runs persistently. It listens for commands from users, sends messages, manages all scheduled broadcasts (weather, alerts, custom), and processes queued command jobs from SQLite (`command_jobs`) with retries/leases. It also handles SOS alerts, requests location updates, and retries failed direct messages from a queue.
  * **`weather_fetcher.py`**: A cron job that fetches data from the NWS API (current conditions, forecasts, alerts) and saves it to JSON files in the `data/` directory for the dispatcher to read and display.
  * **`noaa_audio.py`**: Live audio for the Weather radio button. The receiver passes `rtl_fm`'s audio through it to `multimon-ng` (alerts first, never delayed) and, only while someone listens, to `ffmpeg` (MP3) and a Unix socket `data/noaa_audio.sock`, which `map-items/api_noaa_audio.php` streams to signed-in browsers.
  * **`noaa_same_receiver.py`**: The NOAA Weather Radio receiver service (`guardianbridge-noaa`). It finds or uses the configured station, decodes SAME alerts with `rtl_fm` and `multimon-ng`, and writes `data/same_alerts.json` and `data/same_receiver_status.json`. It re-reads its settings from `.env` every 10 seconds.
  * **`email_processor.py`**: A cron job that handles both sending and receiving emails. It reads outgoing requests from the SQLite `outgoing_emails` table and enqueues incoming relay/broadcast work as SQLite command jobs for the dispatcher. It uses a 4-tier logic to find the intended mesh recipient.
  * **Admin Panel (`map.php`)**: The full web interface. When an admin performs an action like sending a broadcast or a DM, PHP enqueues a command job in SQLite instead of writing command files. It also reads live data from the API endpoints in `www/map-items/` to render the map and node lists.
  * **Mesh Operator Panel (`mop.php`)**: An operator-focused console that consumes the same API endpoints for live map/node data and emphasizes rapid response workflows (SOS banner, persistent SOS popup, compact overlays).
  * **The `data/` Directory**: This folder stores runtime files and state. SQLite (`guardianbridge.db`) is the primary queue/state store.

## 8\. File Structure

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
## 9\. Troubleshooting

**DEGRADED** lists the affected functions. Check heartbeat freshness first. If the dispatcher is stale, current queue counts are unknown. A disconnected radio, no recent reception, email failures, internet loss, an unavailable backup drive or a failed restore test each need a different response. Consult [the operator runbook](Docs/OPERATOR_RUNBOOK.md).

**Weather alerts** show source, issue time and expiration. An event can end at a different time from the alert message. Open the alert for details. Missing times display as unknown.

  * **Gateway is not responding** (examples use the service account `meshweather`): Check the service status with `sudo systemctl status guardianbridge.service`. Look at the logs with `journalctl -u guardianbridge.service -f` for errors. Ensure the Meshtastic device is powered and connected.
  * **Weather is not updating**: Run `sudo -u meshweather /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/weather_fetcher.py` manually and check for errors. Check that the `data/weather_fetcher.lastrun` file has a recent timestamp. Ensure your `LATITUDE` and `LONGITUDE` in the `.env` file are correct.
  * **Emails are not being sent/received**: Run `sudo -u meshweather /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/email_processor.py` manually. Check for authentication errors and ensure you are using a correct App Password for Gmail. Check the `data/email_processor.lastrun` file timestamp.
  * **Broadcast email failed**: If you receive a rejection email, check the subscriber record in `guardianbridge.db` (the `subscribers` table) to ensure your email address is listed and the `"emailbroadcast": true` flag is set. You can also verify this in the Admin Panel.
  * **Admin Panel shows "failed to write" or "not readable" errors**: This is almost always a file permissions issue. Ensure the web server user (`www-data`) and dispatcher user both have write access to `/opt/GuardianBridge/data` and `guardianbridge.db`.
  * **SQLite reports a read-only database.** Check the service account, web group, scheduled jobs and write access to the database directory and sidecar files. Follow the permissions section of the deployment guide. Keep the database, WAL and SHM together. Deleting a WAL can discard committed changes.

  * **A user is blocked/unblocked, but it doesn't take effect immediately**: The dispatcher reloads subscribers automatically (about every 30 seconds). Allow a reload cycle before considering maintenance.
  * **Settings changed in panel but not taking effect**: You must restart the main dispatcher service after saving changes to the `.env` file: `sudo systemctl restart guardianbridge.service`. NOAA Weather Radio receiver settings (station Auto/Manual, frequency) are the exception: they apply within about 10 seconds without a restart.
  * **SOS alert not clearing or not being received by responders**: Verify the node's `sos` status in the `node_status` table and the SOS entries in the `sos_log` table inside `guardianbridge.db`. Ensure responders have the correct tags assigned in the `subscribers` table. Check dispatcher logs for errors during SOS processing or message sending. If an admin clear command was used, verify it was queued and processed in SQLite `command_jobs`.


**What the panels show when the internet is down**: the Internet and Email lights turn red, the readiness card says since when and that SOS and the mesh still work (email waits in the queue), and the NOAA receiver keeps alerts coming in by radio.

*Internet DOWN and Email Failing; everything that does not need the internet stays green.*

*The readiness card while the internet is down.*

### Network performance and delivery

Compare the waiting queue with messages awaiting acknowledgment. A growing waiting queue can indicate a burst of traffic. When receipts alone accumulate, check last-heard times and radio reception. Long texts use multiple packets. Keep routine broadcasts short and allow time for confirmation on slow presets. The dispatcher estimates airtime independently of the 180-second delivery timeout.

## 10\. Project Roadmap

This project is in active development. Future enhancements being considered include:

  * **Canned Status Messages**: Implementing quick commands for users to broadcast their status (e.g., "I'm OK," "Need Assistance," "Have Supplies") for rapid community check-ins during an emergency.

## 11\. Appendix: Screenshots

These v1.6 “Vigil” screenshots predate the December 15 changes to incident labels and readiness counters. They show a demo gateway: every member, node ID, phone number and message is made up, and positions are masked (the map shows no real place).

### MAP (Admin Panel)

#### Status


Health lights for every part of the gateway, the active weather alerts, System Health, Emergency Readiness (internet, NOAA receiver, responders, radio, email, backups), Weather & Alerts, System Metrics and Waiting Queues.

#### SOS


SOS Incident Command: the active SOS with who has acknowledged and who is responding, responder coverage per SOS type, and SOS history with printable incident reports.

#### Nodes


The mesh map (with the SOS in red and responders labelled) and the live node list with last contact, signal, hops, role and a Map It button per node.

#### Chat


Channel traffic in real time; send to the channel, to a tag (@SOSM, @OP, ...) or to one member, with filters for DMs and server messages.

#### Welfare


A welfare check after a disaster: who answered OK, who needs help and who has not answered, with their last known location; plus the paper roster and Join Kit.

#### Users


Members with role, phone, tags and last heard; Missing Contact Details lists anyone who still needs a name, phone or address.

#### Stock


Community stock: offers, reservations, borrowed items and needs that members post with the STOCK command.

#### Broadcasts


Scheduled broadcasts with their days, interval and time window.

#### Actions


Manual actions and every queue: outgoing email and its quarantine, queued direct messages, command dead letters, blocked senders and the audit log.

#### Radio


The gateway radio: node, firmware and one-click update, names and position, backups and channels, then every radio setting by section (the NOAA Weather Radio receiver card is at the bottom).

#### Settings


Dispatcher restart, database maintenance and backups, admin sign-in, then every gateway setting in plain-language groups.

#### Help/About


The built-in help: is it working, commands, how SOS is routed, emergency tools, the weather radio and more.

### MOP (Mesh Operator Panel)

#### Operator screen


Map, live nodes with the SOS and its responder at the top, the SOS card, and the status panel (system health, readiness, stock, welfare check, weather).

#### Chat panel


The same channel traffic and sending as MAP, over the operator screen.

#### Stock panel


Community stock, with the same actions as MAP.

#### Users panel


Members and their details for the operator.

## 12\. License

GuardianBridge v1.6 "Vigil". Copyright (C) 2025-2026 Robert Kolbasowski.

GuardianBridge is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. It is distributed in the hope that it will be
useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the full license text in [`LICENSE`](LICENSE).
