# GuardianBridge - System Documentation

![MOP operator screen](Docs/Images/v1.6/mop-home.png)
MOP, the operator screen: live map and nodes, the SOS and its responder, and the gateway's status at a glance.

![MAP Status](Docs/Images/v1.6/map-status.png)
MAP, the admin panel: health lights, active weather alerts and the Status dashboard. (Demo data: see section 12.)

## Why GuardianBridge is Essential for Your Community

In times of severe weather, natural disasters, or infrastructure failure, our most basic systems (cellular networks, internet, and power) are often the first to disappear. This leaves communities disconnected and vulnerable. **GuardianBridge was built to solve this problem.**

It acts as a resilient communication hub, ensuring that even when all other systems are down, your community can stay informed, connected, and coordinated. It's more than just a tool; it's a lifeline that provides critical information and a means of contact, empowering neighborhoods to support each other through any crisis. When connected to a satellite internet provider like Starlink, it remains resilient to local terrestrial infrastructure damage, as satellite internet often stays online when cable and cellular go dark.

## Table of Contents

  1. What is GuardianBridge?
  2. System Philosophy
  3. Core Capabilities
  4. Functionality Deep-Dive
  5. The Admin & Operator Panels
  6. Installation & Setup
  7. User & Admin Guides
  8. System Architecture
  9. File Structure
  10. Troubleshooting
  11. Project Roadmap
  12. Appendix: Screenshots
  13. License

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
  * **Multi-Incident SOS Coordination**: When multiple incidents are active, responders can disambiguate with numbered `ACK`/`RESPONDING` commands (for example, `RESPONDING 2`) and MAP/MOP group responders under the selected incident for clear command visibility.
  * **Personalized SOS Profiles**: Subscriber records support emergency point-of-contact/next-of-kin details and an SOS notify list (email addresses, node IDs, or usernames) to fan out alerts to trusted contacts.
  * **Satellite-Resilient**: When the gateway server is connected to a satellite internet provider like Starlink, it remains resilient to local terrestrial infrastructure damage, as satellite internet often stays online when cable and cellular go dark.

## 4\. Functionality Deep-Dive

#### Weather & NWS Alerts

The `weather_fetcher.py` script uses your configured `LATITUDE` and `LONGITUDE` to find the nearest NWS grid point and observation station. It fetches data and saves it locally. This minimizes external API calls and allows the gateway to function even if the internet connection is temporarily lost, broadcasting the last known data, labelled with its time once it is more than 2 hours old ("Last reading: 45°F, 53%RH (as of 9:00 AM)"), so an old reading is never presented as current. The `meshtastic_dispatcher.py` checks these files at intervals defined in the `.env` file and broadcasts to all subscribed users. For each NWS alert it keeps the full text (description, instructions, area, times, urgency and certainty, issuing office) for the panels' alert popup; the radio messages members get stay short.

#### NOAA Weather Radio (no internet needed)

With an RTL-SDR dongle and antenna, `noaa_same_receiver.py` (service `guardianbridge-noaa`) decodes NOAA Weather Radio SAME alerts for your county codes (`SAME_FIPS_CODES`) and sends them to alert subscribers, even when the internet is down. An event reported by both NWS and the radio is sent once. In MAP > Radio (last card, NOAA Weather Radio receiver) the station is **Auto** (strongest of the 7 channels) or **Manual** (a channel you choose, e.g. your county's assigned transmitter, fine-tunable in 0.001 MHz steps); **Scan now** lists every channel's signal strength. Station changes apply within about 10 seconds without a restart. Admins are told if no weekly test has been heard for 8 days.

![MAP Radio tab, NOAA Weather Radio receiver card](Docs/Images/v1.6/close-radio-noaa.png)
*MAP > Radio, NOAA Weather Radio receiver: station choice and fine-tuning, the last test heard, Scan now, the stations near the gateway with the counties they serve, and the SAME county codes.*

**Weather radio button** (MAP header next to Logout, MOP operator bar next to Log Off): plays the station the receiver is tuned to, live in the browser (sign-in required, up to 8 listeners, a few seconds behind). Listeners get a voice filter and noise reduction; the alert decoder always gets the untouched audio, and listening never delays it. Green = playing; amber = no audio, with the reason on hover (no dongle, scanning, receiver stopped). After a page reload, click it again (browsers need a click before sound). Needs `ffmpeg`; turn it off with `NOAA_AUDIO_ENABLED=False` in `.env` and restart `guardianbridge-noaa`.

![Weather radio button playing](Docs/Images/v1.6/close-weather-radio.png)
*The Weather radio button in the MAP header, green while it plays ("Weather radio 162.525 ON").*

**No station heard**: the receiver also checks that it hears a station at all. A knocked-over antenna or loose cable leaves it "listening" to pure static, and radio alerts would silently stop. After 15 minutes of static only, the NOAA light turns amber ("No station"), the readiness cards and the `gateway` reply say so, and admins get one notice (and one when the station is heard again). Static has a flat loudness; a station's voice rises and falls, which does not depend on gain. `NOAA_SIGNAL_CHECK=False` turns it off.

![NOAA light amber: No station](Docs/Images/v1.6/close-lights-nostation.png)
*Static only for 15 minutes: the NOAA light turns amber, "No station".*

![Readiness card: no station heard](Docs/Images/v1.6/close-readiness-nostation.png)
*The readiness card says what to check: "listening, but NO STATION HEARD (only static: check the antenna)".*

#### Disaster Operations

* **Welfare check**: ask every subscriber "Are you OK?"; replies (OK / HELP / no answer) appear with last-known location, HELP raises an SOS, and admins get the summary.
* **Drills**: `SOS TEST` runs the whole SOS path marked [TEST], without alerting the public.
* **Radio tab** (MAP): view and change every setting of the gateway radio, with a backup before each change and auto-undo of mesh-affecting changes unless confirmed; download and install new firmware over USB (ESP32 radios), with automatic fallback to the old firmware.
* **Readiness card** (MAP Status): radio, internet, NOAA receiver, responders per SOS type, email, backups.
* **Admin notices** by mesh and email: restarts, internet lost/restored, receiver on/offline, failing email, deaf radio.
* **Community stock**: members offer spare supplies, tools or help, post needs, reserve offers and confirm pickup with `STOCK` commands; borrowed items are tracked until returned, reservations and listings expire automatically, and operators manage it in MAP > Stock.
* **Message delivery**: direct messages ask for a delivery receipt. Undelivered ones are kept and resent when the radio is next heard, a few minutes after the failure (up to 5 times, for up to 12 hours; SOS messages keep their priority). Messages are spaced to suit the radio's modem preset (on LONG_SLOW one full message takes about 13 seconds on air), and admins are told only about messages still unconfirmed after 30 minutes. Texts too long for one radio packet (about 200 bytes) are sent as numbered parts ending "(1/2)", "(2/2)". Messages waiting when the dispatcher stops are sent after it restarts.
* **Printouts**: Join Kit (channel QR and command card for new users), **paper roster** (everyone's contact details, coordinates and responders, for the go-bag), and SOS / welfare incident reports.

![MAP Welfare tab with an open check](Docs/Images/v1.6/close-welfare.png)
*An open welfare check: one HELP (which raised an SOS), two not answered yet, three OK, each with when they were last heard and where.*

![Emergency Readiness card](Docs/Images/v1.6/close-readiness.png)
*The readiness card on MAP > Status: what would let you down in an emergency, at a glance.*

![MAP Stock tab](Docs/Images/v1.6/close-stock.png)
*Community stock: an offer reserved for pickup and two open needs, with the operator actions.*

![Join Kit printout](Docs/Images/v1.6/close-joinkit.png)
*The Join Kit: the channel QR code, set-up steps and the command card for new users.*

![Paper roster printout](Docs/Images/v1.6/close-roster.png)
*The paper roster for the go-bag: responders by SOS type, and everyone's phones, addresses and last-known positions (masked here).*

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

![MAP Chat tab](Docs/Images/v1.6/close-chat.png)
*MAP > Chat: the channel, with one-click targets for the admin, operator and responder tag groups (@ADMIN, @OP, @SOS, @SOSF, @SOSM, @SOSP).*

![MAP user editor](Docs/Images/v1.6/close-user-edit.png)
*The user editor (MAP > Users > More...): contact details, address coordinates, tags (here SOSM: a medical responder), SOS notify list, login password and permissions.*

#### Flexible Scheduled Broadcasts

Custom broadcasts are stored in the SQLite `dispatcher_jobs` table, managed by the web panel. The dispatcher checks jobs every minute and evaluates each job's rules (`days`, `start_time`, `stop_time`, `interval_mins`) to see if a broadcast is due. It tracks the `last_sent` timestamp within the database to ensure it respects the specified interval.

![Broadcast job editor](Docs/Images/v1.6/close-broadcast-edit.png)
*A scheduled broadcast: every Monday, Wednesday and Friday at 6:30 PM.*

#### SOS Emergency Alert System

A comprehensive SOS system allows users to signal for help and administrators to manage the response.

  * **User Commands**: Users trigger alerts by sending `SOS` (general), `SOSP` (police), `SOSF` (fire), or `SOSM` (medical) as a Direct Message to the gateway. To cancel, they send `CLEAR`, `CANCEL`, or `SAFE`.
  * **Backend Automation**: Upon receiving an SOS, the `meshtastic_dispatcher.py` immediately requests a fresh location update from the user's node. The event is logged in the `sos_log` table inside `guardianbridge.db` (SQLite) for persistent record-keeping. The alert is relayed as a high-priority DM to subscribed users with corresponding "responder" tags, including the sender's name and last known location with a map link.
  * **Immediate Sender Feedback**: The sender receives instant confirmation that their SOS was received, then follow-up updates as acknowledgers/responders join the incident.
  * **Multi-Incident Responder Selection**: If multiple alerts are active and a responder sends `ACK` or `RESPONDING` without a number, the gateway returns a numbered incident list and accepts `ACK <n>` / `RESPONDING <n>` to bind the responder to a specific incident.
  * **Escalation Safety Nets**: Active check-in logic can escalate incidents to **UNRESPONSIVE** if the sender stops responding, and no-response escalation can rebroadcast alerts if tagged responders do not acknowledge in time.
  * **Personal Notify Fan-Out**: Each user can define an SOS notify list (emails, node IDs, usernames) that receives their SOS in addition to official responder tags.
  * **Active Status**: A user's active SOS status is recorded in the `node_status` table inside `guardianbridge.db`, persisting even if the node goes offline.
  * **Admin Clearance**: Administrators can remotely clear an active SOS using the "Admin Clear SOS" button in the web UI. This sends a "STAND DOWN" message to responders and clears the SOS status.


![MAP SOS tab](Docs/Images/v1.6/close-sos-incident.png)
*MAP > SOS: the live incident (a medical SOS with its message, and Medic 1 responding), responder coverage per SOS type, and the SOS history with printable reports.*

![MOP with two active SOS](Docs/Images/v1.6/close-mop-newsos.png)
*MOP during two SOS: the flashing banner (Actions, Mute 5m, Sound, Acknowledge), both senders highlighted in the node list and on the map, and the new SOS card open with the person's details. Nobody has acknowledged it after 6 minutes, so the card warns to contact responders directly.*

![SOS incident report](Docs/Images/v1.6/close-sos-report.png)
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


![Health lights and weather alerts](Docs/Images/v1.6/close-lights.png)
*The health lights and the active weather alerts, at the top of every MAP tab.*

![Weather alert details popup](Docs/Images/v1.6/close-wx-popup.png)
*Click an alert for the full National Weather Service text: severity, urgency, certainty, times, area, details and what to do.*

![Missing contact details card](Docs/Images/v1.6/close-profile-gaps.png)
*MAP > Users: members whose contact details responders would need are missing, with Ask to send them one message listing what to send.*

![MAP Radio tab top cards](Docs/Images/v1.6/close-radio-top.png)
*MAP > Radio: the gateway radio, its firmware, names and position, and the settings backups.*

![Dispatcher service card](Docs/Images/v1.6/close-dispatcher-card.png)
*MAP > Settings: the dispatcher service. Restart is held back while an SOS is active.*

![Database maintenance card](Docs/Images/v1.6/close-db-maintenance.png)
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


<img src="Docs/Images/v1.6/close-mop-phone-sos.png" alt="MOP on a phone during an SOS" width="300"> <img src="Docs/Images/v1.6/close-map-phone.png" alt="MAP on a phone" width="300">

*Both panels work on a phone: MOP during an SOS (left) and the MAP Status tab (right).*

## 6\. Installation & Setup

This guide walks you through the complete setup for both the backend services and the web admin panel.

### Prerequisites

  * A Linux server (Raspberry Pi OS recommended) with Python 3.9+ and Git.
  * A Meshtastic device (e.g., Heltec ESP32) connected via USB.
  * A web server with PHP support (Apache2 or Nginx + PHP-FPM).
  * PHP SQLite support (`php-sqlite3` on Debian/Ubuntu) for the admin panel database access.
  * An email account for the gateway (a Gmail account with a 16-digit App Password is recommended).

### Step 1: Install Backend Services

1.  **Clone the repository and move it to the recommended directory:**
    ```bash
    git clone <your-repository-url> ~/guardian-bridge
    sudo mv ~/guardian-bridge /opt/GuardianBridge
    ```
2.  **Create data directories and set ownership:**
    ```bash
    sudo mkdir -p /opt/GuardianBridge/data
    sudo chown -R pi:pi /opt/GuardianBridge 
    cd /opt/GuardianBridge
    ```
    *Replace `pi:pi` with your user and group if different.*
3.  **Install Python dependencies:**
    ```bash
    pip3 install -r requirements.txt
    ```
    *The `requirements.txt` file is included in the repository root and lists all Python dependencies.*
4.  **Use a virtual environment (recommended; all services, cron jobs and scripts below run from `/opt/GuardianBridge/.venv`):**
    ```bash
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    ```

### Step 2: Install Web Admin Panel

1.  **Install a web server if you don't have one:**
    ```bash
    sudo apt-get update
    sudo apt-get install apache2 php libapache2-mod-php php-sqlite3 -y
    ```
    *If you use Nginx, install `php-fpm` and `php-sqlite3` instead.*
2.  **Place the web panel files in the web root:**
    ```bash
    sudo cp /opt/GuardianBridge/www/map.php /var/www/html/map.php
    sudo cp /opt/GuardianBridge/www/mop.php /var/www/html/mop.php
    sudo cp /opt/GuardianBridge/www/db.php /var/www/html/db.php
    sudo cp -r /opt/GuardianBridge/www/map-items /var/www/html/map-items
    ```
    *`map.php` and `mop.php` both require `db.php` and `/map-items/*` to exist in the same web root. If desired, make MAP the default page with `sudo ln -sf /var/www/html/map.php /var/www/html/index.php`.*
3.  **Set crucial file permissions for dispatcher + web server:** This is the most critical step. The dispatcher service user and web server user (`www-data`) must share write access.
    ```bash
    sudo usermod -a -G www-data pi
    sudo chown -R pi:www-data /opt/GuardianBridge
    sudo find /opt/GuardianBridge -type d -exec chmod 775 {} \;
    sudo find /opt/GuardianBridge -type f -exec chmod 664 {} \;
    sudo chmod 2770 /opt/GuardianBridge/data
    ```
    *`data/` holds the database with members' contact details: `2770` keeps other local accounts out. The web server group also needs write access to `/opt/GuardianBridge` itself, because MAP saves `.env` by writing a new file and swapping it in.*
    *Replace `pi` with the same Linux user that will run `guardianbridge.service` (`[Service] User=` in Step 4). Mixing writers (for example `root` + service user) can cause `sqlite3.OperationalError: attempt to write a readonly database`.*
    **A system reboot or logging out and back in** is required for the group change to take effect.
4.  **SQLite database files:** The admin panel reads `data/guardianbridge.db`. Ensure the web server can read this file and the WAL/SHM sidecar files (`guardianbridge.db-wal`, `guardianbridge.db-shm`) created at runtime. Do not run weather/email cron jobs as `root`; mixed DB writers can trigger `sqlite3.OperationalError: attempt to write a readonly database`.
5.  **Recommended file permissions (after first run creates the DB):**
    ```bash
    sudo chown pi:www-data /opt/GuardianBridge/.env /opt/GuardianBridge/data/guardianbridge.db
    sudo chmod 660 /opt/GuardianBridge/.env
    sudo chmod 664 /opt/GuardianBridge/data/guardianbridge.db
    ```
    *Replace `pi` with your user if different. The Settings tab requires the web server group to read/write `.env`.*

### Step 3: Configure the System

1.  **Create the `.env` file from the template:** `cp .env.example .env`
2.  **Edit the `.env` file** (`nano .env`) with your specific details (GPS coordinates, email credentials, etc.). You can also edit this later from the Admin Panel's "Settings" tab.
    *Outgoing email now uses SMTP settings (`SMTP_SERVER`, `SMTP_PORT`) and incoming email uses IMAP (`IMAP_SERVER`, `IMAP_PORT`).*
3.  **Set a secure Admin Password:**
      * Generate a password hash (example): `php -r "echo password_hash('YourNewPassword', PASSWORD_DEFAULT) . PHP_EOL;"`
      * In `.env`, set `ADMIN_USERNAME` and `ADMIN_PASSWORD_HASH` to your desired values.
      * Restart the dispatcher service after updating `.env`.
4.  **SQLite database initialization:** On first run, `guardianbridge.db` is created automatically if it does not exist.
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

### Step 4: Enable and Start Services

1.  **Create and enable the dispatcher service.** Create the file `sudo nano /etc/systemd/system/guardianbridge.service` with the following content:
    ```bash
    [Unit]
    Description=Meshtastic Dispatcher Service
    After=network.target
    
    [Service]
    Type=simple
    User=pi
    Group=pi
    WorkingDirectory=/opt/GuardianBridge
    ExecStart=/opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/meshtastic_dispatcher.py
    UMask=0002
    Restart=always
    RestartSec=5
    
    [Install]
    WantedBy=multi-user.target
    ```
    Then add the reliability and watchdog settings (always restart, never give up while the radio is unplugged, restart if the dispatcher hangs):
    ```bash
    sudo mkdir -p /etc/systemd/system/guardianbridge.service.d
    sudo cp /opt/GuardianBridge/scripts/systemd/guardianbridge-reliability.conf /etc/systemd/system/guardianbridge.service.d/10-reliability.conf
    sudo cp /opt/GuardianBridge/scripts/systemd/guardianbridge-watchdog.conf /etc/systemd/system/guardianbridge.service.d/30-watchdog.conf
    ```
2.  **Enable and start the service:**
    ```bash
    sudo systemctl daemon-reload
    sudo systemctl enable guardianbridge.service
    sudo systemctl start guardianbridge.service
    ```
3.  **Set up Cron Jobs** for periodic tasks in the same user as the dispatcher service (`User=` in the unit above):
    ```bash
    SERVICE_USER="$(systemctl show guardianbridge.service -p User --value)"
    sudo -u "$SERVICE_USER" crontab -e
    
    # Fetch weather data every 5 minutes
    */5 * * * * umask 0002; /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/weather_fetcher.py >> /opt/GuardianBridge/data/cron.log 2>&1
    
    # Process incoming and outgoing emails every 5 minutes
    */5 * * * * umask 0002; /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/email_processor.py >> /opt/GuardianBridge/data/cron.log 2>&1
    ```
    *Do not place these two jobs in `root` crontab.*
4.  **Verify startup:**
    ```bash
    sudo journalctl -u guardianbridge.service -f
    ```

### Step 5: Operations and Monitoring

1.  **Validate auto-restart behavior** to confirm systemd will recover the dispatcher:

    ```bash
    systemctl show -p Restart,RestartSec guardianbridge.service
    sudo systemctl kill -s SIGTERM guardianbridge.service
    systemctl is-active guardianbridge.service
    ```

2.  **Run the health check** (optionally with auto-restart):

    ```bash
    /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/healthcheck_guardianbridge.py --max-age-seconds 120
    /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/healthcheck_guardianbridge.py --max-age-seconds 120 --restart
    ```

3.  **Schedule backups** for `guardianbridge.db` and `data/`:

    ```bash
    /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/backup_guardianbridge.py
    ```

    Example cron (nightly at 02:15):

    ```bash
    15 2 * * * /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/backup_guardianbridge.py >> /opt/GuardianBridge/data/backup.log 2>&1
    ls -lh /opt/GuardianBridge/AutoBackUp/guardianbridge_db_*.db | head -n 3
    ```

4.  **Clear runtime data safely** (for demos, mock resets, or fresh start):

    ```bash
    SERVICE_USER="$(systemctl show guardianbridge.service -p User --value)"
    sudo systemctl stop guardianbridge.service
    sudo -u "$SERVICE_USER" /opt/GuardianBridge/scripts/clear_all_data.sh --dry-run
    sudo -u "$SERVICE_USER" /opt/GuardianBridge/scripts/clear_all_data.sh --yes
    sudo systemctl start guardianbridge.service
    ```

    Optional (skip backup):
    ```bash
    sudo -u "$SERVICE_USER" /opt/GuardianBridge/scripts/clear_all_data.sh --no-backup --yes
    ```

    *Do not run the clear script as `root` unless you immediately repair ownership afterwards.*

5.  **Run release preflight** (recommended gate before production deploy):

    ```bash
    /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/pre_release_preflight.py
    ```

    Notes:
    - Exit code `0`: ready (or warnings allowed with `--warnings-ok`)
    - Exit code `1`: warnings present
    - Exit code `2`: hard failure

6.  **Build a release artifact** (code snapshot + checksum + manifest):

    ```bash
    /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/build_release_artifact.py
    ls -lh /opt/GuardianBridge/releases/
    ```

7.  **One-command rollback** (restore latest DB backup and restart service):

    ```bash
    /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/rollback_guardianbridge.py --yes
    ```

    Optional:
    ```bash
    /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/rollback_guardianbridge.py --list-backups
    /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/rollback_guardianbridge.py --backup-file /opt/GuardianBridge/AutoBackUp/guardianbridge_db_YYYYMMDD_HHMMSS.db --yes
    ```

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

The tests need no radio. Run them with the project's own Python, from `/opt/GuardianBridge`:
```bash
cd /opt/GuardianBridge && .venv/bin/python -m unittest discover -v
```
`tests/test_real_meshtastic_api.py` also checks the code against the installed meshtastic library, so run the tests after upgrading it.

## 7\. User & Admin Guides

### End-User Guide (Commands Sent from a Radio)

Every command below is sent as a **direct message to the gateway node** (in the Meshtastic app, open the gateway in the node list and message it). Messages on the shared channel are not commands.

**How commands are read**

* Upper or lower case does not matter: `SOS`, `sos` and `Sos` are the same.
* The command word can be followed by `/`, `,` or a space: `name/Alice`, `name,Alice` and `name Alice` all work. Commands with several parts use `/` or `,` between the parts (`phone/1/555-0101` or `phone,1,555-0101`). Spaces after a separator are fine.
* Replies from the gateway start with the bot prefix. Commands that only change a setting (`name`, `unsubscribe`, `alerts`/`weather`/`forecasts on|off`, a sent `email` or `tagsend`) **give no reply when they work**: send `status` to check. A reply only comes if something was wrong.
* A message that is not a command gets no reply, unless you are in group mode (`tagin`) or stock mode (`stock`); see below.
* Send one command at a time: a second command within 1 second, or more than 8 in 30 seconds, is ignored (`COMMAND_COOLDOWN_SECONDS`, `COMMAND_BURST_LIMIT`, `COMMAND_BURST_WINDOW_SECONDS`). **SOS, CLEAR, ACK, RESPONDING and OK/Y/YES are never limited.**
* *Admin only* means the sender must have the `ADMIN` tag (MAP > Users). Anyone else gets "Access Denied."
* Times below are the defaults; each can be changed in MAP > Settings.

#### Emergency (SOS)

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `SOS [message]` | `SOS tree on the house, need help getting out` | General emergency. Everything after `SOS` is your message (`SOS: fire` and `sos fire` work too). It goes to the responders tagged `SOS` with your name, phone, address and last known position with a map link. The gateway also asks your radio for a fresh position and passes it on when it arrives. You get a confirmation, then a message each time a responder acknowledges or is on the way. If nobody tagged for that type has been heard recently, it goes to all SOS responders and admins; if nobody at all can be reached, to the whole network. Sending `SOS` again while yours is active **updates** it: your new message goes to the responders, and it counts as a check-in. |
| `SOSM [message]` | `SOSM fell on the stairs, ankle hurt` | Medical emergency: as `SOS`, sent to responders tagged `SOSM`. |
| `SOSF [message]` | `SOSF smoke from the shed` | Fire: as `SOS`, sent to responders tagged `SOSF`. |
| `SOSP [message]` | `SOSP someone trying car doors on Elm St` | Police / security: as `SOS`, sent to responders tagged `SOSP`. |
| `CLEAR`, `CANCEL` or `SAFE` | `SAFE` | Ends **your** active SOS when you are safe. Responders are told to stand down. If you have no active SOS: "You have no active alert to clear." |
| `Y`, `YES` or `OK` | `Y` | Check-in answer. While your SOS is active and you have sent nothing for 5 minutes, the gateway asks "[CHECK-IN] Are you OK? Please reply Y if you are." After 3 unanswered check-ins, responders are told you are **UNRESPONSIVE**. Any reply (or a new SOS message) resets this. Outside an SOS, `OK` answers a welfare check (see below). |
| `ACK [n]` | `ACK` or `ACK 2` | For responders: "I have seen this SOS." It is logged, and the person in trouble is told you acknowledged. If several SOS are active, the gateway replies with a numbered list: answer `ACK 2` for the second one. If nobody acknowledges or responds within 5 minutes, the SOS is sent to the whole network. |
| `RESPONDING [n]` | `RESPONDING` or `RESPONDING 2` | For responders: "I am on my way." The person in trouble and the other responders are told. With several active SOS, use the number from the list, as for `ACK`. |
| `active` or `alertstatus` | `active` | Lists every active SOS: type, who sent it and who is responding. "No active SOS alerts at this time." if none. |
| `SOS TEST` | `SOS TEST` (also `SOSM TEST`, `SOS DRILL`) | **Anyone:** tests your link. The gateway answers "SOS test OK: the gateway heard you" and how many responders a real SOS of that type would reach. Nobody is alerted. **Admins:** runs a full SOS drill. Every message is marked [TEST]; only responders and admins are messaged (never the public), and no SOS marker appears on the map. End it with `CLEAR` (it ends by itself after 30 minutes); the admin then gets the drill result: who answered, how fast, and who did not. |

#### Welfare check (after a disaster)

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `OK`, `Y` or `YES` | `OK` | Your answer to a welfare check ("are you OK?"): you are marked safe. |
| `HELP` or `HELP ME` | `HELP` | During a welfare check: you are marked as needing help and **an SOS is raised for you**. At any other time, `help` shows the command list. |
| `welfare start [question]` | `welfare start Storm check: are you OK?` | *Admin only.* Asks every subscriber (except you) the question, or "Welfare check: are you OK? Reply OK if you are safe, or HELP if you need help." if you give none. If your question does not mention OK, that instruction is added. People who have not answered after 30 minutes get one reminder. Answers appear in MAP > Welfare. |
| `welfare status` or `welfare` | `welfare status` | *Admin only.* Counts so far: OK, need help, no answer, with names. With no check open, the result of the last one. |
| `welfare end` | `welfare end` (also `welfare stop`, `welfare close`) | *Admin only.* Closes the check; admins get the summary by mesh and email. |

#### Joining and your details

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `subscribe` | `subscribe` | Registers you with the gateway, with weather alerts, current weather and daily forecasts turned on. The reply asks for your name, phone and address. Setting your name, phone or address also registers you. |
| `name/<name>` | `name/Alice` | Your name as responders and the panels see it. **One word only**: only the first word is kept (`name/Alice Smith` saves "Alice"); MAP > Users can hold a full name. No reply. |
| `phone/<1 or 2>/<number>` | `phone/1/555-0101` or `phone/2/555-0199` | Sets phone 1 or phone 2 (responders call these). Reply: "Phone 1 set successfully." |
| `address/<street>, <city>, <ST ZIP>` | `address/123 Main St, Anytown, LA 70001` | Your home address, so responders can find you. The four parts can also be separated with `\|`: `address/123 Main St\|Anytown\|LA\|70001`. Reply: "Address set." |
| `status` | `status` | Shows your name, whether alerts, weather and forecasts are on, and your tags (for example `SOSM` if you are a medical responder). |
| `unsubscribe` | `unsubscribe` | **Removes you from the gateway entirely**: your name, phones, address, tags and settings are deleted and you get no more messages. To stop only some messages, use `alerts off`, `weather off` or `forecasts off` instead. No reply. |

#### Weather and information

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `wx` | `wx` | The forecast for now (or the next period). |
| `hello` or `hi` | `hello` | Gateway name and version, local time, current weather and the forecast. |
| `gateway` or `gw` | `gateway` | Is the gateway working? Radio OK or problem, internet up or down, NOAA weather radio receiver (on, off, no dongle, or "hears no station (antenna?)"), number of weather alerts and active SOS, and the first two alert headlines. If the internet is down it adds that email is queued and SOS and mesh messages still work. |
| `help` or `?` | `?` | The command list. On slow radio presets (LONG_SLOW and similar) a one-message summary to save airtime. |
| `? more` | `? more` (also `? all`, `? full`) | The full command list on any preset. |
| `alerts on` / `alerts off` | `alerts off` | Severe weather alerts (from NWS and, without internet, from the NOAA weather radio receiver). Needs `subscribe` first. No reply. |
| `suppress` | `suppress` | Stops the **repeats** of the weather alerts in effect now, for you only. New alerts still come, and you get one message when a suppressed alert ends. |
| `unsuppress` | `unsuppress` | Turns those repeats back on. |
| `weather on` / `weather off` | `weather off` | The regular current-weather messages. Needs `subscribe` first. No reply. |
| `forecasts on` / `forecasts off` | `forecasts on` | The scheduled daily forecasts. Needs `subscribe` first. No reply. |

#### Groups

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `tagsend/<groups>/<message>` | `tagsend/CERT MEDICAL/Meeting at 1800` | Sends a message to everyone in one or more groups (several group names separated by spaces). They receive "[CERT, MEDICAL] YourName" and the message. Permanent groups (tags set in MAP > Users) need the **Node Tag Send** permission; temporary groups (see `tagin`) are open to their members. No reply when sent. |
| `tagin/<group>` | `tagin/TEAMUP` | **Group mode:** from now on every ordinary message you send to the gateway goes to that group, until `tagout`. Commands still work as usual. For a permanent tag (or a name starting with SOS) you must have that tag. Any other name creates or joins a **temporary group**: 2 to 32 letters, digits, `_` or `-`; it is deleted after 14 days with no messages. |
| `tagout` | `tagout` | Leaves group mode (and the temporary group); your messages are normal again. |
| `tagshut/<group>` | `tagshut/TEAMUP` | *Admin only.* Locks a temporary group: nobody can join or send to it until it is reopened. |
| `tagopen/<group>` | `tagopen/TEAMUP` | *Admin only.* Reopens a locked temporary group. |
| `tagkill/<group>` | `tagkill/TEAMUP` | *Admin only.* Deletes a temporary group at once and takes everyone out of it. |

#### Email

| Command | Example | What it does and how to use it |
| :--- | :--- | :--- |
| `email/<to>/<subject>/<message>` | `email/friend@example.com/Status/We are safe at the shelter` | Sends an email from the gateway. Needs the **Email Send** permission (MAP > Users). The email says it came from you and how to reply; replies come back to your radio. Without internet it waits in the queue and goes when the internet returns. Very long messages are shortened (`MAX_EMAIL_BODY_LEN`; you are told). No reply when queued. |
| `block/<address>` | `block/spam@example.com` | *Admin only.* Emails from this address are no longer passed to the mesh. `block` alone lists the blocked addresses. |
| `unblock/<address>` | `unblock/spam@example.com` | *Admin only.* Takes an address off the block list. |

#### Community stock (sharing supplies)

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


### Authorized User Guide (Using Email Features)

#### Sending a Message to a Mesh User (Email Relay)

To send a message from your email account to a specific user on the Meshtastic network, compose a new email and include the user's Node ID or registered name in the subject line.

  * **To:** `your-gateway-email@example.com`
  * **Subject:** `For !a1b2c3d4, Meeting Update`
  * The body of your email will be delivered to the user.

#### Sending a Message to a Tag Group

To send a message to a group of users based on their assigned tags, compose a new email with the word `Tag` followed by the tag names in the subject line.

  * **To:** `your-gateway-email@example.com`
  * **Subject:** `Tag CERT MEDICAL`
  * The body of your email will be delivered to all users with either the `CERT` or `MEDICAL` tag. You will receive an email confirming that your message was relayed.

#### Sending a Network-Wide Broadcast (Admins Only)

If you have been granted broadcast permission, you can send a message to all users on the network directly from your email client.

  * **To:** `your-gateway-email@example.com`
  * **Standard Broadcast Subject:** `Broadcast`
  * **Alert Broadcast Subject:** `!broadcast` or `broadcast!` (This prepends an audible bell character to the message).
  * The body of your email will be sent to every node. You will receive an email confirming that your broadcast was sent or informing you if you are not authorized.

## 8\. System Architecture

The system's stability comes from its modular design, where tasks are separated into distinct, independent scripts. SQLite is the primary state and queue backbone, which helps isolate faults in one subsystem (like email fetching) from crashing another.

For a developer-focused module map and data flow notes, see `Docs/ARCHITECTURE.md`.

  * **`meshtastic_dispatcher.py`**: The core service that runs persistently. It listens for commands from users, sends messages, manages all scheduled broadcasts (weather, alerts, custom), and processes queued command jobs from SQLite (`command_jobs`) with retries/leases. It also handles SOS alerts, requests location updates, and retries failed direct messages from a queue.
  * **`weather_fetcher.py`**: A cron job that fetches data from the NWS API (current conditions, forecasts, alerts) and saves it to JSON files in the `data/` directory for the dispatcher to read and display.
  * **`noaa_audio.py`**: Live audio for the Weather radio button. The receiver passes `rtl_fm`'s audio through it to `multimon-ng` (alerts first, never delayed) and, only while someone listens, to `ffmpeg` (MP3) and a Unix socket `data/noaa_audio.sock`, which `map-items/api_noaa_audio.php` streams to signed-in browsers.
  * **`noaa_same_receiver.py`**: The NOAA Weather Radio receiver service (`guardianbridge-noaa`). It finds or uses the configured station, decodes SAME alerts with `rtl_fm` and `multimon-ng`, and writes `data/same_alerts.json` and `data/same_receiver_status.json`. It re-reads its settings from `.env` every 10 seconds.
  * **`email_processor.py`**: A cron job that handles both sending and receiving emails. It reads outgoing requests from the SQLite `outgoing_emails` table and enqueues incoming relay/broadcast work as SQLite command jobs for the dispatcher. It uses a 4-tier logic to find the intended mesh recipient.
  * **Admin Panel (`map.php`)**: The full web interface. When an admin performs an action like sending a broadcast or a DM, PHP enqueues a command job in SQLite instead of writing command files. It also reads live data from the API endpoints in `www/map-items/` to render the map and node lists.
  * **Mesh Operator Panel (`mop.php`)**: An operator-focused console that consumes the same API endpoints for live map/node data and emphasizes rapid response workflows (SOS banner, persistent SOS popup, compact overlays).
  * **The `data/` Directory**: This folder stores runtime files and state. SQLite (`guardianbridge.db`) is the primary queue/state store.

## 9\. File Structure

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
    |-- dispatcher_status.json# Health status for the web panel
    `-- *.lastrun             # Files indicating cron jobs ran
```
## 10\. Troubleshooting

  * **Gateway is not responding**: Check the service status with `sudo systemctl status guardianbridge.service`. Look at the logs with `journalctl -u guardianbridge.service -f` for errors. Ensure the Meshtastic device is powered and connected.
  * **Weather is not updating**: Run `sudo -u <service user> /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/weather_fetcher.py` manually and check for errors. Check that the `data/weather_fetcher.lastrun` file has a recent timestamp. Ensure your `LATITUDE` and `LONGITUDE` in the `.env` file are correct.
  * **Emails are not being sent/received**: Run `sudo -u <service user> /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/email_processor.py` manually. Check for authentication errors and ensure you are using a correct App Password for Gmail. Check the `data/email_processor.lastrun` file timestamp.
  * **Broadcast email failed**: If you receive a rejection email, check the subscriber record in `guardianbridge.db` (the `subscribers` table) to ensure your email address is listed and the `"emailbroadcast": true` flag is set. You can also verify this in the Admin Panel.
  * **Admin Panel shows "failed to write" or "not readable" errors**: This is almost always a file permissions issue. Ensure the web server user (`www-data`) and dispatcher user both have write access to `/opt/GuardianBridge/data` and `guardianbridge.db`.
  * **`attempt to write a readonly database` appears in logs**: This is usually ownership or mixed-writer drift after maintenance/reset. Ensure `weather_fetcher.py` and `email_processor.py` run in the dispatcher service user's crontab (not `root`) and repair `data/` ownership:
    ```bash
    SERVICE_USER="$(systemctl show guardianbridge.service -p User --value)"
    sudo systemctl stop guardianbridge.service
    sudo mkdir -p /opt/GuardianBridge/data/commands
    sudo chown -R "$SERVICE_USER":www-data /opt/GuardianBridge/data
    sudo chmod 2770 /opt/GuardianBridge/data /opt/GuardianBridge/data/commands
    sudo find /opt/GuardianBridge/data -type f -exec chmod 664 {} \;
    sudo rm -f /opt/GuardianBridge/data/guardianbridge.db-wal /opt/GuardianBridge/data/guardianbridge.db-shm
    sudo systemctl start guardianbridge.service
    sudo -u "$SERVICE_USER" crontab -l
    sudo crontab -l | egrep 'weather_fetcher|email_processor' || true
    ```
  * **A user is blocked/unblocked, but it doesn't take effect immediately**: The dispatcher reloads subscribers automatically (about every 30 seconds). If needed, force an immediate apply with `sudo systemctl restart guardianbridge.service`.
  * **Settings changed in panel but not taking effect**: You must restart the main dispatcher service after saving changes to the `.env` file: `sudo systemctl restart guardianbridge.service`. NOAA Weather Radio receiver settings (station Auto/Manual, frequency) are the exception: they apply within about 10 seconds without a restart.
  * **SOS alert not clearing or not being received by responders**: Verify the node's `sos` status in the `node_status` table and the SOS entries in the `sos_log` table inside `guardianbridge.db`. Ensure responders have the correct tags assigned in the `subscribers` table. Check dispatcher logs for errors during SOS processing or message sending. If an admin clear command was used, verify it was queued and processed in SQLite `command_jobs`.


**What the panels show when the internet is down**: the Internet and Email lights turn red, the readiness card says since when and that SOS and the mesh still work (email waits in the queue), and the NOAA receiver keeps alerts coming in by radio.

![Lights with internet down](Docs/Images/v1.6/close-lights-internetdown.png)
*Internet DOWN and Email Failing; everything that does not need the internet stays green.*

![Readiness card with internet down](Docs/Images/v1.6/close-readiness-internetdown.png)
*The readiness card while the internet is down.*

## 11\. Project Roadmap

This project is in active development. Future enhancements being considered include:

  * **Canned Status Messages**: Implementing quick commands for users to broadcast their status (e.g., "I'm OK," "Need Assistance," "Have Supplies") for rapid community check-ins during an emergency.

## 12\. Appendix: Screenshots

Screenshots of v1.6 "Vigil" taken from a demo gateway: every member, node ID, phone number and message is made up, and positions are masked (the map shows no real place).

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

## 13\. License

GuardianBridge v1.6 "Vigil". Copyright (C) 2025-2026 Robert Kolbasowski.

GuardianBridge is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. It is distributed in the hope that it will be
useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the full license text in [`LICENSE`](LICENSE).
