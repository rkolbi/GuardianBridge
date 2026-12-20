# About GuardianBridge 1.6

GuardianBridge connects a local Meshtastic network to incident coordination, weather alerts and optional email. Members communicate with the gateway by radio; administrators use the Mesh Admin Panel (MAP), and operators use the Mesh Operator Panel (MOP). Local mesh messaging and the optional NOAA Weather Radio receiver can continue when internet service is down, as long as the gateway, radios and power are working.

For the complete command list, see [Features and panels](Docs/FEATURES.md). Keep the [radio quick reference](Docs/QUICK_REFERENCE.md) and [operator runbook](Docs/OPERATOR_RUNBOOK.md) available offline.

![MOP operator screen](Docs/Images/v1.6/mop-home.png)
*MOP brings live nodes, incidents and gateway status together for operators.*

![MAP Status](Docs/Images/v1.6/map-status.png)
*MAP shows service health, active alerts and operational readiness.*

## What members can do

- Send direct messages to the gateway to manage their subscription, contact details and group messaging.
- Request help with `SOS`, `SOSM`, `SOSF` or `SOSP`. A repeat updates the current incident. `CLEAR` ends the member's active SOS when they are safe.
- Set a personal safety timer with `timer <minutes> [note]` and answer with `back`. If the timer runs out, admins are notified; after the configured delay, an SOS is raised unless the member has answered. An open SOS requires `CLEAR` when safe.
- Answer an administrator's welfare check with `OK` or `HELP`. HELP opens an SOS for a participant.
- Receive applicable NWS and FEMA IPAWS alerts, and NOAA Weather Radio alerts when the receiver is installed. A matching NOAA Required Weekly Test is sent as a clearly labeled test.
- Offer supplies or help, request items and coordinate pickups through `stock` when community stock is enabled.
- Send and receive email through the gateway when internet and an email account are configured and the member has permission.

Commands are sent as direct messages to the gateway unless public-channel SOS has been deliberately enabled. Delivery depends on radio coverage and available airtime. A radio receipt confirms delivery to a device, not that a person has read or acted on the message. See the [command guide](Docs/FEATURES.md#end-user-guide-commands-sent-from-a-radio) for exact syntax and permissions.

## What responders and operators can do

Responders acknowledge or join an incident with its fixed ID, such as `ACK 42` or `RESPONDING 42` for incident **#42**. The row number in an `active` list is only a display position. MAP and MOP show the sender, last known location, responders and incident history. Both panels also have a **Weather radio** button for monitoring the tuned NOAA Weather Radio station live in the browser. They support welfare checks, scheduled broadcasts, user profiles, live chat and radio management. MOP focuses on the current operational picture; MAP includes configuration and maintenance controls.

The dispatcher requests fresh position data during an SOS, tracks responder acknowledgments and checks in with the sender. It can widen an unanswered alert to subscribers. Operators should verify the sender and incident ID before clearing an alert. The [operator runbook](Docs/OPERATOR_RUNBOOK.md) gives the response procedure.

## How the gateway is organized

| Component | Role |
|---|---|
| Dispatcher (`meshtastic_dispatcher.py`, `dispatcher/`) | Receives mesh traffic, handles commands and incidents, and sends queued messages. |
| Weather fetcher (`weather_fetcher.py`, `fema_alerts.py`) | Updates NWS weather and NWS/FEMA alerts for the dispatcher and panels. Internet is required for fresh data. |
| NOAA receiver (`noaa_same_receiver.py`) | Uses an RTL-SDR dongle (tested with an RTL-SDR Blog V3) to decode local NOAA Weather Radio SAME alerts without internet. NOAA Weather Radio broadcasts on seven channels from 162.400 to 162.550 MHz (25 kHz steps); MAP > Radio shows the station in use. |
| Email processor (`email_processor.py`) | Relays authorized email to and from the mesh when internet is available. |
| SQLite (`data/guardianbridge.db`) | Stores subscriber, incident, stock and queue state. JSON files hold selected status and caches. |
| MAP and MOP (`www/`) | Authenticated browser panels for administrators and operators. |

The services have separate responsibilities. The dispatcher journals important outgoing work and resumes eligible messages after a restart. Radio receipts can be lost, so a retry may deliver a duplicate. The [architecture guide](Docs/ARCHITECTURE.md) describes the data flow and recovery behavior.

## Readiness, privacy and recovery

MAP's health lights and Emergency Readiness card show service status, radio reception, pending delivery and backup evidence. Check the heartbeat time before relying on a displayed green state. The gateway makes local database backups by default every six hours and copies a recovery set to a configured external drive nightly. A daily restore drill checks that recent copies can be read. See the [runbook](Docs/OPERATOR_RUNBOOK.md#8-backups-and-restore) for operator actions and the [rebuild guide](Docs/REBUILD.md) for replacement hardware.

The gateway stores operational messages, contact details, locations and radio channel settings. Protect the server, backup drive, printed reports and channel keys. The web panels require sign-in; radio privacy depends on the channels and devices in use.

## Install or contribute

The [deployment guide](Docs/Guide%20to%20Deploying%20GuardianBridge.md) covers a fresh installation and upgrades. The [settings reference](Docs/SETTINGS.md) explains local configuration, and [release notes](UPDATES.md) record changes. To report a problem or propose a change, read [Contributing](CONTRIBUTING.md).

Screenshots show a demo gateway with fictional member details and masked positions.
