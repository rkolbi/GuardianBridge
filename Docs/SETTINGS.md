# GuardianBridge settings reference

Every setting lives in `/opt/GuardianBridge/.env` as `NAME=value`, one per line. **MAP > Settings** edits the ones marked *MAP*. Change anything else in the file itself, for example with `sudo nano /opt/GuardianBridge/.env`. Omitted settings generally use the defaults below. Some values are clamped or normalized; blank values may disable a schedule or select automatic behaviour. See the individual setting descriptions.

After changing `.env` by hand, restart the dispatcher (MAP > Settings > **Restart dispatcher**, or `sudo systemctl restart guardianbridge`). Check for an active SOS first. Cron jobs pick the change up on their next run, and the NOAA receiver re-reads its own settings by itself.

Yes/no settings accept `True`/`False`, `1`/`0` or `yes`/`no`. Times are 24-hour `HH:MM` in the gateway's time zone.

## Setting formats

Boolean settings accept `true`, `1`, `yes`, `on` and `t` for true, and
`false`, `0`, `no`, `off` and `f` for false, ignoring case and surrounding spaces.
Unrecognized values use the default and produce a warning. Invalid numbers also
use the default with a warning. Weather broadcast intervals must be at least
one minute; smaller values are set to one. Forecast times use 24-hour HH:MM;
blank or invalid times are skipped, with a warning for invalid values.

## Location and identity

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `LATITUDE`, `LONGITUDE` | 30.0, -90.0 | MAP | Gateway position. Used for weather, the map and finding nearby NOAA stations. Set these for every install. |
| `SERVER_NAME` | GuardianBridge | | Name shown in the reply to `hello` and in admin notices. |
| `SERVER_VERSION` | v1.6.0 | | Version shown in the reply to `hello`. |
| `LOG_LEVEL` | INFO | MAP | Log detail: `DEBUG`, `INFO`, `WARNING` or `ERROR`. |

## Panel sign-in and screens

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `ADMIN_USERNAME` | (none) | | MAP sign-in name. The installer sets it. |
| `ADMIN_PASSWORD_HASH` | (none) | | PHP `password_hash()` value for the MAP password. The installer sets it; to change the password, generate a new hash (MAP > Settings shows the command, `printf '%s' "$GB_PASSWORD" | php -r 'echo password_hash(stream_get_contents(STDIN), PASSWORD_DEFAULT), PHP_EOL;'`) and replace this value in `.env`. MAP has no form that changes it. |
| `POLLING_INTERVAL_MS` | 5000 | MAP | How often MAP and MOP fetch status and the map, in milliseconds (minimum 1000). |
| `CHAT_POLLING_INTERVAL_MS` | 1000 | MAP | How often the chat view checks for new messages, in milliseconds (minimum 500). |
| `STALE_NODE_MINUTES` | 120 | MAP | A radio not heard for this long is shown as stale. |
| `AUDIT_RETENTION_DAYS` | 90 | MAP | Audit log rows older than this are deleted. 0 keeps them regardless of age. |
| `AUDIT_MAX_ROWS` | 50000 | MAP | The audit log keeps at most this many rows. 0 means no limit. |

## Radio and message flow

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `MESHTASTIC_PORT` | auto | MAP | Serial device of the gateway radio, such as `/dev/ttyUSB0`. Blank or `None` finds it automatically. |
| `MAX_MESH_TEXT_LEN` | 180 | | Longest command reply sent in one mesh message, in bytes. Longer replies are split across messages. |
| `MIN_SEND_INTERVAL_SECONDS` | 0.6 | MAP | Minimum gap between messages the gateway transmits (minimum 0.1). Lower is faster but crowds the channel. |
| `COMMAND_BURST_LIMIT` | 8 | MAP | Commands one radio may send within the burst window. 0 turns the limit off. HELP replies to welfare checks and SOS are never limited. |
| `COMMAND_BURST_WINDOW_SECONDS` | 30 | MAP | Length of that window. |
| `COMMAND_COOLDOWN_SECONDS` | 1.0 | MAP | Minimum gap between accepted commands from one radio. 0 turns it off. |
| `COMMAND_RECEIPT_TTL_HOURS` | 72 | | How long a handled command is remembered, so a repeated copy from the mesh is not acted on twice. |
| `RADIO_MAX_CONSECUTIVE_SEND_FAILURES` | 5 | | Send errors in a row before the dispatcher restarts itself to reconnect the radio. |
| `RADIO_SILENT_PROBE_HOURS` | 2 | | If no other radio has been heard for this long, the gateway pings up to 2 subscribers' radios. If none answers within 10 minutes, admins are told the radio may not be receiving. 0 turns the check off. |
| `RADIO_REBOOT_AFTER_BOOT` | 1 | | Reboot the gateway radio once when the dispatcher first starts after the computer boots (within 30 minutes of boot). After a power cut the USB radio cold-starts with the computer, and other radios' delivery confirmations were seen failing until it was rebooted. Adds about 30 s to startup. 0 turns it off. |
| `TEMP_GROUP_TTL_DAYS` | 14 | MAP | Temporary groups (`tagin`) with no activity for this long are removed. |

### Command queue tuning

Leave these at their defaults unless a support conversation says otherwise.

| Setting | Default | What it does |
|---|---|---|
| `COMMAND_JOB_MAX_ATTEMPTS` | 5 | Tries before a queued panel or email job moves to the dead-letter list (MAP > Actions). |
| `COMMAND_JOB_LEASE_SECONDS` | 30 | How long a worker may hold a job before another may take it over. |
| `COMMAND_JOB_RETRY_BASE_SECONDS` | 2 | First retry delay; it doubles on each try. |
| `COMMAND_JOB_RETRY_MAX_SECONDS` | 300 | Longest retry delay. |
| `COMMAND_JOB_BATCH_SIZE` | 20 | Jobs handled per pass. |
| `COMMAND_JOB_POLL_SECONDS` | 0.5 | How often the queue is checked. |
| `COMMAND_JOB_RETENTION_HOURS` | 168 | Finished jobs are kept this long for the audit trail. |
| `COMMAND_QUEUE_WAIT_WARN_MS` | 1500 | Log a warning when a command waits longer than this before it is handled. |
| `COMMAND_HANDLER_WARN_MS` | 2500 | Log a warning when handling one command takes longer than this. |
| `SEND_QUEUE_WAIT_WARN_MS` | 3000 | Log a warning when a message waits longer than this to be transmitted. |
| `SEND_EXEC_WARN_MS` | 2000 | Log a warning when handing one message to the radio takes longer than this. |

## SOS

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `SOS_ACK_TIMEOUT_MINS` | 5 | MAP | If no tagged responder acknowledges an SOS within this time, it goes network-wide. |
| `SOS_CHECKIN_INTERVAL_MINS` | 5 | MAP | How often a person with an active SOS is asked to check in. |
| `SOS_CHECKIN_MAX_ATTEMPTS` | 3 | MAP | Unanswered check-ins before the person is marked unresponsive. |
| `SOS_RESPONDER_STALE_HOURS` | 6 | | A responder whose radio has not been heard for this long counts as unreachable. If all responders for an SOS are unreachable, it goes network-wide at once. 0 turns this off. |
| `SOS_DRILL_MAX_MINS` | 30 | | An admin's `SOS TEST` drill ends by itself after this long. |
| `PUBLIC_CHANNEL_SOS_ENABLED` | False | MAP | Treat SOS sent on the public channel (not as a DM to the gateway) as real. |
| `SOS_EMAIL_ENABLED`, `SOSM_EMAIL_ENABLED`, `SOSF_EMAIL_ENABLED`, `SOSP_EMAIL_ENABLED` | False | MAP | Email the matching list below when that type of SOS (general, medical, fire, police) starts. |
| `SOS_EMAIL_RECIPIENTS`, `SOSM_EMAIL_RECIPIENTS`, `SOSF_EMAIL_RECIPIENTS`, `SOSP_EMAIL_RECIPIENTS` | (none) | MAP | Comma-separated addresses for each SOS type. |

## Welfare checks

| Setting | Default | What it does |
|---|---|---|
| `WELFARE_REMIND_MINS` | 30 | Remind people who have not answered a welfare check after this many minutes. 0 sends no reminder. |
| `WELFARE_AUTO_CLOSE_HOURS` | 24 | A welfare check closes by itself after this many hours. |
| `SAFETY_TIMER_REMIND_MINS` | 10 | Safety timer (`timer <min>`): remind the member this many minutes before it runs out. 0 sends no reminder. |
| `SAFETY_TIMER_SOS_AFTER_MINS` | 15 | Raise an SOS for the member this many minutes after their safety timer ran out with no `back`. 0 = only the admin notice. |

## Weather (internet)

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `WEATHER_ALERT_INTERVAL_MINS` | 15 | MAP | How often an ongoing alert is sent again. |
| `WEATHER_UPDATE_INTERVAL_MINS` | 30 | MAP | How often current conditions are broadcast. |
| `WEATHER_DATA_MAX_AGE_MINUTES` | 120 | MAP | The weather fetcher skips a station's reading older than this and tries the next station (`WEATHER_MAX_STATIONS`); the panels mark weather data older than this as stale. Separately, the dispatcher labels an observation older than two hours with its observation time ("Last reading: … (as of 9:00 AM)"). |
| `WEATHER_MAX_STATIONS` | 5 | | Nearest NWS observation stations tried, in order, each run. |
| `WEATHER_STATION_REPORTS` | True | | Also read each station's raw report (METAR) from NWS, which has a new reading minutes after the station sends it; api.weather.gov can be an hour or more behind. The newer reading is used. |
| `FORECAST_MORNING_SEND_TIME` | 07:00 | MAP | Time of the morning forecast broadcast. Blank sends none. |
| `FORECAST_AFTERNOON_SEND_TIME` | 19:00 | MAP | Time of the evening forecast broadcast. Blank sends none. |
| `SUN_MOON_TIMES` | True | MAP | Sunrise/sunset and moonrise/moonset in the forecast broadcasts (morning: today's; evening: tomorrow's) and the `wx` reply (today's; tomorrow's from 5 PM). Not in the regular current-weather messages. U.S. Naval Observatory yearly tables for `LATITUDE`/`LONGITUDE`, downloaded once a year (next year's in December) into `data/sun_moon.json` and used offline. Restart the dispatcher after changing. |

## NOAA Weather Radio receiver (RTL-SDR)

The receiver is tested with an **RTL-SDR Blog V3** dongle. It tunes one of the seven NOAA Weather Radio channels, **162.400 to 162.550 MHz** in 25 kHz steps; check MAP > Radio for the active value before making a change. MAP edits the receiver settings on the **Radio** tab, NOAA card. Other compatible RTL-SDR dongles may need different gain or frequency correction values.

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `NOAA_SDR_ENABLED` | True | MAP | Decode NOAA Weather Radio alerts when an RTL-SDR is attached. Works without internet. |
| `NOAA_FREQUENCY_MODE` | auto | MAP | `auto` scans and uses the strongest station; `manual` always uses `NOAA_FREQUENCY_MHZ`. |
| `NOAA_FREQUENCY_MHZ` | (none) | MAP | Station frequency for manual mode (162.400 to 162.550). |
| `SAME_FIPS_CODES` | (none) | MAP | Comma-separated SAME location codes to accept, such as `019163`. Blank accepts every alert heard. |
| `FEMA_ALERTS_ENABLED` | True | | Local and state emergency alerts (evacuations, civil emergencies...) from FEMA's public IPAWS feed, for `SAME_FIPS_CODES` (off while that is blank). Needs internet. |
| `NOAA_SDR_GAIN` | automatic | | Fixed receiver gain in dB, for example `30`. Blank lets the dongle choose. Try a value if the station is weak or noisy. |
| `NOAA_SDR_PPM` | 0 | | Frequency correction for the dongle in parts per million. Only needed for a dongle that is off frequency. |
| `NOAA_AUDIO_ENABLED` | True | | Live station audio for the **Weather radio** button in MAP and MOP. |
| `NOAA_SIGNAL_CHECK` | True | | Warn admins when the receiver hears only static for 5 minutes or more (antenna problem). |
| `MESH_URGENT_ALERTS` | critical | | A new life-threatening warning (tornado, severe thunderstorm, flash flood, extreme wind, tsunami, evacuation, civil danger and similar) is preceded by a short notice on Meshtastic's alert port, which phone apps show as an urgent notification; the full alert follows as an ordinary message, as before. `all` = every warning, `off` = no notice. Restart the dispatcher after changing it. |

## Email gateway

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `EMAIL_USER` | (none) | MAP | The gateway's email address. Email relay is off until this and `EMAIL_PASS` are set. |
| `EMAIL_PASS` | (none) | MAP | App password for that account (not the account's main password). |
| `IMAP_SERVER`, `IMAP_PORT` | (none), 993 | MAP | Incoming mail server. |
| `SMTP_SERVER`, `SMTP_PORT` | IMAP server, 587 | MAP | Outgoing mail server. |
| `TRASH_FOLDER_NAME` | Trash | MAP | Mail folder that handled emails are moved to, such as `[Gmail]/Trash`. |
| `MAX_EMAIL_BODY_LEN` | 200 | MAP | Maximum email body length used for relays in both directions; radio payload limits can be smaller. |
| `EMAIL_RATE_LIMIT_MAX` | 6 | MAP | Emails one sender may send within the window. 0 turns the limit off. |
| `EMAIL_RATE_LIMIT_WINDOW_SECONDS` | 300 | MAP | Length of that window. |
| `OUTGOING_EMAIL_QUARANTINE_MAX` | 500 | MAP | Most rows kept in the outgoing email quarantine (emails with an invalid address). |

## Admin notices, connectivity and backups

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `ADMIN_ALERT_EMAILS` | (none) | MAP | Extra addresses for admin notices. Subscribers tagged ADMIN with an email always get them. |
| `ADMIN_HEARTBEAT_TIME` | 08:00 | MAP | Time of the daily "gateway OK" summary. `off` turns it off. |
| `ADMIN_ALERT_COOLDOWN_MINS` | 30 | | The same notice is not repeated within this many minutes. |
| `INTERNET_DOWN_AFTER_MINS` | 10 | | Internet is reported down only after this many minutes of failed checks (rides out short drops). |
| `INTERNET_UP_AFTER_MINS` | 3 | | Internet is reported back after this many minutes of good checks. |
| `DISK_FREE_WARN_PERCENT` | 5 | | Warn admins when free space on the data drive falls below this percentage. |
| `AUTO_BACKUP_INTERVAL_HOURS` | 6 | MAP | Hours between automatic database backups in `AutoBackUp/`. 0 turns them off. |
| `AUTO_BACKUP_RECENT` | 8 | | The newest automatic backups always kept (2 days at one every 6 hours). |
| `AUTO_BACKUP_DAILY_DAYS` | 14 | | Beyond those, the newest backup of each day is kept for this many days; older ones are deleted. 0 keeps only the recent ones. |
| `AUTO_BACKUP_KEEP` | 56 | | Most automatic backups kept, whatever the two settings above allow. 0 means no count limit. |
| `AUTO_BACKUP_MAX_MB` | 500 | | Most space all automatic backups together may use; the oldest are deleted first, the newest is always kept. A backup is skipped when it would leave the disk nearly full. 0 means no size limit. |
| `EXTERNAL_BACKUP_DIR` | /mnt/USB/GuardianBridge-backups | | Where the nightly copy to a backup drive goes (`scripts/copy_backups_to_usb.py`). |

## Community stock

| Setting | Default | MAP | What it does |
|---|---|---|---|
| `STOCK_ENABLED` | True | MAP | Turns community stock on or off within about a minute, without a dispatcher restart. When off, the Stock tab and commands disappear; existing listings and reservations are retained for later. |
| `STOCK_RESERVE_HOURS` | 4 | MAP | How long a reservation is held before the item is available again. |
| `STOCK_OFFER_HOURS` | 24 | MAP | How long an offer is listed when the member does not say. |
| `STOCK_NEED_HOURS` | 72 | MAP | How long a request stays open when the member does not say. |
| `STOCK_BORROW_DAYS` | 7 | MAP | Borrowed items are due back this many days after pickup. |
| `STOCK_MODE_TIMEOUT_MINUTES` | 10 | MAP | Stock mode (after sending `STOCK`) ends after this many idle minutes. |
| `STOCK_HISTORY_DAYS` | 90 | | Finished listings (handed over, returned, fulfilled, expired, removed, lost) and their history are deleted this many days after they finished. `0` keeps them. |
| `STOCK_RESTRICTED_WORDS` | (none) | MAP | Comma-separated words that may not be offered or requested. |
