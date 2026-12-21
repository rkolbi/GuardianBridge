#!/usr/bin/env bash
# Install GuardianBridge from a local checkout on a fresh Debian-style host.
# A failed first install can be resumed with --resume.
set -Eeuo pipefail
umask 022

APP_DIR=/opt/GuardianBridge
WEB_ROOT=/var/www
SERVICE_USER=meshweather
STATE_DIR=/var/lib/guardianbridge-installer
STATE_FILE=$STATE_DIR/in-progress
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
SOURCE_DIR=$(dirname -- "$SCRIPT_DIR")
ENV_SOURCE=
NO_START=0
RESUME=0
config_tmp=
cron_tmp=

cleanup() {
    if [[ -n $config_tmp ]]; then rm -f -- "$config_tmp"; fi
    if [[ -n $cron_tmp ]]; then rm -f -- "$cron_tmp"; fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: sudo bash scripts/install_guardianbridge.sh [--env-file FILE] [--no-start] [--resume]

Run this from a reviewed GuardianBridge checkout on a fresh Debian-family
host (Debian, Ubuntu, Raspberry Pi OS, DietPi, Armbian...) with Python 3.11
or newer: a desktop or server PC, a virtual machine, or a single-board
computer such as a Raspberry Pi. It detects the computer first and adapts
(build tools only where needed, advice for the hardware found). It installs apt and pinned Python
dependencies, the app, Apache/PHP panels, systemd units, and scheduled jobs.
The NOAA RTL-SDR receiver, decoder, and browser audio encoder are installed
and enabled by default. The receiver waits if no dongle is attached.

Without --env-file, it prompts for the MAP admin password and gateway location.
The optional file must contain ADMIN_USERNAME, ADMIN_PASSWORD_HASH, LATITUDE,
and LONGITUDE. Email jobs are installed only when email credentials are set.
USB backup jobs require a mounted backup drive and can be added later.

--no-start   Enable services without starting them (connect the radio first).
--resume     Continue a failed install from the same source checkout. Existing
             credentials, database, and backups are preserved.
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '\n==> %s\n' "$*"; }

while (($#)); do
    case "$1" in
        --env-file)
            (($# >= 2)) || die '--env-file requires a path'
            ENV_SOURCE=$2
            shift 2
            ;;
        --with-noaa) shift ;; # accepted for older install commands; now the default
        --no-start) NO_START=1; shift ;;
        --resume) RESUME=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die 'Run as root with sudo.'
[[ -f "$SOURCE_DIR/meshtastic_dispatcher.py" && -f "$SOURCE_DIR/requirements-lock.txt" && -f "$SOURCE_DIR/www/map.php" ]] \
    || die "Incomplete source checkout: $SOURCE_DIR"
[[ ! -L $STATE_DIR && ! -L $STATE_FILE ]] || die 'Installer state must not be a symlink.'
if ((RESUME)); then
    [[ -f $STATE_FILE ]] || die 'No interrupted install marker found. Use the upgrade guide for an existing installation.'
    [[ $(stat -c '%u:%a' -- "$STATE_DIR") == 0:700 && $(stat -c '%u' -- "$STATE_FILE") == 0 ]] \
        || die 'Installer progress marker has unsafe ownership or permissions.'
    [[ $(cat -- "$STATE_FILE") == "$SOURCE_DIR" ]] \
        || die "The interrupted install came from a different source checkout. Rerun from that checkout."
else
    [[ ! -e $STATE_FILE ]] || die 'An interrupted install exists. Rerun this checkout with --resume.'
    [[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists. Use the upgrade guide for an existing installation."
    for path in "$WEB_ROOT/map.php" "$WEB_ROOT/mop.php" "$WEB_ROOT/db.php" "$WEB_ROOT/map-items"; do
        [[ ! -e "$path" ]] || die "Web path already exists: $path"
    done
    # The panels take over Apache's default site and its web root (AllowOverride None,
    # files owned by root). Refuse if other sites already live there.
    if [[ -d $WEB_ROOT ]]; then
        shopt -s nullglob dotglob
        for path in "$WEB_ROOT"/*; do
            [[ $(basename -- "$path") == html ]] && continue
            die "$WEB_ROOT already holds other content ($path). GuardianBridge needs a dedicated web root."
        done
        shopt -u nullglob dotglob
    fi
    [[ ! -e /etc/systemd/system/guardianbridge.service ]] || die 'guardianbridge.service already exists.'
    [[ ! -e /etc/apache2/sites-available/guardianbridge.conf ]] || die 'Apache guardianbridge.conf already exists.'
fi
log 'Checking this computer'
# shellcheck source=scripts/machine_profile.sh
source "$SCRIPT_DIR/machine_profile.sh"
gb_detect_machine
gb_print_machine
if ! command -v apt-get >/dev/null || ((MACHINE_DEBIAN_LIKE == 0)); then
    die "This installer supports Debian-family systems (Debian, Ubuntu, Raspberry Pi OS, DietPi, Armbian). Found: $MACHINE_OS."
fi
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] \
    || die 'This installer requires systemd as the running init system.'
((MACHINE_FREE_MB == 0 || MACHINE_FREE_MB >= 700)) \
    || die "Only $MACHINE_FREE_MB MB free under /opt; the install needs about 700 MB (2 GB recommended)."
gb_print_advice
if ((RESUME)) && [[ -f $APP_DIR/.env ]]; then
    ENV_SOURCE=
fi
if [[ -n $ENV_SOURCE ]]; then
    [[ -r $ENV_SOURCE && -f $ENV_SOURCE ]] || die "Cannot read --env-file: $ENV_SOURCE"
    ENV_SOURCE=$(realpath -- "$ENV_SOURCE")
elif ! ((RESUME)) || [[ ! -f $APP_DIR/.env ]]; then
    [[ -t 0 ]] || die 'Interactive setup needs a terminal. Supply --env-file for unattended installation.'
fi

# Do not change an existing site's Apache configuration.
if [[ -d /etc/apache2/sites-enabled ]]; then
    shopt -s nullglob
    enabled_sites=(/etc/apache2/sites-enabled/*.conf)
    shopt -u nullglob
    for site in "${enabled_sites[@]}"; do
        case $(basename -- "$site") in
            000-default.conf) ;;
            guardianbridge.conf) ((RESUME)) || die "Another Apache site is enabled: $site" ;;
            *) die "Another Apache site is enabled: $site" ;;
        esac
    done
fi

log 'Installing operating-system dependencies'
export DEBIAN_FRONTEND=noninteractive
apt-get update
packages=(
    ca-certificates git curl rsync cron logrotate acl udev kmod
    python3 python3-venv
    sqlite3 apache2 libapache2-mod-php php-cli php-sqlite3
    rtl-sdr multimon-ng ffmpeg
)
# amd64 and arm64 get every pinned Python package ready-made; elsewhere (32-bit ARM, RISC-V...)
# some are compiled, which needs the build tools (several hundred MB, so only where needed).
if ((MACHINE_PREBUILT == 0)); then
    packages+=(python3-dev build-essential pkg-config libffi-dev libssl-dev rustc cargo)
fi
# Keep the clock set from the internet whenever it is reachable (see dispatcher/clock.py).
if [[ -z $MACHINE_TIMESYNC && $MACHINE_KIND != container ]]; then
    packages+=(systemd-timesyncd)
fi
apt-get install -y --no-install-recommends "${packages[@]}"
php -r 'exit(extension_loaded("pdo_sqlite") ? 0 : 1);' || die 'PHP PDO SQLite extension is unavailable.'
for program in rtl_fm multimon-ng ffmpeg; do
    command -v "$program" >/dev/null || die "Required SDR program is missing: $program"
done
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
    || die 'GuardianBridge requires Python 3.11 or newer.'

log 'Preparing the service account and source tree'
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --create-home --user-group "$SERVICE_USER"
fi
getent group www-data >/dev/null || die 'Apache www-data group is missing.'
usermod -a -G dialout,www-data "$SERVICE_USER"
getent group plugdev >/dev/null || groupadd --system plugdev
usermod -a -G plugdev "$SERVICE_USER"
if ! ((RESUME)) && crontab -u "$SERVICE_USER" -l 2>/dev/null | grep -q '[^[:space:]#]'; then
    die "The $SERVICE_USER account already has scheduled jobs; refusing to replace them."
fi
if ! ((RESUME)); then
    install -d -o root -g root -m 0700 "$STATE_DIR"
    chmod 0700 "$STATE_DIR"
    printf '%s\n' "$SOURCE_DIR" > "$STATE_FILE"
    chmod 0600 "$STATE_FILE"
fi
install -d -m 0755 "$APP_DIR"
rsync -a --chown=root:root --chmod=D755,F644 \
    --exclude='/.git/' --exclude='/.venv/' --exclude='/.env' \
    --exclude='/.agents/' --exclude='/.aws/' --exclude='/.codex/' \
    --exclude='/data/' --exclude='/AutoBackUp/' --exclude='/releases/' \
    --exclude='/mock/' --exclude='__pycache__/' --exclude='*.pyc' \
    --exclude='/www/map-items/map-tiles/' \
    "$SOURCE_DIR/" "$APP_DIR/"
chmod 0755 "$APP_DIR/scripts/install_guardianbridge.sh"

log 'Configuring RTL-SDR USB access'
install -m 0644 "$APP_DIR/scripts/udev/99-guardianbridge-rtl-sdr.rules" \
    /etc/udev/rules.d/99-guardianbridge-rtl-sdr.rules
install -m 0644 "$APP_DIR/scripts/modprobe/guardianbridge-rtl-sdr.conf" \
    /etc/modprobe.d/guardianbridge-rtl-sdr.conf
udevadm control --reload-rules
udevadm trigger --subsystem-match=usb --attr-match=idVendor=0bda || true
if [[ -d /sys/module/dvb_usb_rtl28xxu ]] && ! modprobe -r dvb_usb_rtl28xxu; then
    printf 'DVB driver is still using the SDR. Reboot or unplug/replug the dongle after installation.\n' >&2
fi

log 'Installing pinned Python dependencies'
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/python" -m pip install --disable-pip-version-check -r "$APP_DIR/requirements-lock.txt"
"$APP_DIR/.venv/bin/python" -c 'import meshtastic, requests, dotenv, sqlite3'

log 'Configuring GuardianBridge'
if ((RESUME)) && [[ -f $APP_DIR/.env ]]; then
    log 'Keeping existing .env from interrupted install'
elif [[ -n $ENV_SOURCE ]]; then
    install -o "$SERVICE_USER" -g www-data -m 0660 "$ENV_SOURCE" "$APP_DIR/.env"
else
    read -r -p 'MAP administrator username [admin]: ' admin_user
    admin_user=${admin_user:-admin}
    [[ $admin_user =~ ^[A-Za-z0-9_.-]+$ ]] || die 'Admin username may contain letters, digits, _, ., and - only.'
    read -r -p 'Gateway latitude: ' latitude
    read -r -p 'Gateway longitude: ' longitude
    python3 - "$latitude" "$longitude" <<'PY' || die 'Latitude or longitude is invalid.'
import math
import sys
try:
    lat, lon = (float(value) for value in sys.argv[1:3])
    assert math.isfinite(lat) and math.isfinite(lon)
    assert -90 <= lat <= 90 and -180 <= lon <= 180
except (ValueError, AssertionError):
    sys.exit(1)
PY
    read -r -s -p 'New MAP administrator password: ' admin_password
    printf '\n'
    [[ -n $admin_password ]] || die 'Admin password cannot be empty.'
    read -r -s -p 'Confirm MAP password: ' admin_confirm
    printf '\n'
    [[ $admin_password == "$admin_confirm" ]] || die 'Passwords do not match.'
    unset admin_confirm
    admin_hash=$(printf '%s' "$admin_password" | php -r 'echo password_hash(stream_get_contents(STDIN), PASSWORD_DEFAULT);')
    unset admin_password
    [[ -n $admin_hash ]] || die 'Could not hash the admin password.'
    config_tmp=$(mktemp)
    printf 'ADMIN_USERNAME=%s\nADMIN_PASSWORD_HASH=%s\nLATITUDE=%s\nLONGITUDE=%s\n' \
        "$admin_user" "$admin_hash" "$latitude" "$longitude" > "$config_tmp"
    install -o "$SERVICE_USER" -g www-data -m 0660 "$config_tmp" "$APP_DIR/.env"
    rm -f -- "$config_tmp"
    config_tmp=
    unset admin_hash
fi

# Validate without sourcing .env as shell code or printing its secrets.
php -r '
    $values = [];
    foreach (file($argv[1], FILE_IGNORE_NEW_LINES) as $line) {
        if (preg_match("/^([A-Z_]+)=(.*)$/", trim($line), $m)) $values[$m[1]] = $m[2];
    }
    $hash = $values["ADMIN_PASSWORD_HASH"] ?? "";
    $lat = $values["LATITUDE"] ?? "";
    $lon = $values["LONGITUDE"] ?? "";
    if (trim($values["ADMIN_USERNAME"] ?? "") === "" || !password_get_info($hash)["algo"] ||
        !is_numeric($lat) || !is_numeric($lon) || (float)$lat < -90 || (float)$lat > 90 ||
        (float)$lon < -180 || (float)$lon > 180) exit(1);
' "$APP_DIR/.env" || die '.env needs a valid ADMIN_USERNAME, ADMIN_PASSWORD_HASH, LATITUDE, and LONGITUDE.'

chown "$SERVICE_USER":www-data "$APP_DIR"
chmod 2775 "$APP_DIR"
install -d -o "$SERVICE_USER" -g www-data -m 2770 "$APP_DIR/data" "$APP_DIR/AutoBackUp"
install -d -o www-data -g www-data -m 0700 /var/lib/guardianbridge /var/lib/guardianbridge/sessions
(
    cd "$APP_DIR"
    umask 0002
    runuser -u "$SERVICE_USER" -- .venv/bin/python -c 'import gb_db; gb_db.ensure_db()'
)
chmod 0660 "$APP_DIR/data/guardianbridge.db"
[[ $(sqlite3 "$APP_DIR/data/guardianbridge.db" 'PRAGMA integrity_check;') == ok ]] \
    || die 'New GuardianBridge database failed its integrity check.'

log 'Installing the Apache/PHP panels'
rsync -a --chown=root:root --chmod=D755,F644 "$APP_DIR/www/" "$WEB_ROOT/"
install -d -o "$SERVICE_USER" -g www-data -m 2775 "$WEB_ROOT/map-items/map-tiles"
cat > /etc/apache2/sites-available/guardianbridge.conf <<'EOF'
<VirtualHost *:80>
    ServerName localhost
    DocumentRoot /var/www
    DirectoryIndex map.php
    <Directory /var/www>
        Options -Indexes +FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
    <FilesMatch "^\.">
        Require all denied
    </FilesMatch>
</VirtualHost>
EOF
if [[ -e /etc/apache2/sites-enabled/000-default.conf ]]; then
    a2dissite 000-default.conf >/dev/null
fi
a2ensite guardianbridge.conf >/dev/null

# Small computers (a Raspberry Pi has 1-8 GB): each Apache/PHP worker holds about 15-20 MB, and
# Apache's default of 150 workers could use 3 GB under a burst of panel requests. Allow about
# one worker per 80 MB of RAM (10 to 40), and recycle workers so slow leaks cannot build up.
mem_mb=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
workers=$(( mem_mb / 80 ))
(( workers < 10 )) && workers=10
(( workers > 40 )) && workers=40
cat > /etc/apache2/conf-available/guardianbridge-limits.conf <<LIMITS
# Written by install_guardianbridge.sh for a ${mem_mb} MB computer.
<IfModule mpm_prefork_module>
    StartServers            2
    MinSpareServers         2
    MaxSpareServers         4
    MaxRequestWorkers       ${workers}
    MaxConnectionsPerChild  1000
</IfModule>
LIMITS
a2enconf guardianbridge-limits >/dev/null
apache2ctl configtest
systemctl enable --now apache2.service
systemctl reload apache2.service
php -l "$WEB_ROOT/map.php" >/dev/null
php -l "$WEB_ROOT/mop.php" >/dev/null
php -l "$WEB_ROOT/db.php" >/dev/null

log 'Installing systemd services'
cat > /etc/systemd/system/guardianbridge.service <<'EOF'
[Unit]
Description=GuardianBridge dispatcher
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=meshweather
Group=meshweather
SupplementaryGroups=dialout www-data
WorkingDirectory=/opt/GuardianBridge
ExecStart=/opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/meshtastic_dispatcher.py
UMask=0002
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
install -d -m 0755 /etc/systemd/system/guardianbridge.service.d
install -m 0644 "$APP_DIR/scripts/systemd/guardianbridge-reliability.conf" \
    /etc/systemd/system/guardianbridge.service.d/10-reliability.conf
install -m 0644 "$APP_DIR/scripts/systemd/guardianbridge-watchdog.conf" \
    /etc/systemd/system/guardianbridge.service.d/30-watchdog.conf
for name in guardianbridge-restart.service guardianbridge-restart.path \
            guardianbridge-radio-update.service guardianbridge-radio-update.path; do
    install -m 0644 "$APP_DIR/scripts/systemd/$name" "/etc/systemd/system/$name"
done
install -m 0644 "$APP_DIR/scripts/systemd/guardianbridge-noaa.service" \
    /etc/systemd/system/guardianbridge-noaa.service
systemctl daemon-reload
systemd-analyze verify guardianbridge.service guardianbridge-restart.path guardianbridge-radio-update.path guardianbridge-noaa.service

log 'Installing scheduled jobs'
cron_tmp=$(mktemp)
while IFS= read -r line || [[ -n $line ]]; do
    case "$line" in
        *email_processor.py*)
            if grep -Eq '^EMAIL_USER=.+$' "$APP_DIR/.env" &&
               grep -Eq '^EMAIL_PASS=.+$' "$APP_DIR/.env" &&
               grep -Eq '^IMAP_SERVER=.+$' "$APP_DIR/.env" &&
               ! grep -Eq '^(EMAIL_USER=your-email@example.com|EMAIL_PASS=your-app-password|IMAP_SERVER=imap.example.com)$' "$APP_DIR/.env"; then
                printf '%s\n' "$line" >> "$cron_tmp"
            fi
            ;;
        *copy_backups_to_usb.py*|*restore_drill.py*)
            # External backup requires a mounted drive and separate setup.
            ;;
        *) printf '%s\n' "$line" >> "$cron_tmp" ;;
    esac
done < "$APP_DIR/scripts/crontab.meshweather"
if ((RESUME)) && crontab -u "$SERVICE_USER" -l >/dev/null 2>&1; then
    existing_cron=$(mktemp)
    crontab -u "$SERVICE_USER" -l > "$existing_cron"
    if ! cmp -s "$existing_cron" "$cron_tmp"; then
        rm -f -- "$existing_cron"
        die "The $SERVICE_USER crontab differs from this installer; refusing to replace it."
    fi
    rm -f -- "$existing_cron"
else
    crontab -u "$SERVICE_USER" "$cron_tmp"
fi
install -m 0644 "$APP_DIR/scripts/logrotate.guardianbridge" /etc/logrotate.d/guardianbridge
# Keep the system log small on an SD card (and in RAM when the journal is not persistent).
if [[ ! -e /etc/systemd/journald.conf.d/50-guardianbridge.conf ]]; then
    install -d -m 0755 /etc/systemd/journald.conf.d
    printf '%s\n' '# Written by install_guardianbridge.sh: limit the system log size.' '[Journal]' \
        'SystemMaxUse=100M' 'RuntimeMaxUse=32M' 'MaxRetentionSec=1month' \
        > /etc/systemd/journald.conf.d/50-guardianbridge.conf
    systemctl restart systemd-journald.service || true
fi
systemctl enable --now cron.service

if ((NO_START)); then
    systemctl enable guardianbridge.service guardianbridge-restart.path guardianbridge-radio-update.path guardianbridge-noaa.service
else
    systemctl enable --now guardianbridge.service guardianbridge-restart.path guardianbridge-radio-update.path guardianbridge-noaa.service
fi

[[ $(curl -fsS -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1/map.php) == 200 ]] \
    || die 'Apache did not serve the MAP login page. Check journalctl -u apache2.'
runuser -u "$SERVICE_USER" -- touch "$APP_DIR/data/deployment.ok"
mv -- "$STATE_FILE" "$STATE_DIR/completed"

log 'Installation complete'
printf 'MAP: http://<gateway-address>/map.php\nMOP: http://<gateway-address>/mop.php\n'
if ((NO_START)); then
    printf 'Services are enabled but not started. Connect the radio, then run: systemctl start guardianbridge.service\n'
else
    printf 'Dispatcher status: '
    systemctl is-active guardianbridge.service || true
fi
printf 'Configure email and a mounted external backup drive later if needed.\n'
printf 'NOAA receiver status: '
systemctl is-active guardianbridge-noaa.service || true
gb_print_advice
