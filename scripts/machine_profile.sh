# GuardianBridge: what machine is this? Sourced by install_guardianbridge.sh (and the tests).
# Only reads; changes nothing. Works on any Linux computer: desktop or server PCs, virtual
# machines, Raspberry Pi and other single-board computers.
#
# gb_detect_machine sets:
#   MACHINE_KIND      raspberry-pi | sbc (other single-board computer) | pc | vm | container
#   MACHINE_MODEL     e.g. "Raspberry Pi 4 Model B Rev 1.5", "HP ProDesk 600 G3"
#   MACHINE_PI        Raspberry Pi generation (5, 4, 3, zero2, zero, 2, 1) or empty
#   MACHINE_OS        e.g. "Raspberry Pi OS / Debian 12 (bookworm)", "DietPi on Debian 12 (bookworm)"
#   MACHINE_DEBIAN_LIKE 1 if the OS is Debian or derived from it (apt-get based)
#   MACHINE_ARCH      kernel architecture (uname -m); MACHINE_PKG_ARCH: amd64, arm64, armhf, ...
#   MACHINE_PREBUILT  1 when the pinned Python packages come prebuilt (amd64, arm64): no compiler needed
#   MACHINE_RAM_MB, MACHINE_FREE_MB (free space under /opt)
#   MACHINE_DISK      sd-card | emmc | nvme | usb | ssd | hdd | unknown  (the drive / is on)
#   MACHINE_RTC       1 if a hardware clock exists (/sys/class/rtc/rtc0)
#   MACHINE_TIMESYNC  the time-sync service in use (systemd-timesyncd, chrony, ntp...) or empty
#   MACHINE_ADVICE    array of plain-language advice lines for this machine
# Tests: GB_SYSROOT points at a fake /proc, /sys and /etc; GB_ARCH, GB_PKG_ARCH, GB_ROOT_SOURCE,
# GB_VIRT, GB_TIMESYNC and GB_FREE_MB replace the commands' answers.

# Every probe must succeed even when a file is missing: the installer runs under set -e.
_gb_read() { if [[ -r $1 ]]; then { tr -d '\0' < "$1" | head -c 200 | sed 's/[[:space:]]*$//'; } 2>/dev/null || true; fi; return 0; }

gb_detect_machine() {
    local root=${GB_SYSROOT:-} model= vendor= product= virt src dev base t
    MACHINE_ADVICE=()

    # --- operating system ---
    local id= like= pretty= ver= code=
    if [[ -r $root/etc/os-release ]]; then
        # shellcheck disable=SC1090,SC1091
        eval "$(. "$root/etc/os-release" >/dev/null 2>&1
                printf 'id=%q like=%q pretty=%q ver=%q code=%q\n' "${ID:-}" "${ID_LIKE:-}" \
                    "${NAME:-${PRETTY_NAME:-Linux}}" "${VERSION_ID:-}" "${VERSION_CODENAME:-}")"
    fi
    MACHINE_DEBIAN_LIKE=0
    [[ " $id $like " == *" debian "* || " $id $like " == *" ubuntu "* ]] && MACHINE_DEBIAN_LIKE=1
    MACHINE_OS="$pretty${ver:+ $ver}${code:+ ($code)}"
    [[ -e $root/boot/dietpi/.version || -d $root/boot/dietpi ]] && MACHINE_OS="DietPi on $MACHINE_OS"
    [[ $id == raspbian || -e $root/etc/rpi-issue ]] && MACHINE_OS="Raspberry Pi OS / $MACHINE_OS"

    # --- hardware ---
    MACHINE_ARCH=${GB_ARCH:-$(uname -m)}
    MACHINE_PKG_ARCH=${GB_PKG_ARCH:-$(dpkg --print-architecture 2>/dev/null || echo unknown)}
    MACHINE_PREBUILT=0
    [[ $MACHINE_PKG_ARCH == amd64 || $MACHINE_PKG_ARCH == arm64 ]] && MACHINE_PREBUILT=1
    model=$(_gb_read "$root/proc/device-tree/model")
    [[ -n $model ]] || model=$(_gb_read "$root/sys/firmware/devicetree/base/model")
    virt=${GB_VIRT-$(systemd-detect-virt 2>/dev/null || true)}
    [[ $virt == none ]] && virt=
    MACHINE_PI=
    if [[ $model == Raspberry\ Pi* ]]; then
        MACHINE_KIND=raspberry-pi
        case $model in
            *"Pi 5"*|*"Compute Module 5"*) MACHINE_PI=5 ;;
            *"Pi 4"*|*"Pi 400"*|*"Compute Module 4"*) MACHINE_PI=4 ;;
            *"Zero 2"*) MACHINE_PI=zero2 ;;
            *"Zero"*) MACHINE_PI=zero ;;
            *"Pi 3"*|*"Compute Module 3"*) MACHINE_PI=3 ;;
            *"Pi 2"*) MACHINE_PI=2 ;;
            *) MACHINE_PI=1 ;;
        esac
    elif [[ -n $model ]]; then
        MACHINE_KIND=sbc
    else
        vendor=$(_gb_read "$root/sys/class/dmi/id/sys_vendor")
        product=$(_gb_read "$root/sys/class/dmi/id/product_name")
        for t in vendor product; do
            [[ ${!t} =~ ^(To\ be\ filled|Default\ string|System\ Product|System\ manufacturer|O\.E\.M) ]] && printf -v "$t" ''
        done
        model=$(printf '%s %s' "$vendor" "$product" | sed 's/^ *//; s/ *$//')
        MACHINE_KIND=pc
    fi
    if [[ -n $virt ]]; then
        case $virt in
            lxc*|docker|podman|openvz|systemd-nspawn|container-other|wsl|rkt) MACHINE_KIND=container ;;
            *) MACHINE_KIND=vm ;;
        esac
        model="${model:+$model, }$virt"
    fi
    MACHINE_MODEL=${model:-unknown}
    MACHINE_RAM_MB=$(awk '/^MemTotal:/ {print int($2 / 1024)}' "$root/proc/meminfo" 2>/dev/null || true)
    MACHINE_RAM_MB=${MACHINE_RAM_MB:-0}
    MACHINE_FREE_MB=${GB_FREE_MB:-$(df -Pm /opt 2>/dev/null | awk 'NR == 2 {print $4}' || true)}
    MACHINE_FREE_MB=${MACHINE_FREE_MB:-0}

    # --- the drive the system runs from ---
    src=${GB_ROOT_SOURCE:-$(findmnt -no SOURCE / 2>/dev/null || true)}
    dev=${src#/dev/}
    MACHINE_DISK=unknown
    case $dev in
        mmcblk*)
            base=${dev%%p[0-9]*}
            if [[ $(_gb_read "$root/sys/block/$base/device/type") == MMC ]]; then MACHINE_DISK=emmc; else MACHINE_DISK=sd-card; fi ;;
        nvme*) MACHINE_DISK=nvme ;;
        sd*|vd*|xvd*|hd*)
            base=$(printf '%s' "$dev" | sed 's/[0-9]*$//')
            if readlink "$root/sys/block/$base" 2>/dev/null | grep -q '/usb'; then MACHINE_DISK=usb
            elif [[ $(_gb_read "$root/sys/block/$base/queue/rotational") == 1 ]]; then MACHINE_DISK=hdd
            elif [[ -e $root/sys/block/$base ]]; then MACHINE_DISK=ssd
            fi ;;
    esac

    # --- clock ---
    MACHINE_RTC=0
    [[ -e $root/sys/class/rtc/rtc0 ]] && MACHINE_RTC=1
    if [[ -n ${GB_TIMESYNC+x} ]]; then
        MACHINE_TIMESYNC=$GB_TIMESYNC
    else
        MACHINE_TIMESYNC=
        for t in systemd-timesyncd chrony chronyd ntpsec ntp ntpd openntpd; do
            if systemctl is-enabled --quiet "$t.service" 2>/dev/null; then MACHINE_TIMESYNC=$t; break; fi
        done
    fi

    # --- advice for this machine ---
    local small="single-board computer"
    [[ $MACHINE_KIND == raspberry-pi ]] && small="Raspberry Pi"
    if [[ $MACHINE_DISK == sd-card ]]; then
        MACHINE_ADVICE+=("This $small runs from an SD card, which wears out and is easily corrupted by power cuts. For a gateway that runs day and night, move the system to a USB SSD (deployment guide: 'Raspberry Pi: use an SSD, not an SD card').")
    fi
    if [[ $MACHINE_KIND == raspberry-pi && $MACHINE_PI == 5 ]]; then
        MACHINE_ADVICE+=("The Raspberry Pi 5 keeps the time through a power cut only with its clock battery fitted (official RTC battery on the BAT connector). Without it, the time is wrong after a power cut until the internet returns.")
    elif ((MACHINE_RTC == 0)) && [[ $MACHINE_KIND != vm && $MACHINE_KIND != container ]]; then
        MACHINE_ADVICE+=("This computer has no hardware clock, so after a power cut without internet its time is wrong (messages, SOS alerts and backups get wrong times). Fit a battery-backed clock module (RTC, for example a DS3231 board). MAP warns when the clock looks wrong.")
    fi
    if [[ -z $MACHINE_TIMESYNC && $MACHINE_KIND != container ]]; then
        MACHINE_ADVICE+=("No time-sync service was found; the installer adds systemd-timesyncd so the clock is set from the internet whenever it is available.")
    fi
    if [[ $MACHINE_KIND == raspberry-pi && $MACHINE_PKG_ARCH == armhf && $MACHINE_PI =~ ^(5|4|3|zero2)$ ]]; then
        MACHINE_ADVICE+=("This is the 32-bit Raspberry Pi OS. The 64-bit version is recommended: everything installs ready-made, much faster, and it is better tested.")
    fi
    if ((MACHINE_PREBUILT == 0)); then
        MACHINE_ADVICE+=("No ready-made Python packages exist for $MACHINE_PKG_ARCH, so some are compiled during the install. This can take 30 minutes or more on a small computer.")
    fi
    if ((MACHINE_RAM_MB > 0 && MACHINE_RAM_MB < 1024)); then
        MACHINE_ADVICE+=("This computer has ${MACHINE_RAM_MB} MB of memory. GuardianBridge runs, but 1 GB or more is recommended; keep other programs off it.")
    fi
    if ((MACHINE_FREE_MB > 0 && MACHINE_FREE_MB < 2048)); then
        MACHINE_ADVICE+=("Only ${MACHINE_FREE_MB} MB of disk space is free. Allow at least 2 GB for GuardianBridge, its backups and offline map tiles.")
    fi
    case $MACHINE_KIND in
        vm) MACHINE_ADVICE+=("This is a virtual machine: pass the Meshtastic radio's USB device (and the RTL-SDR dongle, if used) through to it, and start it automatically with the host.") ;;
        container) MACHINE_ADVICE+=("This is a container: it needs the radio's serial device, systemd, and its own Apache. A virtual machine or the host itself is simpler.") ;;
    esac
    return 0
}

gb_print_machine() {
    local disk
    case $MACHINE_DISK in
        sd-card) disk="SD card" ;; emmc) disk="eMMC" ;; nvme) disk="NVMe SSD" ;; usb) disk="USB drive" ;;
        ssd) disk="SSD" ;; hdd) disk="hard disk" ;; *) disk="unknown" ;;
    esac
    printf 'Computer:  %s (%s)\n' "$MACHINE_MODEL" "$MACHINE_KIND"
    printf 'System:    %s, %s (%s)\n' "$MACHINE_OS" "$MACHINE_ARCH" "$MACHINE_PKG_ARCH"
    printf 'Memory:    %s MB; free disk space: %s MB; system drive: %s\n' "$MACHINE_RAM_MB" "$MACHINE_FREE_MB" "$disk"
    printf 'Clock:     %s; time sync: %s\n' "$( ((MACHINE_RTC)) && echo 'hardware clock present' || echo 'no hardware clock')" "${MACHINE_TIMESYNC:-none}"
}

gb_print_advice() {
    local line
    ((${#MACHINE_ADVICE[@]})) || return 0
    printf '\nAdvice for this computer:\n'
    for line in "${MACHINE_ADVICE[@]}"; do
        printf '%s\n' "$line" | fold -s -w 96 | sed '1s/^/  * /; 2,$s/^/    /'
    done
}
