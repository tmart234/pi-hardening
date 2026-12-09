#!/bin/bash
# =================================================================================
# Raspberry Pi Zero 2 W - Security Hardening Script (v7)
#
# Targets Raspberry Pi OS Lite (Bookworm / Trixie, 32- or 64-bit). Also works on
# other Pi models and older releases, but defaults are tuned for the Zero 2 W:
#   - 512 MB RAM and slow SD storage: lean package installs, no extra daemons.
#   - Wi-Fi is usually the ONLY network link: it is never touched.
#   - Bluetooth is disabled at the firmware level (dtoverlay=disable-bt).
#   - Optional Pi-hole/DNS firewall profile, Post-Quantum SSH hardening, and
#     authenticated Network Time Security (chrony + NTS) for RTC-less Pis.
#
# All questions are asked up front, so the long apt upgrade (often 20+ minutes
# on a Zero 2 W) and everything after it run unattended.
#
# Non-interactive use: set any of the variables below in the environment and
# pass -y to accept defaults for the rest, e.g.
#   sudo SSH_PORT=2222 PIHOLE_MODE=yes ADMIN_SUBNETS="192.168.0.0/24" ./harden_pi.sh -y
#
# WARNING: Password SSH login is disabled. The script refuses to continue unless
#          the chosen user already has an SSH public key installed (or you paste
#          one in), but always keep your current session open and test a NEW
#          login before you log out.
# =================================================================================

set -Eeuo pipefail

SCRIPT_VERSION="7"
LOG_FILE="/var/log/pi-hardening.log"
STAMP="$(date +%Y%m%d-%H%M%S)"
SSHD_DROPIN="/etc/ssh/sshd_config.d/00-pi-hardening.conf"
# "99-zz-" sorts after /usr/lib/sysctl.d/99-protect-links.conf so fs.protected_fifos=2 persists on boot.
SYSCTL_CONF="/etc/sysctl.d/99-zz-pi-hardening.conf"
F2B_JAIL="/etc/fail2ban/jail.d/zz-pi-hardening.local"
UU_CONF="/etc/apt/apt.conf.d/52pi-hardening-unattended-upgrades"
MODPROBE_CONF="/etc/modprobe.d/pi-hardening.conf"
JOURNALD_CONF="/etc/systemd/journald.conf.d/pi-hardening.conf"
CHRONY_DROPIN="/etc/chrony/conf.d/99-pi-hardening-nts.conf"
PRIVATE_SUBNETS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10"

# --- Tunables (environment overrides; prompted for when unset) -------------------
ASSUME_YES="${ASSUME_YES:-no}"
SSH_USER="${SSH_USER:-}"
SSH_PORT="${SSH_PORT:-}"
SSH_REQUIRE_PQ_KEX="${SSH_REQUIRE_PQ_KEX:-}"
SSH_ALLOW_LOCAL_FORWARD="${SSH_ALLOW_LOCAL_FORWARD:-}"
ADMIN_SUBNETS="${ADMIN_SUBNETS-__ask__}"          # e.g. "192.168.0.0/24"; empty = any
ADMIN_IFACE="${ADMIN_IFACE-__ask__}"              # e.g. "wlan0" on a dual-homed Main+Guest Pi; empty = any
PIHOLE_MODE="${PIHOLE_MODE:-}"                    # yes|no (auto-detected if Pi-hole present)
DNS_ALLOW_SUBNETS="${DNS_ALLOW_SUBNETS:-}"        # defaults to private LAN subnets
PIHOLE_ALLOW_WEB="${PIHOLE_ALLOW_WEB:-}"          # none|https|http
PIHOLE_ALLOW_DHCP="${PIHOLE_ALLOW_DHCP:-}"        # yes|no
EXTRA_TCP_PORTS="${EXTRA_TCP_PORTS-__ask__}"      # e.g. "443 8080"; empty = none
EXTRA_UDP_PORTS="${EXTRA_UDP_PORTS-__ask__}"      # e.g. "51820"; empty = none
UFW_STRICT_OUTGOING="${UFW_STRICT_OUTGOING:-}"    # yes|no (restrict outbound to DNS/DoT/HTTPS/NTS)
INSTALL_FAIL2BAN="${INSTALL_FAIL2BAN:-}"
FAIL2BAN_BANACTION="${FAIL2BAN_BANACTION:-ufw}"   # ufw | iptables-multiport (port-scoped so banned LAN hosts keep DNS)
ALLOW_IP_FORWARD="${ALLOW_IP_FORWARD:-no}"        # yes leaves net.ipv4.ip_forward alone (e.g. Docker host)
ENABLE_CHRONY_NTS="${ENABLE_CHRONY_NTS:-}"
ENABLE_APPARMOR="${ENABLE_APPARMOR:-}"
DISABLE_SERIAL_CONSOLE="${DISABLE_SERIAL_CONSOLE:-}"
SANDBOX_SERVICES="${SANDBOX_SERVICES:-}"
RUN_LYNIS="${RUN_LYNIS:-}"
DISABLE_BLUETOOTH="${DISABLE_BLUETOOTH:-}"
DISABLE_AVAHI="${DISABLE_AVAHI:-}"
SUDO_REQUIRE_PASSWORD="${SUDO_REQUIRE_PASSWORD:-}"
AUTO_REBOOT_UPDATES="${AUTO_REBOOT_UPDATES:-}"
BLOCK_USB_STORAGE="${BLOCK_USB_STORAGE:-}"
TMPFS_TMP="${TMPFS_TMP:-}"
DISABLE_CLOUD_INIT="${DISABLE_CLOUD_INIT:-}"
LOCK_ROOT_PASSWORD="${LOCK_ROOT_PASSWORD:-}"
ALLOW_ADMIN_LOCKOUT="${ALLOW_ADMIN_LOCKOUT:-no}"  # internal override for testing/non-SSH runs

# --- Helpers ---------------------------------------------------------------------
print_color() {
    case "$1" in
        green)  echo -e "\n\033[0;32m$2\033[0m" ;;
        red)    echo -e "\n\033[0;31m$2\033[0m" ;;
        yellow) echo -e "\n\033[0;33m$2\033[0m" ;;
        *)      echo "$2" ;;
    esac
}
info() { print_color yellow "$1"; }
ok()   { print_color green "$1"; }
die()  { print_color red "ERROR: $1"; exit 1; }
task() { print_color green "[TASK $1/$TOTAL_TASKS] $2"; }

trap 'print_color red "Script failed at line $LINENO (exit $?). See $LOG_FILE."' ERR

# ask_yn VAR "question" default(y|n)  -> sets VAR to yes|no unless already set
ask_yn() {
    local var="$1" question="$2" default="$3" reply
    [ -n "${!var}" ] && return 0
    if [ "$ASSUME_YES" = yes ]; then
        reply="$default"
    else
        local hint="[y/N]"; [ "$default" = y ] && hint="[Y/n]"
        read -r -p "$question $hint: " reply
        reply="${reply:-$default}"
    fi
    if [[ $reply =~ ^[Yy] ]]; then printf -v "$var" yes; else printf -v "$var" no; fi
}

# ask VAR "question" default  -> free-text answer
ask() {
    local var="$1" question="$2" default="$3" reply
    if [ "$ASSUME_YES" = yes ]; then
        reply="$default"
    else
        read -r -p "$question [${default:-none}]: " reply
        reply="${reply:-$default}"
    fi
    printf -v "$var" '%s' "$reply"
}

backup() { [ -e "$1" ] && cp -a "$1" "$1.bak-$STAMP" && info "Backed up $1 -> $1.bak-$STAMP"; return 0; }

# Count active (non-commented) modern SSH public keys. Ignore comment lines and
# removed ssh-dss keys so a commented-out or unusable key never tricks lockout protection.
count_keys() {
    [ -f "$1" ] || { echo 0; return; }
    awk '
        /^[[:space:]]*($|#)/ { next }
        /(^|[[:space:]])(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]+AAAA/ { c++ }
        END { print c + 0 }
    ' "$1"
}

valid_port() { [[ $1 =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

# Validate an IPv4 or IPv6 address or CIDR (e.g. 192.168.0.0/24, 10.0.0.5, fc00::/7).
valid_cidr() {
    local item="$1" addr prefix o1 o2 o3 o4
    if [[ $item == *:* ]]; then
        addr="${item%%/*}"
        [[ $addr =~ ^[0-9A-Fa-f:]+$ ]] || return 1
        if [[ $item == */* ]]; then
            prefix="${item#*/}"
            [[ $prefix =~ ^[0-9]+$ ]] && [ "$prefix" -ge 0 ] && [ "$prefix" -le 128 ] || return 1
        fi
        return 0
    fi
    addr="${item%%/*}"
    [[ $addr =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    o1="${BASH_REMATCH[1]}"; o2="${BASH_REMATCH[2]}"; o3="${BASH_REMATCH[3]}"; o4="${BASH_REMATCH[4]}"
    [ "$o1" -le 255 ] && [ "$o2" -le 255 ] && [ "$o3" -le 255 ] && [ "$o4" -le 255 ] || return 1
    if [[ $item == */* ]]; then
        prefix="${item#*/}"
        [[ $prefix =~ ^[0-9]+$ ]] && [ "$prefix" -ge 0 ] && [ "$prefix" -le 32 ] || return 1
    fi
    return 0
}

# Check whether an IP falls inside any CIDR in a space-separated list.
# Returns 0 if covered (or if python3 is unavailable to verify), 1 if definitely excluded.
ip_in_cidrs() {
    local ip="$1" cidrs="$2"
    command -v python3 >/dev/null || return 0
    python3 - "$ip" "$cidrs" <<'PY'
import ipaddress, sys
try:
    ip = ipaddress.ip_address(sys.argv[1])
    nets = [ipaddress.ip_network(c, strict=False) for c in sys.argv[2].split()]
except ValueError:
    sys.exit(2)
sys.exit(0 if any(ip in n for n in nets) else 1)
PY
}

# Filter a comma-separated list of desired SSH algorithms against what OpenSSH supports.
filter_ssh_algos() {
    local query="$1" wanted="$2" supported avail out=() item
    supported="$(ssh -Q "$query" 2>/dev/null || true)"
    [ -n "$supported" ] || return 0
    IFS=',' read -r -a avail <<<"$wanted"
    for item in "${avail[@]}"; do
        if grep -qx "$item" <<<"$supported"; then
            out+=("$item")
        fi
    done
    local IFS=','
    echo "${out[*]}"
}

# Safely edit Raspberry Pi cmdline.txt while preserving its mandatory single-line format.
# edit_cmdline_file <cmdline_path> <remove_serial:yes|no> <add_apparmor:yes|no>
edit_cmdline_file() {
    local file="$1" remove_serial="$2" add_apparmor="$3"
    [ -f "$file" ] || return 1
    local raw tokens=() out=() tok
    raw="$(awk 'NF {print; exit}' "$file")"
    [ -n "$raw" ] || return 1
    read -r -a tokens <<<"$raw"
    for tok in "${tokens[@]}"; do
        if [ "$remove_serial" = yes ] && [[ $tok =~ ^console=(serial[0-9]+|ttyAMA[0-9]+|ttyS[0-9]+)(,.*)?$ ]]; then
            continue
        fi
        out+=("$tok")
    done
    if [ "$add_apparmor" = yes ]; then
        local has_aa=no has_sec=no
        for tok in "${out[@]}"; do
            [ "$tok" = "apparmor=1" ] && has_aa=yes
            [ "$tok" = "security=apparmor" ] && has_sec=yes
        done
        [ "$has_aa" = no ] && out+=("apparmor=1")
        [ "$has_sec" = no ] && out+=("security=apparmor")
    fi
    local new_line="${out[*]}"
    if [ "$new_line" = "$raw" ]; then
        return 0
    fi
    local tmp
    tmp="$(mktemp)"
    printf '%s\n' "$new_line" > "$tmp"
    if [ "$(wc -l < "$tmp")" -ne 1 ] || ! grep -q 'root=' "$tmp"; then
        rm -f "$tmp"
        print_color red "Refusing to update $file: generated cmdline failed safety check."
        return 1
    fi
    backup "$file"
    cat "$tmp" > "$file"
    rm -f "$tmp"
    return 0
}

# --- Arguments -------------------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        -y|--yes) ASSUME_YES=yes ;;
        -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
        *) die "Unknown argument: $1 (use -h for help)" ;;
    esac
    shift
done

# =================================================================================
# Pre-flight checks and questions (no changes are made in this section)
# =================================================================================
[ "$(id -u)" -eq 0 ] || die "This script must be run as root. Please use sudo."
command -v apt-get >/dev/null || die "apt-get not found; this script targets Raspberry Pi OS / Debian."

[ -e "$LOG_FILE" ] || install -m 640 /dev/null "$LOG_FILE"
chmod 640 "$LOG_FILE" 2>/dev/null || true
exec > >(tee -a "$LOG_FILE") 2>&1
echo "=== pi-hardening v$SCRIPT_VERSION run started $(date -Is) ==="

MODEL="$(tr -d '\0' < /proc/device-tree/model 2>/dev/null || echo unknown)"
# shellcheck disable=SC1091
. /etc/os-release
info "Detected: $MODEL / ${PRETTY_NAME:-unknown OS}"
if [[ $MODEL != *"Zero 2 W"* ]]; then
    info "This script is tuned for the Raspberry Pi Zero 2 W but will run on other boards."
fi

BOOT_CONFIG=""
for f in /boot/firmware/config.txt /boot/config.txt; do
    [ -f "$f" ] && { BOOT_CONFIG="$f"; break; }
done
BOOT_CMDLINE=""
for f in /boot/firmware/cmdline.txt /boot/cmdline.txt; do
    [ -f "$f" ] && { BOOT_CMDLINE="$f"; break; }
done

print_color red "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!! WARNING !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
info "This script disables password-based SSH login and root login over SSH."
info "Keep this session open and test a new SSH login before logging out."
if [ "$ASSUME_YES" != yes ]; then
    read -r -p "Do you want to continue? (y/n): " REPLY
    [[ $REPLY =~ ^[Yy]$ ]] || { ok "Aborting. No changes were made."; exit 0; }
fi

# --- SSH user and key check (lockout prevention) ---
if [ -z "$SSH_USER" ]; then
    DEFAULT_USER="${SUDO_USER:-}"
    [ "$DEFAULT_USER" = root ] && DEFAULT_USER=""
    ask SSH_USER "User that will log in over SSH" "$DEFAULT_USER"
fi
if [ -z "$SSH_USER" ] || [ "$SSH_USER" = root ]; then
    die "A non-root SSH user is required."
fi
id "$SSH_USER" &>/dev/null || die "User '$SSH_USER' does not exist."
USER_HOME="$(getent passwd "$SSH_USER" | cut -d: -f6)"
AUTH_KEYS="$USER_HOME/.ssh/authorized_keys"

if [ "$(count_keys "$AUTH_KEYS")" -eq 0 ]; then
    print_color red "No active SSH public key found in $AUTH_KEYS."
    info "Generate a key on YOUR computer (not the Pi), e.g.:  ssh-keygen -t ed25519"
    info "then either run 'ssh-copy-id $SSH_USER@<pi-address>' from that computer, or paste"
    info "the contents of ~/.ssh/id_ed25519.pub below."
    [ "$ASSUME_YES" = yes ] && die "Refusing to disable password login without an authorized key."
    read -r -p "Paste public key (or press Enter to abort): " PUBKEY
    [ -n "$PUBKEY" ] || die "Aborted. No changes were made."
    TMPKEY="$(mktemp)"
    printf '%s\n' "$PUBKEY" > "$TMPKEY"
    ssh-keygen -l -f "$TMPKEY" >/dev/null 2>&1 || { rm -f "$TMPKEY"; die "That does not look like a valid SSH public key."; }
    install -d -m 700 -o "$SSH_USER" -g "$(id -gn "$SSH_USER")" "$USER_HOME/.ssh"
    cat "$TMPKEY" >> "$AUTH_KEYS"
    rm -f "$TMPKEY"
    chown "$SSH_USER:$(id -gn "$SSH_USER")" "$AUTH_KEYS"
    chmod 600 "$AUTH_KEYS"
    ok "Key added to $AUTH_KEYS."
fi
ok "Found $(count_keys "$AUTH_KEYS") active SSH key(s) for '$SSH_USER'."

# --- SSH port, PQ crypto & subnet scoping ---
if [ -z "$SSH_PORT" ]; then
    ask SSH_PORT "SSH port" "22"
fi
valid_port "$SSH_PORT" || die "Invalid SSH port: $SSH_PORT"

PREFLIGHT_PQ_KEX="$(filter_ssh_algos kex 'mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com')"
if [ -n "$PREFLIGHT_PQ_KEX" ]; then
    info "Detected post-quantum SSH key exchange support: $PREFLIGHT_PQ_KEX"
    ask_yn SSH_REQUIRE_PQ_KEX "Require post-quantum SSH key exchange ONLY (blocks downgrade; needs OpenSSH 9.9+/9.0+ on your client)?" n
else
    SSH_REQUIRE_PQ_KEX=no
fi

if [ "$ADMIN_SUBNETS" = "__ask__" ]; then
    LAN_HINT="$(ip -4 route show scope link 2>/dev/null | awk 'NR==1 {print $1}' || true)"
    SSH_CLIENT_IP="${SSH_CONNECTION:-}"
    SSH_CLIENT_IP="${SSH_CLIENT_IP%% *}"
    if [ -n "$SSH_CLIENT_IP" ] || [ -n "$LAN_HINT" ]; then
        info "Network hint: active SSH client=${SSH_CLIENT_IP:-local}, detected LAN=${LAN_HINT:-unknown}"
    fi
    ask ADMIN_SUBNETS "Restrict SSH (and Pi-hole admin UI) to specific CIDR(s), space-separated (e.g. ${LAN_HINT:-192.168.0.0/24}; blank = any)" ""
fi
for c in $ADMIN_SUBNETS; do valid_cidr "$c" || die "Invalid CIDR in ADMIN_SUBNETS: $c"; done
if [ -n "$ADMIN_SUBNETS" ] && [ -n "${SSH_CONNECTION:-}" ] && [ "$ALLOW_ADMIN_LOCKOUT" != yes ]; then
    SSH_CLIENT_IP="${SSH_CONNECTION%% *}"
    if ! ip_in_cidrs "$SSH_CLIENT_IP" "$ADMIN_SUBNETS"; then
        die "Your current SSH client IP ($SSH_CLIENT_IP) is NOT in ADMIN_SUBNETS ('$ADMIN_SUBNETS'). Refusing to lock you out."
    fi
fi

# Detect multi-homed Pis (e.g. wlan0 on Main LAN + USB-Ethernet eth0 on Guest VLAN)
GLOBAL_IFACES="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $2}' | sort -u || true)"
IFACE_COUNT="$(awk 'NF {c++} END {print c+0}' <<<"$GLOBAL_IFACES")"
SSH_LOCAL_IP=""
SSH_LOCAL_IFACE=""
if [ -n "${SSH_CONNECTION:-}" ]; then
    SSH_LOCAL_IP="$(awk '{print $3}' <<<"$SSH_CONNECTION")"
    SSH_LOCAL_IFACE="$(ip -o addr show 2>/dev/null | awk -v ip="$SSH_LOCAL_IP" '$4 ~ "^"ip"/" {print $2; exit}' || true)"
fi
if [ "$ADMIN_IFACE" = "__ask__" ]; then
    if [ "$IFACE_COUNT" -gt 1 ]; then
        IFACE_SUMMARY="$(ip -4 -o addr show scope global 2>/dev/null | awk '{printf "%s=%s ", $2, $4}' || true)"
        info "Multi-homed Pi detected (${IFACE_SUMMARY% })."
        info "Restricting SSH & Pi-hole Web UI to your trusted interface keeps the Guest/IoT NIC DNS-only."
        ask ADMIN_IFACE "Trusted interface allowed for SSH & admin UI (blank = any)" "$SSH_LOCAL_IFACE"
    else
        ADMIN_IFACE=""
    fi
fi
if [ -n "$ADMIN_IFACE" ]; then
    ip link show "$ADMIN_IFACE" >/dev/null 2>&1 || die "Interface '$ADMIN_IFACE' does not exist."
    if [ -n "$SSH_LOCAL_IFACE" ] && [ "$ADMIN_IFACE" != "$SSH_LOCAL_IFACE" ] && [ "$ALLOW_ADMIN_LOCKOUT" != yes ]; then
        die "Your active SSH session is on '$SSH_LOCAL_IFACE' ($SSH_LOCAL_IP), not '$ADMIN_IFACE'. Refusing to lock you out."
    fi
fi

# --- Pi-hole / DNS firewall profile ---
PIHOLE_DEFAULT=n
if command -v pihole >/dev/null 2>&1 || [ -d /etc/pihole ]; then
    PIHOLE_DEFAULT=y
    info "Detected existing Pi-hole installation."
fi
ask_yn PIHOLE_MODE "Configure firewall for Pi-hole / DNS server (opens 53/udp+tcp on private LAN)?" "$PIHOLE_DEFAULT"

if [ "$PIHOLE_MODE" = yes ]; then
    if [ -z "$DNS_ALLOW_SUBNETS" ]; then
        ask DNS_ALLOW_SUBNETS "Subnets allowed to query DNS (port 53)" "$PRIVATE_SUBNETS"
    fi
    for c in $DNS_ALLOW_SUBNETS; do valid_cidr "$c" || die "Invalid CIDR in DNS_ALLOW_SUBNETS: $c"; done

    if [ -z "$PIHOLE_ALLOW_WEB" ]; then
        ask PIHOLE_ALLOW_WEB "Expose Pi-hole Web UI in UFW? (none = SSH tunnel only [recommended], https = 443, http = 80+443)" "none"
    fi
    case "$PIHOLE_ALLOW_WEB" in
        none|https|http) ;;
        *) die "Invalid PIHOLE_ALLOW_WEB: '$PIHOLE_ALLOW_WEB' (use none, https, or http)" ;;
    esac

    ask_yn PIHOLE_ALLOW_DHCP "Allow Pi-hole DHCP server (67/udp on LAN)?" n
fi

FWD_DEFAULT=n
[ "$PIHOLE_MODE" = yes ] && [ "$PIHOLE_ALLOW_WEB" = none ] && FWD_DEFAULT=y
ask_yn SSH_ALLOW_LOCAL_FORWARD "Allow SSH local port forwarding (for tunneling to Pi-hole admin UI without exposing port 80/443)?" "$FWD_DEFAULT"

# --- Extra ports & egress ---
if [ "$EXTRA_TCP_PORTS" = "__ask__" ]; then
    ask EXTRA_TCP_PORTS "Additional inbound TCP ports to open, space-separated (e.g. 8080)" ""
fi
for p in $EXTRA_TCP_PORTS; do valid_port "$p" || die "Invalid port in EXTRA_TCP_PORTS: $p"; done

if [ "$EXTRA_UDP_PORTS" = "__ask__" ]; then
    ask EXTRA_UDP_PORTS "Additional inbound UDP ports to open, space-separated (e.g. 51820)" ""
fi
for p in $EXTRA_UDP_PORTS; do valid_port "$p" || die "Invalid port in EXTRA_UDP_PORTS: $p"; done

STRICT_OUT_DEFAULT=n
[ "$PIHOLE_MODE" = yes ] && STRICT_OUT_DEFAULT=y
ask_yn UFW_STRICT_OUTGOING "Restrict OUTBOUND traffic to DNS/DoT/HTTP(S)/NTS/DHCP only (recommended for dedicated Pi-hole box)?" "$STRICT_OUT_DEFAULT"

# --- Remaining questions ---
ask_yn INSTALL_FAIL2BAN "Install fail2ban (~40 MB RAM; UFW rate limiting is applied either way)?" y
ask_yn ENABLE_CHRONY_NTS "Use chrony with authenticated NTS time sync (recommended for DNSSEC/TLS on RTC-less Pi)?" y
ask_yn ENABLE_APPARMOR "Enable AppArmor mandatory access control (takes effect after reboot)?" y
ask_yn DISABLE_SERIAL_CONSOLE "Disable GPIO serial login console (closes physical UART login surface)?" y
ask_yn SANDBOX_SERVICES "Apply systemd sandboxing drop-ins to fail2ban?" y
ask_yn DISABLE_BLUETOOTH "Disable Bluetooth (firmware-level, frees the UART)?" y
ask_yn DISABLE_AVAHI "Disable Avahi/mDNS? (you will no longer reach the Pi as <hostname>.local)" n
ask_yn AUTO_REBOOT_UPDATES "Allow unattended-upgrades to reboot at 04:00 when a kernel update needs it?" n
ask_yn BLOCK_USB_STORAGE "Block USB mass storage? (USB sticks/drives will stop working)" n
ask_yn RUN_LYNIS "Install and run a Lynis security audit at the end (~2 min on Zero 2 W)?" n

if [ "$(findmnt -n -o FSTYPE /tmp 2>/dev/null)" = tmpfs ] || awk '$2=="/tmp"{f=1} END{exit !f}' /etc/fstab; then
    TMPFS_TMP=already
else
    ask_yn TMPFS_TMP "Put /tmp in RAM (tmpfs, max 25% of RAM; less SD wear, cleared on reboot)?" y
fi

if command -v cloud-init >/dev/null && [ ! -e /etc/cloud/cloud-init.disabled ]; then
    CI_STATUS="$(cloud-init status 2>/dev/null || true)"   # non-zero exit for "degraded done"
    if grep -q 'status: done' <<<"$CI_STATUS"; then
        ask_yn DISABLE_CLOUD_INIT "cloud-init finished first-boot setup. Disable it so it stops running on every boot?" y
    else
        info "cloud-init has not reported 'done'; leaving it enabled."
        DISABLE_CLOUD_INIT=no
    fi
else
    DISABLE_CLOUD_INIT=n/a
fi

if passwd -S root 2>/dev/null | awk '{exit !($2=="P")}'; then
    if grep -qw sudo <<<"$(id -nG "$SSH_USER")"; then
        ask_yn LOCK_ROOT_PASSWORD "root has a password set. Lock it (use sudo instead)?" y
    else
        info "root has a password, but '$SSH_USER' is not in the sudo group, so root is left unlocked."
        LOCK_ROOT_PASSWORD=no
    fi
else
    LOCK_ROOT_PASSWORD=n/a
fi

SUDO_NOPASSWD_FILES="$(grep -lsE "^[[:space:]]*${SSH_USER}[[:space:]].*NOPASSWD" /etc/sudoers.d/* 2>/dev/null || true)"
if [ -n "$SUDO_NOPASSWD_FILES" ]; then
    if passwd -S "$SSH_USER" 2>/dev/null | awk '{exit !($2=="P")}'; then
        ask_yn SUDO_REQUIRE_PASSWORD "'$SSH_USER' can sudo WITHOUT a password. Require the account password for sudo?" y
    else
        info "'$SSH_USER' has passwordless sudo but no usable password, so it is left as-is."
        info "Set one with 'sudo passwd $SSH_USER' and re-run to require it for sudo."
        SUDO_REQUIRE_PASSWORD=no
    fi
else
    SUDO_REQUIRE_PASSWORD=no
fi

TOTAL_TASKS=11
ok "All questions answered. The rest runs unattended."

# =================================================================================
# 1. System update
# =================================================================================
task 1 "Updating system packages (this is slow on a Zero 2 W; be patient)..."
export DEBIAN_FRONTEND=noninteractive
APT_OPTS=(-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
apt-get update
# full-upgrade is what Raspberry Pi recommends: it pulls in new kernel/firmware packages.
apt-get "${APT_OPTS[@]}" full-upgrade
PKGS=(ufw unattended-upgrades)
[ "$INSTALL_FAIL2BAN" = yes ] && PKGS+=(fail2ban python3-systemd)
[ "$ENABLE_CHRONY_NTS" = yes ] && PKGS+=(chrony ca-certificates)
[ "$ENABLE_APPARMOR" = yes ] && PKGS+=(apparmor apparmor-utils)
[ "$RUN_LYNIS" = yes ] && PKGS+=(lynis)
# --no-install-recommends keeps the footprint small on 512 MB RAM / SD storage.
apt-get "${APT_OPTS[@]}" install --no-install-recommends "${PKGS[@]}"
ok "Packages up to date."

# =================================================================================
# 2. SSH hardening (incl. post-quantum key exchange & AEAD ciphers)
# =================================================================================
task 2 "Hardening SSH..."
SSHD_CONFIG=/etc/ssh/sshd_config
backup "$SSHD_CONFIG"

# Remove the block that v4 of this script appended (it set "UsePAM no", which
# breaks PAM session/account handling on Debian).
sed -i '/^# --- Hardening Script Settings (Applied by script) ---$/,/^# --- End of Hardening Script Settings ---$/d' "$SSHD_CONFIG"

# Use a drop-in. sshd uses the FIRST value it sees and sshd_config includes
# sshd_config.d/*.conf at the top, so lines appended to the end of sshd_config are
# overridden by drop-ins such as 50-cloud-init.conf ("PasswordAuthentication yes"),
# which Raspberry Pi Imager creates. A "00-" drop-in is read before all of them.
mkdir -p /etc/ssh/sshd_config.d
if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$SSHD_CONFIG"; then
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' "$SSHD_CONFIG"
fi

# "Port" is cumulative (every Port line adds a listener), so comment out any
# active Port lines in sshd_config itself; the drop-in sets the only one.
sed -i -E 's/^([[:space:]]*Port[[:space:]])/#\1/' "$SSHD_CONFIG"

OPENSSH_VER="$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\.[0-9]*\).*/\1/p')"
KBD_OPT="KbdInteractiveAuthentication"
if [ -n "$OPENSSH_VER" ] && [ "$(printf '%s\n8.7\n' "$OPENSSH_VER" | sort -V | head -1)" != "8.7" ]; then
    KBD_OPT="ChallengeResponseAuthentication"   # OpenSSH < 8.7 (Bullseye and older)
fi

# Query supported crypto AFTER apt full-upgrade so newly installed OpenSSH 10.0+
# ML-KEM algorithms are picked up automatically.
PQ_KEX="$(filter_ssh_algos kex 'mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com')"
CLASSICAL_KEX="$(filter_ssh_algos kex 'curve25519-sha256,curve25519-sha256@libssh.org')"
if [ "$SSH_REQUIRE_PQ_KEX" = yes ] && [ -n "$PQ_KEX" ]; then
    SSH_KEX="$PQ_KEX"
elif [ -n "$PQ_KEX" ] && [ -n "$CLASSICAL_KEX" ]; then
    SSH_KEX="${PQ_KEX},${CLASSICAL_KEX}"
else
    SSH_KEX="${PQ_KEX:-$CLASSICAL_KEX}"
fi
SSH_CIPHERS="$(filter_ssh_algos cipher 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com')"
SSH_MACS="$(filter_ssh_algos mac 'hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com')"

TCP_FWD="no"
[ "$SSH_ALLOW_LOCAL_FORWARD" = yes ] && TCP_FWD="local"

backup "$SSHD_DROPIN"
{
    cat <<EOF
# Managed by pi-hardening v$SCRIPT_VERSION ($STAMP). Re-run the script to change.
Port $SSH_PORT
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
$KBD_OPT no
AuthenticationMethods publickey
UsePAM yes
AllowUsers $SSH_USER
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding $TCP_FWD
AllowStreamLocalForwarding no
GatewayPorts no
PermitTunnel no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
    [ -n "$SSH_KEX" ] && echo "KexAlgorithms $SSH_KEX"
    [ -n "$SSH_CIPHERS" ] && echo "Ciphers $SSH_CIPHERS"
    [ -n "$SSH_MACS" ] && echo "MACs $SSH_MACS"
} > "$SSHD_DROPIN"
chmod 644 "$SSHD_DROPIN"

restore_ssh() {
    print_color red "sshd validation failed; restoring previous configuration."
    if [ -e "$SSHD_DROPIN.bak-$STAMP" ]; then mv "$SSHD_DROPIN.bak-$STAMP" "$SSHD_DROPIN"; else rm -f "$SSHD_DROPIN"; fi
    cp -a "$SSHD_CONFIG.bak-$STAMP" "$SSHD_CONFIG"
    exit 1
}

mkdir -p /run/sshd
sshd -t || restore_ssh
# Verify the EFFECTIVE config, so a conflicting drop-in can never silently win.
EFFECTIVE="$(sshd -T -C "user=$SSH_USER,host=localhost,addr=127.0.0.1")" || restore_ssh
for want in "passwordauthentication no" "permitrootlogin no" "port $SSH_PORT" "pubkeyauthentication yes"; do
    grep -qx "$want" <<<"$EFFECTIVE" || { print_color red "Effective sshd setting is not '$want'."; restore_ssh; }
done
if [ "$(grep -c '^port ' <<<"$EFFECTIVE")" -ne 1 ]; then
    print_color red "sshd would listen on several ports: $(grep '^port ' <<<"$EFFECTIVE" | tr '\n' ' ')"
    info "Remove the extra Port lines from /etc/ssh/sshd_config.d/*.conf and re-run."
    restore_ssh
fi

SSH_UNIT=ssh
systemctl cat ssh.service &>/dev/null || SSH_UNIT=sshd
# With socket activation the listening port comes from ssh.socket, not sshd_config.
if systemctl is-enabled ssh.socket &>/dev/null; then
    info "ssh.socket activation detected; switching to ssh.service so the Port setting applies."
    systemctl disable --now ssh.socket
    systemctl enable "$SSH_UNIT"
fi
systemctl restart "$SSH_UNIT"
ok "SSH hardened (port $SSH_PORT, keys only, user '$SSH_USER' only, KEX: ${SSH_KEX:-distro default}). Existing sessions stay open."

# =================================================================================
# 3. Firewall (UFW)
# =================================================================================
task 3 "Configuring UFW firewall..."
UFW_IPV6=yes
grep -qE '^[[:space:]]*IPV6=no' /etc/default/ufw 2>/dev/null && UFW_IPV6=no

ufw_allow_from() {
    # ufw_allow_from <cidr> <port> <proto> <comment> [iface]
    local cidr="$1" port="$2" proto="$3" comment="$4" iface="${5:-}"
    if [[ $cidr == *:* ]] && [ "$UFW_IPV6" = no ]; then
        return 0
    fi
    if [ -n "$iface" ]; then
        ufw allow in on "$iface" from "$cidr" to any port "$port" proto "$proto" comment "$comment"
    else
        ufw allow from "$cidr" to any port "$port" proto "$proto" comment "$comment"
    fi
}

ufw --force reset >/dev/null
ufw default deny incoming
ufw default deny routed
if [ "$UFW_STRICT_OUTGOING" = yes ]; then
    ufw default deny outgoing
    # Essential egress for a Pi-hole + Unbound DoT + chrony NTS + apt appliance:
    ufw allow out 53/udp comment 'DNS outbound'
    ufw allow out 53/tcp comment 'DNS TCP outbound'
    ufw allow out 853/tcp comment 'DNS-over-TLS outbound'
    ufw allow out 80/tcp comment 'HTTP (apt / blocklists)'
    ufw allow out 443/tcp comment 'HTTPS (apt / blocklists / DoH)'
    ufw allow out 123/udp comment 'NTP outbound'
    ufw allow out 4460/tcp comment 'NTS key exchange outbound'
    ufw allow out 67/udp comment 'DHCP client outbound'
    ufw allow out 68/udp comment 'DHCP client outbound'
else
    ufw default allow outgoing
fi

# SSH (rate-limited; optionally restricted to ADMIN_IFACE and/or ADMIN_SUBNETS)
SSH_RULES_ADDED=0
if [ -n "$ADMIN_SUBNETS" ]; then
    for c in $ADMIN_SUBNETS; do
        if [[ $c == *:* ]] && [ "$UFW_IPV6" = no ]; then continue; fi
        if [ -n "$ADMIN_IFACE" ]; then
            ufw limit in on "$ADMIN_IFACE" from "$c" to any port "$SSH_PORT" proto tcp comment 'SSH (admin iface+CIDR, rate limited)'
        else
            ufw limit from "$c" to any port "$SSH_PORT" proto tcp comment 'SSH (admin CIDR, rate limited)'
        fi
        SSH_RULES_ADDED=$((SSH_RULES_ADDED + 1))
    done
fi
if [ "$SSH_RULES_ADDED" -eq 0 ]; then
    [ -n "$ADMIN_SUBNETS" ] && info "No matching IP family in ADMIN_SUBNETS for UFW; falling back to rate-limited SSH without CIDR."
    if [ -n "$ADMIN_IFACE" ]; then
        ufw limit in on "$ADMIN_IFACE" to any port "$SSH_PORT" proto tcp comment 'SSH (admin iface, rate limited)'
    else
        ufw limit "$SSH_PORT/tcp" comment 'SSH (rate limited)'
    fi
fi

# Pi-hole / DNS profile
if [ "$PIHOLE_MODE" = yes ]; then
    for c in $DNS_ALLOW_SUBNETS; do
        ufw_allow_from "$c" 53 udp 'Pi-hole DNS (UDP)'
        ufw_allow_from "$c" 53 tcp 'Pi-hole DNS (TCP)'
    done
    WEB_CIDRS="${ADMIN_SUBNETS:-$PRIVATE_SUBNETS}"
    if [ "$PIHOLE_ALLOW_WEB" = https ] || [ "$PIHOLE_ALLOW_WEB" = http ]; then
        for c in $WEB_CIDRS; do
            ufw_allow_from "$c" 443 tcp 'Pi-hole Admin HTTPS' "$ADMIN_IFACE"
        done
    fi
    if [ "$PIHOLE_ALLOW_WEB" = http ]; then
        for c in $WEB_CIDRS; do
            ufw_allow_from "$c" 80 tcp 'Pi-hole Admin HTTP' "$ADMIN_IFACE"
        done
    fi
    if [ "$PIHOLE_ALLOW_DHCP" = yes ]; then
        ufw allow 67/udp comment 'Pi-hole DHCP'
    fi
fi

for p in $EXTRA_TCP_PORTS; do
    ufw allow "$p/tcp" comment 'pi-hardening extra TCP port'
done
for p in $EXTRA_UDP_PORTS; do
    ufw allow "$p/udp" comment 'pi-hardening extra UDP port'
done
# Note: UFW's default before.rules already accept mDNS (5353/udp multicast) and DHCP replies.
ufw --force enable
ufw status verbose
ok "Firewall enabled."

# =================================================================================
# 4. Fail2ban
# =================================================================================
task 4 "Configuring fail2ban..."
if [ "$INSTALL_FAIL2BAN" = yes ]; then
    F2B_BANACTION_ALL="$FAIL2BAN_BANACTION"
    [ "$FAIL2BAN_BANACTION" = "iptables-multiport" ] && F2B_BANACTION_ALL="iptables-allports"
    # Bookworm+ has no /var/log/auth.log (journald only), so the stock sshd jail
    # cannot start unless the systemd backend is used.
    cat > "$F2B_JAIL" <<EOF
# Managed by pi-hardening v$SCRIPT_VERSION
[DEFAULT]
backend = systemd
banaction = $FAIL2BAN_BANACTION
banaction_allports = $F2B_BANACTION_ALL
bantime = 1h
bantime.increment = true
findtime = 10m
maxretry = 5
# Keep the SQLite database small on the SD card.
dbpurgeage = 2d

[sshd]
enabled = true
port = $SSH_PORT
EOF
    systemctl enable fail2ban
    systemctl restart fail2ban
    sleep 2
    fail2ban-client status sshd || info "fail2ban did not report the sshd jail yet; check 'sudo fail2ban-client status sshd'."
    ok "fail2ban active."
else
    info "Skipped (UFW 'limit' still rate-limits SSH)."
fi

# =================================================================================
# 5. Kernel parameters
# =================================================================================
task 5 "Hardening kernel parameters and modules..."
# On multi-homed Pis (e.g. Main Wi-Fi + Guest USB-Ethernet), strict rp_filter=1
# can drop valid packets on the secondary NIC; loose mode (2) stays safe without
# breaking dual-VLAN DNS. Forwarding is always explicitly disabled so a dual-homed
# Pi can never silently bridge VLANs.
RP_FILTER_VAL=1
if [ "$IFACE_COUNT" -gt 1 ] || [ -n "$ADMIN_IFACE" ]; then
    RP_FILTER_VAL=2
    info "Multi-homed network detected; using rp_filter=2 (loose) and enforcing ip_forward=0 + ARP isolation."
fi
if [ -f /etc/sysctl.d/99-pi-hardening.conf ] && [ "$SYSCTL_CONF" != "/etc/sysctl.d/99-pi-hardening.conf" ]; then
    mv /etc/sysctl.d/99-pi-hardening.conf "/root/99-pi-hardening.conf.bak-$STAMP"
    info "Archived legacy /etc/sysctl.d/99-pi-hardening.conf -> /root/99-pi-hardening.conf.bak-$STAMP"
fi
IP_FWD_LINE="net.ipv4.ip_forward = 0"
if [ "$ALLOW_IP_FORWARD" = yes ]; then
    IP_FWD_LINE="# net.ipv4.ip_forward left unchanged (ALLOW_IP_FORWARD=yes, e.g. Docker)"
    info "ALLOW_IP_FORWARD=yes: leaving net.ipv4.ip_forward unchanged."
fi
# A leading '-' makes systemd-sysctl (used at boot) ignore keys this kernel lacks;
# 'sysctl -e' does the same for the immediate apply below.
cat > "$SYSCTL_CONF" <<EOF
# Managed by pi-hardening
# --- Network ---
$IP_FWD_LINE
-net.ipv6.conf.all.forwarding = 0
-net.ipv6.conf.default.forwarding = 0
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.conf.all.rp_filter = $RP_FILTER_VAL
net.ipv4.conf.default.rp_filter = $RP_FILTER_VAL
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
-net.ipv6.conf.all.accept_redirects = 0
-net.ipv6.conf.default.accept_redirects = 0
-net.ipv6.conf.all.accept_source_route = 0
-net.ipv6.conf.default.accept_source_route = 0
# --- Kernel ---
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.sysrq = 0
-kernel.unprivileged_bpf_disabled = 1
-net.core.bpf_jit_harden = 2
-kernel.yama.ptrace_scope = 1
-kernel.kexec_load_disabled = 1
# --- Filesystem ---
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
EOF
# UFW loads /etc/ufw/sysctl.conf after systemd-sysctl on boot and ships log_martians=0 by default.
if [ -f /etc/ufw/sysctl.conf ] && grep -qE '^net/ipv4/conf/(all|default)/log_martians=0' /etc/ufw/sysctl.conf; then
    cp -a /etc/ufw/sysctl.conf "/root/ufw-sysctl.conf.bak-$STAMP"
    sed -i -E 's#^(net/ipv4/conf/(all|default)/log_martians)=0#\1=1#' /etc/ufw/sysctl.conf
    info "Updated /etc/ufw/sysctl.conf so UFW preserves log_martians=1 on boot."
fi
sysctl -e -q -p "$SYSCTL_CONF" || info "Some sysctl keys could not be applied on this kernel (see above)."
ok "Kernel parameters applied."

# Rarely used network protocols and filesystems with a history of kernel bugs.
# "install <mod> /bin/false" also stops them being auto-loaded on demand.
{
    echo "# Managed by pi-hardening v$SCRIPT_VERSION"
    for m in dccp sctp rds tipc cramfs freevxfs hfs hfsplus jffs2 udf; do
        echo "install $m /bin/false"
        echo "blacklist $m"
    done
    if [ "$BLOCK_USB_STORAGE" = yes ]; then
        echo "# USB mass storage (the OTG port is the main physical attack surface)"
        echo "install usb-storage /bin/false"
        echo "install uas /bin/false"
        echo "blacklist usb-storage"
        echo "blacklist uas"
    fi
} > "$MODPROBE_CONF"
LOADED_MODULES="$(lsmod 2>/dev/null || true)"
for m in dccp sctp rds tipc cramfs freevxfs hfs hfsplus jffs2 udf; do
    if grep -q "^$m " <<<"$LOADED_MODULES"; then
        info "Module $m is currently loaded; it will stay loaded until reboot."
    fi
done
ok "Unused kernel modules blocked ($MODPROBE_CONF)."

# =================================================================================
# 6. Automatic security updates
# =================================================================================
task 6 "Configuring unattended-upgrades..."
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
# Debian's defaults only match Debian origins. Raspberry Pi OS also needs:
#  - "Raspberry Pi Foundation" (archive.raspberrypi.com: kernel, firmware, Pi tools)
#  - "Raspbian" (32-bit OS: every package comes from here, so without this
#    unattended-upgrades installs nothing at all)
cat > "$UU_CONF" <<EOF
// Managed by pi-hardening v$SCRIPT_VERSION
Unattended-Upgrade::Origins-Pattern {
        "origin=Raspberry Pi Foundation,codename=\${distro_codename}";
        "origin=Raspbian,codename=\${distro_codename}";
};
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "$([ "$AUTO_REBOOT_UPDATES" = yes ] && echo true || echo false)";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
EOF
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
if unattended-upgrade --dry-run >/dev/null 2>&1; then
    ok "unattended-upgrades configured (dry run OK)."
else
    info "unattended-upgrades dry run reported a problem; check 'sudo unattended-upgrade --dry-run -d'."
fi

# =================================================================================
# 7. Authenticated time sync (chrony + NTS)
# =================================================================================
task 7 "Configuring authenticated time sync (chrony + NTS)..."
if [ "$ENABLE_CHRONY_NTS" = yes ]; then
    if command -v chronyd >/dev/null && chronyd -v 2>&1 | grep -q '+NTS'; then
        CHRONY_CONF=/etc/chrony/chrony.conf
        backup "$CHRONY_CONF"
        mkdir -p /etc/chrony/conf.d /var/lib/chrony

        # Disable unauthenticated default pools and DHCP-injected NTP servers so
        # chrony only trusts authenticated NTS sources.
        sed -i -E 's/^([[:space:]]*(pool|server)[[:space:]])/#\1/' "$CHRONY_CONF"
        sed -i -E 's/^([[:space:]]*sourcedir[[:space:]]+\/run\/chrony-dhcp)/#\1/' "$CHRONY_CONF"
        if ! grep -qE '^[[:space:]]*confdir[[:space:]]+/etc/chrony/conf\.d' "$CHRONY_CONF"; then
            printf '\nconfdir /etc/chrony/conf.d\n' >> "$CHRONY_CONF"
        fi

        backup "$CHRONY_DROPIN"
        cat > "$CHRONY_DROPIN" <<EOF
# Managed by pi-hardening v$SCRIPT_VERSION ($STAMP)
# Authenticated Network Time Security (NTS, RFC 8915) over TLS 1.3.
# Three independent operators let chrony outvote any faulty source.
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
server ptbtime2.ptb.de iburst nts

# Persist NTS cookies across reboots to minimize TLS key exchanges.
ntsdumpdir /var/lib/chrony

# Raspberry Pi boards without a battery-backed RTC boot with a stale clock.
# nocerttimecheck 1 skips ONLY the cert date check on the very first sync
# (CA chain and hostname are still verified); full checks apply thereafter.
nocerttimecheck 1
makestep 1 3
EOF
        chmod 644 "$CHRONY_DROPIN"

        if chronyd -p >/dev/null 2>&1; then
            systemctl enable --now chrony >/dev/null 2>&1 || systemctl enable --now chronyd >/dev/null 2>&1 || true
            systemctl restart chrony >/dev/null 2>&1 || systemctl restart chronyd >/dev/null 2>&1 || true
            ok "chrony configured with authenticated NTS (verify with 'chronyc -N authdata')."
        else
            print_color red "chronyd config check failed; restoring previous chrony configuration."
            cp -a "$CHRONY_CONF.bak-$STAMP" "$CHRONY_CONF"
            if [ -e "$CHRONY_DROPIN.bak-$STAMP" ]; then mv "$CHRONY_DROPIN.bak-$STAMP" "$CHRONY_DROPIN"; else rm -f "$CHRONY_DROPIN"; fi
            systemctl restart chrony >/dev/null 2>&1 || true
        fi
    else
        info "chronyd with +NTS support not found; skipping NTS configuration."
    fi
else
    info "Skipped."
fi

# =================================================================================
# 8. Minimize services / radios, boot hardening (AppArmor, serial), & sandboxing
# =================================================================================
task 8 "Disabling non-essential services, hardening boot, and sandboxing daemons..."
disable_unit() {
    if systemctl list-unit-files "$1" 2>/dev/null | grep -q "^$1"; then
        systemctl disable --now "$1" &>/dev/null || true
        echo "  disabled $1"
    fi
}
BOOT_CONFIG_BACKED_UP=no
backup_boot_config() {
    if [ "$BOOT_CONFIG_BACKED_UP" = no ]; then
        backup "$BOOT_CONFIG"
        BOOT_CONFIG_BACKED_UP=yes
    fi
}

if [ "$DISABLE_BLUETOOTH" = yes ]; then
    disable_unit bluetooth.service
    disable_unit hciuart.service
    if [ -n "$BOOT_CONFIG" ]; then
        if ! grep -qE '^[[:space:]]*dtoverlay=(pi3-)?disable-bt' "$BOOT_CONFIG"; then
            backup_boot_config
            # Add under an explicit [all] so it is not swallowed by a model-specific section.
            printf '\n[all]\n# Added by pi-hardening: turn off the Bluetooth radio\ndtoverlay=disable-bt\n' >> "$BOOT_CONFIG"
            echo "  added dtoverlay=disable-bt to $BOOT_CONFIG (takes effect after reboot)"
        fi
    else
        info "Could not find config.txt; Bluetooth radio is only disabled in software."
    fi
fi

if [ "$DISABLE_SERIAL_CONSOLE" = yes ]; then
    for s in serial-getty@ttyS0.service serial-getty@ttyAMA0.service serial-getty@serial0.service; do
        disable_unit "$s"
    done
    if [ -n "$BOOT_CONFIG" ]; then
        if grep -qE '^[[:space:]]*enable_uart=1' "$BOOT_CONFIG"; then
            backup_boot_config
            sed -i -E 's/^([[:space:]]*)enable_uart=1/\1enable_uart=0/' "$BOOT_CONFIG"
            echo "  switched enable_uart=1 -> enable_uart=0 in $BOOT_CONFIG"
        elif ! grep -qE '^[[:space:]]*enable_uart=0' "$BOOT_CONFIG"; then
            backup_boot_config
            printf '\n[all]\n# Added by pi-hardening: disable GPIO UART console\nenable_uart=0\n' >> "$BOOT_CONFIG"
            echo "  added enable_uart=0 to $BOOT_CONFIG (takes effect after reboot)"
        fi
    fi
fi

if [ "$DISABLE_SERIAL_CONSOLE" = yes ] || [ "$ENABLE_APPARMOR" = yes ]; then
    if [ -n "$BOOT_CMDLINE" ]; then
        if edit_cmdline_file "$BOOT_CMDLINE" "$DISABLE_SERIAL_CONSOLE" "$ENABLE_APPARMOR"; then
            [ "$DISABLE_SERIAL_CONSOLE" = yes ] && echo "  removed serial console from $BOOT_CMDLINE (takes effect after reboot)"
            [ "$ENABLE_APPARMOR" = yes ] && echo "  enabled apparmor=1 security=apparmor in $BOOT_CMDLINE (takes effect after reboot)"
        fi
    else
        info "Could not find cmdline.txt; skipped kernel boot arguments for AppArmor/serial."
    fi
fi

if [ "$ENABLE_APPARMOR" = yes ]; then
    systemctl enable apparmor.service >/dev/null 2>&1 || true
    echo "  enabled apparmor.service"
fi

if [ "$SANDBOX_SERVICES" = yes ] && [ "$INSTALL_FAIL2BAN" = yes ]; then
    F2B_DROPIN_DIR="/etc/systemd/system/fail2ban.service.d"
    F2B_DROPIN="$F2B_DROPIN_DIR/99-pi-hardening.conf"
    mkdir -p "$F2B_DROPIN_DIR"
    cat > "$F2B_DROPIN" <<EOF
# Managed by pi-hardening v$SCRIPT_VERSION
[Service]
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
LockPersonality=yes
EOF
    systemctl daemon-reload
    if systemctl restart fail2ban >/dev/null 2>&1; then
        echo "  applied systemd sandboxing to fail2ban.service"
    else
        info "fail2ban failed to restart with sandbox drop-in; reverting $F2B_DROPIN."
        rm -f "$F2B_DROPIN"
        systemctl daemon-reload
        systemctl restart fail2ban >/dev/null 2>&1 || true
    fi
fi

if [ "$DISABLE_AVAHI" = yes ]; then
    disable_unit avahi-daemon.socket
    disable_unit avahi-daemon.service
elif [ -n "$ADMIN_IFACE" ] && [ -f /etc/avahi/avahi-daemon.conf ]; then
    AVAHI_CONF=/etc/avahi/avahi-daemon.conf
    backup "$AVAHI_CONF"
    if grep -qE '^[#[:space:]]*allow-interfaces=' "$AVAHI_CONF"; then
        sed -i -E "s|^[#[:space:]]*allow-interfaces=.*|allow-interfaces=$ADMIN_IFACE|" "$AVAHI_CONF"
    else
        sed -i "/^\[server\]/a allow-interfaces=$ADMIN_IFACE" "$AVAHI_CONF"
    fi
    if grep -qE '^[#[:space:]]*enable-reflector=' "$AVAHI_CONF"; then
        sed -i -E 's|^[#[:space:]]*enable-reflector=.*|enable-reflector=no|' "$AVAHI_CONF"
    fi
    systemctl try-restart avahi-daemon.service >/dev/null 2>&1 || true
    echo "  restricted avahi-daemon mDNS to $ADMIN_IFACE only (reflector off)"
fi
if [ "$DISABLE_CLOUD_INIT" = yes ]; then
    # Settings it already applied (user, Wi-Fi via netplan/NetworkManager, SSH) stay in place.
    touch /etc/cloud/cloud-init.disabled
    echo "  disabled cloud-init (re-enable: sudo rm /etc/cloud/cloud-init.disabled)"
fi
# Never disable Wi-Fi here: on a Zero 2 W it is usually the only network link.
ok "Services, boot options, and sandboxing configured."

# =================================================================================
# 9. Accounts, console and sudo
# =================================================================================
task 9 "Hardening accounts, console and sudo..."
# Console autologin (raspi-config "Console Autologin") gives a root-capable shell
# to anyone who plugs in a keyboard and monitor.
AUTOLOGIN_FILES="$(grep -lsE -- '--autologin|-a[[:space:]]' \
    /etc/systemd/system/getty@*.service.d/*.conf \
    /etc/systemd/system/serial-getty@*.service.d/*.conf 2>/dev/null || true)"
while IFS= read -r f; do
    [ -n "$f" ] || continue
    mv "$f" "/root/$(basename "$(dirname "$f")")-$(basename "$f").bak-$STAMP"
    echo "  removed console autologin: $f (takes effect after reboot)"
done <<<"$AUTOLOGIN_FILES"
[ -n "$AUTOLOGIN_FILES" ] && systemctl daemon-reload

EMPTY_PW_USERS="$(awk -F: '$2=="" {print $1}' /etc/shadow)"
while IFS= read -r u; do
    [ -n "$u" ] || continue
    passwd -l "$u" >/dev/null
    echo "  locked account with EMPTY password: $u"
done <<<"$EMPTY_PW_USERS"

if [ "$LOCK_ROOT_PASSWORD" = yes ]; then
    passwd -l root >/dev/null
    echo "  locked root password (use sudo)"
fi

if [ "$SUDO_REQUIRE_PASSWORD" = yes ]; then
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        backup "$f"
        # Move the backup out of /etc/sudoers.d; sudo would otherwise parse it.
        mv "$f.bak-$STAMP" "/root/$(basename "$f").bak-$STAMP"
        sed -i -E "s/^([[:space:]]*${SSH_USER}[[:space:]].*)NOPASSWD:[[:space:]]*/\1/" "$f"
        if ! visudo -cf "$f" >/dev/null; then
            cp -a "/root/$(basename "$f").bak-$STAMP" "$f"
            die "visudo rejected $f; original restored."
        fi
        echo "  removed NOPASSWD for $SSH_USER in $f"
    done <<<"$SUDO_NOPASSWD_FILES"
    echo "  sudo now asks for $SSH_USER's password"
fi
if grep -qsE '^[[:space:]]*%sudo[[:space:]].*NOPASSWD' /etc/sudoers.d/* 2>/dev/null; then
    info "Note: a %sudo group NOPASSWD rule exists in /etc/sudoers.d/; review it manually if unintended."
fi
ok "Accounts reviewed."

# =================================================================================
# 10. Filesystem mounts and logging
# =================================================================================
task 10 "Hardening temporary filesystems and logging..."
FSTAB_CHANGED=no
fstab_add() {
    # fstab_add <mountpoint> <line>; skipped if fstab already has the mountpoint
    if ! awk -v m="$1" '$2==m {f=1} END {exit !f}' /etc/fstab; then
        [ "$FSTAB_CHANGED" = yes ] || backup /etc/fstab
        FSTAB_CHANGED=yes
        printf '# Added by pi-hardening\n%s\n' "$2" >> /etc/fstab
        echo "  fstab: $2"
    fi
}
fstab_add /dev/shm "tmpfs /dev/shm tmpfs defaults,nosuid,nodev,noexec 0 0"
[ "$TMPFS_TMP" = yes ] && fstab_add /tmp "tmpfs /tmp tmpfs defaults,nosuid,nodev,mode=1777,size=25% 0 0"
if [ "$FSTAB_CHANGED" = yes ]; then
    # A broken fstab drops a headless Pi into emergency mode, so verify first.
    if ! findmnt --verify --tab-file /etc/fstab >/dev/null 2>&1; then
        findmnt --verify --tab-file /etc/fstab || true
        cp -a "/etc/fstab.bak-$STAMP" /etc/fstab
        info "fstab verification failed; original restored and mount changes skipped."
    else
        systemctl daemon-reload
    fi
fi
mount -o remount,nosuid,nodev,noexec /dev/shm 2>/dev/null || true
[ "$TMPFS_TMP" = yes ] && echo "  /tmp moves to RAM after reboot"

# Keep logs across reboots (evidence of an intrusion should survive a reboot),
# but cap their size on the SD card.
mkdir -p "$(dirname "$JOURNALD_CONF")" /var/log/journal
cat > "$JOURNALD_CONF" <<'EOF'
# Managed by pi-hardening
[Journal]
Storage=persistent
SystemMaxUse=64M
SystemMaxFileSize=8M
RuntimeMaxUse=16M
EOF
systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
systemctl restart systemd-journald
journalctl --flush >/dev/null 2>&1 || true
ok "Mounts and logging configured (journal: persistent, max 64 MB)."

# =================================================================================
# 11. Cleanup
# =================================================================================
task 11 "Cleaning up..."
apt-get "${APT_OPTS[@]}" autoremove --purge
apt-get clean
ok "Cleanup complete."

# =================================================================================
# Summary & Post-Quantum Readiness Report
# =================================================================================
ok "==========================================================="
ok "            Raspberry Pi Hardening Complete"
ok "==========================================================="
echo "  - Packages updated (full-upgrade)."
echo "  - SSH: port $SSH_PORT, keys only, root off, user '$SSH_USER' only, local-fwd=$TCP_FWD."
echo "  - UFW: deny inbound+routed; outgoing=$([ "$UFW_STRICT_OUTGOING" = yes ] && echo 'strict allowlist' || echo 'allow'); admin iface=${ADMIN_IFACE:-any}, CIDRs=${ADMIN_SUBNETS:-any}."
if [ "$PIHOLE_MODE" = yes ]; then
    echo "  - Pi-hole firewall: DNS 53/udp+tcp allowed from ($DNS_ALLOW_SUBNETS); web UI=$PIHOLE_ALLOW_WEB; DHCP=$PIHOLE_ALLOW_DHCP."
    if [ "$PIHOLE_ALLOW_WEB" = none ] && [ "$SSH_ALLOW_LOCAL_FORWARD" = yes ]; then
        echo "    Access Pi-hole UI via SSH tunnel: ssh -p $SSH_PORT -L 8080:127.0.0.1:80 $SSH_USER@<pi-address>"
        echo "    then open http://localhost:8080/admin in your browser."
    fi
    echo "    Reminder: unattended-upgrades does NOT update Pi-hole; run 'sudo pihole -up' periodically."
fi
echo "  - fail2ban: $INSTALL_FAIL2BAN   chrony NTS: $ENABLE_CHRONY_NTS"
echo "  - AppArmor: $ENABLE_APPARMOR   GPIO serial console disabled: $DISABLE_SERIAL_CONSOLE   systemd sandboxing: $SANDBOX_SERVICES"
echo "  - Kernel/network sysctl hardening: $SYSCTL_CONF"
echo "  - Automatic updates incl. Raspberry Pi repos (auto-reboot: $AUTO_REBOOT_UPDATES)."
echo "  - Bluetooth disabled: $DISABLE_BLUETOOTH   Avahi disabled: $DISABLE_AVAHI"
echo "  - Unused kernel modules blocked (USB storage too: $BLOCK_USB_STORAGE)."
echo "  - Console autologin removed: ${AUTOLOGIN_FILES:+yes}${AUTOLOGIN_FILES:-none found}   Empty-password accounts locked: ${EMPTY_PW_USERS:-none}"
echo "  - root password locked: $LOCK_ROOT_PASSWORD   sudo requires password: $SUDO_REQUIRE_PASSWORD"
echo "  - /dev/shm noexec; /tmp in RAM: $TMPFS_TMP; persistent journal capped at 64 MB."
echo "  - cloud-init disabled: $DISABLE_CLOUD_INIT"
echo "  - Log: $LOG_FILE   Backups: *.bak-$STAMP"

if [ "$ENABLE_APPARMOR" = yes ]; then
    LSM_NOW="$(cat /sys/kernel/security/lsm 2>/dev/null || echo unknown)"
    if grep -qw apparmor <<<"$LSM_NOW"; then
        echo "  - AppArmor LSM: ACTIVE now ($LSM_NOW)"
    else
        echo "  - AppArmor LSM: configured in $BOOT_CMDLINE (will activate after reboot)"
    fi
fi

print_color yellow "Post-quantum cryptography readiness:"
OPENSSL_VER="$(openssl version 2>/dev/null || echo unknown)"
echo "    OS:      ${PRETTY_NAME:-unknown}"
echo "    OpenSSH: $(ssh -V 2>&1)"
echo "    SSH KEX: $(awk '/^kexalgorithms /{print $2}' <<<"$EFFECTIVE")"
if grep -q 'mlkem768x25519-sha256' <<<"$EFFECTIVE"; then
    echo "    SSH PQ:  ACTIVE (NIST FIPS 203 hybrid mlkem768x25519-sha256)"
elif grep -q 'sntrup761x25519-sha512' <<<"$EFFECTIVE"; then
    echo "    SSH PQ:  ACTIVE (pre-NIST hybrid sntrup761x25519-sha512; upgrade to Debian 13 Trixie for ML-KEM)"
else
    echo "    SSH PQ:  NOT AVAILABLE on this OpenSSH version (upgrade to Raspberry Pi OS Trixie)"
fi
echo "    OpenSSL: $OPENSSL_VER"
if openssl list -tls-groups -tls1_3 2>/dev/null | grep -qi 'X25519MLKEM768'; then
    echo "    TLS PQ:  ACTIVE (RFC 10024 / FIPS 203 X25519MLKEM768 enabled by default in OpenSSL 3.5+)"
else
    echo "    TLS PQ:  NOT AVAILABLE in $OPENSSL_VER (upgrade to Raspberry Pi OS Trixie for OpenSSL 3.5+ ML-KEM)"
fi

if command -v systemd-analyze >/dev/null 2>&1; then
    print_color yellow "systemd service exposure summary (lower is tighter):"
    for svc in ssh.service fail2ban.service chrony.service unbound.service pihole-FTL.service; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            SCORE="$(systemd-analyze security --no-pager "$svc" 2>/dev/null | awk '/Overall exposure level/{print $NF, $(NF-1)}' || true)"
            [ -n "$SCORE" ] && printf '    %-22s %s\n' "$svc" "$SCORE"
        fi
    done
fi

if [ "$RUN_LYNIS" = yes ] && command -v lynis >/dev/null 2>&1; then
    print_color yellow "Running Lynis security audit (this takes ~2 minutes on a Zero 2 W)..."
    lynis audit system --quick --quiet >/dev/null 2>&1 || true
    HARDENING_IDX="$(awk -F= '/^hardening_index=/{print $2}' /var/log/lynis-report.dat 2>/dev/null || true)"
    echo "    Lynis Hardening Index: ${HARDENING_IDX:-see /var/log/lynis.log}  (full details: /var/log/lynis.log)"
fi

print_color yellow "Services listening on the network right now (anything unexpected? remove it):"
ss -H -tulpn 2>/dev/null | awk '$5 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/ {printf "    %-4s %-28s %s\n", $1, $5, $7}' || true
echo "    (UFW blocks inbound to anything not listed in the firewall rules above.)"
print_color red "BEFORE closing this session, open a NEW terminal and test:"
echo "    ssh -p $SSH_PORT $SSH_USER@<pi-address>"
print_color red "A REBOOT is required for all changes (firmware/kernel/AppArmor) to take effect."

if [ "$ASSUME_YES" != yes ]; then
    read -r -p "Reboot now? (y/n): " REPLY
    if [[ $REPLY =~ ^[Yy]$ ]]; then ok "Rebooting..."; reboot; fi
fi
info "Reboot manually with 'sudo reboot' once you have verified SSH access."
exit 0
