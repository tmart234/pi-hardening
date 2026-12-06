#!/bin/sh
# =================================================================================
# Raspberry Pi 5 - OpenWrt 25.12 Hardened Privacy Router & VLAN Setup (v1)
#
# Configures a Raspberry Pi 5 running OpenWrt 25.12+ (uses apk; falls back to opkg
# on 24.10) as the perimeter firewall/router paired with a Raspberry Pi Zero 2 W
# running Pi-hole v6 + Post-Quantum Unbound DoT (harden_pi.sh / setup_dns_dot.sh /
# harden_pihole.sh).
#
# What this script configures:
#   - Full sysupgrade backup to /root/openwrt-backup-<timestamp>.tar.gz first.
#   - SSH hardening: verifies active SSH public key before disabling password auth,
#     binds Dropbear strictly to LAN (OpenWrt 25.12 Dropbear 2025.89 negotiates
#     post-quantum sntrup761x25519 KEX by default), disables mDNS SSH announce,
#     and optionally migrates to OpenSSH (FIPS 203 mlkem768x25519-sha256).
#   - LuCI (uHTTPd) hardening: installs luci-ssl for HTTPS redirect, binds strictly
#     to LAN IP or localhost SSH tunnel only (never exposed to WAN or IoT).
#   - Authenticated time sync: replaces BusyBox sysntpd with chrony-nts (RFC 8915)
#     across 3 independent NTS operators and ignores ISP DHCP NTP.
#   - DSA bridge-VLAN segmentation on LAN_DEV (default eth0):
#       * Main / Humans VLAN (default VLAN 10, untagged PVID — works immediately
#         with a dumb switch like TL-SG105 and as native VLAN on a smart switch).
#       * IoT VLAN (default VLAN 20, tagged 802.1Q for smart switch + VLAN AP).
#   - Optional WAN setup (DHCP or PPPoE, optional CenturyLink VLAN 201, custom
#     WAN DNS with peerdns=0 so even the router itself avoids ISP DNS).
#   - Firewall4 (nftables) hardening: stealth WAN (DROP), isolated IoT zone,
#     one-way Main -> IoT stateful forwarding (Apple Home + Chromecast work while
#     IoT cannot scan or initiate connections into Main LAN), mandatory DNS
#     redirection (hijacks LG webOS hardcoded 8.8.8.8:53 to Pi-hole while
#     preserving real IoT client IPs), outbound DoT (853) & IPv6 DNS leak blocks,
#     and UPnP (miniupnpd) disable.
#   - Scoped mDNS reflector (avahi-nodbus-daemon) reflecting ONLY between Main
#     and IoT VLANs (never WAN) for cross-VLAN Apple Home & Chromecast.
#   - Kernel sysctl hardening + packet steering, persisted in /etc/sysupgrade.conf.
#
# Usage:
#   sh setup_openwrt_pi5.sh
#   LAN_IP=192.168.10.1 PIHOLE_IP=192.168.10.2 sh setup_openwrt_pi5.sh -y
#   WAN_PROTO=pppoe WAN_VLAN=201 PPPOE_USER=... PPPOE_PASS=... sh setup_openwrt_pi5.sh
# =================================================================================

set -eu

STAMP="$(date +%Y%m%d-%H%M%S)"
ASSUME_YES="${ASSUME_YES:-no}"
SKIP_NETWORK_RESTART="${SKIP_NETWORK_RESTART:-no}"

# --- Tunables (override via environment variables or answer interactively) -------
LAN_DEV="${LAN_DEV:-}"                       # default: eth0 (Pi 5 built-in GbE)
WAN_DEV="${WAN_DEV:-}"                       # default: eth1 (USB3-GbE or PCIe NIC)
WAN_PROTO="${WAN_PROTO:-}"                   # keep | dhcp | pppoe
WAN_VLAN="${WAN_VLAN-__ask__}"               # e.g. 201 for CenturyLink Fiber, or empty
WAN_DNS="${WAN_DNS-__ask__}"                 # router's own upstream DNS, e.g. "1.1.1.1 9.9.9.9"
PPPOE_USER="${PPPOE_USER:-}"
PPPOE_PASS="${PPPOE_PASS:-}"

MAIN_VLAN_ID="${MAIN_VLAN_ID:-}"             # default: 10 (untagged PVID on LAN_DEV)
IOT_VLAN_ID="${IOT_VLAN_ID:-}"               # default: 20 (tagged 802.1Q on LAN_DEV)
LAN_IP="${LAN_IP:-}"                         # default: current LAN IP (recommended: 192.168.10.1)
IOT_IP="${IOT_IP:-}"                         # default: 192.168.20.1
ENABLE_IOT_VLAN="${ENABLE_IOT_VLAN:-}"       # yes | no (default: yes)
IOT_ALLOW_WAN="${IOT_ALLOW_WAN:-}"           # yes | no (default: yes — LG TV needs YouTube)

PIHOLE_IP="${PIHOLE_IP-__ask__}"             # Pi Zero 2 W static IP on Main LAN (or "none")
PIHOLE_MAC="${PIHOLE_MAC-__ask__}"           # optional MAC for static DHCP reservation
PIHOLE_IPV6="${PIHOLE_IPV6:-}"               # optional Pi-hole IPv6 ULA address
DISABLE_IPV6_DNS_LEAK="${DISABLE_IPV6_DNS_LEAK:-}" # yes | no (default: yes)

SSH_PORT="${SSH_PORT:-}"                     # default: 22
INSTALL_OPENSSH="${INSTALL_OPENSSH:-}"       # yes | no (default: no; Dropbear 2025.89 has PQ sntrup761)
ENABLE_LUCI_HTTPS="${ENABLE_LUCI_HTTPS:-}"   # yes | no (default: yes)
LUCI_BIND="${LUCI_BIND:-}"                   # lan | local (default: lan)
ENABLE_CHRONY_NTS="${ENABLE_CHRONY_NTS:-}"   # yes | no (default: yes)
ENABLE_MDNS_REFLECTOR="${ENABLE_MDNS_REFLECTOR:-}" # yes | no (default: yes)
INSTALL_USB_NIC_DRIVERS="${INSTALL_USB_NIC_DRIVERS:-}" # yes | no (default: no)
INSTALL_SQM="${INSTALL_SQM:-}"               # yes | no (default: no)
INSTALL_WIREGUARD="${INSTALL_WIREGUARD:-}"   # yes | no (default: no)

# --- Helpers (pure POSIX sh — BusyBox ash compatible) ----------------------------
info() { printf '\n\033[0;33m%s\033[0m\n' "$1"; }
ok()   { printf '\n\033[0;32m%s\033[0m\n' "$1"; }
die()  { printf '\n\033[0;31mERROR: %s\033[0m\n' "$1" >&2; exit 1; }

set_var() {
    case "$1" in
        ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) die "Internal error: invalid variable name '$1'" ;;
    esac
    eval "$1=\$2"
}

get_var() {
    case "$1" in
        ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) die "Internal error: invalid variable name '$1'" ;;
    esac
    eval "printf '%s' \"\${$1:-}\""
}

ask_yn() {
    _ay_var="$1"
    _ay_q="$2"
    _ay_def="$3"
    _ay_cur="$(get_var "$_ay_var")"
    [ -n "$_ay_cur" ] && return 0
    if [ "$ASSUME_YES" = yes ]; then
        _ay_reply="$_ay_def"
    else
        _ay_hint="[y/N]"
        [ "$_ay_def" = y ] && _ay_hint="[Y/n]"
        printf '%s %s: ' "$_ay_q" "$_ay_hint"
        IFS= read -r _ay_reply || _ay_reply=""
        [ -n "$_ay_reply" ] || _ay_reply="$_ay_def"
    fi
    case "$_ay_reply" in
        [Yy]*) set_var "$_ay_var" yes ;;
        *)     set_var "$_ay_var" no ;;
    esac
}

ask() {
    _a_var="$1"
    _a_q="$2"
    _a_def="$3"
    if [ "$ASSUME_YES" = yes ]; then
        _a_reply="$_a_def"
    else
        if [ -n "$_a_def" ]; then
            printf '%s [%s]: ' "$_a_q" "$_a_def"
        else
            printf '%s [none]: ' "$_a_q"
        fi
        IFS= read -r _a_reply || _a_reply=""
        [ -n "$_a_reply" ] || _a_reply="$_a_def"
    fi
    set_var "$_a_var" "$_a_reply"
}

valid_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_vlan() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 4094 ]
}

valid_iface_name() {
    case "$1" in
        ''|*[!A-Za-z0-9_.:-]*) return 1 ;;
    esac
    return 0
}

valid_ipv4() {
    _ip="$1"
    case "$_ip" in
        ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
    esac
    _old_ifs="$IFS"
    IFS='.'
    # shellcheck disable=SC2086
    set -- $_ip
    IFS="$_old_ifs"
    [ $# -eq 4 ] || return 1
    for _oct in "$1" "$2" "$3" "$4"; do
        case "$_oct" in
            ''|*[!0-9]*|0[0-9]*) return 1 ;;
        esac
        [ "$_oct" -ge 0 ] && [ "$_oct" -le 255 ] || return 1
    done
    return 0
}

valid_mac() {
    printf '%s\n' "$1" | grep -qE '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'
}

ipv4_to_24_subnet() {
    printf '%s' "$1" | awk -F. '{printf "%s.%s.%s.0/24", $1, $2, $3}'
}

ipv4_suggest_pihole() {
    printf '%s' "$1" | awk -F. '{last = ($4 == 2 ? 3 : 2); printf "%s.%s.%s.%d", $1, $2, $3, last}'
}

count_ssh_keys() {
    _kf="$1"
    [ -r "$_kf" ] || { printf '0\n'; return 0; }
    grep -cE '^[[:space:]]*([^#[:space:]]+[[:space:]]+)?(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]' "$_kf" 2>/dev/null || true
}

# Locate an existing UCI section (named or anonymous) matching type & option=value.
# Prints the section identifier (e.g., "@zone[1]" or "br_lan") if found.
find_uci_section() {
    _fus_cfg="$1"
    _fus_type="$2"
    _fus_opt="$3"
    _fus_val="$4"
    uci -q show "$_fus_cfg" 2>/dev/null | awk -v t="$_fus_type" -v o="$_fus_opt" -v w="$_fus_val" '
        {
            eq = index($0, "=")
            if (eq == 0) next
            lhs = substr($0, 1, eq - 1)
            rhs = substr($0, eq + 1)
            if (substr(rhs, 1, 1) == "\047" && substr(rhs, length(rhs), 1) == "\047") {
                rhs = substr(rhs, 2, length(rhs) - 2)
            }
            n = split(lhs, p, ".")
            if (n == 2) {
                sec_type[p[2]] = rhs
            } else if (n == 3) {
                if (sec_type[p[2]] == t && p[3] == o && rhs == w) {
                    print p[2]
                    exit
                }
            }
        }
    '
}

add_sysupgrade_keep() {
    _path="$1"
    [ -f /etc/sysupgrade.conf ] || : > /etc/sysupgrade.conf
    if ! grep -Fxq "$_path" /etc/sysupgrade.conf 2>/dev/null; then
        printf '%s\n' "$_path" >> /etc/sysupgrade.conf
    fi
}

# --- CLI argument parsing --------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        -y|--yes) ASSUME_YES=yes ;;
        --no-restart-network) SKIP_NETWORK_RESTART=yes ;;
        -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
        *) die "Unknown argument: $1 (use -h for help)" ;;
    esac
    shift
done

# =================================================================================
# Pre-flight checks
# =================================================================================
[ "$(id -u)" -eq 0 ] || die "This script must be run as root on your OpenWrt router."
[ -f /etc/openwrt_release ] || die "/etc/openwrt_release not found; this script targets OpenWrt."
command -v uci >/dev/null 2>&1 || die "uci not found; this script requires OpenWrt."

PKG_MGR=""
if command -v apk >/dev/null 2>&1; then
    PKG_MGR="apk"
elif command -v opkg >/dev/null 2>&1; then
    PKG_MGR="opkg"
else
    die "Neither apk (OpenWrt 25.12+) nor opkg (OpenWrt 24.10) found."
fi

PKG_UPDATED=no
pkg_update() {
    [ "$PKG_UPDATED" = yes ] && return 0
    info "Updating package lists via $PKG_MGR..."
    if [ "$PKG_MGR" = apk ]; then
        apk update
    else
        opkg update
    fi
    PKG_UPDATED=yes
}

pkg_install() {
    pkg_update
    if [ "$PKG_MGR" = apk ]; then
        apk add "$@"
    else
        opkg install "$@"
    fi
}

OWRT_DESC="$(grep -E '^DISTRIB_DESCRIPTION=' /etc/openwrt_release 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d "\"'")"
OWRT_TARGET="$(grep -E '^DISTRIB_TARGET=' /etc/openwrt_release 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d "\"'")"
CUR_LAN_IP="$(uci -q get network.lan.ipaddr 2>/dev/null || true)"
valid_ipv4 "$CUR_LAN_IP" || CUR_LAN_IP="192.168.10.1"

info "Detected: ${OWRT_DESC:-OpenWrt} (${OWRT_TARGET:-unknown})   Package manager: $PKG_MGR"
echo "Current LAN IP: $CUR_LAN_IP"
if [ -n "${SSH_CONNECTION:-}" ]; then
    echo "Active SSH session: $SSH_CONNECTION"
fi

# =================================================================================
# Questions (all asked up front before modifying anything)
# =================================================================================
if [ -z "$LAN_DEV" ]; then
    ask LAN_DEV "LAN Ethernet device on Pi 5 (built-in Gigabit is eth0)" "eth0"
fi
valid_iface_name "$LAN_DEV" || die "Invalid LAN_DEV: '$LAN_DEV'"

if [ -z "$WAN_DEV" ]; then
    ask WAN_DEV "WAN Ethernet device on Pi 5 (USB3-GbE or PCIe NIC is typically eth1)" "eth1"
fi
valid_iface_name "$WAN_DEV" || die "Invalid WAN_DEV: '$WAN_DEV'"

if [ -z "$LAN_IP" ]; then
    ask LAN_IP "Main / Humans LAN router IP (use 192.168.10.1 to avoid CenturyLink 192.168.0.x collision; current: $CUR_LAN_IP)" "$CUR_LAN_IP"
fi
valid_ipv4 "$LAN_IP" || die "Invalid LAN_IP: '$LAN_IP'"
LAN_SUBNET="$(ipv4_to_24_subnet "$LAN_IP")"

ask_yn ENABLE_IOT_VLAN "Create isolated IoT VLAN (802.1Q tagged on $LAN_DEV)?" y
if [ "$ENABLE_IOT_VLAN" = yes ]; then
    if [ -z "$MAIN_VLAN_ID" ]; then
        ask MAIN_VLAN_ID "Main / Humans VLAN ID (untagged PVID on $LAN_DEV — works with dumb switch too)" "10"
    fi
    valid_vlan "$MAIN_VLAN_ID" || die "Invalid MAIN_VLAN_ID: '$MAIN_VLAN_ID'"

    if [ -z "$IOT_VLAN_ID" ]; then
        ask IOT_VLAN_ID "IoT VLAN ID (802.1Q tagged on $LAN_DEV)" "20"
    fi
    valid_vlan "$IOT_VLAN_ID" || die "Invalid IOT_VLAN_ID: '$IOT_VLAN_ID'"
    [ "$MAIN_VLAN_ID" != "$IOT_VLAN_ID" ] || die "MAIN_VLAN_ID and IOT_VLAN_ID must differ."

    if [ -z "$IOT_IP" ]; then
        ask IOT_IP "IoT VLAN router IP (/24 subnet)" "192.168.20.1"
    fi
    valid_ipv4 "$IOT_IP" || die "Invalid IOT_IP: '$IOT_IP'"
    IOT_SUBNET="$(ipv4_to_24_subnet "$IOT_IP")"
    [ "$LAN_SUBNET" != "$IOT_SUBNET" ] || die "LAN_SUBNET ($LAN_SUBNET) and IOT_SUBNET ($IOT_SUBNET) must differ."

    ask_yn IOT_ALLOW_WAN "Allow IoT VLAN outbound internet access (needed for LG TV YouTube)?" y
    ask_yn ENABLE_MDNS_REFLECTOR "Install scoped Avahi mDNS reflector between Main & IoT (for Apple Home + Chromecast)?" y
else
    MAIN_VLAN_ID=""
    IOT_VLAN_ID=""
    IOT_IP=""
    IOT_SUBNET=""
    IOT_ALLOW_WAN=no
    ENABLE_MDNS_REFLECTOR=no
fi

if [ -z "$WAN_PROTO" ]; then
    ask WAN_PROTO "Configure WAN interface now? (keep = leave current WAN untouched | dhcp | pppoe)" "keep"
fi
case "$WAN_PROTO" in
    keep|dhcp|pppoe) ;;
    *) die "Invalid WAN_PROTO: '$WAN_PROTO' (use keep, dhcp, or pppoe)" ;;
esac

if [ "$WAN_PROTO" != keep ]; then
    if [ "$WAN_VLAN" = "__ask__" ]; then
        ask WAN_VLAN "WAN 802.1Q VLAN tag (enter 201 for CenturyLink Fiber if required, or leave blank for untagged)" ""
    fi
    if [ -n "$WAN_VLAN" ]; then
        valid_vlan "$WAN_VLAN" || die "Invalid WAN_VLAN: '$WAN_VLAN'"
    fi
    if [ "$WAN_PROTO" = pppoe ]; then
        [ -n "$PPPOE_USER" ] || ask PPPOE_USER "CenturyLink PPPoE username" ""
        [ -n "$PPPOE_USER" ] || die "PPPOE_USER is required when WAN_PROTO=pppoe"
        if [ -z "$PPPOE_PASS" ]; then
            [ "$ASSUME_YES" = yes ] && die "PPPOE_PASS must be set in environment when using -y with WAN_PROTO=pppoe"
            printf 'CenturyLink PPPoE password: '
            stty -echo 2>/dev/null || true
            IFS= read -r PPPOE_PASS || PPPOE_PASS=""
            stty echo 2>/dev/null || true
            printf '\n'
            [ -n "$PPPOE_PASS" ] || die "PPPOE_PASS cannot be empty."
        fi
    fi
    if [ "$WAN_DNS" = "__ask__" ]; then
        ask WAN_DNS "Router's own upstream DNS (sets peerdns=0 to avoid ISP DNS; blank keeps ISP DNS)" "1.1.1.1 9.9.9.9"
    fi
    for _wd in $WAN_DNS; do
        valid_ipv4 "$_wd" || die "Invalid WAN_DNS IPv4 address: '$_wd'"
    done
else
    WAN_VLAN=""
    WAN_DNS=""
fi

SUGGESTED_PIHOLE="$(ipv4_suggest_pihole "$LAN_IP")"
if [ "$PIHOLE_IP" = "__ask__" ]; then
    ask PIHOLE_IP "Pi Zero 2 W Pi-hole static IP on Main LAN (or 'none' to stage router without Pi-hole yet)" "$SUGGESTED_PIHOLE"
fi
if [ "$PIHOLE_IP" = "none" ] || [ -z "$PIHOLE_IP" ]; then
    PIHOLE_IP=""
    PIHOLE_MAC=""
else
    valid_ipv4 "$PIHOLE_IP" || die "Invalid PIHOLE_IP: '$PIHOLE_IP'"
    [ "$PIHOLE_IP" != "$LAN_IP" ] || die "PIHOLE_IP ($PIHOLE_IP) cannot equal router LAN_IP ($LAN_IP)."
    if [ "$(ipv4_to_24_subnet "$PIHOLE_IP")" != "$LAN_SUBNET" ]; then
        die "PIHOLE_IP ($PIHOLE_IP) must be inside Main LAN subnet ($LAN_SUBNET)."
    fi
    if [ "$PIHOLE_MAC" = "__ask__" ]; then
        ask PIHOLE_MAC "Pi Zero 2 W MAC address for static DHCP reservation (optional, e.g. aa:bb:cc:dd:ee:ff)" ""
    fi
    if [ -n "$PIHOLE_MAC" ]; then
        valid_mac "$PIHOLE_MAC" || die "Invalid PIHOLE_MAC: '$PIHOLE_MAC' (expected xx:xx:xx:xx:xx:xx)"
    fi
fi

ask_yn DISABLE_IPV6_DNS_LEAK "Block client IPv6 DNS (port 53/853) & disable SLAAC/DHCPv6 DNS leak around IPv4 Pi-hole?" y

if [ -z "$SSH_PORT" ]; then
    ask SSH_PORT "Router SSH port (Dropbear/OpenSSH bound to Main LAN only)" "22"
fi
valid_port "$SSH_PORT" || die "Invalid SSH_PORT: '$SSH_PORT'"

# Ensure at least one SSH public key exists before disabling password authentication.
AUTH_KEYS="/etc/dropbear/authorized_keys"
EXISTING_KEYS="$(count_ssh_keys "$AUTH_KEYS")"
if [ "$EXISTING_KEYS" -eq 0 ] && [ "$ASSUME_YES" != yes ]; then
    info "No active SSH public keys found in $AUTH_KEYS."
    echo "Paste your SSH public key (ssh-ed25519 ...) from your computer to enable key-only login,"
    echo "or press Enter to keep password auth enabled for now:"
    IFS= read -r PASTED_KEY || PASTED_KEY=""
    if [ -n "$PASTED_KEY" ]; then
        case "$PASTED_KEY" in
            ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-nistp*\ *|sk-ssh-ed25519@openssh.com\ *|sk-ecdsa-sha2-nistp256@openssh.com\ *)
                mkdir -p /etc/dropbear
                chmod 700 /etc/dropbear
                printf '%s\n' "$PASTED_KEY" >> "$AUTH_KEYS"
                chmod 600 "$AUTH_KEYS"
                EXISTING_KEYS="$(count_ssh_keys "$AUTH_KEYS")"
                ok "Added SSH public key to $AUTH_KEYS."
                ;;
            *)
                die "Unrecognized SSH public key format. Copy the exact contents of ~/.ssh/id_ed25519.pub."
                ;;
        esac
    fi
fi

ask_yn INSTALL_OPENSSH "Replace Dropbear with OpenSSH for FIPS 203 mlkem768x25519-sha256? (n = keep Dropbear 2025.89 PQ sntrup761)" n
ask_yn ENABLE_LUCI_HTTPS "Install luci-ssl and force HTTPS redirect for LuCI Web UI?" y

if [ -z "$LUCI_BIND" ]; then
    ask LUCI_BIND "Bind LuCI Web UI to Main LAN IP or localhost SSH tunnel only? (lan | local)" "lan"
fi
case "$LUCI_BIND" in
    lan|local) ;;
    *) die "Invalid LUCI_BIND: '$LUCI_BIND' (use lan or local)" ;;
esac

ask_yn ENABLE_CHRONY_NTS "Replace BusyBox ntpd with chrony-nts (authenticated RFC 8915 NTS time sync)?" y
ask_yn INSTALL_USB_NIC_DRIVERS "Install common USB-Ethernet drivers (RTL8152/8153, AX88179, CDC-Ether)?" n
ask_yn INSTALL_SQM "Install SQM/CAKE QoS (luci-app-sqm) for bufferbloat control?" n
ask_yn INSTALL_WIREGUARD "Install WireGuard packages (luci-proto-wireguard, wireguard-tools)?" n

# =================================================================================
# 1. Full Pre-Change Backup
# =================================================================================
info "[1/10] Creating full OpenWrt backup before making changes..."
BACKUP_TGZ="/root/openwrt-backup-$STAMP.tar.gz"
if command -v sysupgrade >/dev/null 2>&1 && sysupgrade -b "$BACKUP_TGZ" >/dev/null 2>&1; then
    ok "Backup saved to $BACKUP_TGZ (restore with: sysupgrade -r $BACKUP_TGZ)."
else
    mkdir -p "/root/config-backup-$STAMP"
    cp -a /etc/config "/root/config-backup-$STAMP/"
    ok "Config backup saved to /root/config-backup-$STAMP/."
fi

# =================================================================================
# 2. Install Packages FIRST (while existing WAN / LAN connectivity is live)
# =================================================================================
info "[2/10] Installing selected OpenWrt packages ($PKG_MGR)..."
PKGS_TO_INSTALL=""
[ "$ENABLE_LUCI_HTTPS" = yes ]        && PKGS_TO_INSTALL="$PKGS_TO_INSTALL luci-ssl"
[ "$ENABLE_CHRONY_NTS" = yes ]        && PKGS_TO_INSTALL="$PKGS_TO_INSTALL chrony-nts ca-bundle"
[ "$ENABLE_MDNS_REFLECTOR" = yes ]    && PKGS_TO_INSTALL="$PKGS_TO_INSTALL avahi-nodbus-daemon"
[ "$INSTALL_USB_NIC_DRIVERS" = yes ]  && PKGS_TO_INSTALL="$PKGS_TO_INSTALL kmod-usb-net-rtl8152 kmod-usb-net-asix-ax88179 kmod-usb-net-cdc-ether"
[ "$INSTALL_SQM" = yes ]              && PKGS_TO_INSTALL="$PKGS_TO_INSTALL luci-app-sqm"
[ "$INSTALL_WIREGUARD" = yes ]        && PKGS_TO_INSTALL="$PKGS_TO_INSTALL kmod-wireguard wireguard-tools luci-proto-wireguard"
if [ "$INSTALL_OPENSSH" = yes ]; then
    if [ "$EXISTING_KEYS" -gt 0 ]; then
        PKGS_TO_INSTALL="$PKGS_TO_INSTALL openssh-server openssh-sftp-server"
    else
        info "  Skipping OpenSSH install because no SSH key is installed yet (prevents root lockout)."
        INSTALL_OPENSSH=no
    fi
fi

if [ -n "$PKGS_TO_INSTALL" ]; then
    # shellcheck disable=SC2086
    pkg_install $PKGS_TO_INSTALL
    ok "Packages installed."
else
    echo "  No extra packages selected."
fi

# =================================================================================
# 3. Harden SSH (Dropbear LAN-only + optional OpenSSH FIPS 203 ML-KEM)
# =================================================================================
info "[3/10] Hardening SSH (LAN-only, key-only when key present, PQ KEX)..."
uci set dropbear.@dropbear[0].Interface='lan'
uci set dropbear.@dropbear[0].Port="$SSH_PORT"
uci set dropbear.@dropbear[0].GatewayPorts='0'
uci set dropbear.@dropbear[0].IdleTimeout='900'
uci set dropbear.@dropbear[0].MaxAuthTries='3'
uci set dropbear.@dropbear[0].mdns='0'

if [ "$EXISTING_KEYS" -gt 0 ]; then
    uci set dropbear.@dropbear[0].PasswordAuth='0'
    uci set dropbear.@dropbear[0].RootPasswordAuth='0'
    echo "  Dropbear: key-only auth enabled ($EXISTING_KEYS active key(s) in $AUTH_KEYS), bound to lan:$SSH_PORT."
else
    info "  WARNING: No SSH public key in $AUTH_KEYS — keeping password auth ON to prevent lockout!"
    echo "  Add your key with: ssh-copy-id root@$LAN_IP  (then re-run this script)."
fi
uci commit dropbear

if [ "$INSTALL_OPENSSH" = yes ] && command -v sshd >/dev/null 2>&1; then
    info "  Configuring OpenSSH with Post-Quantum KEX (keeping Dropbear binary for LuCI SSH-Keys)..."
    mkdir -p /root/.ssh
    chmod 700 /root/.ssh
    if [ -f /root/.ssh/authorized_keys ] && [ ! -L /root/.ssh/authorized_keys ]; then
        mv /root/.ssh/authorized_keys "/root/.ssh/authorized_keys.bak-$STAMP"
    fi
    ln -sf "$AUTH_KEYS" /root/.ssh/authorized_keys

    # Detect PQ KEX algorithms supported by installed OpenSSH
    KEX_LIST=""
    if command -v ssh >/dev/null 2>&1; then
        _avail_kex="$(ssh -Q kex 2>/dev/null || true)"
        for _k in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256; do
            if printf '%s\n' "$_avail_kex" | grep -Fxq "$_k"; then
                KEX_LIST="${KEX_LIST:+$KEX_LIST,}$_k"
            fi
        done
    fi

    [ -f /etc/ssh/sshd_config ] && cp -a /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak-$STAMP"
    cat > /etc/ssh/sshd_config <<EOF
# Managed by pi-hardening (openwrt/setup_openwrt_pi5.sh $STAMP)
Port $SSH_PORT
ListenAddress $LAN_IP
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
AllowTcpForwarding local
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
ClientAliveInterval 300
ClientAliveCountMax 2
Subsystem sftp /usr/libexec/sftp-server
EOF
    if [ -n "$KEX_LIST" ]; then
        printf 'KexAlgorithms %s\n' "$KEX_LIST" >> /etc/ssh/sshd_config
    fi

    if sshd -t -f /etc/ssh/sshd_config; then
        /etc/init.d/dropbear disable >/dev/null 2>&1 || true
        /etc/init.d/sshd enable
        add_sysupgrade_keep /etc/ssh/sshd_config
        if [ "$LAN_IP" = "$CUR_LAN_IP" ]; then
            /etc/init.d/dropbear stop >/dev/null 2>&1 || true
            /etc/init.d/sshd restart || true
            ok "OpenSSH enabled on $LAN_IP:$SSH_PORT (KEX: ${KEX_LIST:-default})."
        else
            ok "OpenSSH validated and staged for $LAN_IP:$SSH_PORT (will activate after network reload)."
        fi
    else
        info "  OpenSSH config validation failed; keeping hardened Dropbear active."
        INSTALL_OPENSSH=no
        /etc/init.d/dropbear restart || true
    fi
else
    /etc/init.d/dropbear restart || true
fi

# =================================================================================
# 4. Harden LuCI (uHTTPd) — HTTPS + Main LAN or Localhost Only
# =================================================================================
info "[4/10] Hardening LuCI web interface (uHTTPd)..."
if uci -q get uhttpd.main >/dev/null 2>&1; then
    uci -q delete uhttpd.main.listen_http || true
    uci -q delete uhttpd.main.listen_https || true

    _luci_addr="$LAN_IP"
    [ "$LUCI_BIND" = local ] && _luci_addr="127.0.0.1"

    if [ "$ENABLE_LUCI_HTTPS" = yes ]; then
        uci add_list uhttpd.main.listen_http="${_luci_addr}:80"
        uci add_list uhttpd.main.listen_https="${_luci_addr}:443"
        uci set uhttpd.main.redirect_https='1'
    else
        uci add_list uhttpd.main.listen_http="${_luci_addr}:80"
        uci set uhttpd.main.redirect_https='0'
    fi
    uci commit uhttpd
    echo "  uHTTPd bound to ${_luci_addr} (HTTPS redirect: $ENABLE_LUCI_HTTPS)."
else
    echo "  uhttpd.main not present; skipping LuCI web config."
fi

# =================================================================================
# 5. Authenticated Time Sync (chrony-nts, RFC 8915)
# =================================================================================
if [ "$ENABLE_CHRONY_NTS" = yes ] && command -v chronyd >/dev/null 2>&1; then
    info "[5/10] Configuring authenticated NTS time sync (chrony-nts)..."
    # Disable BusyBox unauthenticated sysntpd only after chrony-nts is confirmed installed
    uci set system.ntp.enabled='0'
    uci set system.ntp.enable_server='0'
    uci commit system
    if [ -x /etc/init.d/sysntpd ]; then
        /etc/init.d/sysntpd stop >/dev/null 2>&1 || true
        /etc/init.d/sysntpd disable >/dev/null 2>&1 || true
    fi

    # Remove stock unauthenticated NTP pools/servers from /etc/config/chrony
    while uci -q delete chrony.@pool[0]; do :; done
    while uci -q delete chrony.@server[0]; do :; done

    uci set chrony.dhcp_ntp_server='dhcp_ntp_server'
    uci set chrony.dhcp_ntp_server.disabled='1'

    uci set chrony.allow='allow'
    uci set chrony.allow.interface='lan'

    uci set chrony.makestep='makestep'
    uci set chrony.makestep.threshold='1.0'
    uci set chrony.makestep.limit='3'

    uci set chrony.nts='nts'
    uci set chrony.nts.rtccheck='0'
    uci set chrony.nts.systemcerts='1'

    # Three independent RFC 8915 NTS operators
    uci set chrony.nts_cf='server'
    uci set chrony.nts_cf.hostname='time.cloudflare.com'
    uci set chrony.nts_cf.iburst='yes'
    uci set chrony.nts_cf.nts='yes'
    uci set chrony.nts_cf.maxpoll='12'

    uci set chrony.nts_netnod='server'
    uci set chrony.nts_netnod.hostname='nts.netnod.se'
    uci set chrony.nts_netnod.iburst='yes'
    uci set chrony.nts_netnod.nts='yes'
    uci set chrony.nts_netnod.maxpoll='12'

    uci set chrony.nts_ptb1='server'
    uci set chrony.nts_ptb1.hostname='ptbtime1.ptb.de'
    uci set chrony.nts_ptb1.iburst='yes'
    uci set chrony.nts_ptb1.nts='yes'
    uci set chrony.nts_ptb1.maxpoll='12'

    uci set chrony.nts_ptb2='server'
    uci set chrony.nts_ptb2.hostname='ptbtime2.ptb.de'
    uci set chrony.nts_ptb2.iburst='yes'
    uci set chrony.nts_ptb2.nts='yes'
    uci set chrony.nts_ptb2.maxpoll='12'

    uci commit chrony
    if [ -x /etc/init.d/chronyd ]; then
        /etc/init.d/chronyd enable
        /etc/init.d/chronyd restart || info "  chronyd will sync once WAN is online."
    fi
    ok "chrony-nts configured (Cloudflare, Netnod, PTB)."
else
    info "[5/10] Keeping stock NTP configuration."
fi

# =================================================================================
# 6. Network, DSA Bridge-VLANs (Main + IoT), & Optional WAN
# =================================================================================
info "[6/10] Configuring network interfaces, packet steering, and VLANs..."

# Enable packet steering across Pi 5's 4 ARM Cortex-A76 cores
uci set network.globals.packet_steering='1'

# Locate or create br-lan bridge device
BR_SEC="$(find_uci_section network device name br-lan || true)"
if [ -z "$BR_SEC" ]; then
    BR_SEC="br_lan"
    uci set "network.${BR_SEC}=device"
    uci set "network.${BR_SEC}.name=br-lan"
fi
uci set "network.${BR_SEC}.type=bridge"
uci -q delete "network.${BR_SEC}.ports" || true
uci add_list "network.${BR_SEC}.ports=${LAN_DEV}"

if [ "$ENABLE_IOT_VLAN" = yes ]; then
    uci set "network.${BR_SEC}.vlan_filtering=1"

    # Main / Humans VLAN: untagged + PVID on LAN_DEV (works with dumb switch AND smart switch trunk)
    uci -q delete network.vlan_main || true
    uci set network.vlan_main='bridge-vlan'
    uci set network.vlan_main.device='br-lan'
    uci set network.vlan_main.vlan="$MAIN_VLAN_ID"
    uci add_list network.vlan_main.ports="${LAN_DEV}:u*"

    # IoT VLAN: 802.1Q tagged on LAN_DEV (for smart switch + VLAN-capable AP)
    uci -q delete network.vlan_iot || true
    uci set network.vlan_iot='bridge-vlan'
    uci set network.vlan_iot.device='br-lan'
    uci set network.vlan_iot.vlan="$IOT_VLAN_ID"
    uci add_list network.vlan_iot.ports="${LAN_DEV}:t"

    LAN_L3_DEV="br-lan.${MAIN_VLAN_ID}"
    IOT_L3_DEV="br-lan.${IOT_VLAN_ID}"

    uci set network.lan.device="$LAN_L3_DEV"
    uci set network.lan.proto='static'
    uci set network.lan.ipaddr="$LAN_IP"
    uci set network.lan.netmask='255.255.255.0'

    uci -q delete network.iot || true
    uci set network.iot='interface'
    uci set network.iot.device="$IOT_L3_DEV"
    uci set network.iot.proto='static'
    uci set network.iot.ipaddr="$IOT_IP"
    uci set network.iot.netmask='255.255.255.0'
else
    uci set "network.${BR_SEC}.vlan_filtering=0"
    uci -q delete network.vlan_main || true
    uci -q delete network.vlan_iot || true
    uci -q delete network.iot || true
    LAN_L3_DEV="br-lan"
    IOT_L3_DEV=""
    uci set network.lan.device='br-lan'
    uci set network.lan.proto='static'
    uci set network.lan.ipaddr="$LAN_IP"
    uci set network.lan.netmask='255.255.255.0'
fi

if [ "$WAN_PROTO" != keep ]; then
    WAN_L3_DEV="$WAN_DEV"
    if [ -n "$WAN_VLAN" ]; then
        WAN_L3_DEV="${WAN_DEV}.${WAN_VLAN}"
        uci -q delete network.wan_vlan_dev || true
        uci set network.wan_vlan_dev='device'
        uci set network.wan_vlan_dev.type='8021q'
        uci set network.wan_vlan_dev.ifname="$WAN_DEV"
        uci set network.wan_vlan_dev.vid="$WAN_VLAN"
        uci set network.wan_vlan_dev.name="$WAN_L3_DEV"
    fi

    uci set network.wan='interface'
    uci set network.wan.device="$WAN_L3_DEV"
    uci set network.wan.proto="$WAN_PROTO"
    if [ "$WAN_PROTO" = pppoe ]; then
        uci set network.wan.username="$PPPOE_USER"
        uci set network.wan.password="$PPPOE_PASS"
        uci set network.wan.ipv6='auto'
    else
        uci -q delete network.wan.username || true
        uci -q delete network.wan.password || true
    fi

    if [ -n "$WAN_DNS" ]; then
        uci set network.wan.peerdns='0'
        uci -q delete network.wan.dns || true
        for _wd in $WAN_DNS; do
            uci add_list network.wan.dns="$_wd"
        done
    fi

    if uci -q get network.wan6 >/dev/null 2>&1; then
        uci set network.wan6.device="$WAN_L3_DEV"
        [ "$DISABLE_IPV6_DNS_LEAK" = yes ] && uci set network.wan6.peerdns='0'
    fi
fi

uci commit network
ok "Network & VLAN config staged ($LAN_L3_DEV = $LAN_IP${IOT_L3_DEV:+, $IOT_L3_DEV = $IOT_IP})."

# =================================================================================
# 7. DHCP & Pi-hole DNS Advertisement (/etc/config/dhcp)
# =================================================================================
info "[7/10] Configuring DHCP (Option 6 -> Pi-hole) & dnsmasq hardening..."

uci set dhcp.@dnsmasq[0].domainneeded='1'
uci set dhcp.@dnsmasq[0].boguspriv='1'
uci set dhcp.@dnsmasq[0].rebind_protection='1'
uci set dhcp.@dnsmasq[0].rebind_localhost='1'
uci set dhcp.@dnsmasq[0].localservice='1'
uci set dhcp.@dnsmasq[0].authoritative='1'
uci set dhcp.@dnsmasq[0].expandhosts='1'
uci set dhcp.@dnsmasq[0].domain='lan'
uci set dhcp.@dnsmasq[0].local='/lan/'

# Main LAN DHCP
uci set dhcp.lan.interface='lan'
uci set dhcp.lan.start='100'
uci set dhcp.lan.limit='150'
uci set dhcp.lan.leasetime='12h'
uci -q delete dhcp.lan.dhcp_option || true
if [ -n "$PIHOLE_IP" ]; then
    uci add_list dhcp.lan.dhcp_option="6,${PIHOLE_IP}"
fi

# Close IPv6 DNS leak around IPv4 Pi-hole (unless explicit PIHOLE_IPV6 supplied)
if [ "$DISABLE_IPV6_DNS_LEAK" = yes ]; then
    uci -q delete dhcp.lan.dns || true
    if [ -n "$PIHOLE_IPV6" ]; then
        uci add_list dhcp.lan.dns="$PIHOLE_IPV6"
    else
        uci set dhcp.lan.dns_service='0'
        uci set dhcp.lan.ra_dns='0'
    fi
fi

# Optional static DHCP lease for Pi Zero 2 W
if [ -n "$PIHOLE_IP" ] && [ -n "$PIHOLE_MAC" ]; then
    uci -q delete dhcp.pihole_host || true
    uci set dhcp.pihole_host='host'
    uci set dhcp.pihole_host.name='pihole'
    uci set dhcp.pihole_host.mac="$PIHOLE_MAC"
    uci set dhcp.pihole_host.ip="$PIHOLE_IP"
    uci set dhcp.pihole_host.dns='1'
fi

# IoT VLAN DHCP
if [ "$ENABLE_IOT_VLAN" = yes ]; then
    uci -q delete dhcp.iot || true
    uci set dhcp.iot='dhcp'
    uci set dhcp.iot.interface='iot'
    uci set dhcp.iot.start='100'
    uci set dhcp.iot.limit='150'
    uci set dhcp.iot.leasetime='12h'
    if [ -n "$PIHOLE_IP" ]; then
        uci add_list dhcp.iot.dhcp_option="6,${PIHOLE_IP}"
    fi
    if [ "$DISABLE_IPV6_DNS_LEAK" = yes ]; then
        uci set dhcp.iot.dhcpv6='disabled'
        uci set dhcp.iot.ra='disabled'
    fi
else
    uci -q delete dhcp.iot || true
fi

uci commit dhcp
ok "DHCP configured${PIHOLE_IP:+ (advertising Pi-hole $PIHOLE_IP via Option 6)}."

# =================================================================================
# 8. Firewall4 (nftables) — Stealth WAN, One-Way Main->IoT, Forced DNS to Pi-hole
# =================================================================================
info "[8/10] Configuring Firewall4 (nftables) isolation & DNS enforcement..."

# Harden defaults
uci set firewall.@defaults[0].synflood_protect='1'
uci set firewall.@defaults[0].drop_invalid='1'
uci set firewall.@defaults[0].input='REJECT'
uci set firewall.@defaults[0].output='ACCEPT'
uci set firewall.@defaults[0].forward='REJECT'
uci set firewall.@defaults[0].tcp_syncookies='1'
uci set firewall.@defaults[0].accept_redirects='0'
uci set firewall.@defaults[0].accept_source_route='0'

# Stealth WAN zone (DROP unsolicited inbound internet probes)
WAN_ZONE="$(find_uci_section firewall zone name wan || true)"
if [ -n "$WAN_ZONE" ]; then
    uci set "firewall.${WAN_ZONE}.input=DROP"
    uci set "firewall.${WAN_ZONE}.output=ACCEPT"
    uci set "firewall.${WAN_ZONE}.forward=DROP"
    uci set "firewall.${WAN_ZONE}.masq=1"
    uci set "firewall.${WAN_ZONE}.mtu_fix=1"
fi

# Disable UPnP if miniupnpd is present (prevents IoT from opening WAN ports)
if [ -x /etc/init.d/miniupnpd ]; then
    /etc/init.d/miniupnpd stop >/dev/null 2>&1 || true
    /etc/init.d/miniupnpd disable >/dev/null 2>&1 || true
    echo "  Disabled miniupnpd (UPnP)."
fi

# Clean up any previously managed rules for idempotent re-runs
for _s in zone_iot lan_to_iot iot_to_wan iot_dhcp iot_mdns iot_to_pihole_dns \
          iot_to_router_dns dns_int_lan dns_lan_masq dns_int_iot \
          block_dot_lan block_dot_lan6 block_dot_iot block_dns6_lan block_dns6_iot; do
    uci -q delete "firewall.${_s}" || true
done

if [ "$ENABLE_IOT_VLAN" = yes ]; then
    # Isolated IoT zone: cannot reach router SSH/LuCI and cannot initiate traffic to Main LAN
    uci set firewall.zone_iot='zone'
    uci set firewall.zone_iot.name='iot'
    uci add_list firewall.zone_iot.network='iot'
    uci set firewall.zone_iot.input='REJECT'
    uci set firewall.zone_iot.output='ACCEPT'
    uci set firewall.zone_iot.forward='REJECT'

    # One-way stateful Main -> IoT forwarding (phones/Home Hub initiate into IoT; replies return via conntrack)
    uci set firewall.lan_to_iot='forwarding'
    uci set firewall.lan_to_iot.src='lan'
    uci set firewall.lan_to_iot.dest='iot'

    # IoT -> WAN (for LG TV YouTube, firmware if desired; Pi-hole blocks telemetry/ACR)
    if [ "$IOT_ALLOW_WAN" = yes ]; then
        uci set firewall.iot_to_wan='forwarding'
        uci set firewall.iot_to_wan.src='iot'
        uci set firewall.iot_to_wan.dest='wan'
    fi

    # Least-privilege IoT -> router INPUT rules: DHCP + mDNS only
    uci set firewall.iot_dhcp='rule'
    uci set firewall.iot_dhcp.name='Allow-IoT-DHCP'
    uci set firewall.iot_dhcp.src='iot'
    uci set firewall.iot_dhcp.proto='udp'
    uci set firewall.iot_dhcp.dest_port='67-68'
    uci set firewall.iot_dhcp.target='ACCEPT'

    if [ "$ENABLE_MDNS_REFLECTOR" = yes ]; then
        uci set firewall.iot_mdns='rule'
        uci set firewall.iot_mdns.name='Allow-IoT-mDNS'
        uci set firewall.iot_mdns.src='iot'
        uci set firewall.iot_mdns.proto='udp'
        uci set firewall.iot_mdns.dest_ip='224.0.0.251'
        uci set firewall.iot_mdns.dest_port='5353'
        uci set firewall.iot_mdns.family='ipv4'
        uci set firewall.iot_mdns.target='ACCEPT'
    fi
fi

# Mandatory DNS redirection & DoT (853) bypass blocking
if [ -n "$PIHOLE_IP" ]; then
    # 1. Intercept Main LAN hardcoded port 53 (e.g. 8.8.8.8) -> Pi-hole (exclude Pi-hole itself)
    uci set firewall.dns_int_lan='redirect'
    uci set firewall.dns_int_lan.name='Redirect-LAN-DNS-to-PiHole'
    uci set firewall.dns_int_lan.src='lan'
    uci set firewall.dns_int_lan.src_ip="!${PIHOLE_IP}"
    uci set firewall.dns_int_lan.src_dip="!${PIHOLE_IP}"
    uci set firewall.dns_int_lan.src_dport='53'
    uci set firewall.dns_int_lan.dest='lan'
    uci set firewall.dns_int_lan.dest_ip="$PIHOLE_IP"
    uci set firewall.dns_int_lan.dest_port='53'
    uci set firewall.dns_int_lan.proto='tcp udp'
    uci set firewall.dns_int_lan.family='ipv4'
    uci set firewall.dns_int_lan.target='DNAT'
    uci set firewall.dns_int_lan.reflection='0'

    # Hairpin MASQUERADE scoped strictly to LAN_SUBNET so same-subnet DNAT replies work
    # while IoT VLAN clients keep their real source IP addresses in Pi-hole logs.
    uci set firewall.dns_lan_masq='nat'
    uci set firewall.dns_lan_masq.name='Masquerade-LAN-DNS-Redirect'
    uci set firewall.dns_lan_masq.family='ipv4'
    uci set firewall.dns_lan_masq.src='lan'
    uci set firewall.dns_lan_masq.src_ip="$LAN_SUBNET"
    uci set firewall.dns_lan_masq.dest_ip="$PIHOLE_IP"
    uci set firewall.dns_lan_masq.dest_port='53'
    uci set firewall.dns_lan_masq.proto='tcp udp'
    uci set firewall.dns_lan_masq.target='MASQUERADE'

    # 2. Block outbound DoT (853/tcp+udp) from Main LAN except Pi-hole Unbound DoT
    uci set firewall.block_dot_lan='rule'
    uci set firewall.block_dot_lan.name='Block-LAN-DoT-IPv4'
    uci set firewall.block_dot_lan.src='lan'
    uci set firewall.block_dot_lan.src_ip="!${PIHOLE_IP}"
    uci set firewall.block_dot_lan.dest='wan'
    uci set firewall.block_dot_lan.dest_port='853'
    uci set firewall.block_dot_lan.proto='tcp udp'
    uci set firewall.block_dot_lan.family='ipv4'
    uci set firewall.block_dot_lan.target='REJECT'

    uci set firewall.block_dot_lan6='rule'
    uci set firewall.block_dot_lan6.name='Block-LAN-DoT-IPv6'
    uci set firewall.block_dot_lan6.src='lan'
    uci set firewall.block_dot_lan6.dest='wan'
    uci set firewall.block_dot_lan6.dest_port='853'
    uci set firewall.block_dot_lan6.proto='tcp udp'
    uci set firewall.block_dot_lan6.family='ipv6'
    uci set firewall.block_dot_lan6.target='REJECT'

    if [ "$DISABLE_IPV6_DNS_LEAK" = yes ]; then
        uci set firewall.block_dns6_lan='rule'
        uci set firewall.block_dns6_lan.name='Block-LAN-IPv6-DNS'
        uci set firewall.block_dns6_lan.src='lan'
        [ -n "$PIHOLE_IPV6" ] && uci set firewall.block_dns6_lan.src_ip="!${PIHOLE_IPV6}"
        uci set firewall.block_dns6_lan.dest='wan'
        uci set firewall.block_dns6_lan.dest_port='53'
        uci set firewall.block_dns6_lan.proto='tcp udp'
        uci set firewall.block_dns6_lan.family='ipv6'
        uci set firewall.block_dns6_lan.target='REJECT'
    fi

    # 3. IoT VLAN -> Pi-hole DNS allow + hardcoded 8.8.8.8 DNAT redirect + DoT/IPv6 DNS block
    if [ "$ENABLE_IOT_VLAN" = yes ]; then
        uci set firewall.iot_to_pihole_dns='rule'
        uci set firewall.iot_to_pihole_dns.name='Allow-IoT-to-PiHole-DNS'
        uci set firewall.iot_to_pihole_dns.src='iot'
        uci set firewall.iot_to_pihole_dns.dest='lan'
        uci set firewall.iot_to_pihole_dns.dest_ip="$PIHOLE_IP"
        uci set firewall.iot_to_pihole_dns.dest_port='53'
        uci set firewall.iot_to_pihole_dns.proto='tcp udp'
        uci set firewall.iot_to_pihole_dns.family='ipv4'
        uci set firewall.iot_to_pihole_dns.target='ACCEPT'

        uci set firewall.dns_int_iot='redirect'
        uci set firewall.dns_int_iot.name='Redirect-IoT-DNS-to-PiHole'
        uci set firewall.dns_int_iot.src='iot'
        uci set firewall.dns_int_iot.src_dip="!${PIHOLE_IP}"
        uci set firewall.dns_int_iot.src_dport='53'
        uci set firewall.dns_int_iot.dest='lan'
        uci set firewall.dns_int_iot.dest_ip="$PIHOLE_IP"
        uci set firewall.dns_int_iot.dest_port='53'
        uci set firewall.dns_int_iot.proto='tcp udp'
        uci set firewall.dns_int_iot.family='ipv4'
        uci set firewall.dns_int_iot.target='DNAT'
        uci set firewall.dns_int_iot.reflection='0'

        uci set firewall.block_dot_iot='rule'
        uci set firewall.block_dot_iot.name='Block-IoT-DoT'
        uci set firewall.block_dot_iot.src='iot'
        uci set firewall.block_dot_iot.dest='wan'
        uci set firewall.block_dot_iot.dest_port='853'
        uci set firewall.block_dot_iot.proto='tcp udp'
        uci set firewall.block_dot_iot.family='any'
        uci set firewall.block_dot_iot.target='REJECT'

        if [ "$DISABLE_IPV6_DNS_LEAK" = yes ]; then
            uci set firewall.block_dns6_iot='rule'
            uci set firewall.block_dns6_iot.name='Block-IoT-IPv6-DNS'
            uci set firewall.block_dns6_iot.src='iot'
            uci set firewall.block_dns6_iot.dest='wan'
            uci set firewall.block_dns6_iot.dest_port='53'
            uci set firewall.block_dns6_iot.proto='tcp udp'
            uci set firewall.block_dns6_iot.family='ipv6'
            uci set firewall.block_dns6_iot.target='REJECT'
        fi
    fi
else
    # Staging mode (no Pi-hole IP yet): intercept DNS onto router's own dnsmasq
    uci set firewall.dns_int_lan='redirect'
    uci set firewall.dns_int_lan.name='Intercept-LAN-DNS-Local'
    uci set firewall.dns_int_lan.src='lan'
    uci set firewall.dns_int_lan.src_dport='53'
    uci set firewall.dns_int_lan.proto='tcp udp'
    uci set firewall.dns_int_lan.family='any'
    uci set firewall.dns_int_lan.target='DNAT'

    if [ "$ENABLE_IOT_VLAN" = yes ]; then
        uci set firewall.iot_to_router_dns='rule'
        uci set firewall.iot_to_router_dns.name='Allow-IoT-DNS-Router'
        uci set firewall.iot_to_router_dns.src='iot'
        uci set firewall.iot_to_router_dns.dest_port='53'
        uci set firewall.iot_to_router_dns.proto='tcp udp'
        uci set firewall.iot_to_router_dns.target='ACCEPT'

        uci set firewall.dns_int_iot='redirect'
        uci set firewall.dns_int_iot.name='Intercept-IoT-DNS-Local'
        uci set firewall.dns_int_iot.src='iot'
        uci set firewall.dns_int_iot.src_dport='53'
        uci set firewall.dns_int_iot.proto='tcp udp'
        uci set firewall.dns_int_iot.family='any'
        uci set firewall.dns_int_iot.target='DNAT'
    fi
fi

uci commit firewall
if command -v fw4 >/dev/null 2>&1; then
    fw4 check || die "fw4 check failed! Review /etc/config/firewall (backup: $BACKUP_TGZ)."
    ok "Firewall4 nftables syntax verified via 'fw4 check'."
fi

# =================================================================================
# 9. Scoped mDNS Reflector (avahi-nodbus-daemon) & Kernel Sysctl Hardening
# =================================================================================
info "[9/10] Configuring Avahi mDNS reflector & kernel sysctl hardening..."

if [ "$ENABLE_MDNS_REFLECTOR" = yes ] && [ -d /etc/avahi ]; then
    [ -f /etc/avahi/avahi-daemon.conf ] && cp -a /etc/avahi/avahi-daemon.conf "/etc/avahi/avahi-daemon.conf.bak-$STAMP"
    cat > /etc/avahi/avahi-daemon.conf <<EOF
# Managed by pi-hardening (openwrt/setup_openwrt_pi5.sh $STAMP)
# Reflects mDNS strictly between Main ($LAN_L3_DEV) and IoT ($IOT_L3_DEV) — NEVER WAN.
[server]
use-ipv4=yes
use-ipv6=no
allow-interfaces=${LAN_L3_DEV},${IOT_L3_DEV}
check-response-ttl=no
use-iff-running=no
enable-dbus=no
ratelimit-interval-usec=1000000
ratelimit-burst=1000

[wide-area]
enable-wide-area=no

[publish]
publish-addresses=no
publish-hinfo=no
publish-workstation=no
publish-domain=no

[reflector]
enable-reflector=yes
reflect-ipv=no

[rlimits]
rlimit-core=0
rlimit-data=4194304
rlimit-fsize=0
rlimit-nofile=300
rlimit-stack=4194304
rlimit-nproc=3
EOF
    add_sysupgrade_keep /etc/avahi/avahi-daemon.conf
    if [ -x /etc/init.d/avahi-daemon ]; then
        /etc/init.d/avahi-daemon enable
    fi
    echo "  Avahi mDNS reflector scoped to: ${LAN_L3_DEV},${IOT_L3_DEV} (persisted in /etc/sysupgrade.conf)."
fi

mkdir -p /etc/sysctl.d
cat > /etc/sysctl.d/99-pi5-router-hardening.conf <<'EOF'
# Managed by pi-hardening (openwrt/setup_openwrt_pi5.sh)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
EOF
add_sysupgrade_keep /etc/sysctl.d/99-pi5-router-hardening.conf
sysctl -p /etc/sysctl.d/99-pi5-router-hardening.conf >/dev/null 2>&1 || true

# =================================================================================
# 10. Reload Services & Print Matching Pi Zero 2 W Commands
# =================================================================================
info "[10/10] Applying configuration..."

IP_CHANGED=no
[ "$LAN_IP" != "$CUR_LAN_IP" ] && IP_CHANGED=yes

if [ "$SKIP_NETWORK_RESTART" = yes ]; then
    info "SKIP_NETWORK_RESTART=yes — configs committed. Reboot to activate cleanly: reboot"
else
    if [ "$IP_CHANGED" = yes ]; then
        info "NOTE: Router LAN IP is changing from $CUR_LAN_IP -> $LAN_IP."
        echo "Your current SSH session will disconnect when network reloads; reconnect to root@$LAN_IP (port $SSH_PORT)."
    fi
    /etc/init.d/network restart || true
    sleep 2
    /etc/init.d/firewall restart || true
    /etc/init.d/dnsmasq restart || true
    if [ -x /etc/init.d/uhttpd ]; then
        /etc/init.d/uhttpd restart || true
    fi
    if [ "$INSTALL_OPENSSH" = yes ] && [ -x /etc/init.d/sshd ]; then
        /etc/init.d/dropbear stop >/dev/null 2>&1 || true
        /etc/init.d/sshd restart || true
    elif [ -x /etc/init.d/dropbear ]; then
        /etc/init.d/dropbear restart || true
    fi
    if [ "$ENABLE_MDNS_REFLECTOR" = yes ] && [ -x /etc/init.d/avahi-daemon ]; then
        /etc/init.d/avahi-daemon restart || true
    fi
fi

ok "==================================================================="
ok "        Pi 5 OpenWrt Hardening & VLAN Setup Complete"
ok "==================================================================="
echo "  - Backup:        $BACKUP_TGZ"
echo "  - Main LAN:      $LAN_L3_DEV -> $LAN_IP ($LAN_SUBNET) [untagged PVID on $LAN_DEV]"
if [ "$ENABLE_IOT_VLAN" = yes ]; then
    echo "  - IoT VLAN:      $IOT_L3_DEV -> $IOT_IP ($IOT_SUBNET) [tagged VLAN $IOT_VLAN_ID on $LAN_DEV]"
    echo "  - Isolation:     Main -> IoT (one-way stateful) | IoT -> Main (BLOCKED except Pi-hole:53)"
fi
if [ -n "$PIHOLE_IP" ]; then
    echo "  - Pi-hole DNS:   $PIHOLE_IP (DHCP Option 6 + forced DNAT port 53 + DoT 853 blocked)"
else
    echo "  - Pi-hole DNS:   (staging mode — re-run with PIHOLE_IP=<ip> once Pi Zero 2 W is wired)"
fi
echo "  - mDNS Reflect:  $ENABLE_MDNS_REFLECTOR (${LAN_L3_DEV}${IOT_L3_DEV:+ <-> $IOT_L3_DEV}; never WAN)"
echo "  - LuCI Web UI:   $( [ "$LUCI_BIND" = local ] && echo "127.0.0.1 (SSH tunnel only)" || echo "https://$LAN_IP" )"
echo "  - Time Sync:     $( [ "$ENABLE_CHRONY_NTS" = yes ] && echo "chrony-nts (RFC 8915 authenticated NTS)" || echo "stock sysntpd" )"
if command -v owut >/dev/null 2>&1; then
    echo "  - Upgrades:      Run 'owut check' and 'owut upgrade' to stay patched on OpenWrt 25.12."
fi

echo ""
info "Verification commands (run on this Pi 5 router):"
echo "  fw4 check && nft list chain inet fw4 dstnat_iot 2>/dev/null || true"
echo "  chronyc sources && chronyc authdata"
echo "  logread | grep -i avahi | tail -n 10"
echo "  # From your computer, check PQ SSH KEX:"
echo "  ssh -vv -p $SSH_PORT root@$LAN_IP exit 2>&1 | grep -i 'kex: algorithm'"

echo ""
info "Matching setup commands to run on your Raspberry Pi Zero 2 W (Pi-hole):"
_dns_subnets="$LAN_SUBNET"
[ -n "$IOT_SUBNET" ] && _dns_subnets="$LAN_SUBNET $IOT_SUBNET"
echo "  sudo PIHOLE_MODE=yes ADMIN_SUBNETS=\"$LAN_SUBNET\" DNS_ALLOW_SUBNETS=\"$_dns_subnets\" ./harden_pi.sh -y"
echo "  sudo UPSTREAM_PROVIDER=cloudflare ./setup_dns_dot.sh -y"
echo "  sudo PIHOLE_LISTENING_MODE=ALL REV_SERVER_ROUTER=\"$LAN_IP\" REV_SERVER_SUBNETS=\"$_dns_subnets\" ./harden_pihole.sh -y"
echo ""
exit 0
