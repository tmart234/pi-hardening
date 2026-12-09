#!/bin/sh
# =================================================================================
# Raspberry Pi 5 - All-in-One OpenWrt 25.12 Hardened Privacy Router & DNS Blocker (v2)
#
# Configures a single Raspberry Pi 5 running OpenWrt 25.12+ (uses apk; falls back
# to opkg on 24.10) as a complete all-in-one perimeter firewall, VLAN router,
# DNS ad/tracker blocker, and encrypted upstream DNS resolver — no second Pi needed.
#
# What this script configures:
#   - Full sysupgrade backup to /root/openwrt-backup-<timestamp>.tar.gz first.
#   - SSH hardening: verifies active SSH public key before disabling password auth,
#     binds Dropbear strictly to Main LAN (OpenWrt 25.12 Dropbear 2025.89 uses
#     post-quantum sntrup761x25519 KEX by default), disables mDNS SSH announce,
#     and optionally migrates to OpenSSH (FIPS 203 mlkem768x25519-sha256).
#   - LuCI (uHTTPd) hardening: installs luci-ssl for HTTPS redirect, binds strictly
#     to Main LAN IP or localhost SSH tunnel only (never exposed to WAN or IoT).
#   - Authenticated time sync: replaces BusyBox sysntpd with chrony-nts (RFC 8915)
#     across 3 independent NTS operators and ignores ISP DHCP NTP.
#   - DSA bridge-VLAN segmentation on LAN_DEV (default eth0):
#       * Main / Humans VLAN (default VLAN 10, untagged PVID — works immediately
#         with a dumb switch like TL-SG105 and as native VLAN on a smart switch).
#       * IoT VLAN (default VLAN 20, tagged 802.1Q for smart switch + VLAN AP).
#   - Optional WAN setup (DHCP or PPPoE, optional CenturyLink VLAN 201, custom
#     WAN DNS with peerdns=0 so even router fallback avoids ISP DNS).
#   - Built-in DNS Blocking + Encrypted Upstream (selectable via DNS_STACK):
#       * adguardhome (default): AdGuard Home on port 53 (bound to loopback +
#         Main LAN + IoT VLAN only, never WAN) with curated HaGeZi blocklists
#         (Multi PRO, full TIF malware feeds, Fake, Pop-Ups, Spam TLDs, DoH
#         bypass, LG webOS trackers), CNAME cloaking inspection, encrypted
#         DoT/DoH upstream (Cloudflare / Quad9 / AdGuard), dnsmasq on port 54
#         for local .lan / PTR hostnames, and SSH-tunnel-only web UI by default.
#       * adblock-fast: Native OpenWrt dnsmasq + adblock-fast (HaGeZi lists,
#         TLS-verified downloads) + https-dns-proxy encrypted DoH upstream +
#         optional LuCI management tabs.
#       * none: Router/VLANs only with stock dnsmasq (no local ad-blocking).
#   - Firewall4 (nftables) hardening: stealth WAN (DROP), isolated IoT zone with
#     ZERO IoT -> Main pinholes, one-way Main -> IoT stateful forwarding (Apple
#     Home + Chromecast work while IoT cannot scan or reach Main LAN), local
#     port-53 DNAT hijack (kills LG webOS hardcoded 8.8.8.8 with real client IPs
#     and zero hairpin NAT), outbound DoT (853) & IPv6 DNS leak blocks, and UPnP
#     (miniupnpd) disable.
#   - Scoped mDNS reflector (avahi-nodbus-daemon) reflecting ONLY between Main
#     and IoT VLANs (never WAN) for cross-VLAN Apple Home & Chromecast.
#   - Kernel sysctl hardening + packet steering, persisted in /etc/sysupgrade.conf.
#
# Usage:
#   sh setup_openwrt_pi5.sh
#   LAN_IP=192.168.10.1 DNS_STACK=adguardhome sh setup_openwrt_pi5.sh -y
#   LAN_IP=192.168.10.1 DNS_STACK=adblock-fast sh setup_openwrt_pi5.sh -y
#   WAN_PROTO=pppoe WAN_VLAN=201 PPPOE_USER=... PPPOE_PASS=... sh setup_openwrt_pi5.sh
# =================================================================================

set -eu

STAMP="$(date +%Y%m%d-%H%M%S)"
HAGEZI_BASE="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock"
ASSUME_YES="${ASSUME_YES:-no}"
SKIP_NETWORK_RESTART="${SKIP_NETWORK_RESTART:-no}"

# --- Tunables (override via environment variables or answer interactively) -------
LAN_DEV="${LAN_DEV:-}"                                  # default: eth0 (Pi 5 built-in GbE)
WAN_DEV="${WAN_DEV:-}"                                  # default: eth1 (USB3-GbE or PCIe NIC)
WAN_PROTO="${WAN_PROTO:-}"                              # keep | dhcp | pppoe
WAN_VLAN="${WAN_VLAN-__ask__}"                          # e.g. 201 for CenturyLink Fiber, or empty
WAN_DNS="${WAN_DNS-__ask__}"                            # fallback WAN DNS (peerdns=0), e.g. "1.1.1.1 9.9.9.9"
PPPOE_USER="${PPPOE_USER:-}"
PPPOE_PASS="${PPPOE_PASS:-}"

MAIN_VLAN_ID="${MAIN_VLAN_ID:-}"                        # default: 10 (untagged PVID on LAN_DEV)
IOT_VLAN_ID="${IOT_VLAN_ID:-}"                          # default: 20 (tagged 802.1Q on LAN_DEV)
LAN_IP="${LAN_IP:-}"                                    # default: current LAN IP (recommended: 192.168.10.1)
IOT_IP="${IOT_IP:-}"                                    # default: 192.168.20.1
ENABLE_IOT_VLAN="${ENABLE_IOT_VLAN:-}"                  # yes | no (default: yes)
IOT_ALLOW_WAN="${IOT_ALLOW_WAN:-}"                      # yes | no (default: yes — LG TV needs YouTube)

# All-in-one DNS blocking & encrypted upstream stack
DNS_STACK="${DNS_STACK:-}"                              # adguardhome [default] | adblock-fast | none
DNS_UPSTREAM="${DNS_UPSTREAM:-}"                        # cloudflare [default] | quad9 | adguard
HAGEZI_TIER="${HAGEZI_TIER:-}"                          # light | normal | pro [default] | pro.plus | ultimate
HAGEZI_TIF_TIER="${HAGEZI_TIF_TIER:-}"                  # full [AGH default] | medium [adblock-fast default] | mini | none
HAGEZI_DOH_MODE="${HAGEZI_DOH_MODE:-}"                  # doh [default] | doh-vpn | none
ADD_HAGEZI_FAKE="${ADD_HAGEZI_FAKE:-}"                  # yes | no (default: yes)
ADD_HAGEZI_POPUP="${ADD_HAGEZI_POPUP:-}"                # yes | no (default: yes)
ADD_HAGEZI_SPAM_TLDS="${ADD_HAGEZI_SPAM_TLDS:-}"        # yes (AGH default) | no (adblock-fast default)
ADD_HAGEZI_HOSTER="${ADD_HAGEZI_HOSTER:-}"              # yes | no (default: no)
ADD_HAGEZI_DYNDNS="${ADD_HAGEZI_DYNDNS:-}"              # yes | no (default: no)
ADD_NATIVE_LG="${ADD_NATIVE_LG:-}"                      # yes | no (default: yes)
EXTRA_NATIVE_TRACKERS="${EXTRA_NATIVE_TRACKERS-__ask__}" # e.g. "apple winoffice samsung roku"
BLOCK_ICLOUD_PRIVATE_RELAY="${BLOCK_ICLOUD_PRIVATE_RELAY:-}" # yes | no (default: no)
DISABLE_IPV6_DNS_LEAK="${DISABLE_IPV6_DNS_LEAK:-}"      # yes | no (default: yes)

# AdGuard Home options (used when DNS_STACK=adguardhome)
ADGUARD_WEB_BIND="${ADGUARD_WEB_BIND:-}"                # local [default: 127.0.0.1 SSH tunnel] | lan
ADGUARD_WEB_PORT="${ADGUARD_WEB_PORT:-}"                # default: 8080
ADGUARD_USER="${ADGUARD_USER:-admin}"                   # username when ADGUARD_PASS_HASH is set
ADGUARD_PASS_HASH="${ADGUARD_PASS_HASH:-}"              # optional bcrypt hash ($2a$/$2b$/$2y$)
ADGUARD_QUERYLOG_INTERVAL="${ADGUARD_QUERYLOG_INTERVAL:-}" # default: 168h (7 days, in RAM tmpfs)

# adblock-fast options (used when DNS_STACK=adblock-fast)
INSTALL_ADBLOCK_LUCI="${INSTALL_ADBLOCK_LUCI:-}"        # yes | no (default: yes)

# System & security options
SSH_PORT="${SSH_PORT:-}"                                # default: 22
INSTALL_OPENSSH="${INSTALL_OPENSSH:-}"                  # yes | no (default: no; Dropbear 2025.89 has PQ sntrup761)
ENABLE_LUCI_HTTPS="${ENABLE_LUCI_HTTPS:-}"              # yes | no (default: yes)
LUCI_BIND="${LUCI_BIND:-}"                              # lan | local (default: lan)
ENABLE_CHRONY_NTS="${ENABLE_CHRONY_NTS:-}"              # yes | no (default: yes)
ENABLE_MDNS_REFLECTOR="${ENABLE_MDNS_REFLECTOR:-}"      # yes | no (default: yes)
INSTALL_USB_NIC_DRIVERS="${INSTALL_USB_NIC_DRIVERS:-}"  # yes | no (default: no)
INSTALL_SQM="${INSTALL_SQM:-}"                          # yes | no (default: no)
INSTALL_WIREGUARD="${INSTALL_WIREGUARD:-}"              # yes | no (default: no)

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

valid_native_tracker() {
    case "$1" in
        apple|amazon|huawei|oppo-realme|roku|samsung|tiktok|tiktok.extended|vivo|winoffice|xiaomi) return 0 ;;
        *) return 1 ;;
    esac
}

valid_agh_interval() {
    case "$1" in
        ''|*[!0-9h]*) return 1 ;;
        *h)
            _hrs="${1%h}"
            case "$_hrs" in
                ''|*[!0-9]*) return 1 ;;
            esac
            [ "$_hrs" -ge 1 ] && [ "$_hrs" -le 8760 ]
            ;;
        *) return 1 ;;
    esac
}

valid_bcrypt_hash() {
    case "$1" in
        '$2a$'*|'$2b$'*|'$2y$'*)
            case "$1" in
                *[!A-Za-z0-9./\$]*) return 1 ;;
                *) return 0 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

valid_username() {
    case "$1" in
        ''|*[!A-Za-z0-9_.-]*) return 1 ;;
    esac
    return 0
}

ipv4_to_24_subnet() {
    printf '%s' "$1" | awk -F. '{printf "%s.%s.%s.0/24", $1, $2, $3}'
}

count_ssh_keys() {
    _kf="$1"
    [ -r "$_kf" ] || { printf '0\n'; return 0; }
    grep -cE '^[[:space:]]*([^#[:space:]]+[[:space:]]+)?(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]' "$_kf" 2>/dev/null || true
}

# Locate an existing UCI section (named or anonymous) matching type & option=value.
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

# Append a filter entry to AdGuard Home YAML (uses sequential AGH_FILTER_ID)
AGH_FILTER_ID=0
agh_append_filter() {
    _af_file="$1"
    _af_url="$2"
    _af_name="$3"
    AGH_FILTER_ID=$((AGH_FILTER_ID + 1))
    cat >> "$_af_file" <<EOF
  - enabled: true
    url: '${_af_url}'
    name: '${_af_name}'
    id: ${AGH_FILTER_ID}
EOF
    echo "  + ${_af_name} (${_af_url})"
}

# Add a HaGeZi blocklist URL to /etc/config/adblock-fast
abf_add_list() {
    _abf_url="$1"
    _abf_name="$2"
    _abf_sec="$(uci add adblock-fast file_url)"
    uci set "adblock-fast.${_abf_sec}.name=${_abf_name}"
    uci set "adblock-fast.${_abf_sec}.url=${_abf_url}"
    uci set "adblock-fast.${_abf_sec}.action=block"
    uci set "adblock-fast.${_abf_sec}.enabled=1"
    echo "  + ${_abf_name} (${_abf_url})"
}

# Emit selected HaGeZi lists via callback ($1 = agh_append_filter | abf_add_list, $2 = optional target file)
emit_hagezi_lists() {
    _cb="$1"
    _target="${2:-}"

    _emit_one() {
        if [ "$_cb" = agh_append_filter ]; then
            agh_append_filter "$_target" "$1" "$2"
        else
            abf_add_list "$1" "$2"
        fi
    }

    case "$HAGEZI_TIER" in
        light)    _emit_one "${HAGEZI_BASE}/light.txt"    "HaGeZi Multi LIGHT" ;;
        normal)   _emit_one "${HAGEZI_BASE}/multi.txt"    "HaGeZi Multi NORMAL" ;;
        pro)      _emit_one "${HAGEZI_BASE}/pro.txt"      "HaGeZi Multi PRO" ;;
        pro.plus) _emit_one "${HAGEZI_BASE}/pro.plus.txt" "HaGeZi Multi PRO++" ;;
        ultimate) _emit_one "${HAGEZI_BASE}/ultimate.txt" "HaGeZi Multi ULTIMATE" ;;
    esac

    case "$HAGEZI_TIF_TIER" in
        full)   _emit_one "${HAGEZI_BASE}/tif.txt"        "HaGeZi Threat Intelligence Feeds Full" ;;
        medium) _emit_one "${HAGEZI_BASE}/tif.medium.txt" "HaGeZi Threat Intelligence Feeds Medium" ;;
        mini)   _emit_one "${HAGEZI_BASE}/tif.mini.txt"   "HaGeZi Threat Intelligence Feeds Mini" ;;
        none)   ;;
    esac

    case "$HAGEZI_DOH_MODE" in
        doh)     _emit_one "${HAGEZI_BASE}/doh.txt"                  "HaGeZi Encrypted DNS (DoH) Bypass" ;;
        doh-vpn) _emit_one "${HAGEZI_BASE}/doh-vpn-proxy-bypass.txt" "HaGeZi DoH/VPN/Proxy Bypass" ;;
        none)    ;;
    esac

    [ "$ADD_HAGEZI_FAKE" = yes ]      && _emit_one "${HAGEZI_BASE}/fake.txt"              "HaGeZi Fake/Scam Sites"
    [ "$ADD_HAGEZI_POPUP" = yes ]     && _emit_one "${HAGEZI_BASE}/popupads.txt"          "HaGeZi Pop-Up Ads"
    [ "$ADD_HAGEZI_SPAM_TLDS" = yes ] && _emit_one "${HAGEZI_BASE}/spam-tlds-adblock.txt" "HaGeZi Abused/Spam TLDs"
    [ "$ADD_HAGEZI_HOSTER" = yes ]    && _emit_one "${HAGEZI_BASE}/hoster.txt"            "HaGeZi Badware Hosters"
    [ "$ADD_HAGEZI_DYNDNS" = yes ]    && _emit_one "${HAGEZI_BASE}/dyndns.txt"            "HaGeZi Abused Dynamic DNS"
    [ "$ADD_NATIVE_LG" = yes ]        && _emit_one "${HAGEZI_BASE}/native.lgwebos.txt"    "HaGeZi LG webOS Trackers"

    for _nt in $EXTRA_NATIVE_TRACKERS; do
        _emit_one "${HAGEZI_BASE}/native.${_nt}.txt" "HaGeZi Native Tracker: ${_nt}"
    done
}

# --- CLI argument parsing --------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        -y|--yes) ASSUME_YES=yes ;;
        --no-restart-network) SKIP_NETWORK_RESTART=yes ;;
        -h|--help) sed -n '2,50p' "$0"; exit 0 ;;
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
        ask WAN_DNS "Fallback WAN DNS (sets peerdns=0 to avoid ISP DNS; blank keeps ISP DNS)" "1.1.1.1 9.9.9.9"
    fi
    for _wd in $WAN_DNS; do
        valid_ipv4 "$_wd" || die "Invalid WAN_DNS IPv4 address: '$_wd'"
    done
else
    WAN_VLAN=""
    WAN_DNS=""
fi

# --- DNS blocking + encrypted upstream questions ---------------------------------
if [ -z "$DNS_STACK" ]; then
    ask DNS_STACK "Built-in DNS blocking & encryption stack (adguardhome [recommended] | adblock-fast | none)" "adguardhome"
fi
case "$DNS_STACK" in
    adguardhome|adblock-fast|none) ;;
    *) die "Invalid DNS_STACK: '$DNS_STACK' (use adguardhome, adblock-fast, or none)" ;;
esac

if [ "$DNS_STACK" != none ]; then
    if [ -z "$DNS_UPSTREAM" ]; then
        ask DNS_UPSTREAM "Encrypted upstream DNS provider (cloudflare [PQ TLS 1.3] | quad9 [Swiss no-log] | adguard [unfiltered])" "cloudflare"
    fi
    case "$DNS_UPSTREAM" in
        cloudflare|quad9|adguard) ;;
        *) die "Invalid DNS_UPSTREAM: '$DNS_UPSTREAM' (use cloudflare, quad9, or adguard)" ;;
    esac

    if [ -z "$HAGEZI_TIER" ]; then
        ask HAGEZI_TIER "HaGeZi core blocklist tier (light | normal | pro [recommended] | pro.plus | ultimate)" "pro"
    fi
    case "$HAGEZI_TIER" in
        light|normal|pro|pro.plus|ultimate) ;;
        *) die "Invalid HAGEZI_TIER: '$HAGEZI_TIER'" ;;
    esac

    _def_tif="full"
    [ "$DNS_STACK" = adblock-fast ] && _def_tif="medium"
    if [ -z "$HAGEZI_TIF_TIER" ]; then
        ask HAGEZI_TIF_TIER "HaGeZi Threat Intelligence Feeds malware/phishing list (full | medium | mini | none)" "$_def_tif"
    fi
    case "$HAGEZI_TIF_TIER" in
        full|medium|mini|none) ;;
        *) die "Invalid HAGEZI_TIF_TIER: '$HAGEZI_TIF_TIER'" ;;
    esac

    if [ -z "$HAGEZI_DOH_MODE" ]; then
        ask HAGEZI_DOH_MODE "Encrypted DNS bypass blocking (doh [blocks public DoH, keeps VPNs] | doh-vpn | none)" "doh"
    fi
    case "$HAGEZI_DOH_MODE" in
        doh|doh-vpn|none) ;;
        *) die "Invalid HAGEZI_DOH_MODE: '$HAGEZI_DOH_MODE'" ;;
    esac

    ask_yn ADD_HAGEZI_FAKE "Add HaGeZi Fake/Scam websites blocklist?" y
    ask_yn ADD_HAGEZI_POPUP "Add HaGeZi Pop-Up Ads blocklist?" y
    if [ "$DNS_STACK" = adguardhome ]; then
        ask_yn ADD_HAGEZI_SPAM_TLDS "Add HaGeZi Abused/Spam TLDs blocklist?" y
    else
        ask_yn ADD_HAGEZI_SPAM_TLDS "Add HaGeZi Abused/Spam TLDs blocklist? (n recommended for adblock-fast TLD sanity check)" n
    fi
    ask_yn ADD_HAGEZI_HOSTER "Add HaGeZi Badware Hosters blocklist (stricter)?" n
    ask_yn ADD_HAGEZI_DYNDNS "Add HaGeZi Abused Dynamic DNS blocklist (may block self-hosted DDNS)?" n
    ask_yn ADD_NATIVE_LG "Add HaGeZi LG webOS Smart TV native tracker blocklist?" y

    if [ "$EXTRA_NATIVE_TRACKERS" = "__ask__" ]; then
        ask EXTRA_NATIVE_TRACKERS "Additional HaGeZi native trackers, space-separated (apple amazon huawei oppo-realme roku samsung tiktok vivo winoffice xiaomi)" ""
    fi
    for _nt in $EXTRA_NATIVE_TRACKERS; do
        valid_native_tracker "$_nt" || die "Unknown native tracker '$_nt' (valid: apple amazon huawei oppo-realme roku samsung tiktok tiktok.extended vivo winoffice xiaomi)"
    done

    ask_yn BLOCK_ICLOUD_PRIVATE_RELAY "Block Apple iCloud Private Relay? (y = force Apple Safari through router filtering; n = keep Safari IP hiding)" n

    if [ "$DNS_STACK" = adguardhome ]; then
        if [ -z "$ADGUARD_WEB_BIND" ]; then
            ask ADGUARD_WEB_BIND "AdGuard Home Web UI bind (local = 127.0.0.1 SSH-tunnel only [recommended] | lan = Main LAN IP)" "local"
        fi
        case "$ADGUARD_WEB_BIND" in
            local|lan) ;;
            *) die "Invalid ADGUARD_WEB_BIND: '$ADGUARD_WEB_BIND' (use local or lan)" ;;
        esac

        if [ -z "$ADGUARD_WEB_PORT" ]; then
            ask ADGUARD_WEB_PORT "AdGuard Home Web UI port (avoids LuCI 80/443)" "8080"
        fi
        valid_port "$ADGUARD_WEB_PORT" || die "Invalid ADGUARD_WEB_PORT: '$ADGUARD_WEB_PORT'"

        if [ -z "$ADGUARD_QUERYLOG_INTERVAL" ]; then
            ask ADGUARD_QUERYLOG_INTERVAL "AdGuard Home query log retention in RAM (e.g. 24h, 168h [7d])" "168h"
        fi
        valid_agh_interval "$ADGUARD_QUERYLOG_INTERVAL" || die "Invalid ADGUARD_QUERYLOG_INTERVAL: '$ADGUARD_QUERYLOG_INTERVAL' (use <1-8760>h, e.g. 168h)"

        valid_username "$ADGUARD_USER" || die "Invalid ADGUARD_USER: '$ADGUARD_USER'"
        if [ -n "$ADGUARD_PASS_HASH" ]; then
            valid_bcrypt_hash "$ADGUARD_PASS_HASH" || die "Invalid ADGUARD_PASS_HASH (expected bcrypt hash starting with \$2a\$, \$2b\$, or \$2y\$)"
        fi
        INSTALL_ADBLOCK_LUCI=no
    else
        ADGUARD_WEB_BIND=""
        ADGUARD_WEB_PORT=""
        ADGUARD_QUERYLOG_INTERVAL=""
        ask_yn INSTALL_ADBLOCK_LUCI "Install LuCI tabs for adblock-fast & https-dns-proxy?" y
    fi
else
    DNS_UPSTREAM=""
    HAGEZI_TIER=""
    HAGEZI_TIF_TIER=""
    HAGEZI_DOH_MODE=""
    ADD_HAGEZI_FAKE=no
    ADD_HAGEZI_POPUP=no
    ADD_HAGEZI_SPAM_TLDS=no
    ADD_HAGEZI_HOSTER=no
    ADD_HAGEZI_DYNDNS=no
    ADD_NATIVE_LG=no
    EXTRA_NATIVE_TRACKERS=""
    BLOCK_ICLOUD_PRIVATE_RELAY=no
    ADGUARD_WEB_BIND=""
    ADGUARD_WEB_PORT=""
    ADGUARD_QUERYLOG_INTERVAL=""
    INSTALL_ADBLOCK_LUCI=no
fi

ask_yn DISABLE_IPV6_DNS_LEAK "Block client IPv6 DNS (port 53/853) & disable SLAAC/DHCPv6 DNS leak around IPv4 filtering?" y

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

if [ "$DNS_STACK" = adguardhome ]; then
    PKGS_TO_INSTALL="$PKGS_TO_INSTALL adguardhome ca-bundle"
elif [ "$DNS_STACK" = adblock-fast ]; then
    PKGS_TO_INSTALL="$PKGS_TO_INSTALL adblock-fast https-dns-proxy curl ca-bundle"
    [ "$INSTALL_ADBLOCK_LUCI" = yes ] && PKGS_TO_INSTALL="$PKGS_TO_INSTALL luci-app-adblock-fast luci-app-https-dns-proxy"
fi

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
# Managed by pi-hardening (pi-5/setup_openwrt_pi5.sh $STAMP)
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
    uci set system.ntp.enabled='0'
    uci set system.ntp.enable_server='0'
    uci commit system
    if [ -x /etc/init.d/sysntpd ]; then
        /etc/init.d/sysntpd stop >/dev/null 2>&1 || true
        /etc/init.d/sysntpd disable >/dev/null 2>&1 || true
    fi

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
# 7. Built-in DNS Blocking + Encrypted Upstream & DHCP (/etc/config/dhcp)
# =================================================================================
info "[7/10] Configuring DHCP & built-in DNS privacy stack ($DNS_STACK)..."

# Shared hardened dnsmasq baseline
uci set dhcp.@dnsmasq[0].domainneeded='1'
uci set dhcp.@dnsmasq[0].boguspriv='1'
uci set dhcp.@dnsmasq[0].rebind_protection='1'
uci set dhcp.@dnsmasq[0].rebind_localhost='1'
uci set dhcp.@dnsmasq[0].localservice='1'
uci set dhcp.@dnsmasq[0].authoritative='1'
uci set dhcp.@dnsmasq[0].expandhosts='1'
uci set dhcp.@dnsmasq[0].domain='lan'
uci set dhcp.@dnsmasq[0].local='/lan/'
uci set dhcp.@dnsmasq[0].localuse='1'
uci -q delete dhcp.@dnsmasq[0].server || true
uci -q delete dhcp.@dnsmasq[0].address || true

# Main LAN DHCP pool
uci set dhcp.lan.interface='lan'
uci set dhcp.lan.start='100'
uci set dhcp.lan.limit='150'
uci set dhcp.lan.leasetime='12h'
uci -q delete dhcp.lan.dhcp_option || true
uci -q delete dhcp.lan.dns || true

# Close IPv6 DNS leaks around IPv4 filtering
if [ "$DISABLE_IPV6_DNS_LEAK" = yes ]; then
    uci set dhcp.lan.dns_service='0'
    uci set dhcp.lan.ra_dns='0'
fi

# IoT VLAN DHCP pool
if [ "$ENABLE_IOT_VLAN" = yes ]; then
    uci -q delete dhcp.iot || true
    uci set dhcp.iot='dhcp'
    uci set dhcp.iot.interface='iot'
    uci set dhcp.iot.start='100'
    uci set dhcp.iot.limit='150'
    uci set dhcp.iot.leasetime='12h'
    if [ "$DISABLE_IPV6_DNS_LEAK" = yes ]; then
        uci set dhcp.iot.dhcpv6='disabled'
        uci set dhcp.iot.ra='disabled'
    fi
else
    uci -q delete dhcp.iot || true
fi

if [ "$DNS_STACK" = adguardhome ]; then
    # Cleanly disable alternate stack if previously configured
    for _alt in adblock-fast https-dns-proxy; do
        if [ -x "/etc/init.d/${_alt}" ]; then
            "/etc/init.d/${_alt}" stop >/dev/null 2>&1 || true
            "/etc/init.d/${_alt}" disable >/dev/null 2>&1 || true
        fi
    done

    # Demote dnsmasq to port 54 (DHCP + local .lan / PTR reverse DNS only)
    uci set dhcp.@dnsmasq[0].port='54'
    uci set dhcp.@dnsmasq[0].noresolv='1'
    uci set dhcp.@dnsmasq[0].cachesize='0'

    # Advertise router gateway IP as DNS via DHCP Option 6 (required when dnsmasq moves off 53)
    uci add_list dhcp.lan.dhcp_option="3,${LAN_IP}"
    uci add_list dhcp.lan.dhcp_option="6,${LAN_IP}"
    uci add_list dhcp.lan.dhcp_option="15,lan"
    if [ "$ENABLE_IOT_VLAN" = yes ]; then
        uci add_list dhcp.iot.dhcp_option="3,${IOT_IP}"
        uci add_list dhcp.iot.dhcp_option="6,${IOT_IP}"
        uci add_list dhcp.iot.dhcp_option="15,lan"
    fi
    uci commit dhcp

    # Stop AdGuard Home BEFORE editing YAML (running AGH overwrites YAML on shutdown)
    if [ -x /etc/init.d/adguardhome ]; then
        /etc/init.d/adguardhome stop >/dev/null 2>&1 || true
    fi

    # Ensure OpenWrt /etc/config/adguardhome matches expected paths
    if uci -q get adguardhome.config >/dev/null 2>&1; then
        uci set adguardhome.config.config_file='/etc/adguardhome/adguardhome.yaml'
        uci set adguardhome.config.work_dir='/var/lib/adguardhome'
        uci commit adguardhome
    fi

    AGH_DIR="/etc/adguardhome"
    AGH_YAML="${AGH_DIR}/adguardhome.yaml"
    mkdir -p "$AGH_DIR"
    [ -f "$AGH_YAML" ] && cp -a "$AGH_YAML" "${AGH_YAML}.bak-$STAMP"

    AGH_HTTP_ADDR="127.0.0.1:${ADGUARD_WEB_PORT}"
    [ "$ADGUARD_WEB_BIND" = lan ] && AGH_HTTP_ADDR="${LAN_IP}:${ADGUARD_WEB_PORT}"

    AGH_TMP="/tmp/adguardhome.yaml.stage-$STAMP"
    cat > "$AGH_TMP" <<EOF
# Managed by pi-hardening (pi-5/setup_openwrt_pi5.sh $STAMP)
http:
  pprof:
    port: 6060
    enabled: false
  address: ${AGH_HTTP_ADDR}
  session_ttl: 12h
EOF

    if [ -n "$ADGUARD_PASS_HASH" ]; then
        cat >> "$AGH_TMP" <<EOF
users:
  - name: '${ADGUARD_USER}'
    password: '${ADGUARD_PASS_HASH}'
EOF
    else
        printf 'users: []\n' >> "$AGH_TMP"
        if [ "$ADGUARD_WEB_BIND" = lan ]; then
            info "  WARNING: AdGuard Home Web UI is bound to ${AGH_HTTP_ADDR} with no password hash!"
            echo "  Either re-run with ADGUARD_WEB_BIND=local (SSH tunnel only) or pass ADGUARD_PASS_HASH."
            echo "  Generate a hash on your computer: htpasswd -B -C 10 -n -b admin 'YourStrongPassword'"
        fi
    fi

    cat >> "$AGH_TMP" <<EOF
auth_attempts: 5
block_auth_min: 15
language: en
theme: auto
dns:
  bind_hosts:
    - 127.0.0.1
    - ${LAN_IP}
EOF
    if [ "$ENABLE_IOT_VLAN" = yes ]; then
        printf '    - %s\n' "$IOT_IP" >> "$AGH_TMP"
    fi

    cat >> "$AGH_TMP" <<EOF
  port: 53
  anonymize_client_ip: false
  ratelimit: 0
  ratelimit_subnet_len_ipv4: 24
  ratelimit_subnet_len_ipv6: 56
  refuse_any: true
  upstream_dns:
    - '[/lan/]127.0.0.1:54'
    - '[/time.cloudflare.com/]1.1.1.1'
    - '[/nts.netnod.se/]1.1.1.1'
    - '[/ptbtime1.ptb.de/]9.9.9.9'
    - '[/ptbtime2.ptb.de/]9.9.9.9'
EOF

    case "$DNS_UPSTREAM" in
        cloudflare)
            cat >> "$AGH_TMP" <<'EOF'
    - tls://one.one.one.one
    - https://cloudflare-dns.com/dns-query
  upstream_dns_file: ""
  bootstrap_dns:
    - 1.1.1.1
    - 1.0.0.1
EOF
            ;;
        quad9)
            cat >> "$AGH_TMP" <<'EOF'
    - tls://dns.quad9.net
    - https://dns.quad9.net/dns-query
  upstream_dns_file: ""
  bootstrap_dns:
    - 9.9.9.9
    - 149.112.112.112
EOF
            ;;
        adguard)
            cat >> "$AGH_TMP" <<'EOF'
    - tls://unfiltered.adguard-dns.com
    - https://unfiltered.adguard-dns.com/dns-query
  upstream_dns_file: ""
  bootstrap_dns:
    - 94.140.14.140
    - 94.140.14.141
EOF
            ;;
    esac

    cat >> "$AGH_TMP" <<EOF
  fallback_dns: []
  upstream_mode: load_balance
  fastest_timeout: 1s
  use_private_ptr_resolvers: true
  local_ptr_upstreams:
    - 127.0.0.1:54
  enable_dnssec: true
  aaaa_disabled: false
  cache_enabled: true
  cache_size: 8388608
  cache_ttl_min: 0
  cache_ttl_max: 0
  cache_optimistic: true
  edns_client_subnet:
    enabled: false
    use_custom: false
    custom_ip: ""
  max_goroutines: 300
  handle_ddr: false
  upstream_timeout: 10s
  serve_plain_dns: true
  hostsfile_enabled: true
tls:
  enabled: false
querylog:
  enabled: true
  file_enabled: true
  interval: ${ADGUARD_QUERYLOG_INTERVAL}
  size_memory: 1000
  ignored:
    - '*.arpa'
  ignored_enabled: true
statistics:
  enabled: true
  interval: 168h
  ignored:
    - '*.arpa'
  ignored_enabled: true
filtering:
  protection_enabled: true
  filtering_enabled: true
  blocking_mode: default
  blocked_response_ttl: 10
  parental_enabled: false
  safebrowsing_enabled: false
  safe_search:
    enabled: false
  filters_update_interval: 24
filters:
EOF

    AGH_FILTER_ID=0
    emit_hagezi_lists agh_append_filter "$AGH_TMP"

    cat >> "$AGH_TMP" <<'EOF'
whitelist_filters: []
user_rules:
  - '||use-application-dns.net^'
  - '||_dns.resolver.arpa^'
EOF
    if [ "$BLOCK_ICLOUD_PRIVATE_RELAY" = yes ]; then
        cat >> "$AGH_TMP" <<'EOF'
  - '||mask.icloud.com^'
  - '||mask-h2.icloud.com^'
EOF
    fi

    cat >> "$AGH_TMP" <<'EOF'
dhcp:
  enabled: false
clients:
  runtime_sources:
    whois: false
    arp: true
    rdns: true
    dhcp: false
    hosts: true
  persistent: []
log:
  enabled: true
  file: ""
  max_backups: 0
  max_size: 100
  max_age: 3
  compress: false
  local_time: false
  verbose: false
schema_version: 29
EOF

    # Validate YAML syntax against AdGuardHome binary on a scratch copy before installing
    if command -v AdGuardHome >/dev/null 2>&1; then
        _chk_dir="/tmp/agh-check-$STAMP"
        mkdir -p "$_chk_dir"
        cp "$AGH_TMP" "$_chk_dir/check.yaml"
        if ! AdGuardHome --check-config -c "$_chk_dir/check.yaml" -w "$_chk_dir" --no-check-update >/dev/null 2>&1; then
            rm -rf "$_chk_dir" "$AGH_TMP"
            die "AdGuardHome --check-config failed on staged config! Original config untouched."
        fi
        rm -rf "$_chk_dir"
        echo "  Verified AdGuard Home YAML via 'AdGuardHome --check-config'."
    fi

    mv "$AGH_TMP" "$AGH_YAML"
    chmod 600 "$AGH_YAML"
    if grep -q '^adguardhome:' /etc/passwd 2>/dev/null; then
        chown adguardhome:adguardhome "$AGH_DIR" "$AGH_YAML"
    else
        info "  WARNING: 'adguardhome' system user not found in /etc/passwd (known early 25.12 imagebuilder quirk)."
        echo "  If service fails with chown error, run: apk del adguardhome && apk add adguardhome"
    fi

    add_sysupgrade_keep /etc/adguardhome/adguardhome.yaml
    add_sysupgrade_keep /etc/config/adguardhome
    if [ -x /etc/init.d/adguardhome ]; then
        /etc/init.d/adguardhome enable
    fi
    ok "AdGuard Home staged (DNS on 127.0.0.1 + $LAN_IP${IOT_IP:+ + $IOT_IP}:53; UI on $AGH_HTTP_ADDR; upstream: $DNS_UPSTREAM)."

elif [ "$DNS_STACK" = adblock-fast ]; then
    # Cleanly disable AdGuard Home if previously configured
    if [ -x /etc/init.d/adguardhome ]; then
        /etc/init.d/adguardhome stop >/dev/null 2>&1 || true
        /etc/init.d/adguardhome disable >/dev/null 2>&1 || true
    fi

    # Keep dnsmasq on standard port 53
    uci -q delete dhcp.@dnsmasq[0].port || true
    uci set dhcp.@dnsmasq[0].cachesize='1000'
    uci set dhcp.@dnsmasq[0].noresolv='1'

    # NTS cold-boot bootstrap exceptions so chrony-nts never deadlocks before DoH TLS works
    uci add_list dhcp.@dnsmasq[0].server='/time.cloudflare.com/1.1.1.1'
    uci add_list dhcp.@dnsmasq[0].server='/nts.netnod.se/1.1.1.1'
    uci add_list dhcp.@dnsmasq[0].server='/ptbtime1.ptb.de/9.9.9.9'
    uci add_list dhcp.@dnsmasq[0].server='/ptbtime2.ptb.de/9.9.9.9'

    # Anti-bypass canary domains (work independently of https-dns-proxy force_dns)
    uci add_list dhcp.@dnsmasq[0].address='/use-application-dns.net/'
    uci add_list dhcp.@dnsmasq[0].address='/_dns.resolver.arpa/'
    if [ "$BLOCK_ICLOUD_PRIVATE_RELAY" = yes ]; then
        uci add_list dhcp.@dnsmasq[0].address='/mask.icloud.com/'
        uci add_list dhcp.@dnsmasq[0].address='/mask-h2.icloud.com/'
    fi
    uci commit dhcp

    # Configure https-dns-proxy (encrypted DoH upstream for dnsmasq)
    if [ -f /etc/config/https-dns-proxy ]; then
        uci set https-dns-proxy.config='main'
        uci set https-dns-proxy.config.force_dns='0'
        uci set https-dns-proxy.config.dnsmasq_config_update='*'
        uci set https-dns-proxy.config.canary_domains_mozilla='1'
        if [ "$BLOCK_ICLOUD_PRIVATE_RELAY" = yes ]; then
            uci set https-dns-proxy.config.canary_domains_icloud='1'
        else
            uci set https-dns-proxy.config.canary_domains_icloud='0'
        fi

        while uci -q delete https-dns-proxy.@https-dns-proxy[0]; do :; done

        case "$DNS_UPSTREAM" in
            cloudflare)
                uci set https-dns-proxy.doh_primary='https-dns-proxy'
                uci set https-dns-proxy.doh_primary.bootstrap_dns='1.1.1.1,1.0.0.1'
                uci set https-dns-proxy.doh_primary.resolver_url='https://cloudflare-dns.com/dns-query'
                uci set https-dns-proxy.doh_primary.listen_addr='127.0.0.1'
                uci set https-dns-proxy.doh_primary.listen_port='5053'
                uci set https-dns-proxy.doh_primary.user='nobody'
                uci set https-dns-proxy.doh_primary.group='nogroup'

                uci set https-dns-proxy.doh_secondary='https-dns-proxy'
                uci set https-dns-proxy.doh_secondary.bootstrap_dns='1.0.0.1,1.1.1.1'
                uci set https-dns-proxy.doh_secondary.resolver_url='https://one.one.one.one/dns-query'
                uci set https-dns-proxy.doh_secondary.listen_addr='127.0.0.1'
                uci set https-dns-proxy.doh_secondary.listen_port='5054'
                uci set https-dns-proxy.doh_secondary.user='nobody'
                uci set https-dns-proxy.doh_secondary.group='nogroup'
                ;;
            quad9)
                uci set https-dns-proxy.doh_primary='https-dns-proxy'
                uci set https-dns-proxy.doh_primary.bootstrap_dns='9.9.9.9,149.112.112.112'
                uci set https-dns-proxy.doh_primary.resolver_url='https://dns.quad9.net/dns-query'
                uci set https-dns-proxy.doh_primary.listen_addr='127.0.0.1'
                uci set https-dns-proxy.doh_primary.listen_port='5053'
                uci set https-dns-proxy.doh_primary.user='nobody'
                uci set https-dns-proxy.doh_primary.group='nogroup'
                ;;
            adguard)
                uci set https-dns-proxy.doh_primary='https-dns-proxy'
                uci set https-dns-proxy.doh_primary.bootstrap_dns='94.140.14.140,94.140.14.141'
                uci set https-dns-proxy.doh_primary.resolver_url='https://unfiltered.adguard-dns.com/dns-query'
                uci set https-dns-proxy.doh_primary.listen_addr='127.0.0.1'
                uci set https-dns-proxy.doh_primary.listen_port='5053'
                uci set https-dns-proxy.doh_primary.user='nobody'
                uci set https-dns-proxy.doh_primary.group='nogroup'
                ;;
        esac
        uci commit https-dns-proxy
        [ -x /etc/init.d/https-dns-proxy ] && /etc/init.d/https-dns-proxy enable
    else
        info "  WARNING: /etc/config/https-dns-proxy not found; verify https-dns-proxy installed cleanly."
    fi

    # Configure adblock-fast with HaGeZi Adblock lists & TLS verification enforced
    if [ -f /etc/config/adblock-fast ]; then
        uci set adblock-fast.config='adblock-fast'
        uci set adblock-fast.config.enabled='1'
        uci set adblock-fast.config.dns='dnsmasq.servers'
        uci set adblock-fast.config.force_dns='0'
        uci set adblock-fast.config.download_allow_insecure='0'
        uci set adblock-fast.config.sanity_check='1'
        uci set adblock-fast.config.dnsmasq_sanity_check='1'
        uci set adblock-fast.config.parallel_downloads='4'
        uci set adblock-fast.config.update_config_sizes='0'
        uci set adblock-fast.config.compressed_cache='0'
        uci -q delete adblock-fast.config.allowed_domain || true
        uci add_list adblock-fast.config.allowed_domain='cdn.jsdelivr.net'

        while uci -q delete adblock-fast.@file_url[0]; do :; done
        emit_hagezi_lists abf_add_list
        uci commit adblock-fast
        [ -x /etc/init.d/adblock-fast ] && /etc/init.d/adblock-fast enable
    else
        info "  WARNING: /etc/config/adblock-fast not found; verify adblock-fast installed cleanly."
    fi
    ok "adblock-fast + https-dns-proxy staged (dnsmasq:53 + DoH upstream: $DNS_UPSTREAM)."

else
    # DNS_STACK=none (router/VLANs only, stock dnsmasq)
    for _alt in adguardhome adblock-fast https-dns-proxy; do
        if [ -x "/etc/init.d/${_alt}" ]; then
            "/etc/init.d/${_alt}" stop >/dev/null 2>&1 || true
            "/etc/init.d/${_alt}" disable >/dev/null 2>&1 || true
        fi
    done
    uci -q delete dhcp.@dnsmasq[0].port || true
    uci -q delete dhcp.@dnsmasq[0].noresolv || true
    uci set dhcp.@dnsmasq[0].cachesize='1000'
    uci commit dhcp
    ok "DHCP configured with stock dnsmasq (no local ad-blocking)."
fi

# =================================================================================
# 8. Firewall4 (nftables) — Stealth WAN, Zero IoT->Main Pinholes, Local DNS Hijack
# =================================================================================
info "[8/10] Configuring Firewall4 (nftables) isolation & DNS enforcement..."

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

# Clean up any previously managed rules for idempotent re-runs (including legacy v1 names)
for _s in zone_iot lan_to_iot iot_to_wan iot_dhcp iot_mdns iot_to_pihole_dns \
          iot_to_router_dns dns_int_lan dns_lan_masq dns_int_iot \
          block_dot_lan block_dot_lan6 block_dot_iot block_dns6_lan block_dns6_iot; do
    uci -q delete "firewall.${_s}" || true
done

if [ "$ENABLE_IOT_VLAN" = yes ]; then
    # Isolated IoT zone: ZERO IoT -> Main rules; cannot reach router SSH/LuCI/AdGuard UI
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

    # IoT -> WAN (needed for LG TV YouTube; router DNS filters telemetry/ACR)
    if [ "$IOT_ALLOW_WAN" = yes ]; then
        uci set firewall.iot_to_wan='forwarding'
        uci set firewall.iot_to_wan.src='iot'
        uci set firewall.iot_to_wan.dest='wan'
    fi

    # Least-privilege IoT -> router INPUT rules: DHCP + local DNS + optional mDNS only
    uci set firewall.iot_dhcp='rule'
    uci set firewall.iot_dhcp.name='Allow-IoT-DHCP'
    uci set firewall.iot_dhcp.src='iot'
    uci set firewall.iot_dhcp.proto='udp'
    uci set firewall.iot_dhcp.dest_port='67-68'
    uci set firewall.iot_dhcp.target='ACCEPT'

    uci set firewall.iot_to_router_dns='rule'
    uci set firewall.iot_to_router_dns.name='Allow-IoT-DNS-Router'
    uci set firewall.iot_to_router_dns.src='iot'
    uci set firewall.iot_to_router_dns.proto='tcp udp'
    uci set firewall.iot_to_router_dns.dest_port='53'
    uci set firewall.iot_to_router_dns.target='ACCEPT'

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

# Forced local DNS redirection (hijacks hardcoded 8.8.8.8:53 to router:53 — ZERO hairpin NAT)
uci set firewall.dns_int_lan='redirect'
uci set firewall.dns_int_lan.name='Redirect-LAN-DNS-Local'
uci set firewall.dns_int_lan.src='lan'
uci set firewall.dns_int_lan.src_dport='53'
uci set firewall.dns_int_lan.dest_port='53'
uci set firewall.dns_int_lan.proto='tcp udp'
uci set firewall.dns_int_lan.family='ipv4'
uci set firewall.dns_int_lan.target='DNAT'

# Block client outbound DoT (853/tcp+udp) — router's own OUTPUT chain still reaches DoT/DoH freely
uci set firewall.block_dot_lan='rule'
uci set firewall.block_dot_lan.name='Block-LAN-DoT'
uci set firewall.block_dot_lan.src='lan'
uci set firewall.block_dot_lan.dest='wan'
uci set firewall.block_dot_lan.dest_port='853'
uci set firewall.block_dot_lan.proto='tcp udp'
uci set firewall.block_dot_lan.family='any'
uci set firewall.block_dot_lan.target='REJECT'

if [ "$DISABLE_IPV6_DNS_LEAK" = yes ]; then
    uci set firewall.block_dns6_lan='rule'
    uci set firewall.block_dns6_lan.name='Block-LAN-IPv6-DNS'
    uci set firewall.block_dns6_lan.src='lan'
    uci set firewall.block_dns6_lan.dest='wan'
    uci set firewall.block_dns6_lan.dest_port='53'
    uci set firewall.block_dns6_lan.proto='tcp udp'
    uci set firewall.block_dns6_lan.family='ipv6'
    uci set firewall.block_dns6_lan.target='REJECT'
fi

if [ "$ENABLE_IOT_VLAN" = yes ]; then
    uci set firewall.dns_int_iot='redirect'
    uci set firewall.dns_int_iot.name='Redirect-IoT-DNS-Local'
    uci set firewall.dns_int_iot.src='iot'
    uci set firewall.dns_int_iot.src_dport='53'
    uci set firewall.dns_int_iot.dest_port='53'
    uci set firewall.dns_int_iot.proto='tcp udp'
    uci set firewall.dns_int_iot.family='ipv4'
    uci set firewall.dns_int_iot.target='DNAT'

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
# Managed by pi-hardening (pi-5/setup_openwrt_pi5.sh $STAMP)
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
# Managed by pi-hardening (pi-5/setup_openwrt_pi5.sh)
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
# 10. Reload Services in Safe Order & Print Verification Commands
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
    sleep 3
    /etc/init.d/firewall restart || true
    # Restart dnsmasq FIRST so port 53 is freed before AdGuard Home starts
    /etc/init.d/dnsmasq restart || true
    if [ -x /etc/init.d/odhcpd ]; then
        /etc/init.d/odhcpd restart || true
    fi
    if [ "$DNS_STACK" = adguardhome ] && [ -x /etc/init.d/adguardhome ]; then
        /etc/init.d/adguardhome restart || true
    elif [ "$DNS_STACK" = adblock-fast ]; then
        if [ -x /etc/init.d/https-dns-proxy ]; then
            /etc/init.d/https-dns-proxy restart || true
            sleep 2
        fi
        if [ -x /etc/init.d/adblock-fast ]; then
            /etc/init.d/adblock-fast start || true
        fi
    fi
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
ok "      Pi 5 All-in-One OpenWrt Hardening & DNS Setup Complete"
ok "==================================================================="
echo "  - Backup:        $BACKUP_TGZ"
echo "  - Main LAN:      $LAN_L3_DEV -> $LAN_IP ($LAN_SUBNET) [untagged PVID on $LAN_DEV]"
if [ "$ENABLE_IOT_VLAN" = yes ]; then
    echo "  - IoT VLAN:      $IOT_L3_DEV -> $IOT_IP ($IOT_SUBNET) [tagged VLAN $IOT_VLAN_ID on $LAN_DEV]"
    echo "  - Isolation:     Main -> IoT (one-way stateful) | IoT -> Main (100% BLOCKED — zero pinholes)"
fi
echo "  - DNS Stack:     $DNS_STACK${DNS_UPSTREAM:+ (encrypted upstream: $DNS_UPSTREAM; HaGeZi $HAGEZI_TIER + TIF $HAGEZI_TIF_TIER)}"
echo "  - DNS Enforce:   Local port-53 DNAT hijack (LAN${IOT_IP:+ + IoT}) + DoT 853 & IPv6 DNS leak block"
if [ "$DNS_STACK" = adguardhome ]; then
    if [ "$ADGUARD_WEB_BIND" = local ]; then
        echo "  - AdGuard UI:    127.0.0.1:${ADGUARD_WEB_PORT} (SSH tunnel: ssh -p $SSH_PORT -L ${ADGUARD_WEB_PORT}:127.0.0.1:${ADGUARD_WEB_PORT} root@${LAN_IP})"
    else
        echo "  - AdGuard UI:    http://${LAN_IP}:${ADGUARD_WEB_PORT} (Main LAN only)"
    fi
fi
echo "  - mDNS Reflect:  $ENABLE_MDNS_REFLECTOR (${LAN_L3_DEV}${IOT_L3_DEV:+ <-> $IOT_L3_DEV}; never WAN)"
echo "  - LuCI Web UI:   $( [ "$LUCI_BIND" = local ] && echo "127.0.0.1 (SSH tunnel only)" || echo "https://$LAN_IP" )"
echo "  - Time Sync:     $( [ "$ENABLE_CHRONY_NTS" = yes ] && echo "chrony-nts (RFC 8915 authenticated NTS)" || echo "stock sysntpd" )"
if command -v owut >/dev/null 2>&1; then
    echo "  - Upgrades:      Run 'owut check' and 'owut upgrade' to stay patched on OpenWrt 25.12."
fi

echo ""
info "Verification commands:"
echo "  # On the Pi 5:"
echo "  fw4 check && nft list chain inet fw4 dstnat_iot 2>/dev/null || true"
echo "  chronyc sources && chronyc authdata"
echo "  logread | grep -i avahi | tail -n 10"
if [ "$DNS_STACK" = adguardhome ]; then
    echo "  logread -e AdGuardHome | tail -n 15"
    echo "  nslookup lgsmartad.com 127.0.0.1"
elif [ "$DNS_STACK" = adblock-fast ]; then
    echo "  /etc/init.d/adblock-fast status && /etc/init.d/https-dns-proxy status"
    echo "  nslookup lgsmartad.com 127.0.0.1"
fi
echo "  # From your laptop (verify PQ SSH KEX + forced DNS hijack):"
echo "  ssh -vv -p $SSH_PORT root@$LAN_IP exit 2>&1 | grep -i 'kex: algorithm'"
echo "  dig @8.8.8.8 lgsmartad.com +short"
echo ""
exit 0
