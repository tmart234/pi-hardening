#!/bin/bash
# =================================================================================
# Raspberry Pi - Pi-hole v6 Best-Practice Hardening & HaGeZi Blocklists (v1)
#
# Configures an existing Pi-hole v6 installation for strong privacy, security,
# and Raspberry Pi Zero 2 W efficiency:
#   - Backs up Pi-hole (Teleporter zip + pihole.toml + gravity.db) before edits.
#   - Subscribes Pi-hole to curated HaGeZi DNS Blocklists (Adblock syntax,
#     https://github.com/hagezi/dns-blocklists) incl. Multi PRO, Threat
#     Intelligence Feeds (RAM-sized for Zero 2 W), Fake/Scam, Pop-Up Ads,
#     Spam TLDs, DoH Bypass (without breaking personal VPNs), and LG webOS TV.
#   - Applies hardened Pi-hole v6 FTL settings (CNAME deep inspection, bogusPriv,
#     domainNeeded, Mozilla canary & DDR anti-bypass, DROP when busy, shortened
#     SD-card query retention, localhost-only web UI option).
#   - Disables Pi-hole v6's built-in unauthenticated NTP server/client so chrony
#     with authenticated NTS remains the sole time source.
#   - Wires Pi-hole to local Unbound DoT (127.0.0.1#5335) when detected.
#
# Usage:
#   sudo ./harden_pihole.sh
#   sudo HAGEZI_TIER=pro EXTRA_NATIVE_TRACKERS="apple winoffice" ./harden_pihole.sh -y
# =================================================================================

set -Eeuo pipefail

STAMP="$(date +%Y%m%d-%H%M%S)"
HAGEZI_BASE="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock"
GRAVITY_DB="/etc/pihole/gravity.db"
PIHOLE_TOML="/etc/pihole/pihole.toml"
UNBOUND_PORT="${UNBOUND_PORT:-5335}"

# --- Tunables (environment overrides; prompted for when unset) -------------------
ASSUME_YES="${ASSUME_YES:-no}"
HAGEZI_TIER="${HAGEZI_TIER:-}"                       # light | normal | pro | pro.plus | ultimate
HAGEZI_TIF_TIER="${HAGEZI_TIF_TIER:-}"               # mini | medium | full | none
HAGEZI_DOH_MODE="${HAGEZI_DOH_MODE:-}"               # doh | doh-vpn | none
ADD_HAGEZI_FAKE="${ADD_HAGEZI_FAKE:-}"               # yes | no
ADD_HAGEZI_POPUP="${ADD_HAGEZI_POPUP:-}"             # yes | no
ADD_HAGEZI_SPAM_TLDS="${ADD_HAGEZI_SPAM_TLDS:-}"     # yes | no
ADD_HAGEZI_HOSTER="${ADD_HAGEZI_HOSTER:-}"           # yes | no
ADD_HAGEZI_DYNDNS="${ADD_HAGEZI_DYNDNS:-}"           # yes | no
ADD_NATIVE_LG="${ADD_NATIVE_LG:-}"                   # yes | no
EXTRA_NATIVE_TRACKERS="${EXTRA_NATIVE_TRACKERS-__ask__}"  # e.g. "apple winoffice samsung roku"
DISABLE_STEVENBLACK="${DISABLE_STEVENBLACK:-}"       # yes | no
BLOCK_ICLOUD_PRIVATE_RELAY="${BLOCK_ICLOUD_PRIVATE_RELAY:-}"  # yes | no
PIHOLE_LISTENING_MODE="${PIHOLE_LISTENING_MODE:-}"   # LOCAL | ALL | SINGLE
PIHOLE_WEB_BIND="${PIHOLE_WEB_BIND:-}"               # local | https | keep
PIHOLE_MAX_DB_DAYS="${PIHOLE_MAX_DB_DAYS:-}"         # integer days (default 7; 0 disables long-term DB)
PIHOLE_PRIVACY_LEVEL="${PIHOLE_PRIVACY_LEVEL:-}"     # 0 | 1 | 2 | 3
DISABLE_PIHOLE_NTP="${DISABLE_PIHOLE_NTP:-}"         # yes | no
REV_SERVER_ROUTER="${REV_SERVER_ROUTER-__ask__}"     # e.g. "192.168.10.1" (OpenWrt Pi 5 IP; blank skips)
REV_SERVER_SUBNETS="${REV_SERVER_SUBNETS:-}"         # space-separated CIDRs, e.g. "192.168.10.0/24 192.168.20.0/24"
REV_SERVER_DOMAIN="${REV_SERVER_DOMAIN:-lan}"        # local DHCP domain (OpenWrt default: lan)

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

trap 'print_color red "Script failed at line $LINENO (exit $?)." ' ERR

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

valid_native_tracker() {
    case "$1" in
        apple|amazon|huawei|oppo-realme|roku|samsung|tiktok|tiktok.extended|vivo|winoffice|xiaomi) return 0 ;;
        *) return 1 ;;
    esac
}

valid_ipv4() {
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS=. o
    # shellcheck disable=SC2206
    local octets=($1)
    for o in "${octets[@]}"; do
        [[ $o =~ ^0[0-9] ]] && return 1
        [ "$o" -le 255 ] || return 1
    done
    return 0
}

valid_ipv4_cidr() {
    [[ $1 == */* ]] || return 1
    local ip="${1%/*}" prefix="${1#*/}"
    valid_ipv4 "$ip" || return 1
    [[ $prefix =~ ^[0-9]+$ ]] && [ "$prefix" -ge 8 ] && [ "$prefix" -le 32 ]
}

valid_local_domain() {
    [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]
}

# Run SQL against Pi-hole's gravity.db using pihole-FTL's bundled SQLite engine
# as the pihole user (preserving file/WAL ownership).
pihole_sql() {
    local sql="$1"
    if id pihole >/dev/null 2>&1; then
        sudo -u pihole pihole-FTL sqlite3 "$GRAVITY_DB" "$sql"
    else
        pihole-FTL sqlite3 "$GRAVITY_DB" "$sql"
    fi
}

add_adlist() {
    local url="$1" comment="$2"
    # Escape single quotes defensively for SQLite string literals.
    local u="${url//\'/\'\'}"
    local c="${comment//\'/\'\'}"
    pihole_sql "INSERT OR IGNORE INTO adlist (address, enabled, comment, type) VALUES ('${u}', 1, '${c}', 0);"
    echo "  + $comment ($url)"
}

while [ $# -gt 0 ]; do
    case "$1" in
        -y|--yes) ASSUME_YES=yes ;;
        -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
        *) die "Unknown argument: $1 (use -h for help)" ;;
    esac
    shift
done

# =================================================================================
# Pre-flight checks
# =================================================================================
[ "$(id -u)" -eq 0 ] || die "This script must be run as root. Please use sudo."
command -v pihole >/dev/null 2>&1 || die "Pi-hole not found. Install Pi-hole v6 first: curl -sSL https://install.pi-hole.net | bash"
command -v pihole-FTL >/dev/null 2>&1 || die "pihole-FTL not found."
if ! pihole-FTL --config dns.upstreams >/dev/null 2>&1; then
    die "Pi-hole v6 (pihole-FTL --config) is required. Upgrade with 'sudo pihole -up' first."
fi
[ -f "$GRAVITY_DB" ] || die "$GRAVITY_DB not found; run 'sudo pihole -g' once first."

# Detect RAM to pick a safe default Threat Intelligence Feed size for Pi Zero 2 W.
MEM_MB="$(awk '/^MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 512)"
DEFAULT_TIF="mini"
[ "$MEM_MB" -gt 600 ] && DEFAULT_TIF="medium"
info "Detected Pi-hole v6 on a host with ${MEM_MB} MB RAM."

# =================================================================================
# Questions (all up front)
# =================================================================================
if [ -z "$HAGEZI_TIER" ]; then
    ask HAGEZI_TIER "HaGeZi core blocklist tier (light | normal | pro [recommended] | pro.plus | ultimate)" "pro"
fi
case "$HAGEZI_TIER" in
    light|normal|pro|pro.plus|ultimate) ;;
    *) die "Invalid HAGEZI_TIER: '$HAGEZI_TIER'" ;;
esac

if [ -z "$HAGEZI_TIF_TIER" ]; then
    ask HAGEZI_TIF_TIER "HaGeZi Threat Intelligence Feeds malware/phishing list (mini [Zero 2 W] | medium | full | none)" "$DEFAULT_TIF"
fi
case "$HAGEZI_TIF_TIER" in
    mini|medium|full|none) ;;
    *) die "Invalid HAGEZI_TIF_TIER: '$HAGEZI_TIF_TIER'" ;;
esac

if [ -z "$HAGEZI_DOH_MODE" ]; then
    ask HAGEZI_DOH_MODE "Encrypted DNS bypass blocking (doh [blocks DoH, keeps VPNs] | doh-vpn [blocks DoH+VPNs] | none)" "doh"
fi
case "$HAGEZI_DOH_MODE" in
    doh|doh-vpn|none) ;;
    *) die "Invalid HAGEZI_DOH_MODE: '$HAGEZI_DOH_MODE'" ;;
esac

ask_yn ADD_HAGEZI_FAKE "Add HaGeZi Fake/Scam websites blocklist?" y
ask_yn ADD_HAGEZI_POPUP "Add HaGeZi Pop-Up Ads blocklist?" y
ask_yn ADD_HAGEZI_SPAM_TLDS "Add HaGeZi Abused/Spam TLDs blocklist?" y
ask_yn ADD_HAGEZI_HOSTER "Add HaGeZi Badware Hosters blocklist (stricter)?" n
ask_yn ADD_HAGEZI_DYNDNS "Add HaGeZi Abused Dynamic DNS blocklist (may block some self-hosted DDNS)?" n
ask_yn ADD_NATIVE_LG "Add HaGeZi LG webOS Smart TV native tracker blocklist?" y

if [ "$EXTRA_NATIVE_TRACKERS" = "__ask__" ]; then
    ask EXTRA_NATIVE_TRACKERS "Additional HaGeZi native device trackers, space-separated (apple amazon huawei oppo-realme roku samsung tiktok vivo winoffice xiaomi)" ""
fi
for t in $EXTRA_NATIVE_TRACKERS; do
    valid_native_tracker "$t" || die "Unknown native tracker '$t' (valid: apple amazon huawei oppo-realme roku samsung tiktok tiktok.extended vivo winoffice xiaomi)"
done

ask_yn DISABLE_STEVENBLACK "Disable Pi-hole's stock StevenBlack list (HaGeZi Multi PRO supersedes it; saves RAM/gravity time)?" n
ask_yn BLOCK_ICLOUD_PRIVATE_RELAY "Block Apple iCloud Private Relay? (y = force Apple devices through Pi-hole; n = keep Safari IP hiding)" n

if [ -z "$PIHOLE_LISTENING_MODE" ]; then
    ask PIHOLE_LISTENING_MODE "Pi-hole listeningMode (LOCAL = single LAN [safest]; ALL = multi-VLAN behind UFW)" "LOCAL"
fi
case "$PIHOLE_LISTENING_MODE" in
    LOCAL|ALL|SINGLE) ;;
    *) die "Invalid PIHOLE_LISTENING_MODE: '$PIHOLE_LISTENING_MODE' (use LOCAL, ALL, or SINGLE)" ;;
esac

if [ -z "$PIHOLE_WEB_BIND" ]; then
    ask PIHOLE_WEB_BIND "Pi-hole Web UI binding (local = 127.0.0.1 SSH-tunnel only [recommended] | https = LAN 443s only | keep)" "local"
fi
case "$PIHOLE_WEB_BIND" in
    local|https|keep) ;;
    *) die "Invalid PIHOLE_WEB_BIND: '$PIHOLE_WEB_BIND' (use local, https, or keep)" ;;
esac

if [ -z "$PIHOLE_MAX_DB_DAYS" ]; then
    ask PIHOLE_MAX_DB_DAYS "Days of DNS query history to store on SD card (7 = private + low SD wear; 0 = disable DB logging)" "7"
fi
if ! [[ $PIHOLE_MAX_DB_DAYS =~ ^[0-9]+$ ]] || [ "$PIHOLE_MAX_DB_DAYS" -gt 3650 ]; then
    die "Invalid PIHOLE_MAX_DB_DAYS: '$PIHOLE_MAX_DB_DAYS'"
fi

if [ -z "$PIHOLE_PRIVACY_LEVEL" ]; then
    ask PIHOLE_PRIVACY_LEVEL "Pi-hole privacy level (0 = full local stats | 1 = hide domains | 2 = hide domains+clients | 3 = anonymous)" "0"
fi
case "$PIHOLE_PRIVACY_LEVEL" in
    0|1|2|3) ;;
    *) die "Invalid PIHOLE_PRIVACY_LEVEL: '$PIHOLE_PRIVACY_LEVEL' (use 0, 1, 2, or 3)" ;;
esac

NTP_DEFAULT=y
ask_yn DISABLE_PIHOLE_NTP "Disable Pi-hole's built-in unauthenticated NTP server/client (prevents conflict with chrony NTS)?" "$NTP_DEFAULT"

if [ "$REV_SERVER_ROUTER" = "__ask__" ]; then
    ask REV_SERVER_ROUTER "Conditional Forwarding router IP for local DHCP hostnames (e.g. Pi 5 OpenWrt IP 192.168.10.1; blank = skip)" ""
fi
if [ -n "$REV_SERVER_ROUTER" ]; then
    valid_ipv4 "$REV_SERVER_ROUTER" || die "Invalid REV_SERVER_ROUTER: '$REV_SERVER_ROUTER'"
    if [ -z "$REV_SERVER_SUBNETS" ]; then
        DEFAULT_REV_SUBNET="$(awk -F. '{printf "%s.%s.%s.0/24", $1, $2, $3}' <<< "$REV_SERVER_ROUTER")"
        ask REV_SERVER_SUBNETS "Subnets to forward reverse PTR lookups for (space-separated CIDRs, e.g. '192.168.10.0/24 192.168.20.0/24')" "$DEFAULT_REV_SUBNET"
    fi
    for s in $REV_SERVER_SUBNETS; do
        valid_ipv4_cidr "$s" || die "Invalid CIDR in REV_SERVER_SUBNETS: '$s'"
    done
    valid_local_domain "$REV_SERVER_DOMAIN" || die "Invalid REV_SERVER_DOMAIN: '$REV_SERVER_DOMAIN'"
fi

# =================================================================================
# 1. Backup existing Pi-hole state
# =================================================================================
info "[1/4] Backing up Pi-hole configuration and gravity database to /root/..."
TELEPORTER_BAK="/root/pihole-teleporter-bak-$STAMP.zip"
(cd /root && pihole-FTL --teleporter "$TELEPORTER_BAK" >/dev/null 2>&1) \
    || info "  Note: Teleporter CLI backup skipped; copying pihole.toml and gravity.db directly."
[ -f "$PIHOLE_TOML" ] && cp -a "$PIHOLE_TOML" "/root/pihole.toml.bak-$STAMP"
cp -a "$GRAVITY_DB" "/root/gravity.db.bak-$STAMP"
ok "Backups saved in /root/ (*-$STAMP)."

# =================================================================================
# 2. Apply hardened Pi-hole v6 FTL settings
# =================================================================================
info "[2/4] Applying hardened Pi-hole v6 FTL settings..."

UNBOUND_LOCAL=no
if ss -H -ulnp 2>/dev/null | grep -qE "127\.0\.0\.1:${UNBOUND_PORT}([[:space:]]|$)"; then
    UNBOUND_LOCAL=yes
    pihole-FTL --config dns.upstreams "[\"127.0.0.1#$UNBOUND_PORT\"]" >/dev/null
    # Unbound validates DNSSEC directly; Pi-hole docs recommend leaving FTL dnssec off to avoid double validation.
    pihole-FTL --config dns.dnssec false >/dev/null
    echo "  upstream: 127.0.0.1#$UNBOUND_PORT (local Unbound detected; Unbound validates DNSSEC)"
else
    pihole-FTL --config dns.dnssec true >/dev/null
    info "  Local Unbound on 127.0.0.1:$UNBOUND_PORT not detected. Enabled FTL DNSSEC; run 'sudo ./setup_dns_dot.sh' for encrypted PQ DoT."
fi

# Privacy, anti-leak, and anti-bypass DNS controls
pihole-FTL --config dns.bogusPriv true >/dev/null
pihole-FTL --config dns.domainNeeded true >/dev/null
pihole-FTL --config dns.CNAMEdeepInspect true >/dev/null
pihole-FTL --config dns.blocking.active true >/dev/null
pihole-FTL --config dns.blocking.mode "NULL" >/dev/null
pihole-FTL --config dns.replyWhenBusy "DROP" >/dev/null
pihole-FTL --config dns.specialDomains.mozillaCanary true >/dev/null
pihole-FTL --config dns.specialDomains.designatedResolver true >/dev/null
if [ "$BLOCK_ICLOUD_PRIVATE_RELAY" = yes ]; then
    pihole-FTL --config dns.specialDomains.iCloudPrivateRelay true >/dev/null
else
    pihole-FTL --config dns.specialDomains.iCloudPrivateRelay false >/dev/null
fi
pihole-FTL --config dns.rateLimit.count 1000 >/dev/null
pihole-FTL --config dns.rateLimit.interval 60 >/dev/null
pihole-FTL --config dns.listeningMode "$PIHOLE_LISTENING_MODE" >/dev/null

# Optional Conditional Forwarding (resolves local DHCP hostnames from OpenWrt router)
if [ -n "$REV_SERVER_ROUTER" ]; then
    REV_JSON=""
    for s in $REV_SERVER_SUBNETS; do
        REV_ENTRY="\"true,${s},${REV_SERVER_ROUTER},${REV_SERVER_DOMAIN}\""
        REV_JSON="${REV_JSON:+${REV_JSON},}${REV_ENTRY}"
    done
    pihole-FTL --config dns.revServers "[${REV_JSON}]" >/dev/null
    echo "  conditional forwarding: $REV_SERVER_SUBNETS -> $REV_SERVER_ROUTER (domain: $REV_SERVER_DOMAIN)"
fi

# Minimize stored household browsing history on the unencrypted SD card
pihole-FTL --config database.maxDBdays "$PIHOLE_MAX_DB_DAYS" >/dev/null
pihole-FTL --config misc.privacylevel "$PIHOLE_PRIVACY_LEVEL" >/dev/null

# Disable Pi-hole v6's built-in unauthenticated NTP server & pool.ntp.org client
if [ "$DISABLE_PIHOLE_NTP" = yes ]; then
    pihole-FTL --config ntp.ipv4.active false >/dev/null
    pihole-FTL --config ntp.ipv6.active false >/dev/null
    pihole-FTL --config ntp.sync.active false >/dev/null
    echo "  disabled Pi-hole v6 built-in unauthenticated NTP server/client (chrony NTS owns time sync)"
fi

# Webserver binding & session timeout
case "$PIHOLE_WEB_BIND" in
    local)
        pihole-FTL --config webserver.port "127.0.0.1:80,127.0.0.1:443s" >/dev/null
        echo "  webserver bound to localhost only (access via SSH tunnel: ssh -L 8080:127.0.0.1:80 <user>@<pi>)"
        ;;
    https)
        pihole-FTL --config webserver.port "443s,[::]:443s" >/dev/null
        echo "  webserver restricted to HTTPS (443s) only"
        ;;
    keep)
        echo "  webserver.port left unchanged"
        ;;
esac
pihole-FTL --config webserver.session.timeout 1800 >/dev/null

PW_HASH="$(pihole-FTL --config webserver.api.pwhash 2>/dev/null || true)"
if [ -z "$PW_HASH" ] || [ "$PW_HASH" = '""' ]; then
    print_color red "WARNING: Pi-hole Web/API admin password is NOT set! Run: sudo pihole setpassword"
fi
ok "Pi-hole v6 settings applied."

# =================================================================================
# 3. Subscribe to curated HaGeZi DNS Blocklists
# =================================================================================
info "[3/4] Adding curated HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists)..."

case "$HAGEZI_TIER" in
    light)    add_adlist "${HAGEZI_BASE}/light.txt"    "HaGeZi Multi LIGHT (pi-hardening)" ;;
    normal)   add_adlist "${HAGEZI_BASE}/multi.txt"    "HaGeZi Multi NORMAL (pi-hardening)" ;;
    pro)      add_adlist "${HAGEZI_BASE}/pro.txt"      "HaGeZi Multi PRO (pi-hardening)" ;;
    pro.plus) add_adlist "${HAGEZI_BASE}/pro.plus.txt" "HaGeZi Multi PRO++ (pi-hardening)" ;;
    ultimate) add_adlist "${HAGEZI_BASE}/ultimate.txt" "HaGeZi Multi ULTIMATE (pi-hardening)" ;;
esac

case "$HAGEZI_TIF_TIER" in
    mini)   add_adlist "${HAGEZI_BASE}/tif.mini.txt"   "HaGeZi Threat Intelligence Feeds Mini (pi-hardening)" ;;
    medium) add_adlist "${HAGEZI_BASE}/tif.medium.txt" "HaGeZi Threat Intelligence Feeds Medium (pi-hardening)" ;;
    full)   add_adlist "${HAGEZI_BASE}/tif.txt"        "HaGeZi Threat Intelligence Feeds Full (pi-hardening)" ;;
    none)   ;;
esac

case "$HAGEZI_DOH_MODE" in
    doh)     add_adlist "${HAGEZI_BASE}/doh.txt"                  "HaGeZi Encrypted DNS (DoH) Bypass (pi-hardening)" ;;
    doh-vpn) add_adlist "${HAGEZI_BASE}/doh-vpn-proxy-bypass.txt" "HaGeZi DoH/VPN/Proxy Bypass (pi-hardening)" ;;
    none)    ;;
esac

[ "$ADD_HAGEZI_FAKE" = yes ]      && add_adlist "${HAGEZI_BASE}/fake.txt"              "HaGeZi Fake/Scam Sites (pi-hardening)"
[ "$ADD_HAGEZI_POPUP" = yes ]     && add_adlist "${HAGEZI_BASE}/popupads.txt"          "HaGeZi Pop-Up Ads (pi-hardening)"
[ "$ADD_HAGEZI_SPAM_TLDS" = yes ] && add_adlist "${HAGEZI_BASE}/spam-tlds-adblock.txt" "HaGeZi Abused/Spam TLDs (pi-hardening)"
[ "$ADD_HAGEZI_HOSTER" = yes ]    && add_adlist "${HAGEZI_BASE}/hoster.txt"            "HaGeZi Badware Hosters (pi-hardening)"
[ "$ADD_HAGEZI_DYNDNS" = yes ]    && add_adlist "${HAGEZI_BASE}/dyndns.txt"            "HaGeZi Abused Dynamic DNS (pi-hardening)"
[ "$ADD_NATIVE_LG" = yes ]        && add_adlist "${HAGEZI_BASE}/native.lgwebos.txt"    "HaGeZi LG webOS Smart TV Trackers (pi-hardening)"

for t in $EXTRA_NATIVE_TRACKERS; do
    add_adlist "${HAGEZI_BASE}/native.${t}.txt" "HaGeZi Native Tracker: ${t} (pi-hardening)"
done

if [ "$DISABLE_STEVENBLACK" = yes ]; then
    pihole_sql "UPDATE adlist SET enabled = 0 WHERE address LIKE '%StevenBlack/hosts%';"
    echo "  - disabled overlapping stock StevenBlack hosts list"
fi

# =================================================================================
# 4. Rebuild Gravity & verify blocking
# =================================================================================
info "[4/4] Rebuilding Pi-hole gravity database (may take 1-2 minutes on a Zero 2 W)..."
if pgrep -f 'gravity\.sh' >/dev/null 2>&1; then
    die "Another Pi-hole gravity update is currently running; re-run 'sudo pihole -g' once it finishes."
fi
pihole -g

ok "==========================================================="
ok "        Pi-hole v6 Hardening & HaGeZi Lists Complete"
ok "==========================================================="
echo "  - Core list: HaGeZi $HAGEZI_TIER   TIF malware list: $HAGEZI_TIF_TIER   Bypass list: $HAGEZI_DOH_MODE"
echo "  - LG webOS tracker list: $ADD_NATIVE_LG   Extra native trackers: ${EXTRA_NATIVE_TRACKERS:-none}"
echo "  - Upstream Unbound DoT detected: $UNBOUND_LOCAL"
echo "  - listeningMode: $PIHOLE_LISTENING_MODE   web bind: $PIHOLE_WEB_BIND   maxDBdays: $PIHOLE_MAX_DB_DAYS   privacyLevel: $PIHOLE_PRIVACY_LEVEL"
echo "  - Pi-hole built-in NTP disabled: $DISABLE_PIHOLE_NTP"
echo "  - Backups: /root/*-$STAMP*"
echo ""
info "Verification sample (should report blocklist matches):"
pihole -q doubleclick.net 2>/dev/null | head -n 5 || true
if [ "$ADD_NATIVE_LG" = yes ]; then
    pihole -q lgsmartad.com 2>/dev/null | head -n 5 || true
fi
exit 0
