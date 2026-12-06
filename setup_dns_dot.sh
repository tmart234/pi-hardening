#!/bin/bash
# =================================================================================
# Raspberry Pi - Encrypted DNS-over-TLS (Unbound) Setup for Pi-hole (v1)
#
# Configures Unbound as a local-only (127.0.0.1#5335) validating DNS resolver
# behind Pi-hole, forwarding queries upstream over DNS-over-TLS (DoT, port 853)
# with strict certificate/hostname verification.
#
# Post-Quantum TLS:
#   On Raspberry Pi OS Trixie (Debian 13 / OpenSSL 3.5+), Unbound automatically
#   negotiates the RFC 10024 / NIST FIPS 203 hybrid key exchange X25519MLKEM768
#   with PQ-capable DoT upstreams (Cloudflare 1.1.1.1, AdGuard DNS) without any
#   custom OpenSSL build.
#
# Usage:
#   sudo ./setup_dns_dot.sh
#   sudo UPSTREAM_PROVIDER=cloudflare ./setup_dns_dot.sh -y
#   sudo UPSTREAM_PROVIDER=quad9 ./setup_dns_dot.sh -y
# =================================================================================

set -Eeuo pipefail

STAMP="$(date +%Y%m%d-%H%M%S)"
UNBOUND_DROPIN="/etc/unbound/unbound.conf.d/pi-hole.conf"
UNBOUND_SYSCTL="/etc/sysctl.d/99-pi-unbound.conf"
UNBOUND_PORT="${UNBOUND_PORT:-5335}"
UPSTREAM_PROVIDER="${UPSTREAM_PROVIDER:-}"   # cloudflare | quad9 | adguard | recursive
CONFIGURE_PIHOLE="${CONFIGURE_PIHOLE:-}"     # yes | no
ASSUME_YES="${ASSUME_YES:-no}"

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

while [ $# -gt 0 ]; do
    case "$1" in
        -y|--yes) ASSUME_YES=yes ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) die "Unknown argument: $1 (use -h for help)" ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || die "This script must be run as root. Please use sudo."
command -v apt-get >/dev/null || die "apt-get not found; this script targets Raspberry Pi OS / Debian."
if ! [[ $UNBOUND_PORT =~ ^[0-9]+$ ]] || [ "$UNBOUND_PORT" -lt 1024 ] || [ "$UNBOUND_PORT" -gt 65535 ]; then
    die "Invalid UNBOUND_PORT: $UNBOUND_PORT (use 1024-65535, e.g. 5335)"
fi

# --- Choose upstream mode --------------------------------------------------------
if [ -z "$UPSTREAM_PROVIDER" ]; then
    if [ "$ASSUME_YES" = yes ]; then
        UPSTREAM_PROVIDER="cloudflare"
    else
        info "Select Unbound upstream DNS mode:"
        echo "  1) cloudflare  - DoT 1.1.1.1 / 1.0.0.1 (encrypted + Post-Quantum X25519MLKEM768 on Trixie) [default]"
        echo "  2) quad9       - DoT 9.9.9.9 / 149.112.112.112 (Swiss non-profit, no-IP-log, malware blocking)"
        echo "  3) adguard     - DoT 94.140.14.140 / 94.140.14.141 (unfiltered; Pi-hole handles blocking; PQ TLS)"
        echo "  4) recursive   - Direct root recursion (no DNS provider, BUT plaintext UDP/53 visible to ISP)"
        read -r -p "Choice [1-4 or name, default 1]: " CHOICE
        case "${CHOICE:-1}" in
            1|cloudflare) UPSTREAM_PROVIDER="cloudflare" ;;
            2|quad9)      UPSTREAM_PROVIDER="quad9" ;;
            3|adguard)    UPSTREAM_PROVIDER="adguard" ;;
            4|recursive)  UPSTREAM_PROVIDER="recursive" ;;
            *) die "Invalid choice: $CHOICE" ;;
        esac
    fi
fi

TEST_DOT_IP=""
TEST_DOT_SNI=""
FORWARD_BLOCK=""
case "$UPSTREAM_PROVIDER" in
    cloudflare)
        TEST_DOT_IP="1.1.1.1"
        TEST_DOT_SNI="one.one.one.one"
        FORWARD_BLOCK=$(cat <<'EOF'
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 1.1.1.1@853#one.one.one.one
    forward-addr: 1.0.0.1@853#one.one.one.one
EOF
)
        ;;
    quad9)
        TEST_DOT_IP="9.9.9.9"
        TEST_DOT_SNI="dns.quad9.net"
        FORWARD_BLOCK=$(cat <<'EOF'
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 149.112.112.112@853#dns.quad9.net
EOF
)
        ;;
    adguard)
        TEST_DOT_IP="94.140.14.140"
        TEST_DOT_SNI="unfiltered.adguard-dns.com"
        FORWARD_BLOCK=$(cat <<'EOF'
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 94.140.14.140@853#unfiltered.adguard-dns.com
    forward-addr: 94.140.14.141@853#unfiltered.adguard-dns.com
EOF
)
        ;;
    recursive)
        FORWARD_BLOCK=""
        ;;
    *)
        die "Unknown UPSTREAM_PROVIDER '$UPSTREAM_PROVIDER' (use cloudflare, quad9, adguard, or recursive)"
        ;;
esac

PIHOLE_V6=no
if command -v pihole-FTL >/dev/null 2>&1 && pihole-FTL --config dns.upstreams >/dev/null 2>&1; then
    PIHOLE_V6=yes
    ask_yn CONFIGURE_PIHOLE "Pi-hole v6 detected. Set Pi-hole upstream DNS to 127.0.0.1#$UNBOUND_PORT automatically?" y
else
    CONFIGURE_PIHOLE=no
fi

# --- 1. Install Unbound & tools --------------------------------------------------
info "[1/5] Installing unbound and certificates..."
export DEBIAN_FRONTEND=noninteractive
APT_OPTS=(-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
PKGS=(unbound ca-certificates dns-root-data)
command -v dig >/dev/null 2>&1 || PKGS+=(dnsutils)
apt-get update -qq
apt-get "${APT_OPTS[@]}" install --no-install-recommends "${PKGS[@]}"

# --- 2. Fix Debian unbound-resolvconf interference -------------------------------
info "[2/5] Preventing Debian unbound-resolvconf from hijacking /etc/resolv.conf..."
if systemctl list-unit-files unbound-resolvconf.service 2>/dev/null | grep -q '^unbound-resolvconf\.service'; then
    systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
    echo "  disabled unbound-resolvconf.service"
fi
if [ -f /etc/resolvconf.conf ] && grep -qE '^[[:space:]]*unbound_conf=' /etc/resolvconf.conf; then
    cp -a /etc/resolvconf.conf "/etc/resolvconf.conf.bak-$STAMP"
    sed -i -E 's/^([[:space:]]*unbound_conf=)/#\1/' /etc/resolvconf.conf
    echo "  commented out unbound_conf in /etc/resolvconf.conf"
fi
if [ -f /etc/unbound/unbound.conf.d/resolvconf_resolvers.conf ]; then
    mv /etc/unbound/unbound.conf.d/resolvconf_resolvers.conf "/root/resolvconf_resolvers.conf.bak-$STAMP"
    echo "  removed /etc/unbound/unbound.conf.d/resolvconf_resolvers.conf (backed up in /root)"
fi

# --- 3. Write hardened Unbound config --------------------------------------------
info "[3/5] Writing hardened Unbound config ($UNBOUND_DROPIN, mode: $UPSTREAM_PROVIDER)..."
[ -e "$UNBOUND_DROPIN" ] && cp -a "$UNBOUND_DROPIN" "$UNBOUND_DROPIN.bak-$STAMP"

# Debian ships root-auto-trust-anchor-file.conf; avoid duplicating the directive.
TRUST_ANCHOR_LINE=""
if ! grep -rqsE '^[[:space:]]*auto-trust-anchor-file:' /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf 2>/dev/null; then
    TRUST_ANCHOR_LINE='    auto-trust-anchor-file: "/var/lib/unbound/root.key"'
fi

# Ensure socket receive buffer ceiling allows so-rcvbuf: 1m without warnings.
cat > "$UNBOUND_SYSCTL" <<'EOF'
# Managed by pi-hardening (setup_dns_dot.sh)
net.core.rmem_max = 1048576
EOF
sysctl -e -q -p "$UNBOUND_SYSCTL" || true

{
    cat <<EOF
# Managed by pi-hardening setup_dns_dot.sh ($STAMP)
# Mode: $UPSTREAM_PROVIDER   Bind: 127.0.0.1:$UNBOUND_PORT (local Pi-hole only)
server:
    verbosity: 0
    interface: 127.0.0.1
    port: $UNBOUND_PORT
    do-ip4: yes
    do-udp: yes
    do-tcp: yes
    # Transport to upstream over IPv4 (Unbound still resolves AAAA records normally).
    do-ip6: no

    # Access control: localhost only (Pi-hole handles LAN filtering).
    access-control: 127.0.0.0/8 allow
    access-control: 0.0.0.0/0 refuse

    # DNSSEC & protocol hardening
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    harden-algo-downgrade: yes
    qname-minimisation: yes
    hide-identity: yes
    hide-version: yes
    edns-buffer-size: 1232
    prefetch: yes
    prefetch-key: yes

    # Lean cache & single thread tuned for Raspberry Pi Zero 2 W (512 MB RAM)
    num-threads: 1
    msg-cache-size: 16m
    rrset-cache-size: 32m
    so-rcvbuf: 1m

    # TLS verification for DoT upstreams.
    # Deliberately do NOT pin tls-ciphersuites/groups: on Debian 13 (OpenSSL 3.5+),
    # OpenSSL automatically negotiates Post-Quantum hybrid X25519MLKEM768.
    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"

    # DNS rebinding protection: refuse private IPs returned for public domains.
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: 172.16.0.0/12
    private-address: 10.0.0.0/8
    private-address: fd00::/8
    private-address: fe80::/10
    private-address: 192.0.2.0/24
    private-address: 198.51.100.0/24
    private-address: 203.0.113.0/24
    private-address: 255.255.255.255/32
    private-address: 2001:db8::/32
EOF
    [ -n "$TRUST_ANCHOR_LINE" ] && echo "$TRUST_ANCHOR_LINE"
    if [ -n "$FORWARD_BLOCK" ]; then
        echo ""
        echo "$FORWARD_BLOCK"
    fi
} > "$UNBOUND_DROPIN"
chmod 644 "$UNBOUND_DROPIN"

if ! unbound-checkconf >/dev/null 2>&1; then
    unbound-checkconf || true
    if [ -e "$UNBOUND_DROPIN.bak-$STAMP" ]; then
        mv "$UNBOUND_DROPIN.bak-$STAMP" "$UNBOUND_DROPIN"
    else
        rm -f "$UNBOUND_DROPIN"
    fi
    die "unbound-checkconf failed; previous configuration restored."
fi

# Apply conservative systemd sandboxing to unbound.service (reverts automatically if restart fails).
UNBOUND_DROPIN_DIR="/etc/systemd/system/unbound.service.d"
UNBOUND_SVC_DROPIN="$UNBOUND_DROPIN_DIR/99-pi-hardening.conf"
mkdir -p "$UNBOUND_DROPIN_DIR"
cat > "$UNBOUND_SVC_DROPIN" <<'EOF'
# Managed by pi-hardening (setup_dns_dot.sh)
[Service]
ProtectHome=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
LockPersonality=yes
EOF
systemctl daemon-reload
systemctl enable unbound >/dev/null 2>&1 || true
if ! systemctl restart unbound >/dev/null 2>&1; then
    info "unbound failed to restart with sandbox drop-in; reverting $UNBOUND_SVC_DROPIN."
    rm -f "$UNBOUND_SVC_DROPIN"
    systemctl daemon-reload
    systemctl restart unbound
fi
ok "Unbound is running on 127.0.0.1:$UNBOUND_PORT."

# --- 4. Optionally wire Pi-hole v6 ----------------------------------------------
if [ "$CONFIGURE_PIHOLE" = yes ] && [ "$PIHOLE_V6" = yes ]; then
    info "[4/5] Pointing Pi-hole v6 upstream DNS to 127.0.0.1#$UNBOUND_PORT..."
    pihole-FTL --config dns.upstreams "[\"127.0.0.1#$UNBOUND_PORT\"]"
    ok "Pi-hole v6 upstream configured to 127.0.0.1#$UNBOUND_PORT."
else
    info "[4/5] Manual Pi-hole step: set Custom DNS upstream to 127.0.0.1#$UNBOUND_PORT (untick all other upstreams)."
fi

# --- 5. Live verification (DNS, DNSSEC, and Post-Quantum TLS) --------------------
info "[5/5] Verifying resolution, DNSSEC, and TLS / Post-Quantum key exchange..."

if dig @127.0.0.1 -p "$UNBOUND_PORT" pi-hole.net +short +time=5 +tries=2 | grep -qE '^[0-9]+\.'; then
    echo "  [PASS] DNS resolution via 127.0.0.1:$UNBOUND_PORT works."
else
    info "  [WARN] DNS resolution test failed; check 'sudo journalctl -u unbound -n 30'."
fi

if dig @127.0.0.1 -p "$UNBOUND_PORT" fail01.dnssec.works +time=5 +tries=2 | grep -q 'status: SERVFAIL'; then
    echo "  [PASS] DNSSEC validation rejects bogus signatures (SERVFAIL)."
else
    info "  [WARN] DNSSEC negative test did not return SERVFAIL."
fi

if dig @127.0.0.1 -p "$UNBOUND_PORT" dnssec.works +dnssec +time=5 +tries=2 | grep -qE 'flags:.* ad'; then
    echo "  [PASS] DNSSEC validation authenticates valid domains (AD flag set)."
else
    info "  [WARN] DNSSEC positive test did not set AD flag."
fi

if [ -n "$TEST_DOT_IP" ]; then
    TLS_OUT="$(openssl s_client -connect "${TEST_DOT_IP}:853" -servername "$TEST_DOT_SNI" -verify_return_error </dev/null 2>&1 || true)"
    TLS_VER="$(grep -m1 -E 'Protocol[[:space:]]*:' <<<"$TLS_OUT" | sed 's/^[[:space:]]*//' || true)"
    TLS_GROUP="$(grep -m1 -iE 'Peer Temp Key|Negotiated TLS1\.3 group|Server Temp Key' <<<"$TLS_OUT" | sed 's/^[[:space:]]*//' || true)"
    echo "  DoT upstream ($TEST_DOT_IP / $TEST_DOT_SNI): ${TLS_VER:-unknown} | ${TLS_GROUP:-unknown}"
    if grep -qi 'MLKEM' <<<"$TLS_GROUP"; then
        ok "  [PASS] Post-Quantum hybrid TLS 1.3 (ML-KEM) is ACTIVE for upstream DNS!"
    else
        info "  [INFO] Upstream DoT is encrypted with classical TLS (upgrade to Debian 13 Trixie / OpenSSL 3.5+ and use Cloudflare/AdGuard for X25519MLKEM768)."
    fi
else
    info "  [INFO] Recursive mode selected: queries go directly to root/authoritative servers over plaintext port 53."
fi

ok "Unbound DNS setup complete."
exit 0
