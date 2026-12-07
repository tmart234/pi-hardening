# pi-hardening

Complete two-Pi privacy, VLAN segmentation, Post-Quantum Cryptography (PQC), and
DNS hardening toolkit for:
1. **Raspberry Pi 5** running **OpenWrt 25.12** — perimeter firewall/router, Main vs. IoT
   802.1Q VLAN isolation, forced DNS redirection (blocking LG webOS hardcoded `8.8.8.8` and
   outbound DoT `853`), scoped mDNS reflection for cross-VLAN Apple Home + Chromecast,
   Post-Quantum SSH, HTTPS LuCI, and authenticated NTS time sync.
2. **Raspberry Pi Zero 2 W** running **Raspberry Pi OS Lite (Trixie / Debian 13)** —
   hardened OS, Post-Quantum SSH + Unbound DNS-over-TLS (`X25519MLKEM768`), and
   automated Pi-hole v6 with curated HaGeZi blocklists.

*(Each Pi's scripts also work standalone if you only deploy one of them.)*

## What's in this repo

### Raspberry Pi 5 — OpenWrt 25.12 Router (`openwrt/`)
- [`openwrt/setup_openwrt_pi5.sh`](openwrt/setup_openwrt_pi5.sh) — Pure POSIX (`ash`)
  OpenWrt 25.12 configurator (auto-detects `apk` / `opkg`): full `sysupgrade` backup,
  LAN-only key-only SSH (Dropbear 2025.89 PQ `sntrup761` or optional OpenSSH `mlkem768`),
  HTTPS LuCI bound to LAN/localhost, `chrony-nts` authenticated time sync, DSA `br-lan`
  VLAN filtering (Main VLAN 10 untagged + IoT VLAN 20 tagged), optional CenturyLink WAN
  (DHCP/PPPoE + VLAN 201), stealth WAN & one-way `Main -> IoT` Firewall4 rules, forced
  DNAT DNS redirect to Pi-hole + port 853/IPv6 DNS leak block, and scoped `avahi-nodbus-daemon`
  mDNS reflector (`Main <-> IoT` only, never WAN).
- [`docs/pi5-openwrt-router.md`](docs/pi5-openwrt-router.md) — Step-by-step Pi 5 OpenWrt 25.12
  flashing guide (Firmware Selector package list), zero-downtime staging, CenturyLink Bridge
  Mode cutover, Smart Switch + VLAN AP port table, verification tests, and `owut` upgrades.

### Raspberry Pi Zero 2 W — Pi-hole v6 + Post-Quantum DoT (root scripts)
- [`harden_pi.sh`](harden_pi.sh) **(v7)** — OS hardening, Post-Quantum SSH configuration,
  Pi-hole/DNS-aware UFW firewall (with strict egress and multi-homed protection), fail2ban,
  authenticated NTS time sync (`chrony`), **AppArmor**, **GPIO serial console disable**,
  **systemd sandboxing**, optional **Lynis** audit, and a Post-Quantum readiness report.
- [`setup_dns_dot.sh`](setup_dns_dot.sh) — Sets up **Unbound** on `127.0.0.1:5335` behind
  Pi-hole using **DNS-over-TLS (DoT)** with DNSSEC validation, systemd sandboxing, and
  automatic Post-Quantum TLS 1.3 (`X25519MLKEM768` on Trixie).
- [`harden_pihole.sh`](harden_pihole.sh) — Configures **Pi-hole v6** to best-practice
  privacy/security settings (CNAME deep inspection, anti-bypass domains, localhost-only web UI,
  7-day SD-card query retention, optional OpenWrt Conditional Forwarding, disabling Pi-hole's
  built-in unauthenticated NTP) and automatically subscribes to curated
  **[HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists)** (Multi PRO, RAM-sized
  Threat Intelligence Feeds, Fake/Scam, Pop-Ups, Spam TLDs, DoH Bypass, and LG webOS trackers).

### Network Architecture Reference
- [`docs/network-privacy-architecture.md`](docs/network-privacy-architecture.md) — Dual-Pi
  vs. stock CenturyLink topology, router comparison (OpenWrt vs. OPNsense vs. UniFi), Apple
  Home + Chromecast compatibility matrix, LG Smart TV containment, and PQC verification.

## Quickstart — Two-Pi Setup Order

### Part A: Raspberry Pi 5 (OpenWrt 25.12 Router)
Follow [`docs/pi5-openwrt-router.md`](docs/pi5-openwrt-router.md) to flash OpenWrt 25.12
(`bcm27xx/bcm2712`), set a root password, copy your SSH key, and run:
```sh
scp openwrt/setup_openwrt_pi5.sh root@192.168.1.1:/root/
ssh root@192.168.1.1 'sh /root/setup_openwrt_pi5.sh'
```
*(At the end, the Pi 5 prints the exact matching commands for your Pi Zero 2 W with your chosen subnets.)*

### Part B: Raspberry Pi Zero 2 W (Pi-hole v6 + Unbound PQ DoT)
1. Flash **Raspberry Pi OS Lite (Trixie / Debian 13)** with Raspberry Pi Imager. Set a username,
   password, network (single-homed on Main LAN, e.g. `192.168.10.2`), and enable SSH.
2. On **your computer**, create a key and copy it to the Pi Zero 2 W:
   ```sh
   ssh-keygen -t ed25519
   ssh-copy-id <user>@192.168.10.2
   ```
   If you skip this, `harden_pi.sh` asks you to paste a public key and stops if you don't —
   it never disables password login without an active key.
3. Run the Pi Zero 2 W scripts in order:
   ```sh
   # 1. Harden Pi OS (allowing DNS from both Main VLAN 10 and IoT VLAN 20; SSH Main-only)
   sudo PIHOLE_MODE=yes \
        ADMIN_SUBNETS="192.168.10.0/24" \
        DNS_ALLOW_SUBNETS="192.168.10.0/24 192.168.20.0/24" \
        ./harden_pi.sh -y
   # Keep your SSH session open, verify a new SSH login, then reboot.

   # 2. Install Pi-hole v6
   curl -sSL https://install.pi-hole.net | bash

   # 3. Configure Encrypted Post-Quantum DNS-over-TLS (Unbound on 127.0.0.1:5335)
   sudo UPSTREAM_PROVIDER=cloudflare ./setup_dns_dot.sh -y

   # 4. Harden Pi-hole v6, load HaGeZi lists, and enable OpenWrt Conditional Forwarding
   sudo PIHOLE_LISTENING_MODE=ALL \
        REV_SERVER_ROUTER="192.168.10.1" \
        REV_SERVER_SUBNETS="192.168.10.0/24 192.168.20.0/24" \
        ./harden_pihole.sh -y
   ```
   *(All scripts can also be run interactively without `-y`.)*

### Standalone Pi Zero 2 W (Before Adding the Pi 5 OpenWrt Router)
If you are running **only the Pi Zero 2 W** on your existing router for now (planning to add the
Pi 5 OpenWrt router later), use `PIHOLE_LISTENING_MODE=LOCAL` and skip `REV_SERVER_ROUTER`:
```sh
sudo PIHOLE_MODE=yes ADMIN_SUBNETS="192.168.0.0/24" ./harden_pi.sh -y
curl -sSL https://install.pi-hole.net | bash
sudo UPSTREAM_PROVIDER=cloudflare ./setup_dns_dot.sh -y
sudo PIHOLE_LISTENING_MODE=LOCAL ./harden_pihole.sh -y
```
*(When you bring the Pi 5 OpenWrt router online later, simply expand `DNS_ALLOW_SUBNETS` in UFW to
include your IoT VLAN and re-run `harden_pihole.sh` with `PIHOLE_LISTENING_MODE=ALL` and
`REV_SERVER_ROUTER` pointing at OpenWrt.)*

---

### Non-interactive (`harden_pi.sh`)

Set any of these and pass `-y` to accept the defaults for the rest:

| Variable | Default | Meaning |
|---|---|---|
| `SSH_USER` | the `sudo` user | The only account allowed to log in over SSH |
| `SSH_PORT` | `22` | SSH port |
| `SSH_REQUIRE_PQ_KEX` | `no` | Require PQ-hybrid SSH KEX only (blocks downgrade; needs OpenSSH 9.9+/9.0+ client) |
| `SSH_ALLOW_LOCAL_FORWARD` | `yes` if Pi-hole web UI is `none`, else `no` | Allow local SSH port forwarding (for tunneling to Pi-hole admin UI) |
| `ADMIN_SUBNETS` | *(any)* | Space-separated CIDRs allowed to reach SSH & Pi-hole admin UI (e.g. `"192.168.0.0/24"`) |
| `ADMIN_IFACE` | auto-prompted if multi-homed | Trusted NIC for SSH, Pi-hole admin UI & Avahi on dual-homed Pis (e.g. `"wlan0"`); Guest NIC stays DNS-only |
| `PIHOLE_MODE` | `yes` if Pi-hole detected, else `no` | Open DNS `53/udp+tcp` scoped to `DNS_ALLOW_SUBNETS` |
| `DNS_ALLOW_SUBNETS` | RFC1918 + IPv6 ULA/link-local | Subnets allowed to query port 53 when `PIHOLE_MODE=yes` |
| `PIHOLE_ALLOW_WEB` | `none` | Expose Pi-hole admin UI: `none` (SSH tunnel only), `https` (443), or `http` (80+443) |
| `PIHOLE_ALLOW_DHCP` | `no` | Open `67/udp` for Pi-hole DHCP server |
| `EXTRA_TCP_PORTS` | *(none)* | Extra inbound TCP ports, e.g. `"8080"` |
| `EXTRA_UDP_PORTS` | *(none)* | Extra inbound UDP ports, e.g. `"51820"` |
| `UFW_STRICT_OUTGOING` | `yes` if `PIHOLE_MODE=yes`, else `no` | Deny outbound by default except DNS, DoT (853), HTTP(S), NTP/NTS, and DHCP |
| `INSTALL_FAIL2BAN` | `yes` | Install and configure fail2ban |
| `FAIL2BAN_BANACTION` | `ufw` | fail2ban banaction (`ufw` or `iptables-multiport` for port-scoped bans so banned LAN hosts keep DNS) |
| `ALLOW_IP_FORWARD` | `no` | Set `yes` on Docker hosts to leave `net.ipv4.ip_forward` untouched (kept `0` by default) |
| `ENABLE_CHRONY_NTS` | `yes` | Replace plain NTP with `chrony` + authenticated NTS (RFC 8915) |
| `ENABLE_APPARMOR` | `yes` | Install AppArmor and add `apparmor=1 security=apparmor` to `cmdline.txt` |
| `DISABLE_SERIAL_CONSOLE` | `yes` | Remove UART login shell from `cmdline.txt`, disable `serial-getty`, set `enable_uart=0` |
| `SANDBOX_SERVICES` | `yes` | Apply verified systemd sandboxing drop-ins to `fail2ban.service` |
| `RUN_LYNIS` | `no` | Install and run `lynis audit system --quick` at the end |
| `DISABLE_BLUETOOTH` | `yes` | Turn off the Bluetooth radio (`dtoverlay=disable-bt`) |
| `DISABLE_AVAHI` | `no` | Turn off mDNS; `<hostname>.local` will stop working |
| `AUTO_REBOOT_UPDATES` | `no` | Let unattended-upgrades reboot at 04:00 for kernel updates |
| `SUDO_REQUIRE_PASSWORD` | `yes`* | Remove Pi OS's passwordless sudo |
| `LOCK_ROOT_PASSWORD` | `yes`† | Lock root's password if one is set |
| `BLOCK_USB_STORAGE` | `no` | Block USB sticks and drives |
| `TMPFS_TMP` | `yes` | Put `/tmp` in RAM (max 25%) if it isn't already |
| `DISABLE_CLOUD_INIT` | `yes`‡ | Stop cloud-init running on every boot |

\* Only offered if the user has a password set. Otherwise you could lose sudo access.
† Only offered if the SSH user is in the `sudo` group.
‡ Only offered once `cloud-init status` reports `done`. Settings it already applied (user, Wi-Fi, SSH) stay in place.

Example for a hardened Pi-hole box managed only from your Trusted/Human LAN:
```sh
sudo SSH_PORT=2222 PIHOLE_MODE=yes ADMIN_SUBNETS="192.168.0.0/24" ./harden_pi.sh -y
sudo UPSTREAM_PROVIDER=cloudflare ./setup_dns_dot.sh -y
sudo HAGEZI_TIER=pro EXTRA_NATIVE_TRACKERS="apple winoffice" ./harden_pihole.sh -y
```

### Non-interactive (`harden_pihole.sh`)

| Variable | Default | Meaning |
|---|---|---|
| `HAGEZI_TIER` | `pro` | HaGeZi core list: `light`, `normal`, `pro`, `pro.plus`, or `ultimate` |
| `HAGEZI_TIF_TIER` | `mini` (≤600 MB RAM) / `medium` (>600 MB) | HaGeZi Threat Intelligence Feeds: `mini`, `medium`, `full`, or `none` |
| `HAGEZI_DOH_MODE` | `doh` | Bypass blocking: `doh` (keeps VPNs working), `doh-vpn` (blocks DoH+VPNs), or `none` |
| `ADD_HAGEZI_FAKE` | `yes` | HaGeZi Fake/Scam websites list |
| `ADD_HAGEZI_POPUP` | `yes` | HaGeZi Pop-Up Ads list |
| `ADD_HAGEZI_SPAM_TLDS` | `yes` | HaGeZi Abused/Spam TLDs list |
| `ADD_HAGEZI_HOSTER` | `no` | HaGeZi Badware Hosters list |
| `ADD_HAGEZI_DYNDNS` | `no` | HaGeZi Abused Dynamic DNS list |
| `ADD_NATIVE_LG` | `yes` | HaGeZi LG webOS Smart TV tracker list |
| `EXTRA_NATIVE_TRACKERS` | *(none)* | Extra native lists: `apple amazon huawei oppo-realme roku samsung tiktok vivo winoffice xiaomi` |
| `DISABLE_STEVENBLACK` | `no` | Disable stock StevenBlack list (superseded by HaGeZi Multi PRO) |
| `BLOCK_ICLOUD_PRIVATE_RELAY` | `no` | Block Apple iCloud Private Relay (`yes` forces Apple devices through Pi-hole) |
| `PIHOLE_LISTENING_MODE` | `LOCAL` | `LOCAL` (single LAN), `ALL` (multi-VLAN behind UFW), or `SINGLE` |
| `PIHOLE_WEB_BIND` | `local` | `local` (`127.0.0.1` SSH tunnel only), `https` (`443s` only), or `keep` |
| `PIHOLE_MAX_DB_DAYS` | `7` | Days of DNS history kept on SD card (`0` disables long-term DB) |
| `PIHOLE_PRIVACY_LEVEL` | `0` | Pi-hole FTL privacy level (`0`–`3`) |
| `DISABLE_PIHOLE_NTP` | `yes` | Turn off Pi-hole v6's unauthenticated NTP server/client so `chrony` NTS owns time |
| `REV_SERVER_ROUTER` | *(none)* | OpenWrt Pi 5 router IP for Conditional Forwarding (e.g. `192.168.10.1`) |
| `REV_SERVER_SUBNETS` | derived `/24` | Space-separated CIDRs to resolve local hostnames for (e.g. `"192.168.10.0/24 192.168.20.0/24"`) |
| `REV_SERVER_DOMAIN` | `lan` | Local DHCP domain (matches OpenWrt `lan`) |

### Non-interactive (`openwrt/setup_openwrt_pi5.sh`)

See the complete environment-variable reference and flashing guide in
[`docs/pi5-openwrt-router.md`](docs/pi5-openwrt-router.md).

## What `harden_pi.sh` does

1. **Updates** with `apt full-upgrade` and `--no-install-recommends`.
2. **SSH** drop-in (`/etc/ssh/sshd_config.d/00-pi-hardening.conf`): keys only, no root login,
   `AllowUsers`, disabled agent/tunnel/stream/X11 forwarding (optional local forwarding for SSH
   admin tunnels), **post-quantum hybrid KEX prioritized** (`mlkem768x25519-sha256` on Trixie,
   `sntrup761x25519-sha512` on Bookworm), 256-bit AEAD ciphers, EtM SHA-2 MACs, verified via
   `sshd -T` with automatic rollback.
3. **UFW**: deny inbound default, rate-limited SSH optionally scoped to `ADMIN_SUBNETS` (with
   active-session self-lockout protection), `PIHOLE_MODE` DNS (`53/udp+tcp`) scoped to private
   subnets only, and strict outbound allowlist (`UFW_STRICT_OUTGOING`).
4. **fail2ban** (systemd backend, UFW banaction, escalating bans, systemd sandbox drop-in).
5. **Kernel & modules**: network/kernel/filesystem `sysctl` hardening and blocking rarely used
   network protocols (`dccp`, `sctp`, `rds`, `tipc`), filesystems, and optionally USB storage.
6. **unattended-upgrades** including `Raspberry Pi Foundation` and `Raspbian` origins.
7. **Authenticated time (`chrony` + NTS)**: RFC 8915 NTS across three independent operators
   with `nocerttimecheck 1` for RTC-less Pis, disabling unauthenticated NTP and DHCP NTP
   injection, validated via `chronyd -p`.
8. **Boot, services & sandboxing**: firmware Bluetooth disable, **GPIO serial console disable**,
   **AppArmor** (`apparmor=1 security=apparmor` safely edited on a single line in `cmdline.txt`),
   **systemd service sandboxing**, optional Avahi and cloud-init disable.
9. **Accounts**: removes console autologin, locks empty-password accounts and optionally root,
   and removes sudo `NOPASSWD` rules (validated with `visudo -c`).
10. **Mounts and logs**: `/dev/shm` `nosuid,nodev,noexec`, `/tmp` tmpfs `nosuid,nodev` (verified
    with `findmnt --verify`), persistent journal capped at 64 MB.
11. **Cleanup & audits**: `autoremove --purge`, `apt-get clean`, Post-Quantum readiness report,
    `systemd-analyze security` exposure scores, optional Lynis Hardening Index, and listening
    network services report.

Output is logged to `/var/log/pi-hardening.log` (`0640`). Every modified file is backed up
as `<file>.bak-<timestamp>`. You can re-run all scripts safely.

## Changes in v7

- **Fixed `count_keys` bug**: commented-out `# ssh-ed25519 ...` lines and removed `ssh-dss`
  keys are no longer counted as active keys.
- **Pi-hole & DNS firewall profile**: added `PIHOLE_MODE`, `DNS_ALLOW_SUBNETS`,
  `PIHOLE_ALLOW_WEB` (default SSH-tunnel-only), `PIHOLE_ALLOW_DHCP`, `EXTRA_UDP_PORTS`,
  `ADMIN_SUBNETS` (with SSH self-lockout protection), `ADMIN_IFACE` (dual-homed protection),
  and `UFW_STRICT_OUTGOING` (defaults `yes` in `PIHOLE_MODE`).
- **Post-Quantum SSH & readiness audit**: prioritizes `mlkem768x25519-sha256` /
  `sntrup761x25519-sha512`, restricts ciphers/MACs to 256-bit AEAD / EtM SHA-2, adds optional
  `SSH_REQUIRE_PQ_KEX`, disables agent/tunnel/stream forwarding, and reports OpenSSH + OpenSSL
  PQC readiness.
- **Implemented all optional OS hardening**: `chrony` + NTS authenticated time sync, AppArmor,
  GPIO serial console removal, systemd service sandboxing (`fail2ban` + `unbound`), and
  optional Lynis audit.
- **Added Pi 5 OpenWrt 25.12 router automation**: [`openwrt/setup_openwrt_pi5.sh`](openwrt/setup_openwrt_pi5.sh)
  and [`docs/pi5-openwrt-router.md`](docs/pi5-openwrt-router.md) for DSA Main/IoT VLANs,
  forced Pi-hole DNS redirection, DoT/IPv6 leak blocks, scoped Avahi mDNS reflection (Apple
  Home + Chromecast), PQ SSH, HTTPS LuCI, and `chrony-nts`.
- **Fixed sysctl boot overrides (`99-zz-pi-hardening.conf` & `/etc/ufw/sysctl.conf`)**: renamed
  the sysctl drop-in to `99-zz-pi-hardening.conf` so `/usr/lib/sysctl.d/99-protect-links.conf`
  no longer resets `fs.protected_fifos` back to `1` on boot, and updated `/etc/ufw/sysctl.conf`
  so `ufw-init` preserves `log_martians=1` on boot.
- **Multi-purpose Pi Zero 2 W options**: added `ALLOW_IP_FORWARD` (for Docker hosts) and
  `FAIL2BAN_BANACTION` (for port-scoped `iptables-multiport` bans that preserve LAN DNS).
- **Added [`setup_dns_dot.sh`](setup_dns_dot.sh)** (Unbound DoT + PQ TLS 1.3 + DNSSEC),
  **[`harden_pihole.sh`](harden_pihole.sh)** (automated Pi-hole v6 hardening, curated HaGeZi
  DNS Blocklists, and OpenWrt Conditional Forwarding), and
  **[`docs/network-privacy-architecture.md`](docs/network-privacy-architecture.md)**.

## Hardware / External Limits to Keep in Mind

- **Physical SD card access**: the SD card is unencrypted, and the Zero 2 W does not support
  Raspberry Pi secure boot (Pi 4/5/CM4 only). Keep physical access restricted; `harden_pihole.sh`
  caps on-disk query history (`database.maxDBdays = 7`) to minimize exposure.
- **Hardware SSH keys**: for logins from phones/laptops, consider FIDO2 keys (`ssh-keygen -t ed25519-sk`).
- **Network perimeter & LG TV**: see [`docs/network-privacy-architecture.md`](docs/network-privacy-architecture.md)
  for Guest VLAN isolation, smart-switch vs. OpenWrt/OPNsense tradeoffs, and air-gapping smart TVs.
