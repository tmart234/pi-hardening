# Raspberry Pi Zero 2 W — Hardened Standalone Pi-hole v6 + Post-Quantum DoT

Turn a single **Raspberry Pi Zero 2 W** running **Raspberry Pi OS Lite (Trixie / Debian 13)** into a hardened, network-wide DNS ad/tracker/malware blocker with encrypted Post-Quantum DNS-over-TLS (`X25519MLKEM768`) behind your existing router.

> Looking to replace your ISP router altogether with true 802.1Q VLAN isolation, forced DNS redirection, and built-in AdGuard Home / `adblock-fast` on a single box? See [`../pi-5/`](../pi-5/README.md) instead — you do **not** need both Pis.

## What's in `pi-zero/`

- [`harden_pi.sh`](harden_pi.sh) **(v7)** — OS hardening, Post-Quantum SSH (`mlkem768x25519-sha256` on Trixie), Pi-hole/DNS-aware UFW firewall (with strict outbound allowlist and multi-homed protection), `fail2ban`, RFC 8915 authenticated NTS time sync (`chrony`), **AppArmor**, **GPIO serial console disable**, **systemd sandboxing**, optional **Lynis** audit, and a Post-Quantum readiness report.
- [`setup_dns_dot.sh`](setup_dns_dot.sh) — Installs and sandboxes **Unbound** on `127.0.0.1:5335` behind Pi-hole using **DNS-over-TLS (DoT)** with DNSSEC validation and automatic Post-Quantum TLS 1.3 (`X25519MLKEM768` on Trixie).
- [`harden_pihole.sh`](harden_pihole.sh) — Hardens **Pi-hole v6** (CNAME deep inspection, anti-bypass domains, localhost-only web UI, 7-day SD-card query retention, disabling Pi-hole's built-in unauthenticated NTP) and subscribes to curated **[HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists)** sized for the Zero 2 W's 512 MB RAM (Multi PRO, TIF Mini, Fake/Scam, Pop-Ups, Spam TLDs, DoH Bypass, and LG webOS trackers).

---

## Quickstart

### 1. Flash Raspberry Pi OS Lite (Trixie / Debian 13)
Use **Raspberry Pi Imager** to flash **Raspberry Pi OS Lite (64-bit, Debian 13 Trixie)**. In OS Customization, set your username, password, Wi-Fi/Ethernet network, and enable SSH. Assign the Pi a static DHCP reservation on your router (e.g. `192.168.0.2`).

### 2. Install Your SSH Key (from your computer)
```sh
ssh-keygen -t ed25519
ssh-copy-id <user>@<pi-ip>
```
If you skip this, `harden_pi.sh` asks you to paste a public key and stops if you don't — it never disables password login without an active key.

### 3. Run the Three Scripts in Order (on the Pi Zero 2 W)
Clone this repo onto the Pi and run from inside `pi-zero/`:

```sh
cd pi-hardening/pi-zero

# 1. Harden Pi OS (substitute your router's LAN subnet for ADMIN_SUBNETS)
sudo PIHOLE_MODE=yes ADMIN_SUBNETS="192.168.0.0/24" ./harden_pi.sh -y
# Keep your SSH session open, verify a new SSH login in another terminal, then reboot.

# 2. Install Pi-hole v6
curl -sSL https://install.pi-hole.net | bash

# 3. Configure Encrypted Post-Quantum DNS-over-TLS (Unbound on 127.0.0.1:5335)
sudo UPSTREAM_PROVIDER=cloudflare ./setup_dns_dot.sh -y

# 4. Harden Pi-hole v6 & subscribe to curated HaGeZi blocklists
sudo PIHOLE_LISTENING_MODE=LOCAL ./harden_pihole.sh -y
```
*(All three scripts can also be run interactively without `-y`.)*

### 4. Point Your Router's DHCP DNS at the Pi Zero 2 W
1. Set your router's **DHCP Primary DNS** to the Pi's static IP **only** — leave Secondary DNS blank (never put `8.8.8.8` or ISP DNS in Secondary, or clients will leak roughly half of all lookups around Pi-hole).
2. Close any **IPv6 DNS leak** on your router (disable LAN IPv6 DNS advertisements or point LAN IPv6 DNS to the Pi's stable ULA address).
3. Disable **WAN Remote Management** and **UPnP** on your router.

See [`../docs/network-privacy-architecture.md`](../docs/network-privacy-architecture.md) for CenturyLink Guest VLAN isolation, unmanaged vs. smart switch rules, LG Smart TV containment, and Apple Home / Chromecast tradeoffs on a stock ISP router.

### 5. Access the Pi-hole Admin Dashboard (SSH Tunnel)
By default, `harden_pihole.sh` binds the Pi-hole web UI strictly to `127.0.0.1` so it is never exposed to the LAN:
```sh
ssh -L 8080:127.0.0.1:80 <user>@<pi-ip>
# Then open http://localhost:8080/admin in your browser
```

---

## Configuration Reference

### `harden_pi.sh` Environment Variables

Set any of these and pass `-y` to accept defaults for the rest:

| Variable | Default | Meaning |
|---|---|---|
| `SSH_USER` | the `sudo` user | The only account allowed to log in over SSH |
| `SSH_PORT` | `22` | SSH port |
| `SSH_REQUIRE_PQ_KEX` | `no` | Require PQ-hybrid SSH KEX only (blocks downgrade; needs OpenSSH 9.9+/9.0+ client) |
| `SSH_ALLOW_LOCAL_FORWARD` | `yes` if Pi-hole web UI is `none`, else `no` | Allow local SSH port forwarding (for tunneling to Pi-hole admin UI) |
| `ADMIN_SUBNETS` | *(any)* | Space-separated CIDRs allowed to reach SSH & Pi-hole admin UI (e.g. `"192.168.0.0/24"`) |
| `ADMIN_IFACE` | auto-prompted if multi-homed | Trusted NIC for SSH, Pi-hole admin UI & Avahi on dual-homed Pis (e.g. `"wlan0"`); secondary NIC stays DNS-only |
| `PIHOLE_MODE` | `yes` if Pi-hole detected, else `no` | Open DNS `53/udp+tcp` scoped to `DNS_ALLOW_SUBNETS` |
| `DNS_ALLOW_SUBNETS` | RFC1918 + IPv6 ULA/link-local | Subnets allowed to query port 53 when `PIHOLE_MODE=yes` |
| `PIHOLE_ALLOW_WEB` | `none` | Expose Pi-hole admin UI: `none` (SSH tunnel only), `https` (443), or `http` (80+443) |
| `PIHOLE_ALLOW_DHCP` | `no` | Open `67/udp` for Pi-hole DHCP server |
| `EXTRA_TCP_PORTS` | *(none)* | Extra inbound TCP ports, e.g. `"8080"` |
| `EXTRA_UDP_PORTS` | *(none)* | Extra inbound UDP ports, e.g. `"51820"` |
| `UFW_STRICT_OUTGOING` | `yes` if `PIHOLE_MODE=yes`, else `no` | Deny outbound by default except DNS, DoT (853), HTTP(S), NTP/NTS, and DHCP |
| `INSTALL_FAIL2BAN` | `yes` | Install and configure `fail2ban` |
| `FAIL2BAN_BANACTION` | `ufw` | `ufw` or `iptables-multiport` (port-scoped bans so banned LAN hosts keep DNS) |
| `ALLOW_IP_FORWARD` | `no` | Set `yes` on Docker hosts to leave `net.ipv4.ip_forward` untouched (kept `0` by default) |
| `ENABLE_CHRONY_NTS` | `yes` | Replace plain NTP with `chrony` + authenticated NTS (RFC 8915) |
| `ENABLE_APPARMOR` | `yes` | Install AppArmor and add `apparmor=1 security=apparmor` to `cmdline.txt` |
| `DISABLE_SERIAL_CONSOLE` | `yes` | Remove UART login shell from `cmdline.txt`, disable `serial-getty`, set `enable_uart=0` |
| `SANDBOX_SERVICES` | `yes` | Apply verified systemd sandboxing drop-ins to `fail2ban.service` |
| `RUN_LYNIS` | `no` | Install and run `lynis audit system --quick` at the end |
| `DISABLE_BLUETOOTH` | `yes` | Turn off the Bluetooth radio (`dtoverlay=disable-bt`) |
| `DISABLE_AVAHI` | `no` | Turn off mDNS (`<hostname>.local` will stop working) |
| `AUTO_REBOOT_UPDATES` | `no` | Let `unattended-upgrades` reboot at 04:00 for kernel updates |
| `SUDO_REQUIRE_PASSWORD` | `yes`* | Remove Pi OS's passwordless `sudo` |
| `LOCK_ROOT_PASSWORD` | `yes`† | Lock root's password if one is set |
| `BLOCK_USB_STORAGE` | `no` | Block USB sticks and drives |
| `TMPFS_TMP` | `yes` | Put `/tmp` in RAM (max 25%) if it isn't already |
| `DISABLE_CLOUD_INIT` | `yes`‡ | Stop `cloud-init` running on every boot |

\* Only offered if the user has a password set.  
† Only offered if the SSH user is in the `sudo` group.  
‡ Only offered once `cloud-init status` reports `done`.

### `setup_dns_dot.sh` Environment Variables

| Variable | Default | Meaning |
|---|---|---|
| `UPSTREAM_PROVIDER` | `cloudflare` | `cloudflare` (`1.1.1.1`, PQ TLS 1.3), `quad9` (`9.9.9.9`, Swiss no-log), `adguard` (`94.140.14.140`, unfiltered), or `recursive` (plaintext root recursion) |
| `UNBOUND_PORT` | `5335` | Localhost port Unbound listens on behind Pi-hole |
| `CONFIGURE_PIHOLE` | `yes` | Wire Pi-hole v6 automatically to `127.0.0.1#5335` |

### `harden_pihole.sh` Environment Variables

| Variable | Default | Meaning |
|---|---|---|
| `HAGEZI_TIER` | `pro` | HaGeZi core list: `light`, `normal`, `pro`, `pro.plus`, or `ultimate` |
| `HAGEZI_TIF_TIER` | `mini` (≤600 MB RAM) / `medium` (>600 MB) | HaGeZi Threat Intelligence Feeds: `mini`, `medium`, `full`, or `none` |
| `HAGEZI_DOH_MODE` | `doh` | Bypass blocking: `doh` (keeps personal VPNs working), `doh-vpn` (blocks DoH+VPNs), or `none` |
| `ADD_HAGEZI_FAKE` | `yes` | HaGeZi Fake/Scam websites list |
| `ADD_HAGEZI_POPUP` | `yes` | HaGeZi Pop-Up Ads list |
| `ADD_HAGEZI_SPAM_TLDS` | `yes` | HaGeZi Abused/Spam TLDs list |
| `ADD_HAGEZI_HOSTER` | `no` | HaGeZi Badware Hosters list |
| `ADD_HAGEZI_DYNDNS` | `no` | HaGeZi Abused Dynamic DNS list |
| `ADD_NATIVE_LG` | `yes` | HaGeZi LG webOS Smart TV tracker list |
| `EXTRA_NATIVE_TRACKERS` | *(none)* | Extra native lists: `apple amazon huawei oppo-realme roku samsung tiktok vivo winoffice xiaomi` |
| `DISABLE_STEVENBLACK` | `no` | Disable stock StevenBlack list (superseded by HaGeZi Multi PRO) |
| `BLOCK_ICLOUD_PRIVATE_RELAY` | `no` | Block Apple iCloud Private Relay (`yes` forces Apple devices through Pi-hole) |
| `PIHOLE_LISTENING_MODE` | `LOCAL` | `LOCAL` (single LAN, safest), `ALL` (multi-subnet behind UFW), or `SINGLE` |
| `PIHOLE_WEB_BIND` | `local` | `local` (`127.0.0.1` SSH tunnel only), `https` (`443s` only), or `keep` |
| `PIHOLE_MAX_DB_DAYS` | `7` | Days of DNS history kept on SD card (`0` disables long-term DB) |
| `PIHOLE_PRIVACY_LEVEL` | `0` | Pi-hole FTL privacy level (`0`–`3`) |
| `DISABLE_PIHOLE_NTP` | `yes` | Turn off Pi-hole v6's unauthenticated NTP server/client so `chrony` NTS owns time |
| `REV_SERVER_ROUTER` | *(none)* | Optional router IP for Conditional Forwarding of local DHCP hostnames (e.g. `192.168.0.1`) |
| `REV_SERVER_SUBNETS` | derived `/24` | Space-separated CIDRs to resolve local hostnames for |
| `REV_SERVER_DOMAIN` | `lan` | Local DHCP domain |

---

## What `harden_pi.sh` Does

1. **Updates** with `apt full-upgrade` and `--no-install-recommends`.
2. **SSH** drop-in (`/etc/ssh/sshd_config.d/00-pi-hardening.conf`): keys only, no root login, `AllowUsers`, disabled agent/tunnel/stream/X11 forwarding (optional local forwarding for SSH admin tunnels), **post-quantum hybrid KEX prioritized** (`mlkem768x25519-sha256` on Trixie, `sntrup761x25519-sha512` on Bookworm), 256-bit AEAD ciphers, EtM SHA-2 MACs, verified via `sshd -T` with automatic rollback.
3. **UFW**: deny inbound default, rate-limited SSH scoped to `ADMIN_SUBNETS` (with active-session self-lockout protection), `PIHOLE_MODE` DNS (`53/udp+tcp`) scoped to private subnets, and strict outbound allowlist (`UFW_STRICT_OUTGOING`).
4. **`fail2ban`**: systemd backend, UFW (or port-scoped `iptables-multiport`) banaction, escalating bans, systemd sandbox drop-in.
5. **Kernel & modules**: `99-zz-pi-hardening.conf` & `/etc/ufw/sysctl.conf` hardening (persisting `fs.protected_fifos=2` and `log_martians=1` across boots) plus blocking rarely used protocols (`dccp`, `sctp`, `rds`, `tipc`), filesystems, and optionally USB storage.
6. **`unattended-upgrades`**: includes `Raspberry Pi Foundation` and `Raspbian` origins.
7. **Authenticated time (`chrony` + NTS)**: RFC 8915 NTS across three independent operators with `nocerttimecheck 1` for RTC-less Pis, disabling unauthenticated NTP and DHCP NTP injection, validated via `chronyd -p`.
8. **Boot, services & sandboxing**: firmware Bluetooth disable, **GPIO serial console disable**, **AppArmor** (`apparmor=1 security=apparmor`), **systemd service sandboxing**, optional Avahi and cloud-init disable.
9. **Accounts**: removes console autologin, locks empty-password accounts and optionally root, removes sudo `NOPASSWD` rules (validated with `visudo -c`).
10. **Mounts & logs**: `/dev/shm` `nosuid,nodev,noexec`, `/tmp` tmpfs `nosuid,nodev` (verified with `findmnt --verify`), persistent journal capped at 64 MB.
11. **Cleanup & audits**: `autoremove --purge`, `apt-get clean`, Post-Quantum readiness report, `systemd-analyze security` exposure scores, optional Lynis Hardening Index, and listening sockets report.

Output is logged to `/var/log/pi-hardening.log` (`0640`). Every modified file is backed up as `<file>.bak-<timestamp>`. All scripts are safe to re-run.

---

## Verification & Maintenance

```sh
# 1. Post-Quantum SSH KEX (from your laptop)
ssh -vv <user>@<pi-ip> exit 2>&1 | grep -i 'kex: algorithm'
# Expected on Trixie: mlkem768x25519-sha256

# 2. Post-Quantum DoT upstream TLS 1.3 (on the Pi)
openssl s_client -connect 1.1.1.1:853 -servername one.one.one.one -verify_return_error </dev/null 2>&1 \
  | grep -iE 'Protocol|Peer Temp Key|Negotiated TLS1\.3 group'
# Expected on Trixie (OpenSSL 3.5+): X25519MLKEM768

# 3. Authenticated NTS time sync (on the Pi)
chronyc -N sources && chronyc -N authdata   # Mode = NTS, NAK = 0, Cookies > 0

# 4. Verify Pi-hole blocking (on the Pi)
dig @127.0.0.1 lgsmartad.com +short         # Expected: 0.0.0.0
```

**Updating Pi-hole:** `unattended-upgrades` patches Debian/Pi OS packages automatically, **not** Pi-hole itself. Periodically back up and update Pi-hole:
```sh
sudo pihole-FTL --teleporter
sudo pihole -up
```

### Hardware Limits to Keep in Mind
- **Unencrypted SD card & no Secure Boot:** The Pi Zero 2 W does not support Raspberry Pi Secure Boot (Pi 4/5/CM4 only). Restrict physical access; `harden_pihole.sh` caps query logs at 7 days (`PIHOLE_MAX_DB_DAYS=7`) to minimize exposure and flash wear.
- **No perimeter DNS enforcement on stock ISP routers:** Devices with hardcoded DNS (such as LG webOS querying `8.8.8.8`) can bypass a standalone Pi-hole unless your router blocks/redirects outbound ports `53` and `853`. If you want full perimeter enforcement and VLAN isolation, see [`../pi-5/`](../pi-5/README.md).
