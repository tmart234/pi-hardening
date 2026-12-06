# pi-hardening

Baseline security hardening and encrypted DNS tooling for a **Raspberry Pi Zero 2 W**
running **Raspberry Pi OS Lite** (**Trixie / Debian 13** recommended for native post-quantum
OpenSSH 10 + OpenSSL 3.5; also supports Bookworm and other Pi models).

## What's in this repo

- [`harden_pi.sh`](harden_pi.sh) **(v7)** — OS hardening, Post-Quantum SSH configuration,
  Pi-hole/DNS-aware UFW firewall, fail2ban, authenticated NTS time sync (`chrony`), kernel/mount
  hardening, and a post-quantum readiness audit.
- [`setup_dns_dot.sh`](setup_dns_dot.sh) — Companion script that sets up **Unbound** on
  `127.0.0.1:5335` behind Pi-hole using **DNS-over-TLS (DoT)** with DNSSEC validation and
  automatic Post-Quantum TLS 1.3 (`X25519MLKEM768` on Trixie).
- [`docs/network-privacy-architecture.md`](docs/network-privacy-architecture.md) — Home network
  segmentation guide (Humans vs. IoT / Guest VLAN with a dumb switch & CenturyLink router),
  LG Smart TV containment, DNS bypass prevention, curated Pi-hole v6 blocklists, and PQC
  verification commands.

## Before you start

1. Flash **Raspberry Pi OS Lite (Trixie / Debian 13)** with Raspberry Pi Imager. Set a username,
   password, Wi-Fi and enable SSH.
2. On **your computer**, create a key and copy it to the Pi:
   ```sh
   ssh-keygen -t ed25519
   ssh-copy-id <user>@<pi-address>
   ```
   If you skip this, the script asks you to paste a public key, and stops if you don't.
   It never turns off password login for a user that has no active key.

## Usage

### 1. Harden the Pi OS
```sh
curl -O https://raw.githubusercontent.com/tmart234/pi-hardening/main/harden_pi.sh
less harden_pi.sh            # read it first
chmod +x harden_pi.sh
sudo ./harden_pi.sh
```

All questions come first. After that the script runs unattended, which matters
because `apt full-upgrade` can take 20+ minutes on a Zero 2 W.

**Keep your SSH session open** and test a new login (`ssh -p <port> <user>@<pi>`)
before you log out or reboot.

### 2. Optional: Set up encrypted DNS-over-TLS (Unbound) behind Pi-hole
After installing Pi-hole, run:
```sh
curl -O https://raw.githubusercontent.com/tmart234/pi-hardening/main/setup_dns_dot.sh
less setup_dns_dot.sh        # read it first
chmod +x setup_dns_dot.sh
sudo ./setup_dns_dot.sh
```
This binds Unbound to `127.0.0.1:5335`, disables Debian's conflicting `unbound-resolvconf`
service, configures verified DoT (Cloudflare, Quad9, AdGuard, or recursive), optionally points
Pi-hole v6 at `127.0.0.1#5335`, and verifies DNSSEC + Post-Quantum TLS negotiation.

### Non-interactive (`harden_pi.sh`)

Set any of these and pass `-y` to accept the defaults for the rest:

| Variable | Default | Meaning |
|---|---|---|
| `SSH_USER` | the `sudo` user | The only account allowed to log in over SSH |
| `SSH_PORT` | `22` | SSH port |
| `SSH_REQUIRE_PQ_KEX` | `no` | Require PQ-hybrid SSH KEX only (blocks downgrade; needs OpenSSH 9.9+/9.0+ client) |
| `SSH_ALLOW_LOCAL_FORWARD` | `yes` if Pi-hole web UI is `none`, else `no` | Allow local SSH port forwarding (for tunneling to Pi-hole admin UI) |
| `ADMIN_SUBNETS` | *(any)* | Space-separated CIDRs allowed to reach SSH & Pi-hole admin UI (e.g. `"192.168.0.0/24"`) |
| `PIHOLE_MODE` | `yes` if Pi-hole detected, else `no` | Open DNS `53/udp+tcp` scoped to `DNS_ALLOW_SUBNETS` |
| `DNS_ALLOW_SUBNETS` | RFC1918 + IPv6 ULA/link-local | Subnets allowed to query port 53 when `PIHOLE_MODE=yes` |
| `PIHOLE_ALLOW_WEB` | `none` | Expose Pi-hole admin UI: `none` (SSH tunnel only), `https` (443), or `http` (80+443) |
| `PIHOLE_ALLOW_DHCP` | `no` | Open `67/udp` for Pi-hole DHCP server |
| `EXTRA_TCP_PORTS` | *(none)* | Extra inbound TCP ports, e.g. `"8080"` |
| `EXTRA_UDP_PORTS` | *(none)* | Extra inbound UDP ports, e.g. `"51820"` |
| `UFW_STRICT_OUTGOING` | `no` | Deny outbound by default except DNS, DoT (853), HTTP(S), NTP/NTS, and DHCP |
| `INSTALL_FAIL2BAN` | `yes` | Install and configure fail2ban |
| `ENABLE_CHRONY_NTS` | `yes` | Replace plain NTP with `chrony` + authenticated NTS (RFC 8915) |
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
sudo SSH_PORT=2222 PIHOLE_MODE=yes ADMIN_SUBNETS="192.168.0.0/24" UFW_STRICT_OUTGOING=yes ./harden_pi.sh -y
```

## What `harden_pi.sh` does

1. **Updates** with `apt full-upgrade`, which Raspberry Pi recommends so that
   kernel and firmware updates get installed. New packages use
   `--no-install-recommends` to save RAM and SD space.
2. **SSH** settings go in `/etc/ssh/sshd_config.d/00-pi-hardening.conf`: keys only,
   no root login, `AllowUsers`, fewer auth attempts, shorter login grace time,
   disabled X11/agent/tunnel forwarding (optional local forwarding for SSH admin tunnels),
   **post-quantum hybrid KEX prioritized** (`mlkem768x25519-sha256` on Trixie,
   `sntrup761x25519-sha512` on Bookworm), 256-bit AEAD ciphers, and EtM SHA-2 MACs.
   The script verifies the *effective* config with `sshd -T` and rolls back on failure.
3. **UFW**: inbound traffic is denied by default. SSH is rate-limited (`ufw limit`)
   and optionally restricted to `ADMIN_SUBNETS` (with an active-SSH self-lockout check).
   In `PIHOLE_MODE`, opens `53/udp+tcp` only to private LAN subnets (never an open
   resolver) and keeps the Pi-hole web UI closed by default (SSH tunnel). Optional
   `UFW_STRICT_OUTGOING` restricts outbound traffic to DNS/DoT/HTTP(S)/NTS/DHCP.
4. **fail2ban** uses the systemd journal backend (Bookworm+ has no `/var/log/auth.log`)
   and bans through UFW, with ban times that grow for repeat offenders.
5. **Kernel**: sysctl settings block ICMP redirects and source routing, turn on
   SYN cookies, restrict `kptr`/`dmesg`, harden BPF, `ptrace` and file
   protections, and disable suid core dumps. Rarely used network protocols
   (`dccp`, `sctp`, `rds`, `tipc`) and filesystems (`cramfs`, `hfs`, `udf`, etc.)
   are blocked from loading, and optionally USB storage too.
6. **unattended-upgrades** also covers the Raspberry Pi repositories (`Raspberry Pi Foundation`
   and `Raspbian`). Remember to run `sudo pihole -up` periodically, as Pi-hole is not an APT package.
7. **Authenticated time (`chrony` + NTS)**: protects DNSSEC and TLS certificate validation
   against on-path NTP spoofing using RFC 8915 NTS across three independent operators
   (`time.cloudflare.com`, `nts.netnod.se`, `ptbtime1/2.ptb.de`), configured with
   `nocerttimecheck 1` for RTC-less Raspberry Pis and validated with `chronyd -p`.
8. **Services**: turns off Bluetooth (`bluetooth`, `hciuart` and the radio itself)
   and, if you choose, Avahi. Turns off cloud-init after first-boot setup. Wi-Fi is
   never touched because it's usually the Zero 2 W's only network link.
9. **Accounts**: removes console autologin, locks empty-password accounts and
   optionally root's password, and removes default sudo `NOPASSWD` rules (checked with `visudo -c`).
10. **Mounts and logs**: `/dev/shm` gets `nosuid,nodev,noexec`, `/tmp` moves to RAM
    with `nosuid,nodev` (verified with `findmnt --verify`), and the journal is persistent
    and capped at 64 MB.
11. **Cleanup**: `autoremove --purge` and `apt-get clean`.

At the end, the script prints a **Post-Quantum Cryptography readiness report** (OpenSSH KEX
and OpenSSL TLS 1.3 `X25519MLKEM768` support) and every service listening on the network.

Output is logged to `/var/log/pi-hardening.log` (`0640`). Every modified file is backed up
as `<file>.bak-<timestamp>`. You can re-run the script safely.

## Changes in v7

- **Fixed `count_keys` bug**: commented-out `# ssh-ed25519 ...` lines and removed `ssh-dss`
  keys are no longer counted as active keys.
- **Pi-hole & DNS firewall profile**: added `PIHOLE_MODE`, `DNS_ALLOW_SUBNETS`,
  `PIHOLE_ALLOW_WEB` (default SSH-tunnel-only), `PIHOLE_ALLOW_DHCP`, `EXTRA_UDP_PORTS`,
  `ADMIN_SUBNETS` (with SSH self-lockout protection), and optional `UFW_STRICT_OUTGOING`.
- **Post-Quantum SSH & readiness audit**: dynamically prioritizes `mlkem768x25519-sha256` /
  `sntrup761x25519-sha512`, restricts ciphers/MACs to 256-bit AEAD / EtM SHA-2, adds
  optional `SSH_REQUIRE_PQ_KEX`, disables agent/tunnel/stream forwarding, and reports
  OpenSSH + OpenSSL PQC readiness at the end of each run.
- **Authenticated time sync**: added `chrony` + NTS (RFC 8915) for RTC-less Pis.
- **Added companion Unbound DoT script** ([`setup_dns_dot.sh`](setup_dns_dot.sh)) and
  **home network / IoT isolation guide** ([`docs/network-privacy-architecture.md`](docs/network-privacy-architecture.md)).

## Changes in v6

- Added console autologin removal, empty-password and root account locking,
  kernel module blocking, `/tmp` and `/dev/shm` mount options, a persistent
  capped journal, turning off cloud-init, and the listening-services report.

## Changes from v4 to v5

- Moved SSH settings into `/etc/ssh/sshd_config.d/00-pi-hardening.conf` with `sshd -T`
  verification to prevent cloud-init drop-ins from silently keeping password auth enabled.
- Removed `UsePAM no`, stopped generating SSH keys on the Pi, fixed fail2ban systemd backend
  on Bookworm, fixed Raspberry Pi origins in `unattended-upgrades`, and stopped opening port 443
  by default.

## Further hardening to consider

- **Network isolation & LG TV containment**: see [`docs/network-privacy-architecture.md`](docs/network-privacy-architecture.md)
- **Physical access**: disable the GPIO serial console (`sudo raspi-config` → Interface → Serial).
  The SD card isn't encrypted and the Zero 2 W does not support Raspberry Pi secure boot (Pi 4/5/CM4 only).
- AppArmor (`apparmor=1 security=apparmor` in `cmdline.txt`)
- Run [Lynis](https://cisofy.com/lynis/) (`sudo apt install lynis && sudo lynis audit system`)
- Hardware/FIDO2 SSH keys (`ssh-keygen -t ed25519-sk`)
