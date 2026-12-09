# Home Network Privacy, IoT Isolation & Post-Quantum Architecture

Shared architecture reference for both single-device setups in this repository:
- **Path A ([`pi-zero/`](../pi-zero/README.md)):** Standalone **Raspberry Pi Zero 2 W** running **Pi-hole v6 + Unbound Post-Quantum DoT** behind an existing ISP/CenturyLink router.
- **Path B ([`pi-5/`](../pi-5/README.md)):** All-in-One **Raspberry Pi 5** running **OpenWrt 25.12** as your router, 802.1Q VLAN firewall, and built-in DNS blocker (**AdGuard Home** or **`adblock-fast` + `https-dns-proxy`**) — replacing the ISP router and eliminating the need for a separate Pi-hole.

---

## 1. Network Topology: Two Single-Device Patterns

### Pattern A — Standalone Pi Zero 2 W Behind a Stock ISP Router (with a Dumb Switch)

#### The Golden Rule for Unmanaged ("Dumb") Switches
An unmanaged switch does **not** enforce 802.1Q VLAN isolation — every port on a dumb switch must belong to **one single untagged network**. Never mix Trusted (Human) and Untrusted (IoT) devices on the same dumb switch.

Put your dumb switch behind a **Main LAN** port on the CenturyLink router, and isolate IoT devices onto the router's **Guest Ethernet port** and **Guest Wi-Fi SSID**:

```text
                             [ Internet ]
                                  |
                      +-----------------------+
                      |  CenturyLink Router   |
                      |  (Main LAN + Guest)   |
                      +-----+-----------+-----+
                            |           |
       Main LAN port        |           |  Guest Ethernet port
       (Humans / Trusted)   |           |  (IoT / Isolated VLAN)
                            |           |
                   +--------+---+       +-------------------+
                   | Dumb Switch|       | LG TV (if online) |
                   +--+----+----+       | or 2nd cheap dumb |
                      |    |            | switch for wired  |
         +------------+    +--------+   | IoT ONLY          |
         |                          |   +-------------------+
   [ Laptops / Desktops ]    [ Pi Zero 2 W ]
   (Main Wi-Fi: Phones)      Pi-hole v6 + Unbound PQ DoT
                             (Static DHCP reservation)

   Guest Wi-Fi SSID (Client Isolation ON):
   --> Smart speakers, cameras, smart plugs, thermostat, visitors
```

#### Why This Works — and Its Limits on ISP Routers
- **Stops LAN scanning cold:** On CenturyLink routers, the Guest network isolates clients from Main LAN. A compromised IoT device on Guest cannot scan your laptops, phones, or hit SSH/Admin ports on the Pi.
- **Pi stays on Trusted LAN:** You manage the Pi over SSH from Main LAN only (`ADMIN_SUBNETS="192.168.0.0/24"`).
- **Guest + Pi-hole DNS tradeoff:** Most ISP gateways block **all** Guest → Main traffic, so Guest devices usually cannot query a Pi-hole sitting on Main LAN:
  - **Strict Isolation (Recommended on ISP routers):** Leave Guest completely blocked from Main LAN. If the Guest DHCP page allows custom DNS, point Guest to **AdGuard Filtering DNS** (`94.140.14.14` / `94.140.15.15`) or **Quad9** (`9.9.9.9` / `149.112.112.112`), and air-gap the LG TV if possible (Section 2).
  - **Router-Proxied / Pinholed DNS:** If your router forwards Guest DNS through its primary DNS (pointing to Pi-hole) or allows a `Guest -> Pi:53` pinhole, set `PIHOLE_LISTENING_MODE=ALL`, keep `ADMIN_SUBNETS` Main-only, and cover both subnets in `DNS_ALLOW_SUBNETS`.
  - **Avoid casually dual-homing the Pi** (e.g. Ethernet on Guest + Wi-Fi on Main): if a dual-homed host is ever compromised, it bridges both networks. *(If you still choose to dual-home a standalone Pi Zero 2 W behind a stock ISP router, [`pi-zero/harden_pi.sh`](../pi-zero/harden_pi.sh) detects it and enforces `ip_forward=0`, `ufw default deny routed`, `rp_filter=2`, `arp_ignore=1` / `arp_announce=2`, and `ADMIN_IFACE` lockdown automatically.)*

---

### Pattern B — All-in-One Pi 5 (OpenWrt 25.12 Router + Built-in DNS Blocking)

If you have a **Raspberry Pi 5**, putting **OpenWrt 25.12** on it with **AdGuard Home** (or **`adblock-fast` + `https-dns-proxy`**) handles **both** perimeter routing/VLANs **and** network-wide ad/tracker blocking + encrypted DNS on **one single device**:

- **Zero `IoT → Main` firewall pinholes:** Because DNS runs directly on the router's gateway (`192.168.10.1:53` for Main, `192.168.20.1:53` for IoT), IoT never needs even a port-53 rule into Main LAN.
- **Forced DNS without hairpin NAT:** Hardcoded `8.8.8.8:53` queries from LG webOS or any LAN/IoT device redirect straight to the router's own port 53 while preserving real client IPs and `.lan` hostnames.
- **No RAM ceiling:** Pi 5's 4–8 GB RAM runs HaGeZi's full Threat Intelligence Feeds (`tif.txt`, ~800k domains) plus 7 days of RAM-backed query logs (`tmpfs`, zero SD wear) effortlessly.
- **Full setup guide:** see **[`pi-5/README.md`](../pi-5/README.md)**.

---

### Would a Smart (Managed) Network Switch Help?
**Yes for clean physical cabling and L2 VLAN separation — no for L3 firewalling/DNS bypass enforcement.**

- **With Pattern A (Stock ISP Router):** A $25–$35 smart L2 switch (e.g., TP-Link TL-SG108E or Netgear GS308E) lets you run both Main and Guest through one physical switch using two uplink cables from the ISP router (VLAN 10 ports for Humans, VLAN 20 ports for IoT), plus port isolation so wired IoT devices cannot talk even to *each other*. It still cannot block hardcoded `8.8.8.8` or enable cross-VLAN casting.
- **With Pattern B (All-in-One Pi 5 OpenWrt):** The smart switch connects to Pi 5 `eth0` over a **single 802.1Q trunk cable** (VLAN 10 untagged + VLAN 20 tagged), splitting wired ports cleanly between Main and IoT and feeding a VLAN-capable Wi-Fi AP. *(Never place a budget Easy Smart switch on the WAN side — keep it strictly behind Pi 5 `eth0`.)*

---

### Router Platform Comparison (Zero-Fee Long-Run Options)

| Platform | Ongoing Fees | Hardware | Privacy, DNS & PQC | Best Fit |
|---|---|---|---|---|
| **OpenWrt 25.12** *(implemented in [`pi-5/`](../pi-5/README.md))* | **$0** (open-source Linux) | Single **Pi 5** (+ ~$15 USB3-GbE / PCIe NIC + AP) or ~$100–$150 router (GL.iNet Flint 2 / OpenWrt One) | 100% open source, zero telemetry/cloud; built-in AdGuard Home or `adblock-fast` + DoH; Dropbear PQ `sntrup761` or OpenSSH `mlkem768`; OpenSSL 3.5 / Go PQ TLS; `chrony-nts` | Best single-device privacy router + DNS blocker using hardware you already own |
| **OPNsense** | **$0** (open-source FreeBSD) | Fanless Intel N100 mini-PC (~$150–$200) + AP *(x86-64 only — does not run on Pi 5)* | 100% open source, zero telemetry; native Unbound DNSBL (HaGeZi) or AdGuard Home plugin; OpenSSL 3.5+ `X25519MLKEM768`, PQ OpenSSH & IPsec | Best future dedicated x86 firewall upgrade |
| **UniFi** | **$0** mandatory *(optional CyberSecure add-on not needed)* | Cloud Gateway Ultra (~$129) + UniFi AP (~$100–$190) | Closed-source Ubiquiti firmware (supports local-only account, basic built-in ad-block, opaque PQC roadmap & vendor lock-in) | Easiest GUI if convenience outweighs open-source transparency |

---

### Apple Home (HomeKit) & Chromecast Compatibility Matrix
Both **Apple Home (HomeKit)** and **Google Chromecast** rely on **mDNS (`224.0.0.251:5353/udp`)** for discovery plus direct LAN TCP/UDP connections. Stock ISP Guest VLANs block Guest ↔ Main traffic and do not reflect mDNS across subnets:

| Requirement | Pattern A: Stock CenturyLink Router + Pi Zero 2 W | Pattern B: All-in-One Pi 5 OpenWrt (`pi-5/`) |
|---|---|---|
| **Apple Home (Home Hub + HomeKit accessories)** | Keep your **Apple Home Hub** (Apple TV / HomePod) and HomeKit accessories on **Main LAN**. Putting HomeKit devices on CenturyLink Guest breaks discovery/control. | Isolate HomeKit accessories on **IoT VLAN 20** with Pi 5's **scoped Avahi mDNS reflector** + one-way `Main -> IoT: Allow`, `IoT -> Main: Established/Related only`. |
| **Chromecast to LG TV (all apps + Chrome tab cast)** | Local Chromecast discovery requires phone/laptop and TV on the **same subnet**. Putting the LG TV on CenturyLink Guest blocks local discovery. | Put LG TV on **IoT VLAN 20** + Avahi mDNS reflector + one-way `Main -> IoT: Allow`. Phones cast *into* IoT while the LG TV cannot scan or reach Main LAN. |
| **YouTube-only casting to LG TV on Guest VLAN** | **Works across CenturyLink Guest!** Inside the LG YouTube app (`Settings → Link with TV code`), pair your phone YouTube app via TV code. *(Does not cover non-YouTube Chromecast apps or Chrome tab casting.)* | Works both locally (mDNS) and via TV code. |
| **Non-HomeKit, non-casting IoT** (smart plugs, vacuums, appliances, guests) | Put on **CenturyLink Guest Wi-Fi / Guest Ethernet port** immediately. | Put on **IoT VLAN 20** (zero `IoT -> Main` rules; DNS hijacked to Pi 5). |

---

## 2. LG Smart TV Containment Playbook

Independent security research (including the September 2026 Gamers Nexus investigation into LG webOS TVs) highlighted three distinct privacy risks on modern smart TVs:
1. **Automatic Content Recognition (ACR / "Live Plus")** fingerprinting what is on screen.
2. **Local Area Network (LAN) scanning** probing nearby phones and computers.
3. **Standby microphone / audio buffering** risks when voice features or standby wakeups remain active.

Packet audits of LG webOS also show that background daemons **frequently query hardcoded public DNS servers (such as `8.8.8.8`) directly**, bypassing DHCP-assigned DNS unless the router firewall redirects or blocks outbound ports `53` and `853`.

### Tier 1 — Gold Standard: Make the TV a "Dumb Monitor" (Offline Forever)
1. **Factory reset the TV** (wipes saved Wi-Fi credentials, opt-ins, and cached telemetry).
2. **Never connect it to Wi-Fi or Ethernet** — skip network setup completely.
3. On the TV, turn off:
   - **Live Plus (ACR):** `Settings → General → System → Additional Settings → Live Plus → Off`
   - **Quick Start+:** `Settings → General → System → Additional Settings → Quick Start+ → Off`
   - **Voice Recognition / Hands-Free Voice Control:** disable in `Settings → General → AI Service`
   - **Wi-Fi / Bluetooth** (turn off if your model exposes toggles)
4. **Microphone hardware:** flip any physical mic mute switch on the bottom bezel off. Avoid voice pairing on the Magic Remote or use a basic IR-only replacement remote.
5. Plug a dedicated streaming device into HDMI for YouTube & casting:
   - **Apple TV 4K:** cleanest privacy posture, doubles as your **Apple Home Hub**, runs YouTube + AirPlay. *(No Google Cast for non-YouTube apps.)*
   - **Google TV Streamer / Chromecast:** full Google Cast + YouTube without LG's ACR screen fingerprinting or webOS standby-mic risks (still filter with HaGeZi lists).

### Tier 2 — Keeping the LG TV Online for Built-in YouTube & Chromecast
1. Disable **Live Plus (ACR)**, **Quick Start+**, **Advertisement/Personalization**, and **Voice** in webOS settings, and flip any physical mic mute switch off.
2. Both [`pi-zero/harden_pihole.sh`](../pi-zero/harden_pihole.sh) and [`pi-5/setup_openwrt_pi5.sh`](../pi-5/setup_openwrt_pi5.sh) enable **HaGeZi `native.lgwebos.txt`** + **`pro.txt`** + **`doh.txt`** by default to block LG ad/ACR/telemetry domains without breaking YouTube. *(If YouTube watch history pauses under `pro.txt`, allow `s.youtube.com`.)*
3. **Network placement:**
   - **With Pattern B (Pi 5 OpenWrt):** Put the LG TV on **IoT VLAN 20**. Pi 5 hijacks its hardcoded `8.8.8.8` queries, blocks outbound DoT `853`, blocks all IoT → Main scanning, and still lets Main LAN phones cast via Avahi mDNS reflection.
   - **With Pattern A (Stock CenturyLink + Pi Zero 2 W):** Plug the LG TV into the **CenturyLink Guest Ethernet port** (blocks LAN scanning) and pair YouTube via **Link with TV code** — or if you require full non-YouTube Chromecast on Main LAN, keep host firewalls enabled on laptops and `ADMIN_SUBNETS` / key-only SSH locked down on your Pi.

---

## 3. Router & DNS Bypass Checklist

Devices and browsers frequently try to bypass local DNS filtering:

1. **No public "Secondary DNS":** In DHCP, advertise **only** your filtering DNS server (your Pi Zero 2 W or Pi 5 gateway). "Secondary" DNS is not a failover; clients query both simultaneously and leak ~50% of lookups.
2. **Close IPv6 DNS leaks:** If your router advertises ISP IPv6 DNS via SLAAC/RDNSS or DHCPv6, clients silently bypass IPv4-only filtering. (`pi-5/setup_openwrt_pi5.sh` closes this automatically via `DISABLE_IPV6_DNS_LEAK=yes`.)
3. **Disable Router Remote Management & UPnP:** Prevents IoT devices from silently punching inbound holes in your firewall. (`pi-5/setup_openwrt_pi5.sh` disables `miniupnpd` automatically.)
4. **Enforce port 53 & block port 853 at the perimeter:** Redirect outbound `53/udp+tcp` to your local DNS filter and reject outbound `853/tcp+udp` (DoT/DoQ) from clients. (`pi-5/setup_openwrt_pi5.sh` configures these `fw4` rules automatically.)
5. **Canary & DoH bypass blocking:** Both `pi-zero/harden_pihole.sh` and `pi-5/setup_openwrt_pi5.sh` block Firefox's DoH canary (`use-application-dns.net`), RFC 9462 DDR (`_dns.resolver.arpa`), and HaGeZi's `doh.txt` list (while keeping personal VPNs working).

---

## 4. Curated HaGeZi DNS Blocklists (Used in Both Setups)

Both [`pi-zero/harden_pihole.sh`](../pi-zero/harden_pihole.sh) (Pi-hole v6) and [`pi-5/setup_openwrt_pi5.sh`](../pi-5/setup_openwrt_pi5.sh) (AdGuard Home & `adblock-fast`) subscribe to the same curated **[HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists)** (Adblock `||domain^` syntax, covering subdomains):

| Purpose | List | Pi Zero 2 W Default | Pi 5 Default |
|---|---|---|---|
| Core ads, trackers, telemetry | `adblock/pro.txt` *(selectable: `light`..`ultimate`)* | Enabled (`pro`) | Enabled (`pro`) |
| Malware, phishing, C2 threat feeds | `adblock/tif*.txt` | `tif.mini.txt` *(512 MB RAM)* | `tif.txt` full *(AGH)* / `tif.medium.txt` *(`adblock-fast`)* |
| Fake / scam websites | `adblock/fake.txt` | Enabled | Enabled |
| Pop-up ads | `adblock/popupads.txt` | Enabled | Enabled |
| Abused / spam TLDs | `adblock/spam-tlds-adblock.txt` | Enabled | Enabled *(AGH)* / optional *(`adblock-fast`)* |
| Encrypted DNS (DoH) bypass blocking | `adblock/doh.txt` *(keeps personal VPNs working)* | Enabled | Enabled |
| LG webOS smart TV trackers | `adblock/native.lgwebos.txt` *(+ optional `EXTRA_NATIVE_TRACKERS`)* | Enabled | Enabled |

---

## 5. Post-Quantum Cryptography (PQC) Design & Verification

Following NIST's finalized PQC standards (**FIPS 203 ML-KEM**, **FIPS 204 ML-DSA**, **FIPS 205 SLH-DSA**), **NIST IR 8547**, and the **NSA's December 2026 CNSA 2.0 advisory**, the urgent threat today is **Harvest Now, Decrypt Later (HNDL)** — recording encrypted sessions now to decrypt later with a future quantum computer.

- **Prioritize Key Exchange today:** SSH KEX, TLS 1.3 (web browsing & DoT/DoH), and VPN tunnels.
- **256-bit symmetric crypto is already quantum-resistant:** AES-256-GCM, ChaCha20-Poly1305, and SHA-256/SHA-512 remain secure.
- **Signatures are lower urgency:** TLS certs, SSH login keys (`ed25519` / FIDO2 `ed25519-sk`), and DNSSEC protect authentication *at connection time* and are not vulnerable to retroactive decryption.

### Platform PQC Support
- **Pi Zero 2 W — Raspberry Pi OS Trixie (Debian 13):** Ships **OpenSSH 10.0+** (`mlkem768x25519-sha256` default) and **OpenSSL 3.5+** (`X25519MLKEM768` hybrid TLS 1.3 enabled by default for Unbound DoT). *(Debian 12 Bookworm only has pre-NIST `sntrup761` SSH and OpenSSL 3.0 without ML-KEM — prefer fresh Trixie.)*
- **Pi 5 — OpenWrt 25.12:** Ships **Dropbear 2025.89** (PQ `sntrup761x25519` default), optional **OpenSSH 10.x** (`mlkem768x25519-sha256`), **OpenSSL 3.5.x**, and **Go 1.24+/1.25+** (`X25519MLKEM768` enabled by default in AdGuard Home's TLS 1.3 upstreams).

### In-Place Bookworm → Trixie Upgrade Checklist (Pi Zero 2 W)
If you upgrade an existing Pi Zero 2 W in place instead of flashing a fresh Trixie SD card:
1. **Back up and run inside `tmux` with `TMPDIR=/var/tmp`:** Back up `/etc`, Pi-hole (`pihole-FTL --teleporter` + `gravity.db` + `pihole.toml`), `/boot/firmware/{config,cmdline}.txt`, and `pip freeze` for any Python venvs. `TMPDIR=/var/tmp` prevents a 25%-RAM `/tmp` `tmpfs` (~105 MB on a Zero 2 W) from filling up during `full-upgrade`.
2. **LUKS `/etc/crypttab` mounts require `systemd-cryptsetup`:** Debian 13 split `systemd-cryptsetup` out of `systemd`; install it before rebooting if you mount encrypted USB storage.
3. **Rebuild Python virtual environments (`3.11` → `3.13`):** Recreate venvs with Debian 13's `python3 -m venv` and reinstall from your saved `pip freeze` manifest.
4. **Enable FIPS 203 SSH ML-KEM & check `ssh.socket`:** Re-run `pi-zero/harden_pi.sh` (or prepend `mlkem768x25519-sha256` in `/etc/ssh/sshd_config.d/00-pi-hardening.conf`), verify `sshd -t`, and confirm `ssh.socket` stays disabled.
5. **Check `apt autoremove` for custom service modules:** e.g., keep `samba-vfs-modules` if using macOS Samba VFS extensions.
6. **Pi-hole v6 carries across cleanly:** Remember `pihole-FTL --config` must be run with `sudo` (non-root prints built-in defaults instead of `/etc/pihole/pihole.toml`).

### Browser PQC Verification
- Open Chrome/Firefox/Brave DevTools → **Security** tab on a modern site (e.g. `https://cloudflare.com`).
- Confirm key exchange shows **`X25519MLKEM768`** (and enable **Encrypted Client Hello / ECH** where supported).

---

## 6. Honest Limits: What Router + DNS Hardening Cannot Hide

Even a fully hardened router + DNS blocker + Post-Quantum DoT/DoH setup **only** secures your LAN perimeter, blocks known tracker/malware domains, and hides DNS queries from your ISP:
- **Your ISP still sees destination IP addresses** and (without ECH) TLS SNI hostnames.
- **Websites still see your household IP address**, cookies, accounts, and browser fingerprint.

For strong browsing privacy on your Main LAN, layer all three:
1. **Network layer (this repo):** Either standalone [`pi-zero/`](../pi-zero/README.md) or all-in-one [`pi-5/`](../pi-5/README.md).
2. **Browser layer:** Firefox / LibreWolf / Mullvad Browser (or Brave) + **uBlock Origin** + strict tracking protection + automatic updates (for `X25519MLKEM768` + ECH).
3. **Transport layer (when hiding destinations from your ISP):** A reputable no-log VPN with post-quantum key exchange (e.g., **Mullvad VPN** with quantum-resistant WireGuard tunnels — which can also run directly on your Pi 5 OpenWrt router with `INSTALL_WIREGUARD=yes`), or **Tor Browser** for high-anonymity browsing.
