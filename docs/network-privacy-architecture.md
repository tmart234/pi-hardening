# Home Network Privacy, IoT Isolation & Post-Quantum Architecture

This guide pairs [`harden_pi.sh`](../harden_pi.sh) and [`setup_dns_dot.sh`](../setup_dns_dot.sh)
with a segmented home network design for a **CenturyLink router (with Guest VLAN / Guest Ethernet port)**,
an **unmanaged ("dumb") network switch**, a **Raspberry Pi running Pi-hole + encrypted DNS**,
and chatty IoT devices such as an **LG Smart TV**.

---

## 1. Network Topology: Humans vs. IoT (with a Dumb Switch)

### The Golden Rule for Unmanaged ("Dumb") Switches
An unmanaged switch does **not** enforce 802.1Q VLAN isolation — every port on a dumb switch
must belong to **one single untagged network**. Never mix Trusted (Human) and Untrusted (IoT)
devices on the same dumb switch.

Instead, put the dumb switch behind a **Main LAN** port on the CenturyLink router, and isolate
IoT devices onto the router's **Guest Ethernet port** and **Guest Wi-Fi SSID**:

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
   [ Laptops / Desktops ]    [ Raspberry Pi ]
   (Main Wi-Fi: Phones)      Pi-hole + Unbound DoT
                             (Static IP / DHCP reservation)

   Guest Wi-Fi SSID (Client Isolation ON):
   --> Smart speakers, cameras, smart plugs, thermostat, visitors
```

### Why This Works
- **Stops LAN scanning cold:** On CenturyLink routers, the Guest network isolates clients from
  the Main LAN (and typically from each other). A smart TV or compromised IoT device on Guest
  **cannot** scan your laptops, phones, or hit SSH/Admin ports on the Raspberry Pi.
- **No VLAN-hopping bugs on the dumb switch:** Main and Guest traffic never share the same
  unmanaged switch fabric.
- **Pi stays on the Trusted LAN:** You manage the Pi over SSH from your Main LAN only
  (`ADMIN_SUBNETS="192.168.0.0/24"` — substitute your router's actual Main LAN subnet).

### The CenturyLink Guest + Pi-hole DNS Reality Check
Most ISP gateways (including CenturyLink C3000/C4000-class routers) block **all** traffic from
Guest to Main LAN, which means Guest devices usually **cannot** reach a Pi-hole sitting on the
Main LAN unless the router either proxies Guest DNS through its WAN/LAN DNS setting or allows a
port-53 firewall pinhole.

Pick the pattern that matches what your CenturyLink admin panel supports:

| Pattern | How Guest DNS Works | Tradeoffs |
|---|---|---|
| **A. Strict Isolation (Recommended on ISP gateways)** | Leave Guest completely blocked from Main LAN. If the Guest DHCP page allows setting DNS, point Guest to **AdGuard Filtering DNS** (`94.140.14.14` / `94.140.15.15`) or **Quad9** (`9.9.9.9` / `149.112.112.112`). Air-gap the LG TV completely (see Section 2). | Zero pinhole into Main LAN; zero risk of misconfigured routing; simple and rock-solid. |
| **B. Router-Proxied / Pinholed DNS** | If your router's Guest network forwards DNS queries through the router's primary DNS (pointing to Pi-hole), or allows a rule for `Guest -> Pi:53 (UDP/TCP)` ONLY: set Pi-hole v6 `dns.listeningMode = "ALL"`, keep `ADMIN_SUBNETS` in `harden_pi.sh` set to **Main LAN only**, and keep `DNS_ALLOW_SUBNETS` covering both Main and Guest subnets. | Pi-hole filters IoT queries too; Pi's UFW still blocks Guest from SSH and Pi-hole Admin UI. |
| **C. Future Upgrade (Prosumer Router)** | Put the CenturyLink gateway into **Transparent Bridge Mode** and place an **OpenWrt**, **OPNsense**, or **UniFi** router behind it. | Unlocks true multi-VLAN rules, forced DNS redirection (blocks hardcoded `8.8.8.8`), and outbound port 53/853 blocking for IoT. |

> **Avoid casually dual-homing the Pi** (e.g., plugging Ethernet into Main LAN and connecting
> Wi-Fi to Guest) unless you strictly verify `net.ipv4.ip_forward = 0` and write interface-bound
> firewall rules. If a dual-homed host is ever compromised, it bridges your two networks.

### Would a Smart (Managed) Network Switch Help?
**Yes for clean physical cabling and L2 isolation — no for L3 firewalling/DNS bypass enforcement.**

A $25–$35 smart L2 switch (e.g., TP-Link TL-SG108E or Netgear GS308E) lets you run **both**
your Humans LAN and your Guest/IoT VLAN through **one single switch** using two uplink cables
from your CenturyLink router (no 802.1Q trunking required on the router):

```text
                      +-----------------------+
                      |  CenturyLink Router   |
                      +-----+-----------+-----+
       Main LAN port        |           |  Guest Ethernet port
                            |           |
                    +-------+-----------+-------+
                    |   8-Port Smart Switch     |
                    |  VLAN 10 (P1-P4): Humans  |
                    |  VLAN 20 (P5-P8): IoT     |
                    +--+---+-------------+---+--+
                       |   |             |   |
                  Laptop   Pi        LG TV   Smart Hub
```

| What a Smart L2 Switch **Does** Solve | What a Smart L2 Switch **Cannot** Solve |
|---|---|
| Splits one physical switch cleanly into separate Humans (VLAN 10) and IoT/Guest (VLAN 20) ports | Cannot force hardcoded `8.8.8.8:53` or block outbound DoT (`853`) bypasses (that is Layer 3 routing/firewalling) |
| Adds port isolation / protected ports (stops wired IoT devices from talking even to *each other*) and DHCP snooping | Cannot create a `Guest -> Main LAN Pi:53 ONLY` pinhole if your CenturyLink router blocks all Guest-to-Main routing |
| Ready for 802.1Q VLAN trunks if you later upgrade your router | Cannot replace ISP router firmware or fix ISP IPv6 DNS leaks |

**Upgrade priority:**
- Need more wired ports for both Humans and IoT cleanly right now? **Smart switch** (two uplinks, VLAN 10 + VLAN 20).
- Want full inter-VLAN firewalling (`IoT -> Pi:53 ONLY`), mandatory DNS redirection (killing hardcoded `8.8.8.8` / port `853`), **cross-VLAN Chromecast & Apple Home**, and router-level VPN? Put the CenturyLink modem in **Transparent Bridge Mode** and add an **OpenWrt**, **OPNsense**, or **UniFi** router (which then pairs with a smart switch over a single 802.1Q trunk cable).

### Using Two Raspberry Pis (Pi 5 + Pi Zero 2 W) & Dual-Homed Hardening

Depending on whether you want to keep your **Pi Zero 2 W** dual-homed (`wlan0` Main LAN + USB-Ethernet `eth0` Guest VLAN) or bring your spare **Raspberry Pi 5** into play, you have three clean designs:

1. **Strongest isolation (No dual-homing) — Pi 5 on Main LAN + Pi Zero 2 W on Guest VLAN ONLY:**
   - **Pi 5 (wired Gigabit Ethernet → `TL-SG105` → Main LAN):** Runs Pi-hole v6 + Unbound DoT + full HaGeZi lists (`pro.txt` + `tif.txt` full effortlessly on 4–8 GB RAM) for **Humans + Apple Home**. Supports Raspberry Pi Secure Boot.
   - **Pi Zero 2 W (USB-Ethernet → CenturyLink Guest port; disable Main Wi-Fi):** Serves DNS strictly for the **Guest/IoT VLAN** (if CenturyLink lets Guest DHCP or manual TV DNS point to it).
   - **Security win:** Zero physical bridge between Main and Guest — even a compromised Guest Pi cannot jump onto Main LAN.
2. **Recommended Dual-Pi Architecture (Solves Chromecast + Apple Home + LG TV hardcoded DNS all at once) — Pi 5 as an OpenWrt 25.12 Router + Pi Zero 2 W as Pi-hole:**
   - Put the CenturyLink modem in **Transparent Bridge Mode**, run **[`openwrt/setup_openwrt_pi5.sh`](../openwrt/setup_openwrt_pi5.sh)** on your **Pi 5 (OpenWrt 25.12)** as your real firewall/router, and keep the **Pi Zero 2 W** cleanly **single-homed** on Main LAN (`192.168.10.2`) as your Pi-hole v6 + Unbound PQ DoT server.
   - Unlocks true 802.1Q VLANs (Main VLAN 10 untagged + IoT VLAN 20 tagged), **one-way firewall (`Main → IoT: Allow`, `IoT → Main: DROP` except Pi:53)**, **scoped Avahi mDNS reflector** (seamless Apple Home + Chromecast across VLANs while the LG TV cannot scan Main LAN), **forced port 53 DNAT redirect** (killing LG webOS hardcoded `8.8.8.8` while preserving real IoT IPs), and outbound DoT (`853`) + IPv6 DNS leak blocking.
   - **Full flashing, staging, smart-switch port table, and verification guide:** see **[`docs/pi5-openwrt-router.md`](pi5-openwrt-router.md)**.

### Router Platform Comparison (Zero-Fee Long-Run Options)

| Platform | Ongoing Fees | Hardware | Privacy & PQC | Best Fit |
|---|---|---|---|---|
| **OpenWrt 25.12** *(implemented in this repo)* | **$0** (open-source Linux) | Reuses your spare **Pi 5** (+ ~$15 USB3-GbE / PCIe NIC + AP) or ~$100–$150 router (GL.iNet Flint 2 / OpenWrt One) | 100% open source, zero telemetry/cloud; Dropbear 2025.89 PQ `sntrup761` or optional OpenSSH `mlkem768`; `chrony-nts` | Lowest-cost privacy router right now using hardware you already own |
| **OPNsense** | **$0** (open-source FreeBSD) | Fanless Intel N100 mini-PC (~$150–$200) + AP *(x86-64 only — does not run on Pi 5)* | 100% open source, zero telemetry; OpenSSL 3.5+ native `X25519MLKEM768`, PQ OpenSSH & IPsec | Best future dedicated x86 firewall upgrade (frees both Pis for redundant Pi-holes) |
| **UniFi** | **$0** mandatory *(optional CyberSecure IPS add-on not needed)* | Cloud Gateway Ultra (~$129) + UniFi AP (~$100–$190) | Closed-source Ubiquiti firmware (supports local-only account, but opaque PQC roadmap & vendor lock-in) | Easiest GUI & selective per-service mDNS proxy if convenience outweighs open-source purity |

3. **Hardening a Dual-Homed Pi Zero 2 W (`wlan0` Main + `eth0` Guest) — if staying on stock CenturyLink:**
   - [`harden_pi.sh`](../harden_pi.sh) automatically detects multi-homed Pis and applies five mandatory isolation controls:
     1. **`net.ipv4.ip_forward = 0`** and **`net.ipv6.conf.*.forwarding = 0`** (kernel will never route packets between `eth0` and `wlan0`).
     2. **`ufw default deny routed`** (firewall-layer block on inter-interface forwarding).
     3. **`net.ipv4.conf.*.rp_filter = 2`** (loose mode so replies on the secondary VLAN interface aren't silently dropped) + **`arp_ignore = 1` / `arp_announce = 2`** (prevents cross-interface ARP leakage).
     4. **`ADMIN_IFACE=wlan0`** (restricts SSH, optional Pi-hole Web UI, and `avahi-daemon` strictly to Main LAN — the Guest USB-Ethernet interface can **only** reach DNS port `53`).
     5. **`PIHOLE_WEB_BIND=local`** in [`harden_pihole.sh`](../harden_pihole.sh) (Pi-hole Web UI listens only on `127.0.0.1`, unreachable from Guest even if UFW were bypassed).
   - **Alternative 2-Pi Main-LAN redundancy:** If you later upgrade to a dedicated x86 OPNsense router, putting **both** Pis on Main LAN (Pi 5 = Primary DNS, Pi Zero 2 W = Secondary DNS) gives zero DNS leaks and zero downtime when rebooting either Pi.

> **Why not run an mDNS reflector on a dual-homed Pi behind a CenturyLink router?**
> Even if mDNS advertised the LG TV's Guest IP onto Main LAN, your phone's direct Chromecast
> connection (`8008/8009/tcp`) would still go to the CenturyLink router, which drops Main ↔ Guest
> traffic. True cross-VLAN casting requires the **router** (e.g., Pi 5 OpenWrt / OPNsense / UniFi)
> to perform both mDNS reflection and stateful one-way firewalling.

### Apple Home (HomeKit) & Chromecast Compatibility Matrix
Both **Apple Home (HomeKit)** and **Google Chromecast** rely on **mDNS (`224.0.0.251:5353/udp`)**
for discovery plus direct LAN TCP/UDP connections. Stock ISP Guest VLANs (including CenturyLink)
block Guest ↔ Main traffic and do **not** reflect mDNS across subnets, so plan placement carefully:

| Requirement | On Stock CenturyLink Router + TL-SG105 | On OpenWrt / OPNsense / UniFi Router |
|---|---|---|
| **Apple Home (Home Hub + HomeKit accessories)** | Keep your **Apple Home Hub** (Apple TV / HomePod) and HomeKit accessories on **Main LAN**. HomeKit works locally without cloud spying; putting HomeKit devices on CenturyLink Guest breaks discovery and control. | Can isolate HomeKit accessories on IoT VLAN with an **mDNS reflector** (`avahi-daemon` / UniFi mDNS) + one-way rule `Main -> IoT: Allow`, `IoT -> Main: Established/Related only`. |
| **Chromecast to LG TV (all apps + Chrome tab cast)** | Local Chromecast discovery requires phone/laptop and receiver on the **same subnet**. Putting the LG TV on CenturyLink Guest blocks discovery from Main LAN phones. | Put LG TV on **IoT VLAN** + enable **mDNS reflector** + one-way `Main -> IoT: Allow` (ports `8008-8009/tcp` + media) so phones cast *into* IoT while the LG TV cannot scan or initiate connections to Main LAN. |
| **YouTube-only casting to LG TV on Guest VLAN** | **Works across CenturyLink Guest!** Inside the LG YouTube app (`Settings → Link with TV code`), pair your phone/tablet YouTube app via TV code. YouTube pairs over the cloud, so the LG TV stays isolated on Guest while you cast YouTube from Main LAN. *(Does not cover non-YouTube Chromecast apps or Chrome desktop tab casting.)* | Works both locally (mDNS) and via TV code. |
| **Non-HomeKit, non-casting IoT** (smart plugs, vacuums, appliances, guests) | Put on **CenturyLink Guest Wi-Fi / Guest Ethernet port** immediately. | Put on **IoT VLAN** (blocked from Main LAN; DNS forced to Pi-holes). |

---

## 2. LG Smart TV Containment Playbook

Independent security research (including the September 2026 Gamers Nexus investigation into LG
webOS TVs) highlighted three distinct privacy risks on modern smart TVs:
1. **Automatic Content Recognition (ACR / "Live Plus")** fingerprinting what is on screen.
2. **Local Area Network (LAN) scanning** probing nearby phones and computers.
3. **Standby microphone / audio buffering** risks when voice features or standby wakeups remain active.

Packet audits of LG webOS also show that webOS background daemons **frequently query hardcoded
public DNS servers (such as `8.8.8.8`) directly**, bypassing DHCP-assigned Pi-hole unless the
router firewall blocks or redirects outbound port `53` and `853`.

### Tier 1 — Gold Standard: Make the TV a "Dumb Monitor" (Offline Forever)
1. **Factory reset the TV** (wipes saved Wi-Fi credentials, opt-ins, and cached telemetry).
2. **Never connect it to Wi-Fi or Ethernet** — skip network setup completely.
3. On the TV, turn off:
   - **Live Plus (ACR):** `Settings → General → System → Additional Settings → Live Plus → Off`
   - **Quick Start+:** `Settings → General → System → Additional Settings → Quick Start+ → Off` (prevents background standby wakeups)
   - **Voice Recognition / Hands-Free Voice Control:** disable in `Settings → General → AI Service`
   - **Wi-Fi / Bluetooth** (turn off if your model exposes toggles)
4. **Microphone hardware:** check the bottom bezel of the TV for a physical mic mute switch and
   turn it off. If your LG Magic Remote has a built-in microphone, avoid pairing voice features
   or use a basic IR-only LG replacement remote.
5. Plug a dedicated streaming device into HDMI for YouTube & casting:
   - **Apple TV 4K:** cleanest privacy posture, doubles as your **Apple Home Hub**, runs YouTube
     (including YouTube app casting from iOS/Android) + AirPlay. *(No Google Cast for non-YouTube apps.)*
   - **Google TV Streamer / Chromecast:** full Google Cast + YouTube without LG's ACR screen
     fingerprinting or webOS standby-mic risks (still filter with Pi-hole).

### Tier 2 — Keeping the LG TV Online for Built-in YouTube & Chromecast
1. Disable **Live Plus (ACR)**, **Quick Start+**, **Advertisement/Personalization**, and **Voice**
   in webOS settings, and flip any physical mic mute switch off.
2. Run [`harden_pihole.sh`](../harden_pihole.sh) so **HaGeZi `native.lgwebos.txt`** + **`pro.txt`**
   + **`doh.txt`** block LG ad/ACR/telemetry domains without breaking YouTube. *(If YouTube
   watch history pauses under `pro.txt`, run `sudo pihole allow s.youtube.com`.)*
3. **Network placement tradeoff:**
   - **Best today on CenturyLink if you only cast YouTube from phones/tablets:** plug the LG TV
     into the **CenturyLink Guest Ethernet port** (blocks LAN scanning completely) and pair the
     YouTube app using **Link with TV code**.
   - **If you need full Chromecast (non-YouTube apps / Chrome tabs) on stock CenturyLink:** the
     TV has to share the Main LAN until you add a VLAN-capable router (OpenWrt/OPNsense/UniFi)
     with an **mDNS reflector + one-way `Main -> IoT` firewall + outbound port 53/853 block**.
     Keep host firewalls enabled on laptops and `ADMIN_SUBNETS` / key-only SSH locked down on your Pis.

---

## 3. Router & DNS Bypass Checklist

Even on your Main LAN, devices and browsers frequently try to bypass Pi-hole:

1. **Assign a static DHCP reservation** for the Raspberry Pi on your CenturyLink router.
2. **Set DHCP Primary DNS to the Pi's IP ONLY** — do **not** put `8.8.8.8` or your ISP's DNS in
   the Secondary DNS slot! "Secondary" DNS is not a failover; clients query both simultaneously
   and will leak roughly half your lookups around Pi-hole.
3. **Close the IPv6 DNS leak:**
   - Check `Settings → IPv6` on your CenturyLink router. If IPv6 is enabled and advertises the
     ISP's IPv6 DNS servers (via SLAAC/RDNSS or DHCPv6), devices will silently bypass an IPv4-only
     Pi-hole.
   - Either configure the Pi's stable IPv6 ULA address as the LAN IPv6 DNS server, or disable IPv6
     on the LAN if you don't need it.
4. **Disable Router Remote Management & UPnP:**
   - Turn **off** WAN/Remote Admin access and **UPnP** on the CenturyLink router so IoT devices
     cannot silently punch inbound holes in your firewall.
5. **If using a router with custom firewall rules (OpenWrt / OPNsense / UniFi):**
   - Block (or DNAT-redirect to the Pi) outbound `53/udp` and `53/tcp` from every LAN/IoT host
     *except* the Raspberry Pi.
   - Block outbound `853/tcp` and `853/udp` (DoT/DoQ) from LAN/IoT hosts *except* the Pi.

---

## 4. Recommended Pi-hole v6 Configuration & HaGeZi Blocklists

After installing Pi-hole v6 and running [`setup_dns_dot.sh`](../setup_dns_dot.sh), run
[`harden_pihole.sh`](../harden_pihole.sh) to automatically apply all best-practice Pi-hole v6
settings and subscribe to curated **[HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists)**
(Pi-hole v6 natively parses Adblock `||domain^` syntax, which also covers subdomains):

| Purpose | List Configured by `harden_pihole.sh` |
|---|---|
| Core ads, trackers, telemetry | `adblock/pro.txt` *(selectable: `light`, `normal`, `pro`, `pro.plus`, `ultimate`)* |
| Malware, phishing, C2 threat feeds | `adblock/tif.mini.txt` on ≤600 MB RAM (Zero 2 W) / `adblock/tif.medium.txt` on 1+ GB RAM *(or `tif.txt` full)* |
| Fake / scam websites | `adblock/fake.txt` |
| Pop-up ads | `adblock/popupads.txt` |
| Abused / spam TLDs | `adblock/spam-tlds-adblock.txt` |
| Encrypted DNS (DoH) bypass blocking | `adblock/doh.txt` *(blocks public DoH without breaking personal VPNs; optional `doh-vpn-proxy-bypass.txt`)* |
| LG webOS smart TV trackers | `adblock/native.lgwebos.txt` *(plus optional `apple`, `winoffice`, `samsung`, `roku`, `amazon`, etc.)* |

### Key Pi-hole v6 Security & Privacy Settings Applied Automatically
- **Upstream & DNSSEC:** Wires `dns.upstreams = ["127.0.0.1#5335"]` when local Unbound DoT is running (leaving DNSSEC validation to Unbound to avoid double-validation latency/bugs).
- **Anti-leak & anti-bypass:** Enables `dns.bogusPriv`, `dns.domainNeeded`, `dns.CNAMEdeepInspect` (defeats CNAME cloaking), `dns.specialDomains.mozillaCanary` (blocks Firefox auto-DoH bypass), `dns.specialDomains.designatedResolver` (RFC 9462 DDR), and `dns.replyWhenBusy = "DROP"`.
- **Disables Pi-hole v6's built-in unauthenticated NTP:** Sets `ntp.ipv4.active = false`, `ntp.ipv6.active = false`, and `ntp.sync.active = false` so Pi-hole neither exposes UDP 123 nor fights `chrony` + authenticated NTS.
- **Unencrypted SD-card privacy:** Lowers `database.maxDBdays` to `7` (configurable down to `0`) so months of household DNS history aren't left sitting on an unencrypted SD card, and reduces SD write wear.
- **Web UI lockdown:** Binds `webserver.port` to `127.0.0.1:80,127.0.0.1:443s` (default) so the admin dashboard is only reachable over a post-quantum encrypted SSH tunnel:
  ```sh
  ssh -p <SSH_PORT> -L 8080:127.0.0.1:80 <user>@<pi-address>
  ```
  Then open `http://localhost:8080/admin` locally in your browser.

### Keeping Pi-hole Updated
`unattended-upgrades` updates Debian/Raspberry Pi OS packages (OpenSSH, OpenSSL, Unbound, chrony,
kernel), **not** Pi-hole itself. Take a Teleporter backup (`sudo pihole-FTL --teleporter`) and
periodically run:
```sh
sudo pihole -up
```

---

## 5. Post-Quantum Cryptography (PQC) Design & Verification

Following NIST's finalized PQC standards (**FIPS 203 ML-KEM**, **FIPS 204 ML-DSA**, **FIPS 205
SLH-DSA**), **NIST IR 8547**, and the **NSA's December 2026 CNSA 2.0 advisory**, the urgent threat
today is **Harvest Now, Decrypt Later (HNDL)** — recording encrypted sessions now to decrypt later
with a future quantum computer.

- **Prioritize Key Exchange today:** SSH KEX, TLS 1.3 (web browsing & DoT/DoH), and VPN tunnels.
- **256-bit symmetric crypto is already quantum-resistant:** AES-256-GCM, ChaCha20-Poly1305, and
  SHA-256/SHA-512 remain secure.
- **Signatures are lower urgency:** TLS certs, SSH login keys (`ed25519` / FIDO2 `ed25519-sk`),
  and DNSSEC protect authentication *at connection time* and are not vulnerable to retroactive
  decryption. Wait for standard Debian packages rather than compiling experimental code.

### Why Raspberry Pi OS Trixie (Debian 13) Matters
- **Debian 13 (Trixie)** ships **OpenSSH 10.0+** (`mlkem768x25519-sha256` default) and
  **OpenSSL 3.5+** (`X25519MLKEM768` RFC 10024 hybrid TLS 1.3 enabled by default).
- **Debian 12 (Bookworm)** ships OpenSSH 9.2 (pre-NIST `sntrup761x25519-sha512@openssh.com`) and
  OpenSSL 3.0 (no ML-KEM). Prefer a fresh Trixie image rather than hand-compiling OpenSSL.

### In-Place Bookworm → Trixie Upgrade Checklist (If Not Fresh-Flashing)
If you upgrade an existing Pi Zero 2 W in place instead of flashing a fresh card, keep these
verified Debian 12 → 13 gotchas in mind:
1. **Back up and run inside `tmux` with `TMPDIR=/var/tmp`:** Back up `/etc`, Pi-hole
   (`pihole-FTL --teleporter` + `gravity.db` + `pihole.toml`), `/boot/firmware/{config,cmdline}.txt`,
   and `pip freeze` for any Python virtual environments. Setting `TMPDIR=/var/tmp` keeps a 25%-RAM
   `/tmp` `tmpfs` (~105 MB on a Zero 2 W) from filling up during `full-upgrade`.
2. **LUKS `/etc/crypttab` mounts require `systemd-cryptsetup`:** Debian 13 split
   `systemd-cryptsetup` out of `systemd`. Explicitly install `systemd-cryptsetup` before rebooting
   so encrypted USB SSDs keep auto-unlocking on boot.
3. **Rebuild Python virtual environments (`3.11` → `3.13`):** Bookworm venvs break when Python 3.11
   is removed. Recreate each venv with Debian 13's `python3 -m venv` and reinstall from your saved
   `pip freeze` manifest.
4. **Enable FIPS 203 SSH ML-KEM & check `ssh.socket`:** After OpenSSH 10+ installs, prepend
   `mlkem768x25519-sha256` to `KexAlgorithms` in `/etc/ssh/sshd_config.d/00-pi-hardening.conf`
   (or re-run `harden_pi.sh`), verify `sshd -t`, and confirm `ssh.socket` stays disabled.
5. **Check `apt autoremove` for custom service modules:** For example, if `/etc/samba/smb.conf`
   uses macOS VFS extensions (`vfs objects = catia fruit streams_xattr`), make sure
   `samba-vfs-modules` stays installed (`sudo apt-get install samba-vfs-modules`).
6. **Pi-hole v6 carries across cleanly:** `pihole-FTL` v6 is statically linked and keeps running
   without recompilation; remember `pihole-FTL --config` must be run with `sudo` (non-root prints
   built-in defaults instead of `/etc/pihole/pihole.toml`).

### Verification Commands (Run Locally on Your Pi & Computer)

1. **Verify Post-Quantum SSH key exchange** (from your laptop/desktop):
   ```sh
   ssh -vv -p <SSH_PORT> <user>@<pi-address> exit 2>&1 | grep -i 'kex: algorithm'
   # Expected on Trixie + modern client: mlkem768x25519-sha256
   ```
2. **Verify Post-Quantum DoT upstream TLS 1.3** (on the Pi):
   ```sh
   openssl s_client -connect 1.1.1.1:853 -servername one.one.one.one -verify_return_error </dev/null 2>&1 \
     | grep -iE 'Protocol|Peer Temp Key|Negotiated TLS1\.3 group'
   # Expected on Trixie (OpenSSL 3.5+): X25519MLKEM768
   ```
3. **Verify authenticated NTS time sync** (on the Pi — prevents NTP rollback attacks against DNSSEC/TLS):
   ```sh
   chronyc -N sources
   chronyc -N authdata
   # Expected: Mode = NTS, NAK = 0, Cookies > 0
   ```
4. **Verify your browser negotiates Post-Quantum TLS:**
   - Open Chrome/Firefox/Brave DevTools → **Security** tab on a modern site (e.g. `https://cloudflare.com`).
   - Confirm key exchange shows **`X25519MLKEM768`** (and enable **Encrypted Client Hello / ECH**
     where supported).

---

## 6. Honest Limits: What Pi-hole + DNS Cannot Hide

Even a fully hardened Pi-hole + Post-Quantum DoT setup **only** protects DNS resolution and
blocks known tracker domains:
- **Your ISP still sees destination IP addresses** and (without ECH) TLS SNI hostnames.
- **Websites still see your household IP address**, cookies, accounts, and browser fingerprint.

For strong browsing privacy on your Human LAN, layer all three:
1. **Network layer (this repo):** Hardened Pi + Pi-hole + Post-Quantum DoT + Guest/IoT isolation.
2. **Browser layer:** Firefox / LibreWolf / Mullvad Browser (or Brave) + **uBlock Origin** +
   strict tracking protection + automatic updates (for `X25519MLKEM768` + ECH).
3. **Transport layer (when hiding destinations from your ISP):** A reputable no-log VPN with
   post-quantum key exchange (e.g., **Mullvad VPN** with quantum-resistant WireGuard tunnels), or
   **Tor Browser** for high-anonymity browsing.
