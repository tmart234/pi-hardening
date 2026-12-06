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
- Want full inter-VLAN firewalling (`IoT -> Pi:53 ONLY`), mandatory DNS redirection (killing hardcoded `8.8.8.8` / port `853`), and router-level VPN? Put the CenturyLink modem in **Transparent Bridge Mode** and add an **OpenWrt**, **OPNsense**, or **UniFi** router (which then pairs with a smart switch over a single 802.1Q trunk cable).

---

## 2. LG Smart TV Containment Playbook

Independent security research (including the September 2026 Gamers Nexus investigation into LG
webOS TVs) highlighted three distinct privacy risks on modern smart TVs:
1. **Automatic Content Recognition (ACR / "Live Plus")** fingerprinting what is on screen.
2. **Local Area Network (LAN) scanning** probing nearby phones and computers.
3. **Standby microphone / audio buffering** risks when voice features or standby wakeups remain active.

Note: **Pi-hole cannot stop LAN scanning or local recording**, and anything buffered while offline
can only leave the house if the TV later reconnects to a network.

### Tier 1 — Gold Standard: Make the TV a "Dumb Monitor" (Offline Forever)
1. **Factory reset the TV** (wipes saved Wi-Fi credentials, opt-ins, and cached telemetry).
2. **Never connect it to Wi-Fi or Ethernet** — skip network setup completely.
3. On the TV, turn off:
   - **Live Plus (ACR):** `Settings → General → System → Additional Settings → Live Plus → Off`
   - **Quick Start+:** `Settings → General → System → Additional Settings → Quick Start+ → Off` (prevents background standby wakeups)
   - **Voice Recognition / Hands-Free Voice Control:** disable in `Settings → General → AI Service`
   - **Wi-Fi / Bluetooth** (turn off if your model exposes toggles)
4. **Microphone hardware:** check the bottom bezel of the TV for a physical mic mute switch and
   turn it off. If your LG Magic Remote has a built-in microphone, either remove/avoid pairing
   voice features or use a basic IR-only LG replacement remote.
5. Plug in a dedicated streaming box over HDMI (an **Apple TV 4K** has the cleanest privacy
   posture among mainstream streaming boxes, or use a Linux mini-PC/HTPC).

### Tier 2 — If the LG TV Must Stay Online
1. Connect it **only** to the **CenturyLink Guest Ethernet port** or **Guest Wi-Fi** (never Main LAN).
2. Disable **Live Plus (ACR)**, **Quick Start+**, **Advertisement/Personalization**, and **Voice**
   in webOS settings (as above).
3. If Guest DNS passes through Pi-hole, add **HaGeZi's LG webOS Native Tracker blocklist** (Section 4).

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
