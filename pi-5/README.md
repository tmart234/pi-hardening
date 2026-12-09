# Raspberry Pi 5 — All-in-One OpenWrt 25.12 Privacy Router & DNS Blocker

Turn a single **Raspberry Pi 5** running **OpenWrt 25.12** into a complete perimeter firewall, 802.1Q VLAN router, network-wide DNS ad/tracker blocker, and encrypted upstream DNS resolver — **no second Pi or Pi-hole required**, and **$0 in ongoing fees**.

Everything runs directly on the Pi 5:
- **True 802.1Q VLAN isolation** (`Main` VLAN 10 vs. `IoT` VLAN 20) — **zero** `IoT -> Main` firewall pinholes (not even port 53, since DNS lives right on the router's gateway!).
- **Built-in DNS blocking & encrypted upstream** (selectable via `DNS_STACK`):
  - **`adguardhome` (default):** AdGuard Home on port 53 (bound strictly to loopback + Main LAN + IoT VLAN — never WAN) with curated **[HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists)** (Multi PRO, full Threat Intelligence Feeds effortlessly on 4–8 GB RAM, Fake/Scam, Pop-Ups, Spam TLDs, DoH Bypass, LG webOS trackers), CNAME cloaking inspection, encrypted DoT/DoH upstream (Cloudflare / Quad9 / AdGuard), `dnsmasq` on port 54 for `.lan` local hostnames, and an SSH-tunnel-only web UI by default.
  - **`adblock-fast`:** Minimal, LuCI-native OpenWrt stack using `dnsmasq` + `adblock-fast` (HaGeZi lists with TLS verification enforced) + `https-dns-proxy` encrypted DoH upstream.
- **Forced DNS enforcement with zero hairpin NAT** — hardcoded `8.8.8.8:53` queries from LG webOS or any LAN/IoT device are transparently hijacked directly to the router's port 53 (preserving real client IPs), and outbound DoT (`853`) and IPv6 DNS leaks are blocked.
- **Seamless Apple Home (HomeKit) & Chromecast across VLANs** — a scoped Avahi mDNS reflector (`Main <-> IoT` only, never WAN) + one-way stateful `Main -> IoT` firewall lets Main LAN phones and your Apple Home Hub cast to the LG TV and control IoT accessories while IoT cannot scan or reach Main LAN.
- **Post-Quantum & Authenticated Time end-to-end** — PQ SSH KEX (Dropbear 2025.89 `sntrup761` or optional OpenSSH `mlkem768x25519-sha256`), OpenSSL 3.5 / Go PQ TLS 1.3 (`X25519MLKEM768`), HTTPS LuCI, and RFC 8915 authenticated NTS (`chrony-nts`).

---

## 1. All-in-One Pi 5 Topology

```text
                        [ Internet / CenturyLink ]
                                    |
                   +---------------------------------+
                   |  CenturyLink Modem / ONT        |
                   |  (Transparent Bridge Mode)      |
                   +----------------+----------------+
                                    |  WAN (DHCP or PPPoE; optional VLAN 201)
                  +-----------------+-----------------+
                  |  Raspberry Pi 5 (Single Device)   |
                  |  OpenWrt 25.12 All-in-One Router  |
                  |  eth1 (USB3/PCIe) = WAN           |
                  |  eth0 (Built-in GbE) = LAN        |
                  |   - VLAN 10 (untagged): Main (192.168.10.1/24)
                  |   - VLAN 20 (tagged):   IoT  (192.168.20.1/24)
                  |  Built-in DNS:                    |
                  |   - AdGuard Home (default): HaGeZi + DoT/DoH
                  |   - or adblock-fast + https-dns-proxy (DoH)
                  |  Firewall4: ZERO IoT -> Main pinholes
                  |  Avahi mDNS Reflector (Main <-> IoT only)
                  |  chrony-nts (RFC 8915) + PQ SSH + HTTPS LuCI
                  +-----------------+-----------------+
                                    |
      +-----------------------------+-----------------------------+
      | Phase 1 (Today: TL-SG105)                                 | Phase 2 (Smart Switch + VLAN AP)
      | eth0 (VLAN 10 untagged) -> TL-SG105 dumb switch           | eth0 (trunk) -> 8-port Smart Switch (P1)
      |   -> Desktop / AP in Bridge/AP mode                       |   -> P2-P4 (VLAN 10): Humans, Apple Home Hub
      |   (All devices on Main LAN, full DNS filtering live)      |   -> P5-P7 (VLAN 20): LG TV, wired IoT
      |                                                           |   -> P8 (Trunk): VLAN-capable Wi-Fi AP
      |                                                           |        Main SSID = VLAN 10 | IoT SSID = VLAN 20
```

### Hardware Notes
- **Pi 5 WAN interface (`eth1`):** Use a **USB 3.0 to Gigabit Ethernet adapter** based on a **Realtek RTL8153** chipset (~$12–$15, driver `kmod-usb-net-rtl8152`, very reliable on OpenWrt) or a **PCIe 2.5GbE HAT** (~$25–$40). *(Avoid newer `AX88179B` USB dongles, which have had kernel driver binding quirks on OpenWrt 25.12.)*
- **Smart Switch placement (Phase 2):** Any budget 802.1Q switch (e.g., TP-Link TL-SG108E or Netgear GS308E, ~$25–$35) works great **strictly behind the Pi 5 LAN port (`eth0`)**. Never put a budget Easy Smart switch on the **WAN** side (router-on-a-stick), as older TP-Link Easy Smart switches expose their discovery/management protocol on all ports.
- **Wi-Fi Access Point:** The Pi 5's tiny onboard Wi-Fi chip is not designed to serve a whole house. For Phase 1, put an existing router/AP in **AP/Bridge mode** on Main LAN; for Phase 2, use any **VLAN-capable AP** (e.g., an OpenWrt-flashed AP, TP-Link Omada EAP, or UniFi AP running in local/standalone mode) so one AP broadcasts both `Main` (VLAN 10) and `IoT` (VLAN 20).

---

## 2. Step 1 — Build & Flash OpenWrt 25.12 for the Raspberry Pi 5

1. *(Recommended once)* Update the Pi 5's bootloader EEPROM via Raspberry Pi Imager (`Misc utility images → Bootloader`) so USB power delivery and PCIe/boot fixes are current.
2. Open the **[OpenWrt Firmware Selector](https://firmware-selector.openwrt.org/)**:
   - Select **OpenWrt 25.12.x** (latest stable `25.12` service release).
   - Search for **Raspberry Pi 5** (`bcm27xx/bcm2712`).
3. Click **"Customize installed packages"** and append the package list matching your chosen `DNS_STACK` **before** clicking *Request Build* (baking them into the image ensures your USB-Ethernet WAN and DNS stack work on first boot):

   **Default — AdGuard Home all-in-one (`DNS_STACK=adguardhome`):**
   ```text
   kmod-usb-net-rtl8152 kmod-usb-net-asix-ax88179 kmod-usb-net-cdc-ether luci-ssl avahi-nodbus-daemon chrony-nts ca-bundle adguardhome owut
   ```

   **Alternative — Native OpenWrt (`DNS_STACK=adblock-fast`):**
   ```text
   kmod-usb-net-rtl8152 kmod-usb-net-asix-ax88179 kmod-usb-net-cdc-ether luci-ssl avahi-nodbus-daemon chrony-nts ca-bundle curl adblock-fast luci-app-adblock-fast https-dns-proxy luci-app-https-dns-proxy owut
   ```

   *(Optional extras you can also bake in: `luci-app-sqm`, `kmod-wireguard wireguard-tools luci-proto-wireguard`, or `openssh-server openssh-sftp-server`.)*
4. Download the **`squashfs-factory.img.gz`** image (SquashFS supports OpenWrt Failsafe Mode and clean `owut` Attended Sysupgrade rollbacks) and flash it to a microSD card using Raspberry Pi Imager (*Use custom*) or `dd`.

---

## 3. Step 2 — Stage the Pi 5 Offline (Zero Household Downtime)

Do all configuration **before** touching your working CenturyLink router:

1. Boot the Pi 5 with the OpenWrt SD card.
2. Connect your laptop directly to the Pi 5's built-in Gigabit port (`eth0`). Your laptop gets a `192.168.1.x` lease; OpenWrt is at `192.168.1.1`.
3. Plug the Pi 5's USB-Ethernet/PCIe WAN port (`eth1`) into a free LAN port on your existing router temporarily (gives the Pi 5 internet access while staging).
4. Set a strong root password and install your SSH public key:
   ```sh
   ssh root@192.168.1.1 'passwd'
   ssh-copy-id root@192.168.1.1
   ssh root@192.168.1.1   # verify passwordless key login works
   ```

---

## 4. Step 3 — Run `setup_openwrt_pi5.sh` on the Pi 5

Copy the script from your computer and run it interactively:

```sh
# From your computer (inside this repo):
scp pi-5/setup_openwrt_pi5.sh root@192.168.1.1:/root/

# On the Pi 5 (OpenWrt shell):
sh /root/setup_openwrt_pi5.sh
```

Or run non-interactively (switching LAN to `192.168.10.1` to avoid colliding with CenturyLink's `192.168.0.1` bridge UI):

```sh
# Option A (Default): All-in-One with AdGuard Home + HaGeZi (PRO + Full TIF + LG webOS) + Cloudflare DoT/DoH
LAN_IP=192.168.10.1 \
IOT_IP=192.168.20.1 \
DNS_STACK=adguardhome \
DNS_UPSTREAM=cloudflare \
WAN_PROTO=dhcp \
sh /root/setup_openwrt_pi5.sh -y

# Option B: All-in-One with native OpenWrt adblock-fast + https-dns-proxy (DoH)
LAN_IP=192.168.10.1 \
IOT_IP=192.168.20.1 \
DNS_STACK=adblock-fast \
DNS_UPSTREAM=cloudflare \
WAN_PROTO=dhcp \
sh /root/setup_openwrt_pi5.sh -y
```

> **Note when changing `LAN_IP` (`192.168.1.1` → `192.168.10.1`):**
> Your SSH session will disconnect at Step 10 when OpenWrt reloads the network. Renew your laptop's DHCP lease and reconnect to `ssh root@192.168.10.1` (and `https://192.168.10.1` for LuCI).

### Accessing the AdGuard Home Dashboard (SSH Tunnel)
By default (`ADGUARD_WEB_BIND=local`), AdGuard Home's admin UI binds strictly to `127.0.0.1:8080` so it is never exposed over plaintext HTTP on the LAN:
```sh
ssh -L 8080:127.0.0.1:8080 root@192.168.10.1
# Open http://localhost:8080 in your browser
```
*(If you prefer direct Main LAN access with `ADGUARD_WEB_BIND=lan`, generate a bcrypt password hash on your computer with `htpasswd -B -C 10 -n -b admin 'YourStrongPassword'` and pass `ADGUARD_PASS_HASH='$2y$10$...'`.)*

> **Query Log Privacy & SD-Card Wear:** On OpenWrt, AdGuard Home's default working directory (`/var/lib/adguardhome`) lives in RAM (`tmpfs`). With 7-day retention (`ADGUARD_QUERYLOG_INTERVAL=168h`), logs consume ~50 MB out of your Pi 5's 4–8 GB RAM, cause **zero SD-card write wear**, and automatically clear on reboot.

---

### `setup_openwrt_pi5.sh` Environment Variables

#### Network & VLANs
| Variable | Default | Meaning |
|---|---|---|
| `LAN_DEV` | `eth0` | Built-in Pi 5 Gigabit Ethernet (carries untagged Main VLAN + tagged IoT VLAN) |
| `WAN_DEV` | `eth1` | Dedicated WAN NIC (USB3-GbE or PCIe NIC) |
| `WAN_PROTO` | `keep` | `keep` (leave WAN untouched), `dhcp`, or `pppoe` |
| `WAN_VLAN` | *(none)* | Optional WAN 802.1Q VLAN tag (e.g. `201` for CenturyLink Fiber) |
| `WAN_DNS` | `1.1.1.1 9.9.9.9` | Fallback WAN DNS (`peerdns=0` avoids leaking queries to ISP DNS) |
| `LAN_IP` | current LAN IP | Main / Humans LAN gateway IP (recommended: `192.168.10.1`) |
| `ENABLE_IOT_VLAN` | `yes` | Create isolated IoT VLAN (`yes` / `no`) |
| `MAIN_VLAN_ID` / `IOT_VLAN_ID` | `10` / `20` | Main (untagged PVID) and IoT (tagged 802.1Q) VLAN IDs on `br-lan` |
| `IOT_IP` | `192.168.20.1` | IoT VLAN gateway IP (`/24`) |
| `IOT_ALLOW_WAN` | `yes` | Allow IoT outbound internet (required for LG TV YouTube) |
| `ENABLE_MDNS_REFLECTOR` | `yes` | Scoped `avahi-nodbus-daemon` reflecting strictly `Main <-> IoT` (never WAN) |

#### Built-in DNS Blocking & Encrypted Upstream
| Variable | Default | Meaning |
|---|---|---|
| `DNS_STACK` | `adguardhome` | `adguardhome` (recommended full dashboard + CNAME blocking + DoT/DoH), `adblock-fast` (native `dnsmasq` + `https-dns-proxy` DoH), or `none` |
| `DNS_UPSTREAM` | `cloudflare` | Encrypted upstream: `cloudflare` (PQ TLS 1.3), `quad9` (Swiss no-log), or `adguard` (unfiltered) |
| `HAGEZI_TIER` | `pro` | HaGeZi core list: `light`, `normal`, `pro`, `pro.plus`, or `ultimate` |
| `HAGEZI_TIF_TIER` | `full` (AGH) / `medium` (`adblock-fast`) | HaGeZi Threat Intelligence Feeds: `full`, `medium`, `mini`, or `none` |
| `HAGEZI_DOH_MODE` | `doh` | Bypass blocking: `doh` (keeps personal VPNs working), `doh-vpn`, or `none` |
| `ADD_HAGEZI_FAKE` / `ADD_HAGEZI_POPUP` | `yes` / `yes` | HaGeZi Fake/Scam and Pop-Up Ads lists |
| `ADD_HAGEZI_SPAM_TLDS` | `yes` (AGH) / `no` (`adblock-fast`) | HaGeZi Abused/Spam TLDs list |
| `ADD_HAGEZI_HOSTER` / `ADD_HAGEZI_DYNDNS` | `no` / `no` | Stricter Badware Hosters / Abused Dynamic DNS lists |
| `ADD_NATIVE_LG` | `yes` | HaGeZi LG webOS Smart TV tracker list |
| `EXTRA_NATIVE_TRACKERS` | *(none)* | Extra native lists: `apple amazon huawei oppo-realme roku samsung tiktok vivo winoffice xiaomi` |
| `BLOCK_ICLOUD_PRIVATE_RELAY` | `no` | `yes` blocks Apple iCloud Private Relay so Safari uses router filtering |
| `DISABLE_IPV6_DNS_LEAK` | `yes` | Disables SLAAC/DHCPv6 DNS announcements and blocks client outbound IPv6 port `53`/`853` |
| `ADGUARD_WEB_BIND` | `local` | `local` (`127.0.0.1` SSH tunnel only) or `lan` (`${LAN_IP}`) |
| `ADGUARD_WEB_PORT` | `8080` | AdGuard Home web UI port (avoids LuCI `80`/`443`) |
| `ADGUARD_USER` / `ADGUARD_PASS_HASH` | `admin` / *(empty)* | Optional bcrypt password hash (`$2y$10$...`) for AdGuard Home web UI |
| `ADGUARD_QUERYLOG_INTERVAL` | `168h` | AdGuard Home RAM query log retention (`1h`–`8760h`) |
| `INSTALL_ADBLOCK_LUCI` | `yes` | Install `luci-app-adblock-fast` + `luci-app-https-dns-proxy` when `DNS_STACK=adblock-fast` |

#### System & Hardening
| Variable | Default | Meaning |
|---|---|---|
| `SSH_PORT` | `22` | SSH port (bound strictly to Main LAN) |
| `INSTALL_OPENSSH` | `no` | `no` keeps Dropbear 2025.89 (PQ `sntrup761`); `yes` installs OpenSSH (`mlkem768x25519-sha256`) |
| `ENABLE_LUCI_HTTPS` | `yes` | Installs `luci-ssl` and forces HTTP→HTTPS redirect |
| `LUCI_BIND` | `lan` | `lan` (`https://<LAN_IP>`) or `local` (`127.0.0.1` SSH tunnel only) |
| `ENABLE_CHRONY_NTS` | `yes` | Replaces BusyBox `sysntpd` with authenticated RFC 8915 `chrony-nts` |
| `INSTALL_USB_NIC_DRIVERS` | `no` | Installs `rtl8152`, `ax88179`, `cdc-ether` kernel modules |
| `INSTALL_SQM` / `INSTALL_WIREGUARD` | `no` / `no` | Optional SQM/CAKE QoS (`luci-app-sqm`) and WireGuard packages |

---

## 5. Step 4 — Cut Over CenturyLink to Transparent Bridge Mode

Before switching your CenturyLink modem/gateway to Transparent Bridge Mode:
1. Check your CenturyLink admin panel (`http://192.168.0.1` → *WAN Settings*) and write down:
   - **Connection type:** `PPPoE` (classic CenturyLink fiber/DSL — note your PPPoE username/password) or `IPoE / DHCP` (newer Quantum Fiber).
   - **VLAN tagging:** Whether CenturyLink uses **VLAN 201** on the WAN port (and whether the CenturyLink modem/ONT keeps tagging VLAN 201 in Bridge Mode or passes VLAN 201 untagged/tagged to the Pi 5).
2. Enable **Transparent Bridge Mode** on the CenturyLink gateway (and disable its Wi-Fi radios if using a separate AP).
3. Plug the Pi 5's `eth1` (WAN) directly into the CenturyLink bridge port (or directly into the fiber ONT if using VLAN 201 on the Pi 5).
4. If your line requires PPPoE + VLAN 201, re-run with WAN parameters:
   ```sh
   WAN_PROTO=pppoe WAN_VLAN=201 sh /root/setup_openwrt_pi5.sh
   ```
   *(Or `WAN_PROTO=dhcp WAN_VLAN=201` for Quantum Fiber IPoE with VLAN 201.)*

---

## 6. Step 5 — Smart Switch & VLAN AP Port Map (Phase 2)

Because `setup_openwrt_pi5.sh` configures `eth0` with **VLAN 10 untagged (PVID)** and **VLAN 20 tagged**, you can start with your existing **TL-SG105 dumb switch** on Day 1 (everything plugged in lands on Main VLAN 10 with full DNS filtering) and drop in an 8-port Smart Switch + VLAN AP whenever you're ready with **zero changes required on the Pi 5**:

| Smart Switch Port | Connects To | VLAN 10 (Main) | VLAN 20 (IoT) | PVID |
|---|---|---|---|---|
| **Port 1 (Trunk)** | Raspberry Pi 5 `eth0` | Untagged | **Tagged** | `10` |
| **Ports 2–4** | Desktops / Apple TV (Home Hub) | Untagged | Not Member | `10` |
| **Ports 5–7** | **LG Smart TV** / Wired IoT | Not Member | Untagged | `20` |
| **Port 8 (Trunk)** | VLAN-capable Wi-Fi AP (`Main`=V10, `IoT`=V20) | Untagged | **Tagged** | `10` |

### Device Placement for Apple Home + Chromecast + LG TV YouTube
- **Main VLAN 10 (`192.168.10.0/24`):** Phones, laptops, desktops, and your **Apple Home Hub** (Apple TV / HomePod).
- **IoT VLAN 20 (`192.168.20.0/24`):** **LG Smart TV**, HomeKit accessories (smart plugs/bulbs), smart speakers, cameras, appliances, and guest Wi-Fi devices.
- **How casting & HomeKit work securely:** Avahi on the Pi 5 reflects mDNS (`_googlecast._tcp`, `_hap._tcp`, `_airplay._tcp`) between `br-lan.10` and `br-lan.20`. When your phone or Home Hub on Main taps Cast or toggles a light, OpenWrt allows the new connection `Main -> IoT` and conntrack returns the replies — while any scan or unsolicited connection *from* the LG TV *to* Main is completely blocked (zero `IoT -> Main` rules exist).

---

## 7. Step 6 — Verification Checklist

Run these checks once the Pi 5 is online to prove every security and privacy control is active:

1. **Prove LG TV hardcoded `8.8.8.8` is hijacked and blocked locally (from any device on Main or IoT):**
   ```sh
   dig @8.8.8.8 lgsmartad.com +short
   # Expected: 0.0.0.0  (hijacked to Pi 5 port 53 and blocked by HaGeZi native.lgwebos.txt!)
   ```
   If using AdGuard Home, open the Query Log (`ssh -L 8080:127.0.0.1:8080 root@192.168.10.1` → `http://localhost:8080`) and confirm the query shows the device's **real IP and `.lan` hostname**.

2. **Prove IoT has ZERO access to Main LAN or router admin ports (from a device on IoT VLAN 20):**
   ```sh
   ping -c 2 192.168.10.1       # router Main IP -> blocked
   ping -c 2 <main-laptop-ip>   # any Main LAN host -> blocked
   nc -zv -w 2 192.168.20.1 22  # router SSH -> rejected
   nc -zv -w 2 192.168.20.1 443 # router LuCI -> rejected
   ```

3. **Prove outbound DoT (`853`) bypass is blocked on clients, while the Pi 5 resolves upstream encrypted:**
   ```sh
   # On a laptop or IoT device (should FAIL / be rejected):
   openssl s_client -connect 1.1.1.1:853 </dev/null

   # On the Pi 5 (check AdGuard Home or https-dns-proxy logs):
   logread -e AdGuardHome | tail -n 15
   # Or for DNS_STACK=adblock-fast:
   /etc/init.d/adblock-fast status && /etc/init.d/https-dns-proxy status
   ```

4. **Verify Post-Quantum SSH KEX, Authenticated NTS, and Scoped Avahi:**
   ```sh
   # From your laptop:
   ssh -vv root@192.168.10.1 exit 2>&1 | grep -i 'kex: algorithm'
   # Expected: sntrup761x25519-sha512 (Dropbear 2025.89) or mlkem768x25519-sha256 (OpenSSH)

   # On the Pi 5:
   chronyc sources && chronyc authdata   # Mode = NTS, Cookies > 0
   logread | grep -i avahi               # Joining mDNS ONLY on br-lan.10 and br-lan.20 (NOT wan!)
   ```

5. **Verify Apple Home + Chromecast + LG TV YouTube:**
   - Open YouTube on the LG TV (IoT VLAN 20) → plays normally with LG ACR/telemetry blocked. *(If YouTube watch history pauses under HaGeZi PRO, add `@@||s.youtube.com^` in AdGuard Home User Rules or allow `s.youtube.com` in `adblock-fast`.)*
   - Open Apple Home and YouTube/Chromecast on your phone (Main VLAN 10) → LG TV and HomeKit accessories appear and respond normally.

---

## 8. Maintenance & Upgrades

OpenWrt supports only the current major release series, so stay current on `25.12.x` service releases and future major releases using **Attended Sysupgrade (`owut`)**, which preserves your installed packages (`adguardhome` / `adblock-fast` / `https-dns-proxy` / `chrony-nts` / `avahi-nodbus-daemon`) and `/etc/sysupgrade.conf` files automatically:

```sh
# On the Pi 5:
sysupgrade -b /tmp/openwrt-backup-$(date +%F).tar.gz   # copy off the router first!
owut check
owut upgrade
```

*(Never run a stock factory/sysupgrade image without `owut` or Firmware Selector custom packages, or your extra DNS packages will be wiped on upgrade!)*
