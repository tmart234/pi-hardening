# Raspberry Pi 5 (OpenWrt 25.12) + Pi Zero 2 W (Pi-hole) Dual-Pi Playbook

This guide walks through turning your spare **Raspberry Pi 5** into a hardened **OpenWrt 25.12**
router/firewall paired with your **Raspberry Pi Zero 2 W** running **Pi-hole v6 + Post-Quantum
Unbound DoT**.

Together, the two Pis solve every limitation of a stock ISP router for **$0 in ongoing fees**:
- **True VLAN isolation** (`Main` VLAN 10 vs. `IoT` VLAN 20) — your LG Smart TV and IoT devices
  cannot scan laptops, phones, or SSH/Admin ports on your Main LAN.
- **Forced DNS enforcement** — LG webOS hardcoded `8.8.8.8:53` queries are transparently DNAT-redirected
  to your Pi Zero 2 W Pi-hole (preserving real IoT device IPs in query logs), and outbound DoT (`853`)
  and IPv6 DNS leaks are blocked.
- **Seamless Apple Home (HomeKit) & Chromecast across VLANs** — a scoped Avahi mDNS reflector
  (`Main <-> IoT` only, never WAN) + one-way stateful `Main -> IoT` firewall lets Main LAN phones
  and your Apple Home Hub cast to the LG TV and control IoT accessories while IoT cannot initiate
  connections back into Main LAN.
- **Post-Quantum & Authenticated Time end-to-end** — PQ SSH KEX on both Pis, `X25519MLKEM768` DoT
  upstream on the Pi Zero 2 W, and RFC 8915 authenticated NTS (`chrony`) on both Pis.

---

## 1. Target Dual-Pi Topology

```text
                        [ Internet / CenturyLink ]
                                    |
                   +---------------------------------+
                   |  CenturyLink Modem / ONT        |
                   |  (Transparent Bridge Mode)      |
                   +----------------+----------------+
                                    |  WAN (DHCP or PPPoE; optional VLAN 201)
                      +-------------+-------------+
                      |  Raspberry Pi 5           |
                      |  OpenWrt 25.12 Router     |
                      |  eth1 (USB3/PCIe) = WAN   |
                      |  eth0 (Built-in GbE) = LAN|
                      |   - VLAN 10 (untagged): Main (192.168.10.1/24)
                      |   - VLAN 20 (tagged):   IoT  (192.168.20.1/24)
                      +-------------+-------------+
                                    |
      +-----------------------------+-----------------------------+
      | Phase 1 (Today: TL-SG105)                                 | Phase 2 (Smart Switch + VLAN AP)
      | eth0 (VLAN 10 untagged) -> TL-SG105 dumb switch           | eth0 (trunk) -> 8-port Smart Switch (P1)
      |   -> Pi Zero 2 W (192.168.10.2, single-homed)             |   -> P2-P4 (VLAN 10): Pi Zero 2 W, Humans, Home Hub
      |   -> Desktop / AP in Bridge/AP mode                       |   -> P5-P7 (VLAN 20): LG TV, wired IoT
      |                                                           |   -> P8 (Trunk): VLAN-capable Wi-Fi AP
      |                                                           |        Main SSID = VLAN 10 | IoT SSID = VLAN 20
      v
+----------------------------------------+
| Raspberry Pi Zero 2 W (192.168.10.2)   |
| Single-homed on Main LAN (NO dual-home)|
|  - harden_pi.sh (PQ SSH, UFW, NTS)     |
|  - setup_dns_dot.sh (Unbound PQ DoT)   |
|  - harden_pihole.sh (HaGeZi + LG list) |
+----------------------------------------+
```

### Hardware Notes
- **Pi 5 WAN interface (`eth1`):** Use a **USB 3.0 to Gigabit Ethernet adapter** based on a
  **Realtek RTL8153** chipset (~$12–$15, driver `kmod-usb-net-rtl8152`, very reliable on OpenWrt)
  or a **PCIe 2.5GbE HAT** (~$25–$40). *(Avoid newer `AX88179B` USB dongles, which have had
  kernel driver binding quirks on OpenWrt 25.12.)*
- **Pi Zero 2 W:** Now that the Pi 5 handles inter-VLAN routing and firewalling, **remove
  dual-homing** from the Pi Zero 2 W and keep it cleanly **single-homed on Main LAN (`192.168.10.2`)**
  (wired via USB-Ethernet on the Main LAN switch if you have a second dongle, or over Main Wi-Fi).
- **Smart Switch placement (Phase 2):** Any budget 802.1Q switch (e.g., TP-Link TL-SG108E or
  Netgear GS308E, ~$25–$35) works great **strictly behind the Pi 5 LAN port (`eth0`)**. Never put
  a budget Easy Smart switch on the **WAN** side (router-on-a-stick), as older TP-Link Easy Smart
  switches expose their discovery/management protocol on all ports.
- **Wi-Fi Access Point:** The Pi 5's tiny onboard Wi-Fi chip is not designed to serve a whole house.
  For Phase 1 you can put an existing router/AP in **AP/Bridge mode** on Main LAN; for Phase 2,
  use any **VLAN-capable AP** (e.g., an OpenWrt-flashed AP, TP-Link Omada EAP, or UniFi AP running
  in local/standalone mode) so one AP broadcasts both `Main` (VLAN 10) and `IoT` (VLAN 20).

---

## 2. Step 1 — Build & Flash OpenWrt 25.12 for the Raspberry Pi 5

1. *(Recommended once)* Update the Pi 5's bootloader EEPROM via Raspberry Pi Imager
   (`Misc utility images → Bootloader`) so USB power delivery and PCIe/boot fixes are current.
2. Open the **[OpenWrt Firmware Selector](https://firmware-selector.openwrt.org/)**:
   - Select **OpenWrt 25.12.x** (latest stable `25.12` service release).
   - Search for **Raspberry Pi 5** (`bcm27xx/bcm2712`).
3. Click **"Customize installed packages"** and append the following packages **before** clicking
   *Request Build* (baking them into the image guarantees your USB-Ethernet WAN works on first boot
   and avoids needing internet just to install drivers):
   ```text
   kmod-usb-net-rtl8152 kmod-usb-net-asix-ax88179 kmod-usb-net-cdc-ether luci-ssl avahi-nodbus-daemon chrony-nts ca-bundle owut
   ```
   *(Optional extras you can also bake in: `luci-app-sqm`, `kmod-wireguard wireguard-tools luci-proto-wireguard`, or `openssh-server openssh-sftp-server`.)*
4. Download the **`squashfs-factory.img.gz`** image (SquashFS supports OpenWrt Failsafe Mode and
   clean `owut` Attended Sysupgrade rollbacks) and flash it to a microSD card using Raspberry Pi
   Imager (*Use custom*) or `dd`.

---

## 3. Step 2 — Stage the Pi 5 Offline (Zero Household Downtime)

Do all configuration **before** touching your working CenturyLink router:

1. Boot the Pi 5 with the OpenWrt SD card.
2. Connect your laptop directly to the Pi 5's built-in Gigabit port (`eth0`). Your laptop gets a
   `192.168.1.x` lease; OpenWrt is at `192.168.1.1`.
3. Plug the Pi 5's USB-Ethernet/PCIe WAN port (`eth1`) into a free LAN port on your existing
   CenturyLink router temporarily (gives the Pi 5 internet access while staging).
4. Set a strong root password and install your SSH public key:
   ```sh
   ssh root@192.168.1.1 'passwd'
   ssh-copy-id root@192.168.1.1
   ssh root@192.168.1.1   # verify passwordless key login works
   ```

---

## 4. Step 3 — Run `openwrt/setup_openwrt_pi5.sh` on the Pi 5

Copy the script from your computer (or fetch it directly on the Pi 5) and run it:

```sh
# From your computer:
scp openwrt/setup_openwrt_pi5.sh root@192.168.1.1:/root/

# On the Pi 5 (OpenWrt shell):
sh /root/setup_openwrt_pi5.sh
```

Or run non-interactively (example switching LAN to `192.168.10.1` to avoid colliding with
CenturyLink's `192.168.0.1` bridge UI, with Pi Zero 2 W reserved at `192.168.10.2`):

```sh
LAN_IP=192.168.10.1 \
IOT_IP=192.168.20.1 \
PIHOLE_IP=192.168.10.2 \
PIHOLE_MAC=aa:bb:cc:dd:ee:ff \
WAN_PROTO=dhcp \
sh /root/setup_openwrt_pi5.sh -y
```

> **Note when changing `LAN_IP` (`192.168.1.1` → `192.168.10.1`):**
> Your SSH session will disconnect at Step 10 when OpenWrt reloads the network. Renew your laptop's
> DHCP lease and reconnect to `ssh root@192.168.10.1` (and `https://192.168.10.1` for LuCI).

### `setup_openwrt_pi5.sh` Environment Variables

| Variable | Default | Meaning |
|---|---|---|
| `LAN_DEV` | `eth0` | Built-in Pi 5 Gigabit Ethernet (carries untagged Main VLAN + tagged IoT VLAN) |
| `WAN_DEV` | `eth1` | Dedicated WAN NIC (USB3-GbE or PCIe NIC) |
| `WAN_PROTO` | `keep` | `keep` (leave WAN untouched), `dhcp`, or `pppoe` |
| `WAN_VLAN` | *(none)* | Optional WAN 802.1Q VLAN tag (e.g. `201` for CenturyLink Fiber) |
| `WAN_DNS` | `1.1.1.1 9.9.9.9` | Router's own upstream DNS (`peerdns=0` avoids leaking router queries to ISP DNS) |
| `LAN_IP` | current LAN IP | Main / Humans LAN gateway IP (recommended: `192.168.10.1`) |
| `ENABLE_IOT_VLAN` | `yes` | Create isolated IoT VLAN (`yes` / `no`) |
| `MAIN_VLAN_ID` / `IOT_VLAN_ID` | `10` / `20` | Main (untagged PVID) and IoT (tagged 802.1Q) VLAN IDs on `br-lan` |
| `IOT_IP` | `192.168.20.1` | IoT VLAN gateway IP (`/24`) |
| `IOT_ALLOW_WAN` | `yes` | Allow IoT outbound internet (required for LG TV YouTube) |
| `PIHOLE_IP` | `<LAN>.2` | Pi Zero 2 W static IP on Main LAN (or `none` to stage router without Pi-hole) |
| `PIHOLE_MAC` | *(none)* | Optional Pi Zero 2 W MAC for static DHCP reservation |
| `DISABLE_IPV6_DNS_LEAK` | `yes` | Disables SLAAC/DHCPv6 DNS announcements and blocks outbound IPv6 port 53/853 |
| `SSH_PORT` | `22` | SSH port (bound strictly to Main LAN) |
| `INSTALL_OPENSSH` | `no` | `no` keeps Dropbear 2025.89 (PQ `sntrup761`); `yes` installs OpenSSH (`mlkem768x25519-sha256`) |
| `ENABLE_LUCI_HTTPS` | `yes` | Installs `luci-ssl` and forces HTTP→HTTPS redirect |
| `LUCI_BIND` | `lan` | `lan` (`https://<LAN_IP>`) or `local` (`127.0.0.1` SSH tunnel only) |
| `ENABLE_CHRONY_NTS` | `yes` | Replaces BusyBox `sysntpd` with authenticated RFC 8915 `chrony-nts` |
| `ENABLE_MDNS_REFLECTOR` | `yes` | Installs `avahi-nodbus-daemon` reflecting strictly `Main <-> IoT` (never WAN) |
| `INSTALL_USB_NIC_DRIVERS` | `no` | Installs `rtl8152`, `ax88179`, `cdc-ether` kernel modules |
| `INSTALL_SQM` / `INSTALL_WIREGUARD` | `no` / `no` | Optional SQM/CAKE QoS (`luci-app-sqm`) and WireGuard packages |

---

## 5. Step 4 — Configure the Raspberry Pi Zero 2 W to Match

At the end of `setup_openwrt_pi5.sh`, the Pi 5 prints the exact matching commands for your
Pi Zero 2 W. With the default `192.168.10.0/24` (Main) and `192.168.20.0/24` (IoT) subnets:

```sh
# On your Raspberry Pi Zero 2 W (single-homed at 192.168.10.2 on Main LAN):
sudo PIHOLE_MODE=yes \
     ADMIN_SUBNETS="192.168.10.0/24" \
     DNS_ALLOW_SUBNETS="192.168.10.0/24 192.168.20.0/24" \
     ./harden_pi.sh -y

sudo UPSTREAM_PROVIDER=cloudflare ./setup_dns_dot.sh -y

sudo PIHOLE_LISTENING_MODE=ALL \
     REV_SERVER_ROUTER="192.168.10.1" \
     REV_SERVER_SUBNETS="192.168.10.0/24 192.168.20.0/24" \
     ./harden_pihole.sh -y
```

**Why these flags fit together with zero loops:**
- `ADMIN_SUBNETS="192.168.10.0/24"` locks SSH and Pi-hole Admin strictly to Main LAN (IoT can never reach them).
- `DNS_ALLOW_SUBNETS="192.168.10.0/24 192.168.20.0/24"` + `PIHOLE_LISTENING_MODE=ALL` allows Pi-hole
  to answer routed DNS queries from IoT VLAN (`192.168.20.0/24`) while UFW blocks everything else.
- `REV_SERVER_ROUTER="192.168.10.1"` enables Pi-hole v6 Conditional Forwarding so Pi-hole asks
  OpenWrt's `dnsmasq` for local DHCP names (`LGwebOSTV.lan`, `iphone.lan`) — and because OpenWrt's
  `dnsmasq` uses WAN DNS (`1.1.1.1` / `9.9.9.9`) for itself rather than looping back to Pi-hole,
  there is **zero DNS forwarding loop**.

---

## 6. Step 5 — Cut Over CenturyLink to Transparent Bridge Mode

Before switching your CenturyLink modem/gateway to Transparent Bridge Mode:
1. Check your CenturyLink admin panel (`http://192.168.0.1` → *WAN Settings*) and write down:
   - **Connection type:** `PPPoE` (classic CenturyLink fiber/DSL — note your PPPoE username/password)
     or `IPoE / DHCP` (newer Quantum Fiber).
   - **VLAN tagging:** Whether CenturyLink uses **VLAN 201** on the WAN port (and whether the
     CenturyLink modem/ONT keeps tagging VLAN 201 in Bridge Mode or passes VLAN 201 untagged/tagged
     to the Pi 5).
2. Enable **Transparent Bridge Mode** on the CenturyLink gateway (and disable its Wi-Fi radios if
   you are using a separate AP).
3. Plug the Pi 5's `eth1` (WAN) directly into the CenturyLink bridge port (or directly into the
   fiber ONT if using VLAN 201 on the Pi 5).
4. If your line requires PPPoE + VLAN 201, re-run the WAN section via:
   ```sh
   WAN_PROTO=pppoe WAN_VLAN=201 sh /root/setup_openwrt_pi5.sh
   ```
   (Or `WAN_PROTO=dhcp WAN_VLAN=201` for Quantum Fiber IPoE with VLAN 201.)

---

## 7. Step 6 — Smart Switch & VLAN AP Port Map (Phase 2)

Because `setup_openwrt_pi5.sh` configures `eth0` with **VLAN 10 untagged (PVID)** and **VLAN 20 tagged**,
you can start with your existing **TL-SG105 dumb switch** on Day 1 (everything plugged in lands on
Main VLAN 10) and drop in an 8-port Smart Switch + VLAN AP whenever you're ready with **zero changes
required on the Pi 5**:

| Smart Switch Port | Connects To | VLAN 10 (Main) | VLAN 20 (IoT) | PVID |
|---|---|---|---|---|
| **Port 1 (Trunk)** | Raspberry Pi 5 `eth0` | Untagged | **Tagged** | `10` |
| **Port 2** | Raspberry Pi Zero 2 W (Pi-hole) | Untagged | Not Member | `10` |
| **Ports 3–4** | Desktops / Apple TV (Home Hub) | Untagged | Not Member | `10` |
| **Ports 5–7** | **LG Smart TV** / Wired IoT | Not Member | Untagged | `20` |
| **Port 8 (Trunk)** | VLAN-capable Wi-Fi AP (`Main`=V10, `IoT`=V20) | Untagged | **Tagged** | `10` |

### Device Placement for Apple Home + Chromecast + LG TV YouTube
- **Main VLAN 10 (`192.168.10.0/24`):** Phones, laptops, desktops, **Raspberry Pi Zero 2 W**, and
  your **Apple Home Hub** (Apple TV / HomePod).
- **IoT VLAN 20 (`192.168.20.0/24`):** **LG Smart TV**, HomeKit accessories (smart plugs/bulbs),
  smart speakers, cameras, appliances, and guest Wi-Fi devices.
- **How casting & HomeKit work securely:** Avahi on the Pi 5 reflects mDNS (`_googlecast._tcp`,
  `_hap._tcp`, `_airplay._tcp`) between `br-lan.10` and `br-lan.20`. When your phone or Home Hub on
  Main taps Cast or toggles a light, OpenWrt allows the new connection `Main -> IoT` and conntrack
  returns the replies — while any scan or unsolicited connection *from* the LG TV *to* Main is dropped.

---

## 8. Step 7 — Verification Checklist

Run these checks once both Pis are wired to prove every security control is active:

1. **Prove LG TV hardcoded `8.8.8.8` is hijacked to Pi-hole (from any device on IoT VLAN 20):**
   ```sh
   dig @8.8.8.8 lgsmartad.com +short
   # Expected: 0.0.0.0  (hijacked to Pi-hole and blocked by HaGeZi native.lgwebos.txt!)
   ```
   Open Pi-hole's Query Log (`ssh -L 8080:127.0.0.1:80 <user>@192.168.10.2` → `http://localhost:8080/admin`)
   and confirm the query shows the IoT device's **real `192.168.20.x` IP** (and `.lan` hostname).

2. **Prove IoT cannot scan or reach Main LAN (from a device on IoT VLAN 20):**
   ```sh
   ping -c 2 192.168.10.1    # router Main IP -> blocked
   ping -c 2 192.168.10.2    # Pi Zero 2 W -> blocked (only TCP/UDP 53 allowed!)
   nc -zv -w 2 192.168.10.2 22  # SSH -> timed out / refused
   ```

3. **Prove outbound DoT (`853`) bypass is blocked on clients, allowed on Pi Zero 2 W:**
   ```sh
   # On a laptop or IoT device (should FAIL / be rejected):
   openssl s_client -connect 1.1.1.1:853 </dev/null

   # On the Pi Zero 2 W (should SUCCEED with X25519MLKEM768 on Trixie):
   openssl s_client -connect 1.1.1.1:853 -servername one.one.one.one -verify_return_error </dev/null 2>&1 \
     | grep -iE 'Protocol|Negotiated TLS1\.3 group'
   ```

4. **Verify Post-Quantum SSH KEX & Authenticated NTS on the Pi 5:**
   ```sh
   # From your laptop:
   ssh -vv root@192.168.10.1 exit 2>&1 | grep -i 'kex: algorithm'
   # Expected: sntrup761x25519-sha512 (Dropbear 2025.89) or mlkem768x25519-sha256 (OpenSSH)

   # On the Pi 5:
   chronyc sources
   chronyc authdata          # Mode = NTS, Cookies > 0
   logread | grep -i avahi   # Joining mDNS ONLY on br-lan.10 and br-lan.20 (NOT wan!)
   ```

5. **Verify Apple Home + Chromecast + LG TV YouTube:**
   - Open the YouTube app on the LG TV (IoT VLAN 20) → plays normally with LG ACR/ads blocked.
   - Open Apple Home and YouTube/Chromecast on your phone (Main VLAN 10) → LG TV and HomeKit
     accessories appear and respond normally.

---

## 9. Maintenance & Upgrades

- **Pi 5 (OpenWrt 25.12):** OpenWrt supports only the current major release series, so stay current
  on `25.12.x` service releases and future major releases using **Attended Sysupgrade (`owut`)**,
  which preserves every installed package and config automatically:
  ```sh
  # On the Pi 5:
  sysupgrade -b /tmp/openwrt-backup-$(date +%F).tar.gz   # copy off the router first!
  owut check
  owut upgrade
  ```
- **Pi Zero 2 W (Raspberry Pi OS + Pi-hole):** `unattended-upgrades` patches the OS, OpenSSH,
  OpenSSL, Unbound, and chrony automatically; periodically back up and update Pi-hole with:
  ```sh
  sudo pihole-FTL --teleporter
  sudo pihole -up
  ```
