# pi-hardening

Single-device privacy, Post-Quantum Cryptography (PQC), and DNS hardening toolkits for two standalone Raspberry Pi setups — **pick the one that matches your hardware** (you do **not** need both):

1. **[`pi-zero/`](pi-zero/README.md) — Standalone Raspberry Pi Zero 2 W (Pi-hole v6 + Post-Quantum Unbound DoT)**  
   Drop-in network-wide ad/tracker/malware DNS blocker behind your existing router. Runs **Raspberry Pi OS Lite (Trixie / Debian 13)** with hardened OS, Post-Quantum SSH (`mlkem768x25519-sha256`), UFW + `fail2ban`, AppArmor, `chrony` NTS, Unbound DoT (`X25519MLKEM768`), and Pi-hole v6 with RAM-sized HaGeZi blocklists.
2. **[`pi-5/`](pi-5/README.md) — All-in-One Raspberry Pi 5 (OpenWrt 25.12 Router + DNS Blocker + Encrypted DNS)**  
   Replaces your ISP router completely on **one device** for **$0/month**. Runs **OpenWrt 25.12** with 802.1Q Main vs. IoT VLAN isolation (zero `IoT → Main` pinholes), forced DNS hijacking (defeats LG webOS hardcoded `8.8.8.8`), outbound DoT `853` & IPv6 DNS leak blocks, scoped Avahi mDNS reflection (Apple Home + Chromecast across VLANs), Post-Quantum SSH, HTTPS LuCI, `chrony-nts`, **and** built-in HaGeZi DNS blocking + encrypted upstream via **AdGuard Home** (default) or native **`adblock-fast` + `https-dns-proxy`**.

---

## Which Setup Should I Choose?

| Capability | [`pi-zero/`](pi-zero/README.md) *(Pi Zero 2 W)* | [`pi-5/`](pi-5/README.md) *(Pi 5 All-in-One)* |
|---|---|---|
| **Role** | Standalone DNS server behind your existing router | Complete router, firewall, VLANs, **and** DNS blocker |
| **OS** | Raspberry Pi OS Lite (Trixie / Debian 13) | OpenWrt 25.12 |
| **DNS Blocking** | Pi-hole v6 + HaGeZi PRO / TIF Mini / LG webOS | **AdGuard Home** (default: HaGeZi PRO / Full TIF / LG webOS) **or** native **`adblock-fast`** |
| **Encrypted Upstream DNS** | Unbound DoT (`X25519MLKEM768`) | Built-in DoT/DoH (AdGuard Home) or `https-dns-proxy` (DoH) |
| **802.1Q Main / IoT VLANs** | Relies on existing router (e.g. CenturyLink Guest) | Native DSA VLANs, **zero** `IoT → Main` pinholes |
| **Forces Hardcoded `8.8.8.8` / Blocks DoT `853`** | No (depends on router) | Yes (transparent local DNAT + `fw4` REJECT) |
| **Cross-VLAN Apple Home & Chromecast** | Limited on stock ISP routers | Yes (scoped Avahi mDNS reflector + one-way `Main → IoT`) |
| **Post-Quantum SSH & Authenticated NTS** | Yes (`mlkem768x25519-sha256` + `chrony` NTS) | Yes (Dropbear PQ `sntrup761` or OpenSSH `mlkem768` + `chrony-nts`) |
| **Extra Hardware Needed** | None | ~$15 USB3-GbE (RTL8153) or PCIe NIC + Wi-Fi AP *(optional $30 Smart Switch for wired VLANs)* |

---

## Repository Structure

```text
pi-hardening/
├── pi-zero/                       # Standalone Pi Zero 2 W (Pi-hole v6 + PQ Unbound DoT)
│   ├── README.md                  # Quickstart, env vars, verification & maintenance
│   ├── harden_pi.sh               # OS hardening (v7): PQ SSH, UFW, fail2ban, NTS, AppArmor, sandboxing
│   ├── setup_dns_dot.sh           # Sandboxed Unbound DoT (127.0.0.1:5335) + DNSSEC + PQ TLS 1.3
│   └── harden_pihole.sh           # Pi-hole v6 hardening + curated HaGeZi blocklists
├── pi-5/                          # All-in-One Pi 5 (OpenWrt 25.12 Router + DNS Blocker + Encrypted DNS)
│   ├── README.md                  # Flashing, staging, Smart Switch/AP map, verification & owut upgrades
│   └── setup_openwrt_pi5.sh       # Pure POSIX OpenWrt 25.12 configurator (AdGuard Home or adblock-fast)
└── docs/
    └── network-privacy-architecture.md  # Shared architecture reference, LG TV containment, Apple Home/Chromecast & PQC
```

---

## Quickstart

### Option 1: Raspberry Pi Zero 2 W (Standalone Pi-hole)
Follow [`pi-zero/README.md`](pi-zero/README.md):
```sh
cd pi-zero
sudo PIHOLE_MODE=yes ADMIN_SUBNETS="192.168.0.0/24" ./harden_pi.sh -y
curl -sSL https://install.pi-hole.net | bash
sudo UPSTREAM_PROVIDER=cloudflare ./setup_dns_dot.sh -y
sudo PIHOLE_LISTENING_MODE=LOCAL ./harden_pihole.sh -y
```

### Option 2: Raspberry Pi 5 (All-in-One OpenWrt Router + DNS Blocker)
Follow [`pi-5/README.md`](pi-5/README.md) to flash OpenWrt 25.12, set a root password and SSH key, then run:
```sh
scp pi-5/setup_openwrt_pi5.sh root@192.168.1.1:/root/

# Default all-in-one (AdGuard Home + HaGeZi + Cloudflare DoT/DoH):
ssh root@192.168.1.1 'LAN_IP=192.168.10.1 DNS_STACK=adguardhome sh /root/setup_openwrt_pi5.sh -y'

# Or minimal native OpenWrt (adblock-fast + https-dns-proxy DoH):
ssh root@192.168.1.1 'LAN_IP=192.168.10.1 DNS_STACK=adblock-fast sh /root/setup_openwrt_pi5.sh -y'
```

---

## Shared Architecture Guide
See [`docs/network-privacy-architecture.md`](docs/network-privacy-architecture.md) for:
- Unmanaged ("dumb") switch vs. managed L2 smart switch rules
- Router platform comparison (OpenWrt vs. OPNsense vs. UniFi)
- Apple Home (HomeKit) & Chromecast compatibility matrix
- LG Smart TV containment playbook (offline "dumb monitor" vs. filtered online)
- Post-Quantum Cryptography (PQC) verification & Debian Bookworm → Trixie upgrade notes
- Honest limits of DNS-layer privacy (browser + VPN layering)
