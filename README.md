<p align="center">
  <img src="assets/starnet.png" alt="StarNet Icon" width="140">
</p>

<h1 align="center">StarNet</h1>

<p align="center">
  <strong>Zero-dependency C/C++ 1:1 drop-in replacement for the Windows networking, Internet Connection Sharing (ICS), discovery, SMB2/WebDAV file sharing, and peripheral sharing stack — across Windows XP SP3 and Windows 7–11 (32-bit & 64-bit).</strong>
</p>

<p align="center">
  <a href="https://github.com/testednation/StarNet/releases"><img src="https://img.shields.io/github/v/release/testednation/StarNet?color=0e74d6&label=Download" alt="Release"></a>
  <a href="https://github.com/testednation/StarNet/actions"><img src="https://img.shields.io/github/actions/workflow/status/testednation/StarNet/build.yml?label=Build%20%26%20Tests" alt="CI Status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
</p>

---

## Zero Dependencies, 1:1 Windows Networking Feature Parity

StarNet requires **zero third-party libraries** and **zero shell-outs** (no `powershell.exe`, no `netsh.exe`, no `ping.exe`, no Samba/Avahi/OpenSSL/Qt/Electron). Everything runs natively in-process using pure C17/C++20 and stock OS system APIs.

| Windows Networking Stack Feature | StarNet 1:1 Pure C/C++ Implementation |
| --- | --- |
| **Adapter & IPv4/IPv6 Stack (`ipconfig`)** | Native `GetAdaptersAddresses(AF_UNSPEC)` + 64-bit `GetIfTable2` RX/TX counters (no 4 GiB wraparound), static IPv4 (`CreateUnicastIpAddressEntry` / `AddIPAddress`), per-interface DNS switching, DHCP renew (`IpRenewAddress`), PnP enable/disable, and RFC 3927 APIPA (`169.254.x.x`) |
| **Routing, ARP & Socket Tables (`route`, `arp`, `netstat -p`)** | Native `GetIpForwardTable`/`CreateIpForwardEntry`/`DeleteIpForwardEntry`, `GetIpNetTable`/`SendARP`/`FlushIpNetTable`, `GetExtendedTcpTable`/`GetExtendedUdpTable` with PID & owning `.exe` process name |
| **ICMP Diagnostics (`ping`, `traceroute`)** | Dynamic native `IcmpSendEcho` with TTL hop tracing (`iphlpapi.dll` / `icmp.dll`) on Windows and unprivileged DGRAM ICMP on Linux |
| **Unbreakable Wi-Fi & Win11 Rescue (`starnet wifi`)** | Full native Wi-Fi connect/disconnect/profiles/hidden SSID/QR code sharing directly in StarNet's flyout & CLI (bypasses broken Win11 Quick Settings), `LocalSystem` IPC delegation (defeats Win11 24H2 Location Privacy `ERROR_ACCESS_DENIED`), automated **Win11 Code 10/43/45 & `WlanSvc`/Radio Rescue** (`SetupAPI`/`CfgMgr32` PnP reset + Modern Standby wake watchdog + `PnPCapabilities` hardening), plus Win10/11 WinRT Mobile Hotspot (`NetworkOperatorTetheringManager`) with Win7/8 `WlanHostedNetwork` fallback |
| **Windows Firewall (`netsh advfirewall` / `firewall`)** | Native COM `INetFwPolicy2` (`HNetCfg.FwPolicy2` on Windows 7–11) and `INetFwMgr` (`HNetCfg.FwMgr` on Windows XP SP2/SP3) covering all active TCP/UDP ports (WebDAV, SMB2, Proxy, DHCP, DNS, mDNS, NBNS/LLMNR/WSD/SSDP) |
| **Internet Connection Sharing, Failover & NAT (`SharedAccess`)** | Auto WAN/LAN hot-plug detection (`NotifyIpInterfaceChange` / `NotifyAddrChange`), automatic ICS subnet collision avoidance (`192.168.137.x` → `192.168.138.x`), optional multi-WAN ICMP failover, native COM `INetSharingManager`, kernel forwarding, plus **HTTP CONNECT / SOCKS5 Gateway Proxy (`TCP 47893`)** |
| **Port Forwarding (`netsh interface portproxy`)** | Built-in multi-threaded TCP & UDP [`PortForwarder`](include/starnet/port_forwarder.hpp) with live byte counters |
| **DHCPv4 Server & DNS Proxy** | RFC 2131 DHCPv4 server (`UDP 67`) + RFC 1035 DNS proxy (`UDP 53`: `A`, `AAAA`, reverse `PTR`, TTL cache + `flushdns`) |
| **Windows Name Resolution, Discovery & Explorer Network Pane** | Native **NBNS (`137`)**, **LLMNR (`5355`)**, **mDNS (`5353`)**, **WS-Discovery (`3702`)**, **SSDP/UPnP (`1900`)** with live UPnP Device XML (`/__starnet/upnp-device.xml`), WS-Transfer Metadata (`/__starnet/wsd-meta`), unsolicited WSD `Hello` / SSDP `NOTIFY ssdp:alive` peer mirroring, automatic `NetHood` Network Shortcuts, and StarNet UDP beacons (`47890`) with MAC caching for **Wake-on-LAN (`starnet wol`)** |
| **Explorer Shell Namespace Extension (`starnet_shell_ext.dll`)** | Pure zero-ATL Win32 COM Shell Folder (`IShellFolder2`, `IPersistFolder2`, `IEnumIDList`, `IContextMenu`, `IExtractIconW`) pinning **StarNet Network** directly inside Windows Explorer's Navigation Pane, Network Neighborhood / My Network Places, and This PC |
| **File, Folder, Drive Mount, Clipboard & Software KVM** | Native zero-dependency **SMB2 (`0x0202`) Server** (full RFC 3629 UTF-8 ↔ UTF-16LE) + **Multi-GB Streaming HTTP/1.1 & WebDAV (`TCP 47891`)** + **1-Click Network Drive Mount (`starnet mount`)** + **LAN Pairing PIN** + **Text/Image Clipboard Sync & History** + **LAN Speedtest** + **Software KVM (`TCP 47894`, native `SendInput`)** |
| **Encrypted UDP Mesh & Native DNS Ad-Blocker** | Zero-dependency RFC 7748 **X25519** + RFC 8439 **ChaCha20-Poly1305** encrypted UDP **MeshOverlay (`UDP 47895`)** + native **DNS Ad/Tracker Blocker** with hosts file loader & live query log (`starnet adblock`) |
| **Peripheral Sharing** | Auto-shared Printers (`EnumPrintersW` / `WritePrinter` + JetDirect `TCP 9100`), Serial/COM TCP bridge (`HARDWARE\DEVICEMAP\SERIALCOMM`), and USB device catalog (`SetupDiGetClassDevsW` / sysfs) |
| **Taskbar Wi-Fi Icon & 5-Tab Flyout (`starnet_tray.exe`)** | Dedicated **live Wi-Fi signal taskbar icon** (with Win11 fault badge) + StarNet tray icon, Per-Monitor DPI v2 scaling, multi-monitor taskbar-edge anchoring, live RX/TX sparkline, **Win11-style inline expandable Wi-Fi connect cards**, 1-click **Revive Wi-Fi** & **Harden Win11**, per-peer **Mount (Z:) / Open / Send / Wake**, **AdBlock toggle**, **Open Explorer Network**, and **System DLLs** replace/restore manager |
| **Drop-In Winsock2 C Shim (`starnet_ws2_shim.dll`)** | Pure-C `starnet_getaddrinfo`, `starnet_freeaddrinfo`, `starnet_getnameinfo`, `starnet_connect_host`, and `starnet_shim_resolve_ipv4` |
| **Transactional DLL Rename/Replace, Per-App Binding & Rollback (`starnet swap`)** | Rename & replace `wlanapi.dll` (with Win11 24H2 Location fallback), `dnsapi.dll`, `iphlpapi.dll`, `ws2_32.dll`, or custom DLLs (`--both` for System32+SysWOW64), per-app NIC binding / LAN-only sandbox / SOCKS5 redirect (`starnet swap app-bind`), FIPS 180-4 SHA-256 verified backups, Windows Update drift detection (`swap verify --repair`), boot-safe auto-rollback guard, and **automatic atomic rollback on uninstall** |

---

## Supported Operating Systems

| Platform | Architecture | Build Target | ABI / PE Subsystem |
| --- | --- | --- | --- |
| **Windows 11** (21H2–25H2+) | 64-bit (`x64`) | `win64` | Windows 7 SP1 (`0x0601`, PE `6.01`) |
| **Windows 10** (1607–22H2) | 64-bit / 32-bit | `win64` / `win32` | Windows 7 SP1 (`0x0601`, PE `6.01`) |
| **Windows 8 / 8.1** | 64-bit / 32-bit | `win64` / `win32` | Windows 7 SP1 (`0x0601`, PE `6.01`) |
| **Windows 7 SP1** | 64-bit / 32-bit | `win64` / `win32` | Windows 7 SP1 (`0x0601`, PE `6.01`) |
| **Windows XP SP3 / Server 2003** | 32-bit (`i686`) | `winxp` | Windows XP SP3 (`0x0501`, PE `5.01`, verified zero Vista+ imports) |
| **Linux** (portable daemon/CLI/tests) | `x86_64` | `linux` | POSIX / glibc |

---

## Installation

### Unified Windows Installer (Recommended)
Download **`StarNet-Setup-1.9.0-Unified.exe`** from [Releases](https://github.com/testednation/StarNet/releases) and run as Administrator.
- Registers the **Windows Explorer Shell Namespace Extension (`starnet_shell_ext.dll`)** by default so **StarNet Network** appears directly in Explorer's Navigation Pane and Network Neighborhood.
- Optionally enable **Rename & replace Windows `wlanapi.dll` / `dnsapi.dll` / `iphlpapi.dll` / `ws2_32.dll`** during setup (unchecked by default).
- Uninstalling StarNet **always** unregisters `starnet_shell_ext.dll` and runs `starnet.exe swap restore --all` first to restore every replaced DLL back to its exact SHA-256-verified original.

On Windows XP SP3, extract **`StarNet-1.9.0-winxp-sp3-portable.zip`** and run `scripts\install-xp.bat` (and `scripts\uninstall-xp.bat` to cleanly unregister the Shell Extension, reverse all DLL replacements, and uninstall, zero PowerShell required).

---

## CLI Quick Reference (1:1 Windows Networking Parity)

```text
starnet lan                                       # Universal LAN Radar: StarNet, LocalSend v2, Phones/Browsers, mDNS & ARP
starnet drop <file> [--to <device>]               # AirDrop/QR Instant Drop to any LAN device (or direct StarNet/LocalSend push)
starnet adapters                                  # Live OS adapter inventory (Ethernet, Wi-Fi, IPv4/MAC/MTU)
starnet wifi [scan]                               # Scan Wi-Fi (WPA3-SAE / Wi-Fi 4/5/6/6E/7, Direct 802.11 + nl80211)
starnet wifi connect "MyWiFi" "Pass123" [--direct]# Connect (pure Direct 802.11 + WPA2/WPA3-SAE + PMKID + DHCP)
starnet wifi connect-eap "eduroam" user pass      # Connect to 802.1X Enterprise Wi-Fi (--peap/--ttls --ca <thumb>)
starnet wifi test-hardware                        # 7-tier Wi-Fi hardware & driver self-test matrix
starnet wifi mode [auto|direct|wlanapi]           # Switch Wi-Fi engine (direct = ZERO Microsoft WlanSvc/Dhcp!)
starnet wifi takeover                             # Stop MS WlanSvc and take full Direct 802.11 hardware control
starnet wifi channels                             # 2.4 / 5 / 6 GHz Channel Congestion Analyzer & cleanest channel
starnet wifi autoroam on | off                    # Autonomous priority roaming & auto-connect watchdog
starnet wifi pcap start <file.pcap> | stop        # Live Wireshark-compatible .pcap L2 frame capture
starnet wifi mac <adapter> <XX:XX:XX:XX:XX:XX|auto> # Set or randomize adapter MAC address override
starnet wifi disconnect                           # Disconnect active Wi-Fi
starnet wifi profiles --keys                      # List saved Wi-Fi profiles (StarNet encrypted vault + WlanSvc)
starnet wifi qr                                   # Print scannable Wi-Fi QR code in terminal
starnet wifi diag                                 # Diagnose Direct 802.11, Win11 Code 10/43/45, WlanSvc & radio
starnet wifi rescue                               # Auto-revive disappeared/crashed Win11 Wi-Fi adapter & radio
starnet wifi harden on                            # Permanently disable Win11 Wi-Fi power-off dropouts
starnet hotspot start StarNetAP MyPass123         # Start Win10/11 WinRT or Win7 HostedNet hotspot
starnet shell open | install | uninstall          # Open or register Explorer StarNet Network namespace
starnet mount \\192.168.137.50\Public Z:          # Map peer SMB3/WebDAV share to drive letter Z:
starnet unmount Z:                                # Disconnect mapped network drive
starnet ipconfig                                  # IPv4/IPv6, MAC, gateway, MTU, 64-bit RX/TX traffic
starnet ping 192.168.137.1 4                      # Native ICMP Echo ping (no ping.exe)
starnet traceroute 1.1.1.1 20                     # Native ICMP TTL traceroute
starnet netstat -p                                # Active TCP/UDP sockets with PID & Process name
starnet arp | route | nslookup desktop.starnet    # Native ARP, routing & DNS resolution
starnet flushdns | captive | net-reset            # Flush DNS, check captive portal, full native reset
starnet dns map nas.lan 192.168.1.50 | list       # Custom local A & AAAA DNS records (IPv4 + IPv6)
starnet dnscrypt status | on [stamp|doh] | off    # Native DNSCrypt v2 (X25519+XChaCha20-Poly1305) & DoH
starnet security status | alerts | clear          # Rogue AP / Evil-Twin & Default Gateway ARP Spoofing Guard
starnet adapter dns "Wi-Fi" 1.1.1.1,1.0.0.1       # Quick DNS switch (or 'auto' for DHCP)
starnet wol MediaPC                               # Send Wake-on-LAN magic packet by peer name or MAC
starnet speedtest 192.168.137.50 16               # Direct LAN download/upload throughput benchmark
starnet pin set 482910                            # Enable LAN Pairing PIN protection (shares + /_starnet/ Web UI)
starnet adblock status|on|off|allow|deny|log      # Native DNS Ad/Tracker Blocker (denylist + allowlist)
starnet mesh keygen|start|nat|socks5|tunnel|punch # X25519+ChaCha20-Poly1305 Mesh TCP/SOCKS5 tunnels & NAT relay
starnet kvm status | start | move <ip> <dx> <dy>  # Zero-dependency LAN Software KVM
starnet clipboard get | set <text> | history      # Shared LAN clipboard & rolling history
starnet backup <file.snbak> <pass>                # Encrypted PBKDF2+AES-128-CTR+HMAC-SHA256 config/vault backup
starnet restore <file.snbak> <pass>               # Authenticated encrypted backup restore
starnet swap apply wlanapi.dll --both             # Swap System32 + SysWOW64 with verified backups
starnet swap app-bind C:\MyApp --max-kbps 512     # Per-app NIC bind, QoS rate cap, --block-all kill-switch, --proxy
starnet swap verify --repair                      # Detect & repair Windows Update DLL overwrites
starnet swap restore --all                        # Reverse every replacement back to exact original
starnet doctor --export bundle.txt | update       # Sanitized support bundle export & GitHub Release updater
```

---

## Building from Source

```bash
# Build & test Linux native
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure

# Cross-compile win64 + win32 + winxp (and audit Windows XP SP3 PE imports)
bash installer/stage-all.sh

# Build Unified Inno Setup Installer (on Windows)
iscc /DDistDir=..\dist installer\StarNetSetup.iss
```

## License

MIT License — see [LICENSE](LICENSE).

**Mirrors:** [GitHub](https://github.com/testednation/StarNet) · [GitLab](https://gitlab.com/ibay770/starnet) · [GitFlic](https://gitflic.ru/project/ibay770/starnet)
