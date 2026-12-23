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
| **Adapter & IPv4/IPv6 Stack (`ipconfig`)** | Native `GetAdaptersAddresses(AF_UNSPEC)` + `GetIfTable` RX/TX counters, static IPv4 (`CreateUnicastIpAddressEntry` / `AddIPAddress`), per-interface DNS registry config, and RFC 3927 APIPA (`169.254.x.x`) with `SendARP` collision probe |
| **Routing, ARP & Socket Tables (`route`, `arp`, `netstat`)** | Native `GetIpForwardTable`/`CreateIpForwardEntry`/`DeleteIpForwardEntry`, `GetIpNetTable`/`SendARP`, `GetTcpTable`/`GetUdpTable` |
| **ICMP Diagnostics (`ping`)** | Dynamic native `IcmpSendEcho` (`iphlpapi.dll` / `icmp.dll`) on Windows and unprivileged DGRAM ICMP on Linux |
| **Wi-Fi Scanning & Mobile Hotspot (`netsh wlan`)** | Dynamically loaded `wlanapi.dll` (`WlanEnumInterfaces`, `WlanGetAvailableNetworkList`, `WlanHostedNetwork*`) — zero hard DLL dependency |
| **Windows Firewall (`netsh advfirewall` / `firewall`)** | Native COM `INetFwPolicy2` (`HNetCfg.FwPolicy2` on Windows 7–11) and `INetFwMgr` (`HNetCfg.FwMgr` on Windows XP SP2/SP3) via `IDispatch` |
| **Internet Connection Sharing & NAT (`SharedAccess`)** | Auto WAN/LAN hot-plug detection (`NotifyIpInterfaceChange` / `NotifyAddrChange`), native COM `INetSharingManager` (`HNetCfg.HNetShare`), kernel forwarding (`SetIpInterfaceEntry` + `IPEnableRouter`), plus built-in **HTTP CONNECT / SOCKS5 Gateway Proxy (`TCP 47893`)** |
| **Port Forwarding (`netsh interface portproxy`)** | Built-in multi-threaded TCP & UDP [`PortForwarder`](include/starnet/port_forwarder.hpp) with live byte counters |
| **DHCPv4 Server & DNS Proxy** | RFC 2131 DHCPv4 server (`UDP 67`) + RFC 1035 DNS proxy (`UDP 53`: `A`, `AAAA`, reverse `PTR` `in-addr.arpa`, TTL cache) |
| **Windows Name Resolution & Discovery** | Native **NetBIOS Name Service (NBNS `UDP 137`)**, **LLMNR (`224.0.0.252:5355`)**, **mDNS (`224.0.0.251:5353`)**, **WS-Discovery (`239.255.255.250:3702`)**, **SSDP/UPnP (`1900`)**, and StarNet UDP mesh beacons (`47890`) |
| **File, Folder & Clipboard Sharing (`LanmanServer`)** | Native zero-dependency **SMB2 (`0x0202`) Server** (`NEGOTIATE`, `SESSION_SETUP`, `TREE_CONNECT`, `CREATE`, `READ`, `WRITE`, `QUERY_DIRECTORY`, `QUERY_INFO`, `CLOSE`) + **64 KB Streaming HTTP/1.1 & WebDAV (`TCP 47891`)** + **LAN Shared Clipboard (`/__starnet/clipboard`)** |
| **Peripheral Sharing** | Auto-shared Printers (`EnumPrintersW` / `WritePrinter` + JetDirect `TCP 9100`), Serial/COM TCP bridge (`HARDWARE\DEVICEMAP\SERIALCOMM`), and USB device catalog (`SetupDiGetClassDevsW` / sysfs) |
| **Taskbar Icon, Live Info & 3-Tab Flyout (`starnet_tray.exe`)** | Persistent Windows taskbar tray icon with `TaskbarCreated` recovery, live uplink IP & Down/Up bandwidth hover tooltip, Pin/Unpin auto-dismiss, and a 3-tab flyout: **Devices & Drop** (per-device drag-and-drop + LAN clipboard sync), **Network & Wi-Fi** (adapters, signal bars, hotspot toggle, copy IP, reconcile ICS), and **Info & Stack** (live service diagnostics + DHCP leases) |
| **Drop-In Winsock2 C Shim (`starnet_ws2_shim.dll`)** | Pure-C `starnet_getaddrinfo`, `starnet_freeaddrinfo`, `starnet_getnameinfo`, `starnet_connect_host`, and `starnet_shim_resolve_ipv4` |
| **Transactional DLL Rename/Replace & Rollback (`starnet swap`)** | Rename & replace `wlanapi.dll`, `dnsapi.dll`, or any custom networking DLL (`*.starnet_orig.dll` or custom name) with drop-in forwarding proxies (`starnet_wlanapi_proxy.dll`, `starnet_dnsapi_proxy.dll`), pure Win32 Security API ownership/DACL elevation (no `takeown`/`icacls`), FIPS 180-4 SHA-256 verified backups, and **automatic atomic rollback on uninstall** |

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
Download **`StarNet-Setup-1.3.0-Unified.exe`** from [Releases](https://github.com/testednation/StarNet/releases) and run as Administrator.
- Optionally enable **Rename & replace Windows `wlanapi.dll` / `dnsapi.dll`** during setup (unchecked by default).
- Uninstalling StarNet **always** runs `starnet.exe swap restore --all` first to restore every replaced DLL back to its exact SHA-256-verified original.

On Windows XP SP3, extract **`StarNet-1.3.0-winxp-sp3-portable.zip`** and run `scripts\install-xp.bat` (and `scripts\uninstall-xp.bat` to cleanly reverse all replacements and uninstall, zero PowerShell required).

---

## CLI Quick Reference (1:1 Windows Networking Parity)

```text
starnet ipconfig                                  # IPv4/IPv6, MAC, gateway, MTU, RX/TX traffic
starnet ping 192.168.137.1 4                      # Native ICMP Echo ping (no ping.exe)
starnet arp                                       # Live ARP neighbor table
starnet route                                     # Live IPv4 routing table
starnet netstat                                   # Active TCP/UDP connections & listening sockets
starnet nslookup desktop.starnet                  # Resolve via StarNet DNS / OS
starnet wifi                                      # Scan nearby Wi-Fi networks (native wlanapi)
starnet hotspot start StarNetAP MyPass123         # Start Wi-Fi Hosted Network hotspot
starnet swap apply wlanapi.dll                    # Rename wlanapi.dll -> wlanapi.starnet_orig.dll & install proxy
starnet swap apply dnsapi.dll --rename-to dns_orig.dll  # Custom rename target with verified backup
starnet swap apply wlanapi.dll --wow64            # Replace 32-bit SysWOW64 copy on 64-bit Windows
starnet swap status                               # Inspect active DLL replacements & SHA-256 verification
starnet swap restore --all                        # Reverse every replacement back to exact original
starnet status                                    # Live ICS, DHCP, DNS, SMB2, proxy, peers, devices
starnet peers                                     # Auto-discovered LAN peers
starnet leases                                    # Active DHCP client leases
starnet shares                                    # List exported shares (WebDAV + SMB2)
starnet share-add Media D:\Media ro               # Export folder live on WebDAV + SMB2
starnet portforward add tcp 8080 192.168.137.50 80 # Native portproxy replacement
starnet clipboard set "Hello LAN"                 # Share text across LAN clipboard
starnet devices                                   # List auto-shared printers, COM ports, USB
starnet doctor                                    # Inspect adapters & planned ICS topology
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
