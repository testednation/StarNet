<p align="center">
  <img src="assets/starnet.png" alt="StarNet Icon" width="140">
</p>

<h1 align="center">StarNet</h1>

<p align="center">
  <strong>Native C/C++ drop-in replacement for the Windows networking, Internet Connection Sharing (ICS), discovery, file sharing, and peripheral sharing stack — with zero-config automatic device sharing across Windows XP SP3 and Windows 7–11.</strong>
</p>

<p align="center">
  <a href="https://github.com/testednation/StarNet/releases"><img src="https://img.shields.io/github/v/release/testednation/StarNet?color=0e74d6&label=Download" alt="Release"></a>
  <a href="https://github.com/testednation/StarNet/actions"><img src="https://img.shields.io/github/actions/workflow/status/testednation/StarNet/build.yml?label=Build%20%26%20Tests" alt="CI Status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
</p>

---

## Supported Operating Systems

| Platform | Architecture | Build Target | ABI / Subsystem | NAT & Forwarding Backend |
| --- | --- | --- | --- | --- |
| **Windows 11** (21H2–25H2+) | 64-bit (`x64`) | `win64` | Windows 7 SP1 (`0x0601`) | Kernel `WinNAT` (`New-NetNat`) + `IPEnableRouter` + `advfirewall` |
| **Windows 10** (1607–22H2) | 64-bit / 32-bit | `win64` / `win32` | Windows 7 SP1 (`0x0601`) | Kernel `WinNAT` (`New-NetNat`) + `HNetCfg` fallback + `advfirewall` |
| **Windows 8 / 8.1** | 64-bit / 32-bit | `win64` / `win32` | Windows 7 SP1 (`0x0601`) | `netsh interface ipv4 forwarding` + RRAS NAT / `HNetCfg` + `advfirewall` |
| **Windows 7 SP1** | 64-bit / 32-bit | `win64` / `win32` | Windows 7 SP1 (`0x0601`) | `netsh interface ipv4 forwarding` + RRAS NAT / `HNetCfg` + `advfirewall` |
| **Windows XP SP3 / Server 2003** | 32-bit (`i686`) | `winxp` | Windows XP SP3 (`0x0501`, PE 5.01) | `AddIPAddress` + `NotifyAddrChange` + `netsh routing ip nat` + `netsh firewall` |
| **Linux** (portable daemon/CLI/tests) | `x86_64` | `linux` | POSIX / glibc | User-space DHCP/DNS/Discovery/WebDAV/Peripherals + `/proc` IP forwarding |

> Every `winxp` binary is automatically verified via PE Import Address Table inspection to contain **zero Vista+ imports** (no `GetTickCount64`, `inet_pton`, `CreateUnicastIpAddressEntry`, `NotifyIpInterfaceChange`, or `GetFinalPathNameByHandleW`).

---

## Key Capabilities

### 1. Automatic Internet Connection Sharing (ICS / NAT / DHCP / DNS)
- **Zero-config topology detection**: Automatically detects the active WAN upstream adapter (lowest-metric default route via `GetAdaptersAddresses` / `GetIpForwardTable`) and shares internet automatically to any secondary active Ethernet, Wi-Fi, or USB RNDIS adapter on boot and on hot-plug (`NotifyIpInterfaceChange` on Windows 7–11; `NotifyAddrChange` on Windows XP).
- **OS-aware kernel NAT & firewall**: Automatically stops conflicting legacy `SharedAccess`, assigns the LAN gateway IP (`192.168.137.1/24`), opens required firewall ports, enables IPv4 packet forwarding, and uses `WinNAT` on Windows 10/11 or RRAS/`HNetCfg` NAT on Windows 7/8/8.1 and XP.
- **Built-in RFC 2131 DHCPv4 Server** (`UDP 67`) + **RFC 1035 DNS Forwarder** (`UDP 53`): Assigns LAN leases and automatically registers every connected device as `<hostname>.starnet` and `<hostname>.local`.

### 2. Native Win32 Drag-and-Drop Device Flyout (`starnet_tray.exe`)
- Lightweight native Win32 system tray app with a floating **Nearby Devices Flyout** docked above the taskbar (works identically on **Windows XP SP3 and Windows 7–11**, 32-bit & 64-bit).
- **Drag & drop files or entire folders** from Windows Explorer directly onto any device card in the flyout to transfer them immediately over zero-config HTTP/WebDAV `PUT` with a live progress bar and balloon notifications.
- One-click **Open** (browse peer shares), **Send** (multi-file picker), **Refresh**, and **Reconcile**.

### 3. Zero-Config Peer Discovery & File Sharing
- Dual **StarNet UDP broadcast/multicast beacons** (`UDP 47890` / `239.255.47.89`) + built-in **RFC 6762 mDNS responder** (`UDP 5353` / `224.0.0.251`).
- Native **HTTP/1.1 + WebDAV Server** (`TCP 47891`: `OPTIONS`, `PROPFIND`, `GET`, `PUT`, `MKCOL`, `DELETE`) with strict path-traversal containment — mount in Windows Explorer or browse from any phone/PC without SMB guest/NTLM breakage.

### 4. Automatic Peripheral & Hardware Sharing
- **Printers**: Auto-discovers local printers (`EnumPrintersW`), serves the StarNet multiplexer (`TCP 47892`) and a standard **JetDirect / AppSocket raw print gateway** (`TCP 9100`) streamed directly to the Windows Print Spooler (`WritePrinter`).
- **Serial / COM Ports**: Auto-discovers `COM` ports (`HARDWARE\DEVICEMAP\SERIALCOMM`) and bridges them bidirectionally over TCP (`ATTACH_SERIAL`).
- **USB Devices**: Auto-discovers attached USB devices (`SetupDiGetClassDevsW` / sysfs) and advertises VID/PID metadata across the LAN.

### 5. Pure-C Drop-In Winsock2 Networking Shim (`starnet_ws2_shim.dll`)
- Exposes `starnet_getaddrinfo`, `starnet_freeaddrinfo`, and `starnet_shim_resolve_ipv4` so C/C++ applications transparently resolve `*.starnet` and `*.local` peers before falling back to OS DNS.

---

## Architecture

```text
+-------------------------------------------------------------------------+
|  starnet_tray.exe (Win32 Tray + Drag-and-Drop Device Flyout, XP–Win11)  |
+------------------------------------+------------------------------------+
                                     | Named Pipe (\\.\pipe\StarNetControl)
+------------------------------------v------------------------------------+
|                          starnetd.exe (ServiceHost)                     |
|     Windows SCM Service / Console Daemon  <---->  starnet.exe (CLI)     |
+-------------------+--------------------+--------------------+-----------+
| Auto ICS / NAT    | Zero-Config Peer   | Peripheral Engine  | C Shim    |
| - NatIcsEngine    | - DiscoveryEngine  | - Printers (Spool) | - DLL ABI |
| - DhcpServer :67  |   (Beacon + mDNS)  | - Raw Print :9100  |   (XP+)   |
| - DnsForwarder:53 | - FileShare :47891 | - Serial/COM TCP   |           |
| - WinNAT / Win7-8 |   (HTTP + WebDAV)  | - USB Catalog:47892|           |
+-------------------+--------------------+--------------------+-----------+
|            Platform Network HAL (WinXP SP3 / Win7-11 / POSIX)           |
|   iphlpapi | netioapi | WinNAT | HNetCfg | setupapi | winspool | ws2_32 |
+-------------------------------------------------------------------------+
```

---

## Installation

### Unified Windows Installer (Recommended)
Download **`StarNet-Setup-1.0.0-Unified.exe`** from [Releases](https://github.com/testednation/StarNet/releases) and run it as Administrator.

The unified Inno Setup installer bundles **`win64` (Windows 7–11 64-bit)**, **`win32` (Windows 7–11 32-bit)**, and **`winxp` (Windows XP SP3 32-bit)** and automatically installs the exact right binaries for your OS, configures `StarNetService`, adds `starnet` to `PATH`, and launches the Drag-and-Drop Device Flyout.

### Portable Archives
Portable ZIP archives for `win64`, `win32`, `winxp-sp3`, and `linux-x86_64` are also attached to each GitHub Release. Run `starnetd.exe --console` and `starnet_tray.exe` directly without installing a service.

---

## CLI Quick Reference

```text
starnet doctor                           # Inspect adapters & planned auto-ICS topology
starnet status                           # Live status of ICS, DHCP, DNS, peers, shares, devices
starnet peers                            # Auto-discovered LAN peers
starnet leases                           # Active DHCP client leases
starnet dns                              # Local *.starnet / *.local DNS records
starnet shares                           # List exported folders
starnet share-add Media D:\Media ro      # Export a folder live
starnet devices                          # List shared printers, COM ports, and USB devices
starnet remote-devices 192.168.137.1     # Query a peer's exported peripherals
starnet print 192.168.137.1 printer:0 doc.prn
starnet reconcile                        # Re-scan hot-plugged adapters & peripherals
```

---

## Building from Source

### Build All Windows Targets (`win64` + `win32` + `winxp`) from Linux
```bash
bash installer/stage-all.sh
```

### Build Unified Inno Setup Installer (on Windows)
```powershell
iscc /DDistDir=..\dist installer\StarNetSetup.iss
```

### Build Native MSVC (Windows 7–11 x64 or 32-bit Win32)
```powershell
cmake -B build-x64 -A x64
cmake --build build-x64 --config Release
ctest --test-dir build-x64 -C Release --output-on-failure

cmake -B build-x86 -A Win32
cmake --build build-x86 --config Release
ctest --test-dir build-x86 -C Release --output-on-failure
```

### Build & Test on Linux
```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

## License

MIT License — see [LICENSE](LICENSE).
