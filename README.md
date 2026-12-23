# StarNet

**StarNet** is a native C/C++ (C17/C++20) drop-in replacement for the Windows networking, Internet Connection Sharing (ICS), Network Discovery, File Sharing, and Peripheral Sharing stack designed so shared devices work **automatically** across **Windows XP SP3, Vista, 7, 8, 10, and 11 (32-bit & 64-bit)**.

---

## Features

### 1. Automatic Internet Connection Sharing (ICS / NAT / DHCP / DNS)
- **Zero-config topology detection**: Automatically selects the active WAN upstream adapter and shares internet to secondary active Ethernet, Wi-Fi, and USB RNDIS adapters on startup and hot-plug (`NotifyIpInterfaceChange` on Vista+, `NotifyAddrChange` on Windows XP).
- **OS-Native Kernel NAT & Forwarding**: Enables `IPEnableRouter`, stops conflicting legacy `SharedAccess`, assigns the LAN gateway IP (`192.168.137.1/24`), opens firewall ports (`netsh advfirewall` on Vista+, `netsh firewall` on XP SP2/SP3), and configures `WinNAT` (`New-NetNat` on Win10/11) or `netsh routing ip nat` (XP/2003).
- **Built-in RFC 2131 DHCPv4 Server & RFC 1035 DNS Forwarder**: Hands out LAN leases and registers every client automatically as `<hostname>.starnet` / `<hostname>.local`.

### 2. Native Win32 Drag-and-Drop Device Flyout (`starnet_tray.exe`)
- Lives in the Windows notification area with a click-to-open floating **Nearby Devices Flyout** above the taskbar (pure native Win32 GDI — works on **Windows XP SP3 through Windows 11**, 32-bit & 64-bit).
- **Drag & drop files or entire folders** from Windows Explorer directly onto any discovered device card in the flyout to send them immediately over zero-config HTTP/WebDAV `PUT` with a live transfer progress bar and balloon notifications.
- One-click **Open** (browse peer shares), **Send** (multi-file picker), **Refresh**, and **Reconcile**.

### 3. Zero-Config Peer Discovery & File Sharing
- Dual StarNet UDP broadcast/multicast beacons (`UDP 47890` / `239.255.47.89`) + built-in **RFC 6762 mDNS responder** (`UDP 5353` / `224.0.0.251`).
- Native **HTTP/1.1 + WebDAV server (`TCP 47891`)** with strict path-traversal containment — works cleanly with Windows Explorer, browsers, and the StarNet Flyout without SMB credential errors.

### 4. Automatic Peripheral & Hardware Sharing
- **Printers**: Enumerates local printers (`EnumPrintersW`), serves the StarNet peripheral multiplexer (`TCP 47892`) and a standard **JetDirect raw print gateway (`TCP 9100`)** directly into the Windows Print Spooler (`WritePrinter`).
- **Serial / COM Ports**: Enumerates `COM` ports (`HARDWARE\DEVICEMAP\SERIALCOMM`) and bridges them bidirectionally over TCP.
- **USB Devices**: Enumerates attached USB devices (`SetupDiGetClassDevsW` / sysfs) and advertises VID/PID metadata.

### 5. Pure-C Drop-In Winsock2 Networking Shim (`starnet_ws2_shim.dll`)
- Exposes `starnet_getaddrinfo`, `starnet_freeaddrinfo`, and `starnet_shim_resolve_ipv4` using XP-safe pure-C IPv4 parsing/formatting (zero Vista+ `inet_pton`/`inet_ntop` dependencies).

### 6. Dedicated Windows XP SP3 Build & Unified Inno Setup Installer
- **`winxp` (i686, PE Subsystem 5.01, `_WIN32_WINNT=0x0501`)**: Uses `xp_compat.c` (wrap-safe `GetTickCount64` IAT fallback), pure-C IPv4 parsing, Win32 `FindFirstFileW`/`CreateDirectoryW` file-share backend, `AddIPAddress`, `NotifyAddrChange`, and `netsh firewall`. Verified to have **zero Vista+ imports** in the PE Import Address Table.
- **Unified Installer (`installer/StarNetSetup.iss`)**: Single installer bundling **64-bit (`win64`)**, **32-bit (`win32`)**, and **Windows XP SP3 (`winxp`)** builds, automatically selecting the right binaries at install time.

---

## Building

### Build All Windows Targets (x64 + 32-bit x86 + Windows XP SP3) & Verify XP Imports
```bash
bash installer/stage-all.sh
```
This builds and stages:
- `dist/win64/` — 64-bit Windows Vista/7/10/11 (`starnetd.exe`, `starnet.exe`, `starnet_tray.exe`, `starnet_ws2_shim.dll`)
- `dist/win32/` — 32-bit Windows Vista/7/10/11
- `dist/winxp/` — 32-bit Windows XP SP3 / Server 2003 (PE Subsystem 5.01, verified zero Vista+ imports)

### Build Unified Inno Setup Installer (on Windows with Inno Setup)
```powershell
iscc /DDistDir=..\dist installer\StarNetSetup.iss
```
Outputs `Output\StarNet-Setup-1.0.0-Unified.exe`.

### Build Native MSVC (x64 or 32-bit Win32)
```powershell
# 64-bit
cmake -B build-x64 -A x64
cmake --build build-x64 --config Release
ctest --test-dir build-x64 -C Release --output-on-failure

# 32-bit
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
