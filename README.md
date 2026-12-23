# StarNet

**StarNet** is a native C/C++ (C17/C++20) drop-in replacement for the Windows networking, Internet Connection Sharing (ICS), Network Discovery, File Sharing, and Peripheral Sharing stack designed so shared devices work **automatically** with zero manual configuration.

---

## Why StarNet?

Stock Windows networking splits sharing across fragile, legacy subsystems (`SharedAccess` ICS, NetBIOS/Function Discovery, SMB guest authentication blocks, and manual port/printer/COM configuration) that break frequently on Windows 10/11 when adapters hot-plug or subnets change.

**StarNet** replaces that entire control & sharing stack with a single self-contained native Windows service (`starnetd.exe`), CLI (`starnet.exe`), and pure-C Winsock2 drop-in shim (`starnet_ws2_shim.dll`):

### 1. Automatic Internet Connection Sharing (ICS / NAT / DHCP / DNS)
- **Zero-config topology detection**: Automatically detects the active WAN upstream adapter (lowest-metric default gateway via `GetAdaptersAddresses` / `GetIpForwardTable`) and automatically shares internet to any secondary active Ethernet, Wi-Fi, or USB RNDIS adapter on hot-plug (`NotifyIpInterfaceChange`).
- **Native Windows Kernel NAT (`WinNAT`) + IP Forwarding**: Stops conflicting legacy `SharedAccess`, enables `IPEnableRouter`, assigns the LAN gateway IP (`192.168.137.1/24`), opens Windows Firewall rules, and creates a kernel `NetNat` rule automatically.
- **Built-in RFC 2131 DHCPv4 Server**: Handles `DISCOVER`/`OFFER`/`REQUEST`/`ACK`/`NAK`/`RELEASE`/`INFORM`, static reservations, and automatic lease-to-DNS registration.
- **Built-in RFC 1035 DNS Forwarder**: Resolves local `*.starnet` and `*.local` LAN hostnames authoritatively and forwards external queries to upstream DNS (`1.1.1.1`, `8.8.8.8`) with TTL caching.
- **User-Space NAT Session Table**: Tracks 5-tuple outbound/inbound flow translations with idle expiration.

### 2. Zero-Config Peer Discovery & File Sharing
- **Automatic LAN Discovery**: Dual StarNet UDP broadcast/multicast beacons (`UDP 47890` / `239.255.47.89`) plus a built-in **RFC 6762 mDNS responder** (`UDP 5353` / `224.0.0.251`) that automatically registers discovered peers into local DNS (`<peer>.starnet`).
- **Zero-Config HTTP/1.1 + WebDAV File Sharing (`TCP 47891`)**: Replaces broken Windows SMB guest/credential prompts with a native multi-threaded HTTP/WebDAV server (`OPTIONS`, `PROPFIND`, `GET`, `PUT`, `MKCOL`, `DELETE`) with strict path-traversal containment. Mount natively in Windows Explorer (`\\<peer>.starnet@47891\Public`) or browse from any phone/macOS/Linux browser.

### 3. Automatic Peripheral & Hardware Sharing
- **Printers**: Automatically enumerates local Windows printers (`EnumPrintersW`) and accepts both StarNet multiplexer print jobs (`TCP 47892`) and standard **JetDirect / AppSocket raw printing (`TCP 9100`)** streamed directly into the Windows Print Spooler (`WritePrinter`).
- **Serial / COM Ports**: Automatically enumerates `COM` ports (`HARDWARE\DEVICEMAP\SERIALCOMM` / `/dev/ttyUSB*`, `/dev/ttyACM*`) and bridges them bidirectionally over TCP (`ATTACH_SERIAL`).
- **USB Devices**: Automatically enumerates attached USB devices (`SetupDiGetClassDevsW` on Windows / `/sys/bus/usb/devices` on Linux) and advertises VID/PID/instance metadata across the LAN.

### 4. Pure-C Drop-In Winsock2 Networking Shim (`starnet_ws2_shim.dll`)
- Exposes `starnet_getaddrinfo`, `starnet_freeaddrinfo`, `starnet_shim_resolve_ipv4`, and in-process peer overrides so C/C++ Windows apps transparently resolve `*.starnet` and `*.local` devices via StarNet before falling back to OS DNS.

---

## Architecture

```text
+------------------------------------------------------------------------+
|                          starnetd.exe (ServiceHost)                    |
|   Windows SCM Service / Console Daemon  <-- Named Pipe --> starnet.exe |
+-------------------+--------------------+--------------------+----------+
| Auto ICS / NAT    | Zero-Config Peer   | Peripheral Engine  | C Shim   |
| - NatIcsEngine    | - DiscoveryEngine  | - Printers (Spool) | - DLL    |
| - DhcpServer :67  |   (Beacon + mDNS)  | - Raw Print :9100  |   ABI    |
| - DnsForwarder:53 | - FileShare :47891 | - Serial/COM TCP   |          |
| - WinNAT / IP Fwd |   (HTTP + WebDAV)  | - USB Catalog:47892|          |
+-------------------+--------------------+--------------------+----------+
|                 Platform Network HAL (Win32 / POSIX)                   |
|   iphlpapi | netioapi | WinNAT | advapi32 | setupapi | winspool | ws2  |
+------------------------------------------------------------------------+
```

---

## Building

### Windows (MSVC / Visual Studio 2022+)
```powershell
cmake -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

### Cross-Compile Windows x64 from Linux (MinGW-w64)
```bash
cmake -B build-win64 -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-win64
```
Produces standalone static Windows x64 binaries: `build-win64/starnetd.exe`, `build-win64/starnet.exe`, and `build-win64/starnet_ws2_shim.dll`.

### Linux Native (Portable Mode + Full Test Suite)
```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

---

## Installing on Windows

Run PowerShell **as Administrator**:
```powershell
.\scripts\install-starnet.ps1 -BinDir .\build\Release
```
Or run interactively without installing a service:
```powershell
.\starnetd.exe --console
```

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

## License

MIT License — see [LICENSE](LICENSE).
