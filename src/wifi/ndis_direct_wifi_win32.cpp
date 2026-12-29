#include "starnet/ndis_direct_wifi.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winioctl.h>
#endif

namespace starnet::wifi {

#ifndef _WIN32

// POSIX stub (Direct NDISUIO is Windows-specific)
NdisDirectWifiEngine::NdisDirectWifiEngine() = default;
NdisDirectWifiEngine::~NdisDirectWifiEngine() = default;
bool NdisDirectWifiEngine::is_available() { return false; }
std::vector<NdisWifiAdapter> NdisDirectWifiEngine::list_wifi_adapters() { return {}; }
bool NdisDirectWifiEngine::force_radio_on_all() { return false; }
bool NdisDirectWifiEngine::trigger_scan(const std::string&) { return false; }
std::vector<WifiNetwork> NdisDirectWifiEngine::scan_networks(bool) { return {}; }
WifiConnectResult NdisDirectWifiEngine::connect(const std::string&, const std::string&,
                                                const std::string&, bool, INetHal*,
                                                std::function<void(const std::string&)>) {
    return {false, 0, "Direct NDIS 802.11 engine is Windows-only"};
}
bool NdisDirectWifiEngine::disconnect(const std::string&) { return false; }
std::optional<DhcpClientLease> NdisDirectWifiEngine::acquire_dhcp_lease_l2(const std::string&, const uint8_t[6], uint32_t) {
    return std::nullopt;
}
void NdisDirectWifiEngine::set_auto_roam(bool enable, INetHal*) { auto_roam_running_.store(enable); }
bool NdisDirectWifiEngine::start_pcap_capture(const std::string& path) { return pcap_.open(path); }
void NdisDirectWifiEngine::stop_pcap_capture() { pcap_.close(); }
void NdisDirectWifiEngine::stop_rekey_thread() {}

#else

namespace {

// ============================================================================
// Exact Windows Kernel NDISUIO IOCTLs & Native 802.11 / NDIS 5.1 Constants
// Verified against WDK nuiouser.h, ntddndis.h, and windot11.h (XP SP3 – Win11)
// ============================================================================

constexpr DWORD kIoctlNdisuioOpenDevice     = CTL_CODE(FILE_DEVICE_NETWORK, 0x200, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
constexpr DWORD kIoctlNdisuioQueryOidValue  = CTL_CODE(FILE_DEVICE_NETWORK, 0x201, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
constexpr DWORD kIoctlNdisuioSetEtherType   = CTL_CODE(FILE_DEVICE_NETWORK, 0x202, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
constexpr DWORD kIoctlNdisuioQueryBinding   = CTL_CODE(FILE_DEVICE_NETWORK, 0x203, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
constexpr DWORD kIoctlNdisuioBindWait       = CTL_CODE(FILE_DEVICE_NETWORK, 0x204, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
constexpr DWORD kIoctlNdisuioSetOidValue    = CTL_CODE(FILE_DEVICE_NETWORK, 0x205, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);

// General NDIS OIDs
constexpr ULONG kOidGenMediaConnectStatus = 0x00010114u;
constexpr ULONG kOidGenPhysicalMedium     = 0x00010202u;
constexpr ULONG kOidGenPhysicalMediumEx   = 0x00010213u;
constexpr ULONG kOid8023CurrentAddress    = 0x01010102u;

// NDIS Physical Medium values
constexpr ULONG kNdisPhysMediumWirelessLan = 1u;
constexpr ULONG kNdisPhysMediumNative80211 = 9u;

// NDIS 5.1 Legacy 802.11 OIDs (Windows XP SP3 & legacy drivers)
constexpr ULONG kOid80211Bssid              = 0x0D010101u;
constexpr ULONG kOid80211Ssid               = 0x0D010102u;
constexpr ULONG kOid80211Rssi               = 0x0D010206u;
constexpr ULONG kOid80211InfrastructureMode = 0x0D010108u;
constexpr ULONG kOid80211Disassociate       = 0x0D010115u;
constexpr ULONG kOid80211BssidList          = 0x0D010217u;
constexpr ULONG kOid80211AuthenticationMode = 0x0D010118u;
constexpr ULONG kOid80211BssidListScan      = 0x0D01011Au;
constexpr ULONG kOid80211EncryptionStatus   = 0x0D01011Bu; // OID_802_11_WEP_STATUS
constexpr ULONG kOid80211AddKey             = 0x0D01011Du;

// NDIS 6 Native 802.11 (ExtSTA / WDI-translated) OIDs (Vista – Win11 25H2)
constexpr ULONG kOidDot11NdisStart          = 0x0D010300u;
constexpr ULONG kOidDot11CurrentOpMode      = kOidDot11NdisStart + 8u;   // 0x0D010308
constexpr ULONG kOidDot11ScanRequest        = kOidDot11NdisStart + 11u;  // 0x0D01030B
constexpr ULONG kOidDot11ResetRequest       = kOidDot11NdisStart + 16u;  // 0x0D010310
constexpr ULONG kOidDot11NicPowerState      = kOidDot11NdisStart + 17u;  // 0x0D010311

constexpr ULONG nwf_oid(ULONG seq) {
    return 0x0E010100u | (seq & 0xFFu); // NWF_OPERATIONAL_OID(1) | NWF_MANDATORY_OID(1)
}
constexpr ULONG kOidDot11EnumBssList          = nwf_oid(121);
constexpr ULONG kOidDot11DesiredSsidList      = nwf_oid(124);
constexpr ULONG kOidDot11DesiredBssidList     = nwf_oid(126);
constexpr ULONG kOidDot11DesiredBssType       = nwf_oid(127);
constexpr ULONG kOidDot11ConnectRequest       = nwf_oid(129);
constexpr ULONG kOidDot11ExcludeUnencrypted   = nwf_oid(130);
constexpr ULONG kOidDot11PrivacyExemptionList = nwf_oid(132);
constexpr ULONG kOidDot11EnabledAuthAlgo      = nwf_oid(133);
constexpr ULONG kOidDot11EnabledUcastCipher   = nwf_oid(135);
constexpr ULONG kOidDot11EnabledMcastCipher   = nwf_oid(137);
constexpr ULONG kOidDot11CipherDefaultKeyId   = nwf_oid(138);
constexpr ULONG kOidDot11CipherDefaultKey     = nwf_oid(139);
constexpr ULONG kOidDot11CipherKeyMappingKey  = nwf_oid(140);
constexpr ULONG kOidDot11EnumAssocInfo        = nwf_oid(141);
constexpr ULONG kOidDot11DisconnectRequest    = nwf_oid(142);
constexpr ULONG kOidDot11HardwarePhyState     = nwf_oid(144);
constexpr ULONG kOidDot11HiddenNetworkEnabled = nwf_oid(158);

constexpr UCHAR kNdisObjectTypeDefault = 0x80u;
constexpr ULONG kDot11OpModeExtSta     = 0x00000001u;

// DOT11_AUTH_ALGORITHM
constexpr ULONG kDot11AuthOpen     = 1u;
constexpr ULONG kDot11AuthWpaPsk   = 4u;
constexpr ULONG kDot11AuthRsnaPsk  = 7u;

// DOT11_CIPHER_ALGORITHM
constexpr ULONG kDot11CipherNone   = 0x00u;
constexpr ULONG kDot11CipherTkip   = 0x02u;
constexpr ULONG kDot11CipherCcmp   = 0x04u;

struct NdisObjHeader {
    UCHAR Type;
    UCHAR Revision;
    USHORT Size;
};

struct NdisUioQueryBinding {
    ULONG BindingIndex;
    ULONG DeviceNameOffset;
    ULONG DeviceNameLength;
    ULONG DeviceDescrOffset;
    ULONG DeviceDescrLength;
};

struct StarDot11Ssid {
    ULONG uSSIDLength;
    UCHAR ucSSID[32];
};

struct StarDot11CurrentOpMode {
    ULONG uReserved;
    ULONG uCurrentOpMode;
};

struct StarDot11ScanRequestV2 {
    ULONG dot11BSSType;       // 3 = any, 1 = infra
    UCHAR dot11BSSID[6];      // FF:FF:FF:FF:FF:FF
    ULONG dot11ScanType;      // 1 = active, 3 = auto
    BOOLEAN bRestrictedScan;
    ULONG udot11SSIDsOffset;
    ULONG uNumOfdot11SSIDs;
    BOOLEAN bUseRequestIE;
    ULONG uRequestIDsOffset;
    ULONG uNumOfRequestIDs;
    ULONG uPhyTypeInfosOffset;
    ULONG uNumOfPhyTypeInfos;
    ULONG uIEsOffset;
    ULONG uIEsLength;
    UCHAR ucBuffer[1];
};

struct StarDot11ByteArray {
    NdisObjHeader Header;
    ULONG uNumOfBytes;
    ULONG uTotalNumOfBytes;
    UCHAR ucBuffer[1];
};

struct StarDot11BssEntry {
    ULONG uPhyId;
    union {
        ULONG uChCenterFrequency;
        struct { ULONG uHopPattern; ULONG uHopSet; ULONG uDwellTime; } FHSS;
    } PhySpecificInfo;
    UCHAR dot11BSSID[6];
    ULONG dot11BSSType;
    LONG lRSSI;
    ULONG uLinkQuality;
    BOOLEAN bInRegDomain;
    USHORT usBeaconPeriod;
    ULONGLONG ullTimestamp;
    ULONGLONG ullHostTimestamp;
    USHORT usCapabilityInformation;
    ULONG uBufferLength;
    UCHAR ucBuffer[1];
};

struct StarDot11SsidList {
    NdisObjHeader Header;
    ULONG uNumOfEntries;
    ULONG uTotalNumOfEntries;
    StarDot11Ssid SSIDs[1];
};

struct StarDot11BssidList {
    NdisObjHeader Header;
    ULONG uNumOfEntries;
    ULONG uTotalNumOfEntries;
    UCHAR BSSIDs[1][6];
};

struct StarDot11AlgoList {
    NdisObjHeader Header;
    ULONG uNumOfEntries;
    ULONG uTotalNumOfEntries;
    ULONG AlgorithmIds[1];
};

struct StarDot11PrivacyExemption {
    USHORT usEtherType;
    USHORT usExemptionActionType; // 1 = DOT11_EXEMPT_ALWAYS
    USHORT usExemptionPacketType; // 3 = DOT11_EXEMPT_BOTH
};

struct StarDot11PrivacyExemptionList {
    NdisObjHeader Header;
    ULONG uNumOfEntries;
    ULONG uTotalNumOfEntries;
    StarDot11PrivacyExemption Entries[1];
};

struct StarDot11KeyAlgoCcmp {
    UCHAR ucIV48Counter[6];
    ULONG ulCCMPKeyLength;
    UCHAR ucCCMPKey[16];
};

struct StarDot11KeyAlgoTkipMic {
    UCHAR ucIV48Counter[6];
    ULONG ulTKIPKeyLength;
    ULONG ulMICKeyLength;
    UCHAR ucTKIPMICKeys[32];
};

struct StarDot11CipherKeyMappingKeyValue {
    UCHAR PeerMacAddr[6];
    ULONG AlgorithmId;
    ULONG Direction; // 3 = DOT11_DIR_BOTH
    BOOLEAN bDelete;
    BOOLEAN bStatic;
    USHORT usKeyLength;
    UCHAR ucKey[1];
};

struct StarDot11CipherDefaultKeyValue {
    NdisObjHeader Header;
    ULONG uKeyIndex;
    ULONG AlgorithmId;
    UCHAR MacAddr[6];
    BOOLEAN bDelete;
    BOOLEAN bStatic;
    USHORT usKeyLength;
    UCHAR ucKey[1];
};

struct StarDot11AssocInfoEx {
    UCHAR PeerMacAddress[6];
    UCHAR BSSID[6];
    USHORT usCapabilityInformation;
    USHORT usListenInterval;
    UCHAR ucPeerSupportedRates[126];
    USHORT usAssociationID;
    ULONG dot11AssociationState; // 3 = dot11_assoc_state_auth_assoc
    ULONG dot11PowerMode;
    LARGE_INTEGER liAssociationUpTime;
    ULONGLONG ullNumOfTxPacketSuccesses;
    ULONGLONG ullNumOfTxPacketFailures;
    ULONGLONG ullNumOfRxPacketSuccesses;
    ULONGLONG ullNumOfRxPacketFailures;
};

struct StarDot11AssocInfoList {
    NdisObjHeader Header;
    ULONG uNumOfEntries;
    ULONG uTotalNumOfEntries;
    StarDot11AssocInfoEx dot11AssocInfo[1];
};

// NDIS 5.1 legacy BSS entry (Windows XP SP3)
struct StarNdis80211ConfigFh {
    ULONG Length;
    ULONG HopPattern;
    ULONG HopSet;
    ULONG DwellTime;
};
struct StarNdis80211Config {
    ULONG Length;
    ULONG BeaconPeriod;
    ULONG ATIMWindow;
    ULONG DSConfig; // Frequency in kHz
    StarNdis80211ConfigFh FHConfig;
};
struct StarNdisWlanBssidEx {
    ULONG Length;
    UCHAR MacAddress[6];
    UCHAR Reserved[2];
    StarDot11Ssid Ssid;
    ULONG Privacy;
    LONG Rssi;
    ULONG NetworkTypeInUse;
    StarNdis80211Config Configuration;
    ULONG InfrastructureMode;
    UCHAR SupportedRates[16];
    ULONG IELength;
    UCHAR IEs[1];
};
struct StarNdis80211BssidListEx {
    ULONG NumberOfItems;
    StarNdisWlanBssidEx Bssid[1];
};
struct StarNdis80211Key {
    ULONG Length;
    ULONG KeyIndex;
    ULONG KeyLength;
    UCHAR BSSID[6];
    ULONGLONG KeyRSC;
    UCHAR KeyMaterial[32];
};

std::string wide_bytes_to_utf8(const wchar_t* ws, size_t wchars) {
    if (!ws || wchars == 0) return {};
    while (wchars > 0 && ws[wchars - 1] == L'\0') --wchars;
    if (wchars == 0) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws, static_cast<int>(wchars), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, static_cast<int>(wchars), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide_local(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string extract_guid_from_device_name(const std::string& dev) {
    auto lb = dev.find('{');
    auto rb = dev.find('}', lb == std::string::npos ? 0 : lb);
    if (lb != std::string::npos && rb != std::string::npos && rb > lb) {
        return dev.substr(lb, rb - lb + 1);
    }
    return dev;
}

bool ensure_ndisuio_kernel_driver_loaded() {
    HANDLE h = CreateFileW(L"\\\\.\\Ndisuio", GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return true;
    }
    // Start ONLY the lightweight stateless kernel Ndisuio I/O bridge (NOT WlanSvc!)
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"Ndisuio", SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG);
    if (!svc) svc = OpenServiceW(scm, L"Ndisuio", SERVICE_START | SERVICE_QUERY_STATUS);
    bool started = false;
    if (svc) {
        if (!StartServiceW(svc, 0, nullptr)) {
            DWORD err = GetLastError();
            if (err == ERROR_SERVICE_ALREADY_RUNNING) {
                started = true;
            } else if (err == ERROR_SERVICE_DISABLED) {
                if (ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
                                         nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr)) {
                    if (StartServiceW(svc, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
                        started = true;
                        Sleep(150);
                    }
                }
            }
        } else {
            started = true;
            Sleep(150);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return started;
}

HANDLE open_ndisuio_handle(bool overlapped = false) {
    DWORD flags = overlapped ? (FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED) : FILE_ATTRIBUTE_NORMAL;
    HANDLE h = CreateFileW(L"\\\\.\\Ndisuio", GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE && GetLastError() != ERROR_ACCESS_DENIED) {
        if (ensure_ndisuio_kernel_driver_loaded()) {
            h = CreateFileW(L"\\\\.\\Ndisuio", GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                            OPEN_EXISTING, flags, nullptr);
        }
    }
    return h;
}

bool bind_ndisuio_device(HANDLE h, const std::string& device_name_utf8) {
    if (h == INVALID_HANDLE_VALUE || device_name_utf8.empty()) return false;
    std::wstring wdev = utf8_to_wide_local(device_name_utf8);
    DWORD bytes = 0;
    if (DeviceIoControl(h, kIoctlNdisuioOpenDevice,
                        const_cast<wchar_t*>(wdev.c_str()),
                        static_cast<DWORD>(wdev.size() * sizeof(wchar_t)),
                        nullptr, 0, &bytes, nullptr) != FALSE) {
        return true;
    }
    // Retry with null terminator included for NDISUIO variants that expect NUL-terminated length
    return DeviceIoControl(h, kIoctlNdisuioOpenDevice,
                           const_cast<wchar_t*>(wdev.c_str()),
                           static_cast<DWORD>((wdev.size() + 1) * sizeof(wchar_t)),
                           nullptr, 0, &bytes, nullptr) != FALSE;
}

bool ndisuio_query_oid_with_init(HANDLE h, ULONG oid, const void* init_data, size_t init_len,
                                 std::vector<uint8_t>& out_data, size_t initial_cap = 4096) {
    if (h == INVALID_HANDLE_VALUE) return false;
    size_t cap = std::max<size_t>(std::max<size_t>(initial_cap, init_len), 16);
    for (int attempt = 0; attempt < 4; ++attempt) {
        std::vector<uint8_t> buf(4 + cap, 0);
        std::memcpy(buf.data(), &oid, 4);
        if (init_data && init_len > 0) {
            std::memcpy(buf.data() + 4, init_data, init_len);
        }
        DWORD returned = 0;
        if (DeviceIoControl(h, kIoctlNdisuioQueryOidValue,
                            buf.data(), static_cast<DWORD>(buf.size()),
                            buf.data(), static_cast<DWORD>(buf.size()),
                            &returned, nullptr)) {
            if (returned >= 4) {
                out_data.assign(buf.begin() + 4, buf.begin() + returned);
                return true;
            }
            out_data.clear();
            return true;
        }
        DWORD err = GetLastError();
        if (err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA) {
            cap *= 4;
            if (cap > 1024 * 1024) break;
            continue;
        }
        return false;
    }
    return false;
}

bool ndisuio_query_oid(HANDLE h, ULONG oid, std::vector<uint8_t>& out_data, size_t initial_cap = 4096) {
    return ndisuio_query_oid_with_init(h, oid, nullptr, 0, out_data, initial_cap);
}

// Required by NDIS 6 / WDI miniports (wdiwifi.sys) for OID_DOT11_ENUM_BSS_LIST,
// OID_DOT11_ENUM_ASSOCIATION_INFO, and OID_DOT11_DESIRED_SSID_LIST!
bool ndisuio_query_oid_header(HANDLE h, ULONG oid, UCHAR revision, USHORT hdr_size,
                              std::vector<uint8_t>& out_data, size_t initial_cap = 4096) {
    NdisObjHeader hdr{};
    hdr.Type = kNdisObjectTypeDefault;
    hdr.Revision = revision;
    hdr.Size = hdr_size;
    if (ndisuio_query_oid_with_init(h, oid, &hdr, sizeof(hdr), out_data, initial_cap)) {
        return true;
    }
    // Fallback for legacy/custom miniports that don't validate input header
    return ndisuio_query_oid(h, oid, out_data, initial_cap);
}

bool ndisuio_set_oid(HANDLE h, ULONG oid, const void* data, size_t len) {
    if (h == INVALID_HANDLE_VALUE) return false;
    std::vector<uint8_t> buf(4 + len, 0);
    std::memcpy(buf.data(), &oid, 4);
    if (data && len > 0) std::memcpy(buf.data() + 4, data, len);
    DWORD returned = 0;
    return DeviceIoControl(h, kIoctlNdisuioSetOidValue,
                           buf.data(), static_cast<DWORD>(buf.size()),
                           nullptr, 0, &returned, nullptr) != FALSE;
}

bool ndisuio_set_ethertype(HANDLE h, uint16_t ethertype_host) {
    // NDISUIO expects EtherType in network byte order (USHORT)
    USHORT net_et = static_cast<USHORT>(((ethertype_host & 0xFFu) << 8) | ((ethertype_host >> 8) & 0xFFu));
    DWORD returned = 0;
    return DeviceIoControl(h, kIoctlNdisuioSetEtherType,
                           &net_et, sizeof(net_et), nullptr, 0, &returned, nullptr) != FALSE;
}

bool ndisuio_read_frame_timeout(HANDLE h, std::vector<uint8_t>& out, DWORD timeout_ms) {
    out.resize(2048);
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return false;
    OVERLAPPED ov{};
    ov.hEvent = ev;
    DWORD got = 0;
    BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &got, &ov);
    if (!ok) {
        DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            DWORD wr = WaitForSingleObject(ev, timeout_ms);
            if (wr == WAIT_OBJECT_0) {
                ok = GetOverlappedResult(h, &ov, &got, FALSE);
            } else {
                // Use XP-compatible CancelIo (never Vista+ CancelIoEx!)
                CancelIo(h);
                WaitForSingleObject(ev, 200);
                ok = FALSE;
            }
        }
    }
    CloseHandle(ev);
    if (!ok || got == 0) {
        out.clear();
        return false;
    }
    out.resize(got);
    return true;
}

bool ndisuio_write_frame(HANDLE h, const uint8_t* data, size_t len) {
    if (!data || len == 0) return false;
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return false;
    OVERLAPPED ov{};
    ov.hEvent = ev;
    DWORD written = 0;
    BOOL ok = WriteFile(h, data, static_cast<DWORD>(len), &written, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0) {
            ok = GetOverlappedResult(h, &ov, &written, FALSE);
        } else {
            CancelIo(h);
            ok = FALSE;
        }
    }
    CloseHandle(ev);
    return ok && written == len;
}

bool install_dot11_pairwise_key(HANDLE h, const uint8_t ap_mac[6], Dot11Cipher cipher, const WpaPtk& ptk) {
    const bool is_tkip = (cipher == Dot11Cipher::TKIP);
    std::vector<uint8_t> key_blob;
    ULONG algo_id = kDot11CipherCcmp;

    if (is_tkip) {
        algo_id = kDot11CipherTkip;
        StarDot11KeyAlgoTkipMic tk{};
        tk.ulTKIPKeyLength = 16;
        tk.ulMICKeyLength = 16;
        std::memcpy(tk.ucTKIPMICKeys, ptk.tk.data(), std::min<size_t>(32, ptk.tk_len));
        key_blob.resize(sizeof(tk));
        std::memcpy(key_blob.data(), &tk, sizeof(tk));
    } else {
        algo_id = kDot11CipherCcmp;
        StarDot11KeyAlgoCcmp ccmp{};
        ccmp.ulCCMPKeyLength = 16;
        std::memcpy(ccmp.ucCCMPKey, ptk.tk.data(), 16);
        key_blob.resize(sizeof(ccmp));
        std::memcpy(key_blob.data(), &ccmp, sizeof(ccmp));
    }

    const size_t entry_hdr = offsetof(StarDot11CipherKeyMappingKeyValue, ucKey);
    const size_t entry_sz = entry_hdr + key_blob.size();
    const size_t arr_hdr = offsetof(StarDot11ByteArray, ucBuffer);
    std::vector<uint8_t> payload(arr_hdr + entry_sz, 0);

    auto* arr = reinterpret_cast<StarDot11ByteArray*>(payload.data());
    arr->Header.Type = kNdisObjectTypeDefault;
    arr->Header.Revision = 1; // DOT11_CIPHER_KEY_MAPPING_KEY_VALUE_BYTE_ARRAY_REVISION_1
    arr->Header.Size = static_cast<USHORT>(sizeof(StarDot11ByteArray));
    arr->uNumOfBytes = static_cast<ULONG>(entry_sz);
    arr->uTotalNumOfBytes = static_cast<ULONG>(entry_sz);

    auto* kv = reinterpret_cast<StarDot11CipherKeyMappingKeyValue*>(arr->ucBuffer);
    std::memcpy(kv->PeerMacAddr, ap_mac, 6);
    kv->AlgorithmId = algo_id;
    kv->Direction = 3; // DOT11_DIR_BOTH
    kv->bDelete = FALSE;
    kv->bStatic = FALSE;
    kv->usKeyLength = static_cast<USHORT>(key_blob.size());
    std::memcpy(kv->ucKey, key_blob.data(), key_blob.size());

    return ndisuio_set_oid(h, kOidDot11CipherKeyMappingKey, payload.data(), payload.size());
}

bool install_dot11_group_key(HANDLE h, const uint8_t ap_mac[6], Dot11Cipher cipher, const GtkMaterial& gtk) {
    if (gtk.key_len == 0) return false;
    const bool is_tkip = (cipher == Dot11Cipher::TKIP);
    std::vector<uint8_t> key_blob;
    ULONG algo_id = kDot11CipherCcmp;

    if (is_tkip) {
        algo_id = kDot11CipherTkip;
        StarDot11KeyAlgoTkipMic tk{};
        tk.ulTKIPKeyLength = 16;
        tk.ulMICKeyLength = 16;
        std::memcpy(tk.ucTKIPMICKeys, gtk.key.data(), std::min<size_t>(32, gtk.key_len));
        key_blob.resize(sizeof(tk));
        std::memcpy(key_blob.data(), &tk, sizeof(tk));
    } else {
        algo_id = kDot11CipherCcmp;
        StarDot11KeyAlgoCcmp ccmp{};
        ccmp.ulCCMPKeyLength = 16;
        std::memcpy(ccmp.ucCCMPKey, gtk.key.data(), 16);
        key_blob.resize(sizeof(ccmp));
        std::memcpy(key_blob.data(), &ccmp, sizeof(ccmp));
    }

    const size_t hdr = offsetof(StarDot11CipherDefaultKeyValue, ucKey);
    std::vector<uint8_t> payload(hdr + key_blob.size(), 0);
    auto* dk = reinterpret_cast<StarDot11CipherDefaultKeyValue*>(payload.data());
    dk->Header.Type = kNdisObjectTypeDefault;
    dk->Header.Revision = 1; // DOT11_CIPHER_DEFAULT_KEY_VALUE_REVISION_1
    dk->Header.Size = static_cast<USHORT>(sizeof(StarDot11CipherDefaultKeyValue));
    dk->uKeyIndex = gtk.key_id;
    dk->AlgorithmId = algo_id;
    std::memcpy(dk->MacAddr, ap_mac, 6);
    dk->bDelete = FALSE;
    dk->bStatic = FALSE;
    dk->usKeyLength = static_cast<USHORT>(key_blob.size());
    std::memcpy(dk->ucKey, key_blob.data(), key_blob.size());

    bool ok = ndisuio_set_oid(h, kOidDot11CipherDefaultKey, payload.data(), payload.size());
    ULONG kid = gtk.key_id;
    ndisuio_set_oid(h, kOidDot11CipherDefaultKeyId, &kid, sizeof(kid));
    return ok;
}

bool install_ndis5_key(HANDLE h, const uint8_t bssid[6], uint32_t key_idx, const uint8_t* key, size_t key_len, bool pairwise) {
    StarNdis80211Key k{};
    k.Length = sizeof(k);
    k.KeyIndex = key_idx | (pairwise ? 0xC0000000u : 0x00000000u); // TX + Pairwise bit
    k.KeyLength = static_cast<ULONG>(std::min<size_t>(key_len, 32));
    std::memcpy(k.BSSID, bssid, 6);
    std::memcpy(k.KeyMaterial, key, k.KeyLength);
    return ndisuio_set_oid(h, kOid80211AddKey, &k, sizeof(k));
}

bool looks_like_wifi_descr(const std::string& desc) {
    std::string lo = desc;
    std::transform(lo.begin(), lo.end(), lo.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lo.find("virtual") != std::string::npos || lo.find("wi-fi direct") != std::string::npos ||
        lo.find("bluetooth") != std::string::npos || lo.find("wan miniport") != std::string::npos) {
        return false;
    }
    return lo.find("wi-fi") != std::string::npos || lo.find("wifi") != std::string::npos ||
           lo.find("wireless") != std::string::npos || lo.find("802.11") != std::string::npos ||
           lo.find("wlan") != std::string::npos || lo.find("ax20") != std::string::npos ||
           lo.find("ax21") != std::string::npos || lo.find("be20") != std::string::npos ||
           lo.find("mt79") != std::string::npos || lo.find("rtl88") != std::string::npos ||
           lo.find("8852") != std::string::npos || lo.find("fastconnect") != std::string::npos ||
           lo.find("killer") != std::string::npos || lo.find("atheros") != std::string::npos ||
           lo.find("centrino") != std::string::npos || lo.find("ac-9") != std::string::npos ||
           lo.find("ac-8") != std::string::npos || lo.find("ac-7") != std::string::npos;
}

std::string to_upper_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

std::unordered_set<std::string> collect_iphlp_wifi_guids() {
    std::unordered_set<std::string> guids;
    ULONG sz = 65536;
    std::vector<uint8_t> buf(sz);
    ULONG rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
                                    reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &sz);
    if (rc == ERROR_BUFFER_OVERFLOW && sz > 0) {
        buf.resize(sz);
        rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
                                  reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &sz);
    }
    if (rc != NO_ERROR) return guids;
    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
        if (aa->IfType == IF_TYPE_IEEE80211 && aa->AdapterName) {
            guids.insert(to_upper_ascii(extract_guid_from_device_name(aa->AdapterName)));
        }
    }
    return guids;
}

} // namespace

NdisDirectWifiEngine::NdisDirectWifiEngine() = default;

NdisDirectWifiEngine::~NdisDirectWifiEngine() {
    set_auto_roam(false, nullptr);
    stop_rekey_thread();
    stop_pcap_capture();
}

bool NdisDirectWifiEngine::start_pcap_capture(const std::string& path) {
    return pcap_.open(path);
}

void NdisDirectWifiEngine::stop_pcap_capture() {
    pcap_.close();
}

void NdisDirectWifiEngine::set_auto_roam(bool enable, INetHal* hal_for_ip_config) {
    if (!enable) {
        auto_roam_running_.store(false);
        if (auto_roam_thread_.joinable()) auto_roam_thread_.join();
        return;
    }
    if (auto_roam_running_.exchange(true)) return;
    auto_roam_hal_ = hal_for_ip_config;
    auto_roam_thread_ = std::thread([this]() {
        while (auto_roam_running_.load()) {
            for (int i = 0; i < 60 && auto_roam_running_.load(); ++i) Sleep(250);
            if (!auto_roam_running_.load()) break;
            auto adapters = list_wifi_adapters();
            bool any_connected = false;
            for (const auto& ad : adapters) {
                if (ad.media_connected) any_connected = true;
            }
            if (any_connected || adapters.empty()) continue;
            auto profiles = vault_.list_profiles();
            if (profiles.empty()) continue;
            auto nets = scan_networks(true);
            // Pick highest-priority (then strongest-signal) visible auto-connect profile
            const VaultWifiProfile* best_prof = nullptr;
            uint32_t best_sig = 0;
            for (const auto& n : nets) {
                for (const auto& p : profiles) {
                    if (!p.auto_connect || p.ssid != n.ssid) continue;
                    if (!best_prof || p.priority > best_prof->priority ||
                        (p.priority == best_prof->priority && n.signal_quality > best_sig)) {
                        best_prof = &p;
                        best_sig = n.signal_quality;
                    }
                }
            }
            if (best_prof) {
                log_info("Direct80211", "Auto-Roam connecting to saved profile '" + best_prof->ssid + "'");
                connect(best_prof->ssid, best_prof->passphrase, best_prof->auth,
                        best_prof->hidden, auto_roam_hal_, nullptr);
            }
        }
    });
}

void NdisDirectWifiEngine::stop_rekey_thread() {
    rekey_running_.store(false);
    if (rekey_thread_.joinable()) {
        rekey_thread_.join();
    }
    HANDLE h_to_close = INVALID_HANDLE_VALUE;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (rekey_handle_) {
            h_to_close = reinterpret_cast<HANDLE>(rekey_handle_);
            rekey_handle_ = nullptr;
        }
    }
    if (h_to_close != INVALID_HANDLE_VALUE) {
        CloseHandle(h_to_close);
    }
}

bool NdisDirectWifiEngine::is_available() {
    HANDLE h = open_ndisuio_handle(false);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

std::vector<NdisWifiAdapter> NdisDirectWifiEngine::list_wifi_adapters() {
    std::vector<NdisWifiAdapter> out;
    HANDLE h_enum = open_ndisuio_handle(false);
    if (h_enum == INVALID_HANDLE_VALUE) return out;

    auto iphlp_wifi_guids = collect_iphlp_wifi_guids();

    DWORD unused = 0;
    DeviceIoControl(h_enum, kIoctlNdisuioBindWait, nullptr, 0, nullptr, 0, &unused, nullptr);

    std::vector<uint8_t> buf(2048);
    for (ULONG idx = 0; idx < 64; ++idx) {
        std::fill(buf.begin(), buf.end(), 0);
        auto* qb = reinterpret_cast<NdisUioQueryBinding*>(buf.data());
        qb->BindingIndex = idx;
        DWORD got = 0;
        if (!DeviceIoControl(h_enum, kIoctlNdisuioQueryBinding,
                             buf.data(), sizeof(NdisUioQueryBinding),
                             buf.data(), static_cast<DWORD>(buf.size()),
                             &got, nullptr)) {
            if (GetLastError() == ERROR_NO_MORE_ITEMS) break;
            continue;
        }

        std::string dev_name, descr;
        if (qb->DeviceNameOffset + qb->DeviceNameLength <= got && qb->DeviceNameLength >= 2) {
            dev_name = wide_bytes_to_utf8(
                reinterpret_cast<const wchar_t*>(buf.data() + qb->DeviceNameOffset),
                qb->DeviceNameLength / sizeof(wchar_t));
        }
        if (qb->DeviceDescrOffset + qb->DeviceDescrLength <= got && qb->DeviceDescrLength >= 2) {
            descr = wide_bytes_to_utf8(
                reinterpret_cast<const wchar_t*>(buf.data() + qb->DeviceDescrOffset),
                qb->DeviceDescrLength / sizeof(wchar_t));
        }
        if (dev_name.empty()) continue;

        HANDLE h_nic = open_ndisuio_handle(false);
        if (h_nic == INVALID_HANDLE_VALUE) continue;
        if (!bind_ndisuio_device(h_nic, dev_name)) {
            CloseHandle(h_nic);
            continue;
        }

        std::string dev_guid = extract_guid_from_device_name(dev_name);
        bool is_wifi = (iphlp_wifi_guids.count(to_upper_ascii(dev_guid)) > 0);

        // Check physical medium for Wireless LAN / Native 802.11
        std::vector<uint8_t> oid_out;
        if (!is_wifi && ndisuio_query_oid(h_nic, kOidGenPhysicalMediumEx, oid_out, 16) && oid_out.size() >= 4) {
            ULONG pm = 0;
            std::memcpy(&pm, oid_out.data(), 4);
            if (pm == kNdisPhysMediumWirelessLan || pm == kNdisPhysMediumNative80211) is_wifi = true;
        }
        if (!is_wifi && ndisuio_query_oid(h_nic, kOidGenPhysicalMedium, oid_out, 16) && oid_out.size() >= 4) {
            ULONG pm = 0;
            std::memcpy(&pm, oid_out.data(), 4);
            if (pm == kNdisPhysMediumWirelessLan || pm == kNdisPhysMediumNative80211) is_wifi = true;
        }

        // Probe Native 802.11 (OID_DOT11_CURRENT_OPERATION_MODE) and NDIS 5.1 (OID_802_11_SSID)
        bool has_dot11 = ndisuio_query_oid(h_nic, kOidDot11CurrentOpMode, oid_out, 32);
        bool has_ndis5 = ndisuio_query_oid(h_nic, kOid80211Ssid, oid_out, 64);
        if (has_dot11 || (has_ndis5 && looks_like_wifi_descr(descr)) || looks_like_wifi_descr(descr)) {
            is_wifi = true;
        }
        // If confirmed Wi-Fi via IF_TYPE_IEEE80211 but opmode probe failed, still allow dot11 BSS query
        if (is_wifi && !has_dot11 && !has_ndis5) {
            has_dot11 = true;
        }

        if (is_wifi) {
            NdisWifiAdapter ad;
            ad.device_name = dev_name;
            ad.guid = dev_guid;
            ad.description = descr;
            ad.supports_dot11 = has_dot11;
            ad.supports_ndis5 = has_ndis5;

            if (ndisuio_query_oid(h_nic, kOid8023CurrentAddress, oid_out, 16) && oid_out.size() >= 6) {
                std::memcpy(ad.mac, oid_out.data(), 6);
            }
            if (ndisuio_query_oid(h_nic, kOidGenMediaConnectStatus, oid_out, 16) && oid_out.size() >= 4) {
                ULONG st = 1;
                std::memcpy(&st, oid_out.data(), 4);
                ad.media_connected = (st == 0 /*NdisMediaStateConnected*/);
            }
            if (has_dot11) {
                if (ndisuio_query_oid(h_nic, kOidDot11HardwarePhyState, oid_out, 16) && !oid_out.empty()) {
                    ad.hw_radio_on = (oid_out[0] != 0);
                }
                if (ndisuio_query_oid(h_nic, kOidDot11NicPowerState, oid_out, 16) && !oid_out.empty()) {
                    ad.sw_radio_on = (oid_out[0] != 0);
                }
                if (ndisuio_query_oid_header(h_nic, kOidDot11EnumAssocInfo, 1,
                                             static_cast<USHORT>(sizeof(StarDot11AssocInfoList)),
                                             oid_out, 1024) &&
                    oid_out.size() >= sizeof(StarDot11AssocInfoList)) {
                    const auto* al = reinterpret_cast<const StarDot11AssocInfoList*>(oid_out.data());
                    if (al->uNumOfEntries > 0 && al->dot11AssocInfo[0].dot11AssociationState == 3) {
                        std::memcpy(ad.associated_bssid, al->dot11AssocInfo[0].BSSID, 6);
                        ad.media_connected = true;
                    }
                }
                if (ndisuio_query_oid_header(h_nic, kOidDot11DesiredSsidList, 1,
                                             static_cast<USHORT>(sizeof(StarDot11SsidList)),
                                             oid_out, 256) &&
                    oid_out.size() >= sizeof(StarDot11SsidList)) {
                    const auto* sl = reinterpret_cast<const StarDot11SsidList*>(oid_out.data());
                    if (sl->uNumOfEntries > 0 && sl->SSIDs[0].uSSIDLength > 0 && sl->SSIDs[0].uSSIDLength <= 32) {
                        ad.associated_ssid.assign(reinterpret_cast<const char*>(sl->SSIDs[0].ucSSID),
                                                  sl->SSIDs[0].uSSIDLength);
                    }
                }
            } else if (has_ndis5) {
                if (ndisuio_query_oid(h_nic, kOid80211Ssid, oid_out, 64) && oid_out.size() >= sizeof(StarDot11Ssid)) {
                    const auto* ss = reinterpret_cast<const StarDot11Ssid*>(oid_out.data());
                    if (ss->uSSIDLength > 0 && ss->uSSIDLength <= 32) {
                        ad.associated_ssid.assign(reinterpret_cast<const char*>(ss->ucSSID), ss->uSSIDLength);
                    }
                }
                if (ndisuio_query_oid(h_nic, kOid80211Bssid, oid_out, 16) && oid_out.size() >= 6) {
                    std::memcpy(ad.associated_bssid, oid_out.data(), 6);
                }
            }
            out.push_back(std::move(ad));
        }

        CloseHandle(h_nic);
    }

    CloseHandle(h_enum);
    return out;
}

bool NdisDirectWifiEngine::force_radio_on_all() {
    auto adapters = list_wifi_adapters();
    bool any = false;
    for (const auto& ad : adapters) {
        HANDLE h = open_ndisuio_handle(false);
        if (h == INVALID_HANDLE_VALUE) continue;
        if (bind_ndisuio_device(h, ad.device_name)) {
            BOOLEAN on = TRUE;
            if (ndisuio_set_oid(h, kOidDot11NicPowerState, &on, sizeof(on))) {
                any = true;
            }
        }
        CloseHandle(h);
    }
    return any;
}

bool NdisDirectWifiEngine::trigger_scan(const std::string& hidden_ssid) {
    auto adapters = list_wifi_adapters();
    bool any = false;
    for (const auto& ad : adapters) {
        HANDLE h = open_ndisuio_handle(false);
        if (h == INVALID_HANDLE_VALUE) continue;
        if (bind_ndisuio_device(h, ad.device_name)) {
            if (ad.supports_dot11) {
                const size_t base_sz = offsetof(StarDot11ScanRequestV2, ucBuffer);
                const size_t extra = hidden_ssid.empty() ? 0 : sizeof(StarDot11Ssid);
                std::vector<uint8_t> req_buf(base_sz + std::max<size_t>(extra, 1), 0);
                auto* req = reinterpret_cast<StarDot11ScanRequestV2*>(req_buf.data());
                req->dot11BSSType = 3; // dot11_BSS_type_any
                std::memset(req->dot11BSSID, 0xFF, 6);
                req->dot11ScanType = 1; // dot11_scan_type_active
                req->bRestrictedScan = FALSE;
                if (!hidden_ssid.empty()) {
                    req->udot11SSIDsOffset = 0;
                    req->uNumOfdot11SSIDs = 1;
                    auto* ss = reinterpret_cast<StarDot11Ssid*>(req->ucBuffer);
                    ss->uSSIDLength = static_cast<ULONG>(std::min<size_t>(hidden_ssid.size(), 32));
                    std::memcpy(ss->ucSSID, hidden_ssid.data(), ss->uSSIDLength);
                }
                if (ndisuio_set_oid(h, kOidDot11ScanRequest, req_buf.data(), req_buf.size())) {
                    any = true;
                }
            }
            if (!any && ad.supports_ndis5) {
                ULONG dummy = 0;
                if (ndisuio_set_oid(h, kOid80211BssidListScan, &dummy, sizeof(dummy))) {
                    any = true;
                }
            }
        }
        CloseHandle(h);
    }
    return any;
}

std::vector<WifiNetwork> NdisDirectWifiEngine::scan_networks(bool active_trigger) {
    if (active_trigger) {
        if (trigger_scan()) {
            Sleep(750);
        }
    }

    auto adapters = list_wifi_adapters();
    auto saved_profiles = vault_.list_profiles();
    std::unordered_map<std::string, VaultWifiProfile> saved_map;
    for (const auto& sp : saved_profiles) saved_map[sp.ssid] = sp;

    std::unordered_map<std::string, WifiNetwork> dedup;
    std::string known_active_ssid;
    uint8_t known_active_bssid[6]{};
    {
        std::lock_guard<std::mutex> lk(mu_);
        known_active_ssid = active_ssid_;
        std::memcpy(known_active_bssid, active_bssid_, 6);
    }

    static constexpr uint8_t kZeroMac[6]{};

    for (const auto& ad : adapters) {
        HANDLE h = open_ndisuio_handle(false);
        if (h == INVALID_HANDLE_VALUE) continue;
        if (!bind_ndisuio_device(h, ad.device_name)) {
            CloseHandle(h);
            continue;
        }

        // 1. NDIS 6 Native 802.11 BSS enumeration (OID_DOT11_ENUM_BSS_LIST) with required NDIS_OBJECT_HEADER!
        bool parsed_any = false;
        std::vector<uint8_t> raw;
        if (ad.supports_dot11 &&
            ndisuio_query_oid_header(h, kOidDot11EnumBssList, 1,
                                     static_cast<USHORT>(sizeof(StarDot11ByteArray)),
                                     raw, 65536) &&
            raw.size() >= offsetof(StarDot11ByteArray, ucBuffer)) {
            const auto* arr = reinterpret_cast<const StarDot11ByteArray*>(raw.data());
            const size_t data_len = std::min<size_t>(
                arr->uNumOfBytes,
                raw.size() - offsetof(StarDot11ByteArray, ucBuffer));
            const uint8_t* base = arr->ucBuffer;
            size_t off = 0;

            while (off + offsetof(StarDot11BssEntry, ucBuffer) <= data_len) {
                StarDot11BssEntry e{};
                const size_t entry_hdr = offsetof(StarDot11BssEntry, ucBuffer);
                std::memcpy(&e, base + off, entry_hdr);
                if (e.uBufferLength > data_len - off - entry_hdr) break;

                const uint8_t* ie_ptr = base + off + entry_hdr;
                auto parsed = parse_beacon_ies(ie_ptr, e.uBufferLength);
                if (!parsed.ssid.empty()) {
                    parsed_any = true;
                    WifiNetwork w;
                    w.ssid = parsed.ssid;
                    w.rssi_dbm = e.lRSSI;
                    w.signal_quality = (e.uLinkQuality > 0 && e.uLinkQuality <= 100)
                        ? e.uLinkQuality
                        : rssi_to_signal_quality(e.lRSSI);
                    w.auth = parsed.auth_string();
                    w.cipher = parsed.cipher_string();
                    w.secured = (w.auth != "OPEN") || ((e.usCapabilityInformation & 0x0010u) != 0);
                    if (w.secured && w.auth == "OPEN") {
                        w.auth = "WEP";
                        w.cipher = "WEP";
                    }
                    freq_khz_to_band_channel(e.PhySpecificInfo.uChCenterFrequency, w.band, w.channel);
                    if (w.channel == 0 && parsed.ds_channel > 0) {
                        w.channel = parsed.ds_channel;
                        if (w.band.empty()) w.band = (w.channel <= 14) ? "2.4GHz" : "5GHz";
                    }
                    if (parsed.has_6ghz_op && w.band.empty()) w.band = "6GHz";
                    w.wifi_gen = parsed.wifi_generation(w.band);
                    w.channel_width_mhz = parsed.channel_width_mhz;
                    w.bssid = format_mac_colon(e.dot11BSSID);
                    w.connectable = true;

                    bool bssid_match = (ad.media_connected &&
                                        std::memcmp(ad.associated_bssid, kZeroMac, 6) != 0 &&
                                        std::memcmp(ad.associated_bssid, e.dot11BSSID, 6) == 0);
                    bool ssid_match = (ad.media_connected && !ad.associated_ssid.empty() && ad.associated_ssid == w.ssid);
                    bool local_match = (ad.media_connected && !known_active_ssid.empty() && known_active_ssid == w.ssid);
                    w.connected = bssid_match || ssid_match || local_match;

                    auto sm = saved_map.find(w.ssid);
                    if (sm != saved_map.end()) {
                        w.has_profile = true;
                        w.profile_name = w.ssid;
                        w.auto_connect = sm->second.auto_connect;
                        w.metered = sm->second.metered;
                        w.randomize_mac = sm->second.randomize_mac;
                    }

                    auto dit = dedup.find(w.ssid);
                    if (dit == dedup.end()) {
                        dedup[w.ssid] = std::move(w);
                    } else {
                        if (w.connected) dit->second.connected = true;
                        if (w.has_profile) {
                            dit->second.has_profile = true;
                            dit->second.profile_name = w.ssid;
                            dit->second.auto_connect = w.auto_connect;
                            dit->second.metered = w.metered;
                            dit->second.randomize_mac = w.randomize_mac;
                        }
                        if (w.signal_quality > dit->second.signal_quality) {
                            dit->second.signal_quality = w.signal_quality;
                            dit->second.rssi_dbm = w.rssi_dbm;
                            if (!w.band.empty()) dit->second.band = w.band;
                            if (w.channel) dit->second.channel = w.channel;
                            if (!w.bssid.empty()) dit->second.bssid = w.bssid;
                            if (!w.wifi_gen.empty()) dit->second.wifi_gen = w.wifi_gen;
                            if (w.channel_width_mhz > dit->second.channel_width_mhz) {
                                dit->second.channel_width_mhz = w.channel_width_mhz;
                            }
                        }
                    }
                }

                // Entries in DOT11_BYTE_ARRAY are contiguous or 4-byte padded depending on miniport
                size_t raw_step = entry_hdr + e.uBufferLength;
                size_t aligned_step = (raw_step + 3u) & ~static_cast<size_t>(3u);
                if (raw_step == 0) break;
                if (aligned_step != raw_step && off + aligned_step + entry_hdr <= data_len) {
                    // Check if aligned entry looks valid (reasonable RSSI or uBufferLength), else use raw_step
                    StarDot11BssEntry peek{};
                    std::memcpy(&peek, base + off + aligned_step, entry_hdr);
                    if (peek.uBufferLength > 0 && peek.uBufferLength <= data_len - off - aligned_step - entry_hdr) {
                        off += aligned_step;
                    } else {
                        off += raw_step;
                    }
                } else {
                    off += raw_step;
                }
            }
        }

        // 2. Fallback: NDIS 5.1 OID_802_11_BSSID_LIST (Windows XP SP3 & legacy drivers)
        if (!parsed_any && ad.supports_ndis5 && ndisuio_query_oid(h, kOid80211BssidList, raw, 32768) &&
            raw.size() >= sizeof(ULONG)) {
            ULONG count = 0;
            std::memcpy(&count, raw.data(), sizeof(ULONG));
            size_t off = sizeof(ULONG);
            for (ULONG i = 0; i < count && off + offsetof(StarNdisWlanBssidEx, IEs) <= raw.size(); ++i) {
                const auto* b = reinterpret_cast<const StarNdisWlanBssidEx*>(raw.data() + off);
                if (b->Length < offsetof(StarNdisWlanBssidEx, IEs) || off + b->Length > raw.size()) break;

                std::string ssid;
                if (b->Ssid.uSSIDLength > 0 && b->Ssid.uSSIDLength <= 32) {
                    ssid.assign(reinterpret_cast<const char*>(b->Ssid.ucSSID), b->Ssid.uSSIDLength);
                }
                if (!ssid.empty()) {
                    WifiNetwork w;
                    w.ssid = ssid;
                    w.signal_quality = rssi_to_signal_quality(b->Rssi);
                    w.bssid = format_mac_colon(b->MacAddress);
                    freq_khz_to_band_channel(b->Configuration.DSConfig, w.band, w.channel);
                    w.secured = (b->Privacy != 0);
                    w.auth = w.secured ? "WPA2-PSK" : "OPEN";
                    w.cipher = w.secured ? "AES" : "NONE";

                    // Skip 12-byte Fixed IEs (Timestamp[8] + BeaconInterval[2] + CapInfo[2]) if IELength > 12
                    if (b->IELength > 12 && off + offsetof(StarNdisWlanBssidEx, IEs) + b->IELength <= raw.size()) {
                        auto parsed = parse_beacon_ies(b->IEs + 12, b->IELength - 12);
                        if (parsed.has_rsn || parsed.has_wpa1) {
                            w.auth = parsed.auth_string();
                            w.cipher = parsed.cipher_string();
                        }
                    }
                    w.connected = ad.media_connected &&
                                  ((!ad.associated_ssid.empty() && ad.associated_ssid == w.ssid) ||
                                   (std::memcmp(ad.associated_bssid, b->MacAddress, 6) == 0));
                    if (saved_map.count(w.ssid) > 0) {
                        w.has_profile = true;
                        w.profile_name = w.ssid;
                    }
                    auto dit = dedup.find(w.ssid);
                    if (dit == dedup.end() || w.signal_quality > dit->second.signal_quality) {
                        dedup[w.ssid] = std::move(w);
                    }
                }
                off += b->Length;
            }
        }

        CloseHandle(h);
    }

    std::vector<WifiNetwork> out;
    out.reserve(dedup.size());
    for (auto& [k, v] : dedup) out.push_back(std::move(v));
    std::sort(out.begin(), out.end(), [](const WifiNetwork& a, const WifiNetwork& b) {
        if (a.connected != b.connected) return a.connected > b.connected;
        if (a.signal_quality != b.signal_quality) return a.signal_quality > b.signal_quality;
        return a.ssid < b.ssid;
    });
    return out;
}

std::optional<DhcpClientLease> NdisDirectWifiEngine::acquire_dhcp_lease_l2(const std::string& device_name,
                                                                           const uint8_t mac[6],
                                                                           uint32_t timeout_ms) {
    HANDLE h = open_ndisuio_handle(true);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    if (!bind_ndisuio_device(h, device_name) || !ndisuio_set_ethertype(h, 0x0800u)) {
        CloseHandle(h);
        return std::nullopt;
    }

    uint32_t xid = 0;
    fill_secure_random(reinterpret_cast<uint8_t*>(&xid), sizeof(xid));
    if (xid == 0) xid = 0x534E4448u;

    auto disc = DhcpClientProtocol::build_discover(mac, xid, "StarNet");
    auto disc_frame = DhcpClientProtocol::wrap_l2_broadcast_frame(mac, disc, 1);

    std::optional<DhcpClientLease> offer;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    // Phase 1: DISCOVER -> OFFER
    for (int retry = 0; retry < 3 && !offer.has_value(); ++retry) {
        if (pcap_.is_open()) pcap_.write_packet(disc_frame.data(), disc_frame.size());
        ndisuio_write_frame(h, disc_frame.data(), disc_frame.size());
        auto step_end = std::min(deadline, std::chrono::steady_clock::now() + std::chrono::milliseconds(1400));
        while (std::chrono::steady_clock::now() < step_end) {
            std::vector<uint8_t> rx;
            if (!ndisuio_read_frame_timeout(h, rx, 350)) continue;
            if (pcap_.is_open()) pcap_.write_packet(rx.data(), rx.size());
            std::vector<uint8_t> dhcp_rx;
            if (!DhcpClientProtocol::unwrap_l2_dhcp_reply(rx.data(), rx.size(), mac, dhcp_rx)) continue;
            auto parsed = DhcpClientProtocol::parse_reply(dhcp_rx.data(), dhcp_rx.size(), xid);
            if (parsed.has_value() && parsed->valid && parsed->msg_type == 2 /*OFFER*/) {
                offer = parsed;
                break;
            }
        }
    }

    if (!offer.has_value()) {
        CloseHandle(h);
        return std::nullopt;
    }

    // Phase 2: REQUEST -> ACK
    auto req = DhcpClientProtocol::build_request(mac, xid, offer->offered_ip, offer->server_id, "StarNet");
    auto req_frame = DhcpClientProtocol::wrap_l2_broadcast_frame(mac, req, 2);

    std::optional<DhcpClientLease> ack;
    for (int retry = 0; retry < 3 && !ack.has_value(); ++retry) {
        if (pcap_.is_open()) pcap_.write_packet(req_frame.data(), req_frame.size());
        ndisuio_write_frame(h, req_frame.data(), req_frame.size());
        auto step_end = std::min(deadline, std::chrono::steady_clock::now() + std::chrono::milliseconds(1400));
        while (std::chrono::steady_clock::now() < step_end) {
            std::vector<uint8_t> rx;
            if (!ndisuio_read_frame_timeout(h, rx, 350)) continue;
            if (pcap_.is_open()) pcap_.write_packet(rx.data(), rx.size());
            std::vector<uint8_t> dhcp_rx;
            if (!DhcpClientProtocol::unwrap_l2_dhcp_reply(rx.data(), rx.size(), mac, dhcp_rx)) continue;
            auto parsed = DhcpClientProtocol::parse_reply(dhcp_rx.data(), dhcp_rx.size(), xid);
            if (parsed.has_value() && parsed->valid && parsed->msg_type == 5 /*ACK*/) {
                ack = parsed;
                break;
            }
        }
    }

    CloseHandle(h);
    return ack.has_value() ? ack : offer;
}

WifiConnectResult NdisDirectWifiEngine::connect(const std::string& ssid,
                                                const std::string& passphrase_in,
                                                const std::string& auth_hint,
                                                bool hidden,
                                                INetHal* hal_for_ip_config,
                                                std::function<void(const std::string&)> on_progress) {
    WifiConnectResult res;
    auto report = [&](const std::string& msg) {
        log_info("Direct80211", msg);
        if (on_progress) on_progress(msg);
    };

    if (ssid.empty() || ssid.size() > 32) {
        res.message = "Invalid SSID (must be 1..32 bytes)";
        return res;
    }

    auto adapters = list_wifi_adapters();
    if (adapters.empty()) {
        res.message = "Direct 802.11: No NDIS Wi-Fi adapter accessible via \\\\.\\Ndisuio (requires Administrator / LocalSystem)";
        return res;
    }
    const auto& ad = adapters.front();

    // Resolve passphrase from caller or StarNet's own encrypted Profile Vault
    std::string passphrase = passphrase_in;
    std::string eff_auth = auth_hint;
    if (passphrase.empty()) {
        if (auto vp = vault_.get_profile(ssid)) {
            passphrase = vp->passphrase;
            if (eff_auth.empty()) eff_auth = vp->auth;
        }
    }

    report("Direct 802.11: Scanning hardware BSS for '" + ssid + "'...");
    if (hidden) {
        trigger_scan(ssid);
        Sleep(700);
    }
    auto nets = scan_networks(!hidden);
    uint8_t target_bssid[6]{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    bool found_bssid = false;
    std::string detected_cipher = "AES";
    for (const auto& wn : nets) {
        if (wn.ssid == ssid) {
            if (eff_auth.empty()) eff_auth = wn.auth;
            detected_cipher = wn.cipher;
            if (parse_mac_colon(wn.bssid, target_bssid)) found_bssid = true;
            break;
        }
    }

    const bool is_open = passphrase.empty() && (eff_auth.empty() || eff_auth == "OPEN");
    const bool is_wpa1 = (!is_open && eff_auth == "WPA-PSK");
    const bool is_sha256 = (!is_open && eff_auth.find("SHA256") != std::string::npos);
    Dot11Akm akm = is_open ? Dot11Akm::Open
                           : (is_wpa1 ? Dot11Akm::WpaPsk
                                      : (is_sha256 ? Dot11Akm::Wpa2PskSha256 : Dot11Akm::Wpa2Psk));
    Dot11Cipher cipher = is_open ? Dot11Cipher::None
                                 : ((detected_cipher == "TKIP") ? Dot11Cipher::TKIP : Dot11Cipher::CCMP128);

    if (!is_open && passphrase.size() < 8) {
        res.message = "Direct 802.11: Passphrase required (8..63 chars) for secured network '" + ssid + "'";
        return res;
    }

    // Stop any previous background GTK rekey thread before re-associating
    stop_rekey_thread();

    HANDLE h_ctl = open_ndisuio_handle(false);
    if (h_ctl == INVALID_HANDLE_VALUE || !bind_ndisuio_device(h_ctl, ad.device_name)) {
        if (h_ctl != INVALID_HANDLE_VALUE) CloseHandle(h_ctl);
        res.message = "Direct 802.11: Failed to bind \\\\.\\Ndisuio to adapter " + ad.description;
        return res;
    }

    // Open dedicated overlapped EAPOL (EtherType 0x888E) handle BEFORE issuing CONNECT_REQUEST
    HANDLE h_eapol = INVALID_HANDLE_VALUE;
    if (!is_open) {
        h_eapol = open_ndisuio_handle(true);
        if (h_eapol != INVALID_HANDLE_VALUE) {
            if (!bind_ndisuio_device(h_eapol, ad.device_name) || !ndisuio_set_ethertype(h_eapol, kEtherTypeEapol)) {
                CloseHandle(h_eapol);
                h_eapol = INVALID_HANDLE_VALUE;
            }
        }
    }

    bool assoc_issued = false;
    if (ad.supports_dot11) {
        report("Direct 802.11: Configuring Native 802.11 radio & RSN parameters...");
        BOOLEAN radio_on = TRUE;
        ndisuio_set_oid(h_ctl, kOidDot11NicPowerState, &radio_on, sizeof(radio_on));

        StarDot11CurrentOpMode opm{};
        opm.uCurrentOpMode = kDot11OpModeExtSta;
        ndisuio_set_oid(h_ctl, kOidDot11CurrentOpMode, &opm, sizeof(opm));

        ULONG bss_type = 1; // infrastructure
        ndisuio_set_oid(h_ctl, kOidDot11DesiredBssType, &bss_type, sizeof(bss_type));

        BOOLEAN hidden_flag = hidden ? TRUE : FALSE;
        ndisuio_set_oid(h_ctl, kOidDot11HiddenNetworkEnabled, &hidden_flag, sizeof(hidden_flag));

        // Auth algorithm (supports WPA3-SAE with automatic WPA2-PSK transition fallback)
        StarDot11AlgoList auth_list{};
        auth_list.Header = {kNdisObjectTypeDefault, 1, static_cast<USHORT>(sizeof(auth_list))};
        auth_list.uNumOfEntries = 1;
        auth_list.uTotalNumOfEntries = 1;
        const bool is_wpa3 = (akm == Dot11Akm::Wpa3Sae);
        auth_list.AlgorithmIds[0] = is_open ? kDot11AuthOpen
                                            : (is_wpa3 ? 9u /* DOT11_AUTH_ALGO_WPA3_SAE */
                                                       : (is_wpa1 ? kDot11AuthWpaPsk : kDot11AuthRsnaPsk));
        if (!ndisuio_set_oid(h_ctl, kOidDot11EnabledAuthAlgo, &auth_list, sizeof(auth_list)) && is_wpa3) {
            auth_list.AlgorithmIds[0] = kDot11AuthRsnaPsk;
            ndisuio_set_oid(h_ctl, kOidDot11EnabledAuthAlgo, &auth_list, sizeof(auth_list));
        }

        // Unicast & Multicast cipher algorithms
        StarDot11AlgoList cipher_list{};
        cipher_list.Header = {kNdisObjectTypeDefault, 1, static_cast<USHORT>(sizeof(cipher_list))};
        cipher_list.uNumOfEntries = 1;
        cipher_list.uTotalNumOfEntries = 1;
        cipher_list.AlgorithmIds[0] = is_open ? kDot11CipherNone
                                              : ((cipher == Dot11Cipher::TKIP) ? kDot11CipherTkip : kDot11CipherCcmp);
        ndisuio_set_oid(h_ctl, kOidDot11EnabledUcastCipher, &cipher_list, sizeof(cipher_list));
        ndisuio_set_oid(h_ctl, kOidDot11EnabledMcastCipher, &cipher_list, sizeof(cipher_list));

        // Exclude unencrypted frames EXCEPT EtherType 0x888E (EAPOL 4-Way Handshake!)
        BOOLEAN excl = is_open ? FALSE : TRUE;
        ndisuio_set_oid(h_ctl, kOidDot11ExcludeUnencrypted, &excl, sizeof(excl));
        if (!is_open) {
            StarDot11PrivacyExemptionList pex{};
            pex.Header = {kNdisObjectTypeDefault, 1, static_cast<USHORT>(sizeof(pex))};
            pex.uNumOfEntries = 1;
            pex.uTotalNumOfEntries = 1;
            // EtherType in network byte order (0x888E -> 0x8E88 on little-endian)
            pex.Entries[0].usEtherType = static_cast<USHORT>(((kEtherTypeEapol & 0xFFu) << 8) | ((kEtherTypeEapol >> 8) & 0xFFu));
            pex.Entries[0].usExemptionActionType = 1; // DOT11_EXEMPT_ALWAYS
            pex.Entries[0].usExemptionPacketType = 3; // DOT11_EXEMPT_BOTH
            ndisuio_set_oid(h_ctl, kOidDot11PrivacyExemptionList, &pex, sizeof(pex));
        }

        // Desired SSID & BSSID lists
        StarDot11SsidList ssid_list{};
        ssid_list.Header = {kNdisObjectTypeDefault, 1, static_cast<USHORT>(sizeof(ssid_list))};
        ssid_list.uNumOfEntries = 1;
        ssid_list.uTotalNumOfEntries = 1;
        ssid_list.SSIDs[0].uSSIDLength = static_cast<ULONG>(ssid.size());
        std::memcpy(ssid_list.SSIDs[0].ucSSID, ssid.data(), ssid.size());
        ndisuio_set_oid(h_ctl, kOidDot11DesiredSsidList, &ssid_list, sizeof(ssid_list));

        StarDot11BssidList bssid_list{};
        bssid_list.Header = {kNdisObjectTypeDefault, 1, static_cast<USHORT>(sizeof(bssid_list))};
        bssid_list.uNumOfEntries = 1;
        bssid_list.uTotalNumOfEntries = 1;
        std::memcpy(bssid_list.BSSIDs[0], target_bssid, 6);
        ndisuio_set_oid(h_ctl, kOidDot11DesiredBssidList, &bssid_list, sizeof(bssid_list));

        report("Direct 802.11: Issuing OID_DOT11_CONNECT_REQUEST to '" + ssid + "'...");
        assoc_issued = ndisuio_set_oid(h_ctl, kOidDot11ConnectRequest, nullptr, 0);
        if (!assoc_issued) {
            DWORD err = GetLastError();
            res.error_code = err;
        }
    } else if (ad.supports_ndis5) {
        report("Direct 802.11 (NDIS 5.1 XP): Configuring association for '" + ssid + "'...");
        ULONG infra = 1; // Ndis802_11Infrastructure
        ndisuio_set_oid(h_ctl, kOid80211InfrastructureMode, &infra, sizeof(infra));
        ULONG auth5 = is_open ? 0u : (is_wpa1 ? 4u /*WPAPSK*/ : 7u /*WPA2PSK*/);
        ndisuio_set_oid(h_ctl, kOid80211AuthenticationMode, &auth5, sizeof(auth5));
        ULONG enc5 = is_open ? 1u /*WEPDisabled*/ : ((cipher == Dot11Cipher::TKIP) ? 4u /*Enc2*/ : 6u /*Enc3 AES*/);
        ndisuio_set_oid(h_ctl, kOid80211EncryptionStatus, &enc5, sizeof(enc5));
        StarDot11Ssid ss{};
        ss.uSSIDLength = static_cast<ULONG>(ssid.size());
        std::memcpy(ss.ucSSID, ssid.data(), ssid.size());
        assoc_issued = ndisuio_set_oid(h_ctl, kOid80211Ssid, &ss, sizeof(ss));
    }

    if (!assoc_issued) {
        if (h_eapol != INVALID_HANDLE_VALUE) CloseHandle(h_eapol);
        CloseHandle(h_ctl);
        res.message = "Direct 802.11: Driver rejected connect request (err=" + std::to_string(res.error_code) +
                      " — if WlanSvc is holding the adapter exclusively, stop WlanSvc or use Auto mode)";
        return res;
    }

    // If secured, execute our from-scratch IEEE 802.11i 4-Way Handshake over \\.\Ndisuio (0x888E)
    if (!is_open) {
        if (h_eapol == INVALID_HANDLE_VALUE) {
            CloseHandle(h_ctl);
            res.message = "Direct 802.11: Associated, but could not open 0x888E EAPOL channel";
            return res;
        }

        report("Direct 802.11: Running from-scratch IEEE 802.11i 4-Way Handshake...");
        auto sup = std::make_shared<WpaSupplicantStateMachine>();
        uint8_t zero_ap[6]{};
        const uint8_t* ap_mac_ptr = found_bssid ? target_bssid : zero_ap;
        std::array<uint8_t, 32> derived_pmk{};
        if (found_bssid) {
            if (auto cached = pmkid_cache_.find(ssid, target_bssid)) {
                report("Direct 802.11: Fast-reconnect using cached 802.11i/802.11r PMKID");
                derived_pmk = cached->pmk;
                sup->init_with_pmk(ssid, cached->pmk, ad.mac, ap_mac_ptr, akm, cipher, cipher);
            } else {
                derive_wpa_pmk(passphrase, ssid, derived_pmk);
                sup->init_with_pmk(ssid, derived_pmk, ad.mac, ap_mac_ptr, akm, cipher, cipher);
            }
        } else {
            derive_wpa_pmk(passphrase, ssid, derived_pmk);
            sup->init_with_pmk(ssid, derived_pmk, ad.mac, ap_mac_ptr, akm, cipher, cipher);
        }

        bool hs_ok = false;
        std::string last_hs_status = "Timed out waiting for AP EAPOL-Key Msg 1/4";
        const auto hs_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);

        while (std::chrono::steady_clock::now() < hs_deadline) {
            std::vector<uint8_t> rx;
            if (!ndisuio_read_frame_timeout(h_eapol, rx, 500)) continue;
            if (pcap_.is_open()) pcap_.write_packet(rx.data(), rx.size());

            auto step = sup->process_rx_frame(rx.data(), rx.size());
            if (!step.consumed) continue;
            if (!step.status.empty()) {
                last_hs_status = step.status;
                report(step.status);
            }
            if (step.send_frame && !step.tx_frame.empty()) {
                if (pcap_.is_open()) pcap_.write_packet(step.tx_frame.data(), step.tx_frame.size());
                ndisuio_write_frame(h_eapol, step.tx_frame.data(), step.tx_frame.size());
            }
            if (step.handshake_complete && found_bssid) {
                auto pmkid = compute_pmkid_wpa2(derived_pmk, target_bssid, ad.mac);
                pmkid_cache_.put(ssid, target_bssid, derived_pmk.data(), pmkid.data(), akm);
            }
            if (step.ptk_installed) {
                uint8_t bssid_install[6]{};
                std::memcpy(bssid_install, rx.data() + 6, 6);
                std::memcpy(target_bssid, bssid_install, 6);
                if (ad.supports_dot11) {
                    install_dot11_pairwise_key(h_ctl, bssid_install, cipher, sup->ptk());
                } else if (ad.supports_ndis5) {
                    install_ndis5_key(h_ctl, bssid_install, 0, sup->ptk().tk.data(), sup->ptk().tk_len, true);
                }
            }
            if (step.gtk_installed) {
                if (ad.supports_dot11) {
                    install_dot11_group_key(h_ctl, target_bssid, cipher, sup->gtk());
                } else if (ad.supports_ndis5) {
                    install_ndis5_key(h_ctl, target_bssid, sup->gtk().key_id, sup->gtk().key.data(), sup->gtk().key_len, false);
                }
            }
            if (step.handshake_complete) {
                hs_ok = true;
                break;
            }
            if (sup->state() == HandshakeState::Failed) {
                break;
            }
        }

        if (!hs_ok) {
            CloseHandle(h_eapol);
            CloseHandle(h_ctl);
            res.message = "Direct 802.11: " + last_hs_status;
            return res;
        }

        // Launch background GTK Group Key Rekey responder thread so long sessions never drop!
        std::string dev_copy = ad.device_name;
        bool dot11_copy = ad.supports_dot11;
        uint8_t bssid_copy[6];
        std::memcpy(bssid_copy, target_bssid, 6);
        {
            std::lock_guard<std::mutex> lk(mu_);
            rekey_handle_ = reinterpret_cast<void*>(h_eapol);
            rekey_running_.store(true);
            active_ssid_ = ssid;
            std::memcpy(active_bssid_, target_bssid, 6);
        }
        rekey_thread_ = std::thread([this, h_eapol, dev_copy, dot11_copy, cipher, sup, bssid_copy]() {
            while (rekey_running_.load()) {
                std::vector<uint8_t> rx;
                if (!ndisuio_read_frame_timeout(h_eapol, rx, 250)) continue;
                if (pcap_.is_open()) pcap_.write_packet(rx.data(), rx.size());
                auto step = sup->process_rx_frame(rx.data(), rx.size());
                if (!step.consumed) continue;
                if (step.send_frame && !step.tx_frame.empty()) {
                    if (pcap_.is_open()) pcap_.write_packet(step.tx_frame.data(), step.tx_frame.size());
                    ndisuio_write_frame(h_eapol, step.tx_frame.data(), step.tx_frame.size());
                }
                if (step.gtk_installed) {
                    HANDLE h_key = open_ndisuio_handle(false);
                    if (h_key != INVALID_HANDLE_VALUE) {
                        if (bind_ndisuio_device(h_key, dev_copy)) {
                            if (dot11_copy) install_dot11_group_key(h_key, bssid_copy, cipher, sup->gtk());
                            else install_ndis5_key(h_key, bssid_copy, sup->gtk().key_id, sup->gtk().key.data(), sup->gtk().key_len, false);
                        }
                        CloseHandle(h_key);
                    }
                    log_info("Direct80211", "Installed rotated WPA Group Temporal Key (GTK)");
                }
            }
        });
    } else {
        std::lock_guard<std::mutex> lk(mu_);
        active_ssid_ = ssid;
        std::memcpy(active_bssid_, target_bssid, 6);
    }

    CloseHandle(h_ctl);

    // Persist credentials into StarNet's own encrypted Profile Vault (zero WlanSvc XML!)
    VaultWifiProfile vp;
    vp.ssid = ssid;
    vp.passphrase = passphrase;
    vp.auth = is_open ? "OPEN" : (eff_auth.empty() ? "WPA2-PSK" : eff_auth);
    vp.cipher = is_open ? "NONE" : detected_cipher;
    vp.hidden = hidden;
    vp.auto_connect = true;
    vault_.save_profile(vp);

    // Acquire IPv4 lease via StarNet's from-scratch RFC 2131 DHCPv4 Client if OS Dhcp didn't assign one
    std::string ip_note;
    if (hal_for_ip_config) {
        Sleep(1200);
        uint32_t wifi_if_index = 0;
        std::string wifi_adapter_name;
        uint32_t existing_ip = 0;
        for (const auto& iface : hal_for_ip_config->list_interfaces()) {
            if (iface.name.find(ad.guid) != std::string::npos ||
                ad.guid.find(iface.name) != std::string::npos) {
                wifi_if_index = iface.if_index;
                wifi_adapter_name = iface.name;
                existing_ip = iface.ipv4_addr;
                break;
            }
        }
        bool has_routable_ip = (existing_ip != 0 && ((existing_ip >> 16) != 0xA9FEu));
        if (!has_routable_ip && wifi_if_index != 0) {
            report("Direct 802.11: Running StarNet built-in RFC 2131 DHCPv4 Client...");
            if (auto lease = acquire_dhcp_lease_l2(ad.device_name, ad.mac, 5000)) {
                uint8_t prefix = DhcpClientProtocol::mask_to_prefix_len(lease->subnet_mask);
                if (prefix == 0) prefix = 24;
                hal_for_ip_config->configure_static_ipv4(wifi_if_index, lease->offered_ip, prefix);
                if (lease->gateway_ip != 0) {
                    RouteRow def_rt{};
                    def_rt.dest = 0;
                    def_rt.mask = 0;
                    def_rt.next_hop = lease->gateway_ip;
                    def_rt.if_index = wifi_if_index;
                    def_rt.metric = 25;
                    hal_for_ip_config->add_route(def_rt);
                }
                if (!lease->dns_servers.empty() && !wifi_adapter_name.empty()) {
                    hal_for_ip_config->configure_dns_servers(wifi_adapter_name, lease->dns_servers);
                }
                ip_note = " | IP " + std::to_string((lease->offered_ip >> 24) & 0xFF) + "." +
                          std::to_string((lease->offered_ip >> 16) & 0xFF) + "." +
                          std::to_string((lease->offered_ip >> 8) & 0xFF) + "." +
                          std::to_string(lease->offered_ip & 0xFF) + " (StarNet DHCP)";
            }
        }
    }

    res.ok = true;
    res.message = "Connected to '" + ssid + "' via StarNet Direct 802.11 (Zero MS Services)" + ip_note;
    return res;
}

bool NdisDirectWifiEngine::disconnect(const std::string& iface_guid) {
    stop_rekey_thread();
    {
        std::lock_guard<std::mutex> lk(mu_);
        active_ssid_.clear();
        std::memset(active_bssid_, 0, sizeof(active_bssid_));
    }

    auto adapters = list_wifi_adapters();
    bool ok = false;
    for (const auto& ad : adapters) {
        if (!iface_guid.empty() && ad.guid.find(iface_guid) == std::string::npos) continue;
        HANDLE h = open_ndisuio_handle(false);
        if (h == INVALID_HANDLE_VALUE) continue;
        if (bind_ndisuio_device(h, ad.device_name)) {
            if (ad.supports_dot11 && ndisuio_set_oid(h, kOidDot11DisconnectRequest, nullptr, 0)) {
                ok = true;
            } else if (ad.supports_ndis5) {
                ULONG dummy = 0;
                if (ndisuio_set_oid(h, kOid80211Disassociate, &dummy, sizeof(dummy))) {
                    ok = true;
                }
            }
        }
        CloseHandle(h);
    }
    return ok;
}

#endif // _WIN32

} // namespace starnet::wifi
