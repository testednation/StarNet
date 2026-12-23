#include "starnet/peripheral_engine.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <winspool.h>
#include <setupapi.h>
#include <devguid.h>
#else
#include <filesystem>
#include <fcntl.h>
#include <poll.h>
#include <termios.h>
#include <unistd.h>
namespace fs = std::filesystem;
#endif

namespace starnet {

namespace {

const char* kind_to_str(starnet_peripheral_kind_t k) {
    switch (k) {
        case STARNET_DEV_PRINTER: return "printer";
        case STARNET_DEV_SERIAL:  return "serial";
        case STARNET_DEV_USB:     return "usb";
        case STARNET_DEV_STORAGE: return "storage";
        default:                  return "unknown";
    }
}

starnet_peripheral_kind_t str_to_kind(const std::string& s) {
    if (s == "printer") return STARNET_DEV_PRINTER;
    if (s == "serial")  return STARNET_DEV_SERIAL;
    if (s == "usb")     return STARNET_DEV_USB;
    if (s == "storage") return STARNET_DEV_STORAGE;
    return STARNET_DEV_UNKNOWN;
}

std::string sanitize_field(std::string s) {
    for (char& c : s) {
        if (c == '|' || c == '\n' || c == '\r') c = ' ';
    }
    return s;
}

bool read_line(starnet_socket_t fd, std::string& out, size_t max_len = 4096) {
    out.clear();
    char ch = 0;
    while (out.size() < max_len) {
#ifdef _WIN32
        int n = recv(fd, &ch, 1, 0);
#else
        ssize_t n = recv(fd, &ch, 1, 0);
#endif
        if (n <= 0) return !out.empty();
        if (ch == '\n') return true;
        if (ch != '\r') out.push_back(ch);
    }
    return true;
}

#ifdef _WIN32
std::string wide_to_utf8(const wchar_t* wstr) {
    if (!wstr || !*wstr) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string& str) {
    if (str.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, nullptr, 0);
    if (needed <= 1) return {};
    std::wstring out(static_cast<size_t>(needed - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, out.data(), needed);
    return out;
}
#endif

} // namespace

PeripheralEngine::~PeripheralEngine() {
    stop();
}

std::vector<SharedPeripheral> PeripheralEngine::enumerate_printers() {
    std::vector<SharedPeripheral> out;
#ifdef _WIN32
    DWORD needed = 0, returned = 0;
    EnumPrintersW(PRINTER_ENUM_LOCAL, nullptr, 2, nullptr, 0, &needed, &returned);
    if (needed > 0) {
        std::vector<BYTE> buf(needed);
        if (EnumPrintersW(PRINTER_ENUM_LOCAL, nullptr, 2, buf.data(), needed, &needed, &returned)) {
            auto* infos = reinterpret_cast<PRINTER_INFO_2W*>(buf.data());
            for (DWORD i = 0; i < returned; ++i) {
                SharedPeripheral p;
                p.kind = STARNET_DEV_PRINTER;
                p.name = wide_to_utf8(infos[i].pPrinterName);
                p.system_path = p.name;
                p.id = "printer:" + std::to_string(i);
                p.online = (infos[i].Status == 0);
                if (!p.name.empty()) out.push_back(std::move(p));
            }
        }
    }
#else
    // Detect CUPS printers if /etc/cups/printers.conf is readable
    std::ifstream pf("/etc/cups/printers.conf");
    std::string line;
    int idx = 0;
    while (std::getline(pf, line)) {
        if (line.rfind("<Printer ", 0) == 0 || line.rfind("<DefaultPrinter ", 0) == 0) {
            auto sp = line.find(' ');
            auto gt = line.find('>');
            if (sp != std::string::npos && gt != std::string::npos && gt > sp + 1) {
                SharedPeripheral p;
                p.kind = STARNET_DEV_PRINTER;
                p.name = line.substr(sp + 1, gt - sp - 1);
                p.system_path = p.name;
                p.id = "printer:" + std::to_string(idx++);
                p.online = true;
                out.push_back(std::move(p));
            }
        }
    }
#endif
    return out;
}

std::vector<SharedPeripheral> PeripheralEngine::enumerate_serial_ports() {
    std::vector<SharedPeripheral> out;
#ifdef _WIN32
    HKEY hkey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\SERIALCOMM", 0, KEY_READ, &hkey) == ERROR_SUCCESS) {
        DWORD idx = 0;
        wchar_t val_name[256];
        BYTE data[256];
        for (;;) {
            DWORD vlen = 256;
            DWORD dlen = sizeof(data);
            DWORD type = 0;
            LONG rc = RegEnumValueW(hkey, idx++, val_name, &vlen, nullptr, &type, data, &dlen);
            if (rc != ERROR_SUCCESS) break;
            if (type == REG_SZ) {
                std::string com = wide_to_utf8(reinterpret_cast<const wchar_t*>(data));
                if (!com.empty()) {
                    SharedPeripheral p;
                    p.kind = STARNET_DEV_SERIAL;
                    p.id = "serial:" + com;
                    p.name = com + " (" + wide_to_utf8(val_name) + ")";
                    p.system_path = R"(\\.\)" + com;
                    p.online = true;
                    out.push_back(std::move(p));
                }
            }
        }
        RegCloseKey(hkey);
    }
#else
    std::error_code ec;
    if (fs::exists("/dev", ec)) {
        for (const auto& entry : fs::directory_iterator("/dev", ec)) {
            std::string fn = entry.path().filename().string();
            if (fn.rfind("ttyUSB", 0) == 0 || fn.rfind("ttyACM", 0) == 0) {
                SharedPeripheral p;
                p.kind = STARNET_DEV_SERIAL;
                p.id = "serial:" + fn;
                p.name = fn;
                p.system_path = entry.path().string();
                p.online = true;
                out.push_back(std::move(p));
            }
        }
    }
#endif
    return out;
}

std::vector<SharedPeripheral> PeripheralEngine::enumerate_usb_devices() {
    std::vector<SharedPeripheral> out;
#ifdef _WIN32
    HDEVINFO devinfo = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (devinfo != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA data{};
        data.cbSize = sizeof(data);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(devinfo, i, &data); ++i) {
            wchar_t inst_id[512] = {};
            if (!SetupDiGetDeviceInstanceIdW(devinfo, &data, inst_id, 512, nullptr)) continue;
            std::string inst = wide_to_utf8(inst_id);
            auto vid_pos = inst.find("VID_");
            auto pid_pos = inst.find("PID_");
            if (vid_pos == std::string::npos || pid_pos == std::string::npos) continue;

            std::string vid = inst.substr(vid_pos + 4, 4);
            std::string pid = inst.substr(pid_pos + 4, 4);

            wchar_t desc[256] = {};
            DWORD reg_type = 0;
            std::string friendly;
            if (SetupDiGetDeviceRegistryPropertyW(devinfo, &data, SPDRP_FRIENDLYNAME, &reg_type,
                                                  reinterpret_cast<PBYTE>(desc), sizeof(desc), nullptr) ||
                SetupDiGetDeviceRegistryPropertyW(devinfo, &data, SPDRP_DEVICEDESC, &reg_type,
                                                  reinterpret_cast<PBYTE>(desc), sizeof(desc), nullptr)) {
                friendly = wide_to_utf8(desc);
            }
            if (friendly.empty()) friendly = "USB Device " + vid + ":" + pid;

            SharedPeripheral p;
            p.kind = STARNET_DEV_USB;
            p.id = "usb:" + vid + ":" + pid + ":" + std::to_string(i);
            p.name = friendly;
            p.system_path = inst;
            p.vendor_id = vid;
            p.product_id = pid;
            p.online = true;
            out.push_back(std::move(p));
        }
        SetupDiDestroyDeviceInfoList(devinfo);
    }
#else
    std::error_code ec;
    const fs::path usb_root("/sys/bus/usb/devices");
    if (fs::exists(usb_root, ec)) {
        for (const auto& entry : fs::directory_iterator(usb_root, ec)) {
            fs::path vid_file = entry.path() / "idVendor";
            fs::path pid_file = entry.path() / "idProduct";
            if (!fs::exists(vid_file, ec) || !fs::exists(pid_file, ec)) continue;

            auto read_trim = [](const fs::path& p) {
                std::ifstream f(p);
                std::string s;
                std::getline(f, s);
                while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
                return s;
            };
            std::string vid = read_trim(vid_file);
            std::string pid = read_trim(pid_file);
            std::string prod = read_trim(entry.path() / "product");
            if (prod.empty()) prod = "USB Device " + vid + ":" + pid;

            SharedPeripheral p;
            p.kind = STARNET_DEV_USB;
            p.id = "usb:" + entry.path().filename().string();
            p.name = prod;
            p.system_path = entry.path().string();
            p.vendor_id = vid;
            p.product_id = pid;
            p.online = true;
            out.push_back(std::move(p));
        }
    }
#endif
    return out;
}

std::vector<SharedPeripheral> PeripheralEngine::refresh_devices() {
    std::vector<SharedPeripheral> found;
    if (cfg_.share_printers) {
        auto p = enumerate_printers();
        found.insert(found.end(), p.begin(), p.end());
    }
    if (cfg_.share_serial) {
        auto s = enumerate_serial_ports();
        found.insert(found.end(), s.begin(), s.end());
    }
    if (cfg_.share_usb) {
        auto u = enumerate_usb_devices();
        found.insert(found.end(), u.begin(), u.end());
    }

    std::lock_guard<std::mutex> lk(mu_);
    devices_ = found;
    devices_.insert(devices_.end(), virtual_devices_.begin(), virtual_devices_.end());
    return devices_;
}

std::vector<SharedPeripheral> PeripheralEngine::list_devices() const {
    std::lock_guard<std::mutex> lk(mu_);
    return devices_;
}

std::vector<std::string> PeripheralEngine::device_summaries() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> out;
    out.reserve(devices_.size());
    for (const auto& d : devices_) {
        out.push_back(std::string(kind_to_str(d.kind)) + ":" + d.name);
    }
    return out;
}

void PeripheralEngine::register_virtual_device(const SharedPeripheral& dev) {
    std::lock_guard<std::mutex> lk(mu_);
    virtual_devices_.push_back(dev);
    devices_.push_back(dev);
}

void PeripheralEngine::set_custom_print_sink(PrintSinkCallback sink) {
    std::lock_guard<std::mutex> lk(mu_);
    custom_print_sink_ = std::move(sink);
}

bool PeripheralEngine::start(const PeripheralConfig& cfg) {
    if (running_.load()) return true;
    cfg_ = cfg;
    refresh_devices();

    mux_listener_ = create_tcp_listener(cfg_.mux_port);
    if (!mux_listener_.valid()) {
        log_warn("Peripheral", "Failed to bind peripheral mux TCP port " + std::to_string(cfg_.mux_port));
        return false;
    }
    set_socket_recv_timeout(mux_listener_.get(), 250);
    bound_mux_port_.store(get_bound_port(mux_listener_.get()));

    if (cfg_.share_printers && cfg_.enable_raw_print) {
        raw_print_listener_ = create_tcp_listener(cfg_.raw_print_port);
        if (raw_print_listener_.valid()) {
            set_socket_recv_timeout(raw_print_listener_.get(), 250);
            bound_raw_print_port_.store(get_bound_port(raw_print_listener_.get()));
        } else {
            log_warn("Peripheral", "Raw print port " + std::to_string(cfg_.raw_print_port) +
                     " busy; StarNet mux port still handles printing");
        }
    }

    running_.store(true);
    mux_thread_ = std::thread(&PeripheralEngine::mux_accept_loop, this);
    if (raw_print_listener_.valid()) {
        raw_print_thread_ = std::thread(&PeripheralEngine::raw_print_accept_loop, this);
    }

    log_info("Peripheral", "Peripheral sharing active on TCP " + std::to_string(bound_mux_port_.load()) +
             " (raw print TCP " + std::to_string(bound_raw_print_port_.load()) +
             ", " + std::to_string(list_devices().size()) + " device(s) discovered)");
    return true;
}

void PeripheralEngine::stop() {
    running_.store(false);
    if (mux_thread_.joinable()) mux_thread_.join();
    if (raw_print_thread_.joinable()) raw_print_thread_.join();
    mux_listener_.reset();
    raw_print_listener_.reset();
    bound_mux_port_.store(0);
    bound_raw_print_port_.store(0);
}

void PeripheralEngine::mux_accept_loop() {
    while (running_.load()) {
        starnet_socket_t lfd = mux_listener_.get();
        if (lfd == STARNET_INVALID_SOCKET) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{0, 200000};
        if (select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

        sockaddr_in peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
#else
        socklen_t plen = sizeof(peer);
#endif
        starnet_socket_t cfd = accept(lfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd == STARNET_INVALID_SOCKET) continue;
        UniqueSocket client(cfd);
        set_socket_recv_timeout(client.get(), 10000);
        std::thread(&PeripheralEngine::handle_mux_client, this, std::move(client)).detach();
    }
}

void PeripheralEngine::raw_print_accept_loop() {
    while (running_.load()) {
        starnet_socket_t lfd = raw_print_listener_.get();
        if (lfd == STARNET_INVALID_SOCKET) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{0, 200000};
        if (select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

        sockaddr_in peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
#else
        socklen_t plen = sizeof(peer);
#endif
        starnet_socket_t cfd = accept(lfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd == STARNET_INVALID_SOCKET) continue;
        UniqueSocket client(cfd);
        set_socket_recv_timeout(client.get(), 5000);
        std::thread(&PeripheralEngine::handle_raw_print_client, this, std::move(client)).detach();
    }
}

bool PeripheralEngine::submit_print_job(const SharedPeripheral& dev, const std::string& payload) {
    PrintSinkCallback custom;
    {
        std::lock_guard<std::mutex> lk(mu_);
        custom = custom_print_sink_;
    }
    if (custom) {
        return custom(dev, payload);
    }

#ifdef _WIN32
    HANDLE hprinter = nullptr;
    std::wstring wname = utf8_to_wide(dev.system_path);
    if (!OpenPrinterW(wname.data(), &hprinter, nullptr)) {
        log_error("Peripheral", "OpenPrinterW failed for " + dev.name);
        return false;
    }
    DOC_INFO_1W doc{};
    wchar_t doc_name[] = L"StarNet Remote Print Job";
    wchar_t data_type[] = L"RAW";
    doc.pDocName = doc_name;
    doc.pOutputFile = nullptr;
    doc.pDatatype = data_type;

    bool ok = false;
    if (StartDocPrinterW(hprinter, 1, reinterpret_cast<LPBYTE>(&doc)) > 0) {
        if (StartPagePrinter(hprinter)) {
            DWORD written = 0;
            if (WritePrinter(hprinter, const_cast<char*>(payload.data()),
                             static_cast<DWORD>(payload.size()), &written) &&
                written == payload.size()) {
                ok = true;
            }
            EndPagePrinter(hprinter);
        }
        EndDocPrinter(hprinter);
    }
    ClosePrinter(hprinter);
    return ok;
#else
    log_info("Peripheral", "Received " + std::to_string(payload.size()) +
             " byte print job for '" + dev.name + "' (POSIX spool stub)");
    return true;
#endif
}

void PeripheralEngine::bridge_serial_session(starnet_socket_t sock, const SharedPeripheral& dev, uint32_t baud) {
#ifdef _WIN32
    std::wstring wpath = utf8_to_wide(dev.system_path);
    HANDLE hcom = CreateFileW(wpath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, 0, nullptr);
    if (hcom == INVALID_HANDLE_VALUE) {
        std::string err = "ERR cannot open serial port\n";
        send_all(sock, err.data(), err.size());
        return;
    }
    DCB dcb{};
    dcb.DCBlength = sizeof(dcb);
    if (GetCommState(hcom, &dcb)) {
        dcb.BaudRate = baud;
        dcb.ByteSize = 8;
        dcb.Parity = NOPARITY;
        dcb.StopBits = ONESTOPBIT;
        SetCommState(hcom, &dcb);
    }
    COMMTIMEOUTS to{};
    to.ReadIntervalTimeout = 10;
    to.ReadTotalTimeoutConstant = 25;
    SetCommTimeouts(hcom, &to);

    std::string ok_msg = "OK SERIAL_ATTACHED\n";
    send_all(sock, ok_msg.data(), ok_msg.size());

    set_socket_recv_timeout(sock, 25);
    char buf[1024];
    while (running_.load()) {
        int n = recv(sock, buf, sizeof(buf), 0);
        if (n > 0) {
            DWORD written = 0;
            WriteFile(hcom, buf, static_cast<DWORD>(n), &written, nullptr);
        } else if (n == 0) {
            break;
        }
        DWORD read_bytes = 0;
        if (ReadFile(hcom, buf, sizeof(buf), &read_bytes, nullptr) && read_bytes > 0) {
            if (!send_all(sock, buf, read_bytes)) break;
        }
    }
    CloseHandle(hcom);
#else
    (void)baud;
    int sfd = open(dev.system_path.c_str(), O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (sfd < 0) {
        std::string err = "ERR cannot open serial port\n";
        send_all(sock, err.data(), err.size());
        return;
    }
    std::string ok_msg = "OK SERIAL_ATTACHED\n";
    send_all(sock, ok_msg.data(), ok_msg.size());

    pollfd pfds[2]{};
    pfds[0].fd = sock;
    pfds[0].events = POLLIN;
    pfds[1].fd = sfd;
    pfds[1].events = POLLIN;

    char buf[1024];
    while (running_.load()) {
        int rc = poll(pfds, 2, 100);
        if (rc <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            ssize_t n = recv(sock, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (write(sfd, buf, static_cast<size_t>(n)) < 0) break;
        }
        if (pfds[1].revents & POLLIN) {
            ssize_t n = read(sfd, buf, sizeof(buf));
            if (n > 0 && !send_all(sock, buf, static_cast<size_t>(n))) break;
        }
    }
    close(sfd);
#endif
}

void PeripheralEngine::handle_raw_print_client(UniqueSocket client) {
    std::string payload;
    char buf[4096];
    for (;;) {
#ifdef _WIN32
        int n = recv(client.get(), buf, sizeof(buf), 0);
#else
        ssize_t n = recv(client.get(), buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        payload.append(buf, static_cast<size_t>(n));
        if (payload.size() > 64u * 1024u * 1024u) break;
    }
    if (payload.empty()) return;

    auto devs = list_devices();
    for (const auto& d : devs) {
        if (d.kind == STARNET_DEV_PRINTER && d.online) {
            submit_print_job(d, payload);
            return;
        }
    }
    log_warn("Peripheral", "Raw port 9100 job received, but no local printer is available");
}

void PeripheralEngine::handle_mux_client(UniqueSocket client) {
    std::string line;
    if (!read_line(client.get(), line)) return;

    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;

    if (cmd == "LIST") {
        auto devs = list_devices();
        std::ostringstream oss;
        oss << "OK " << devs.size() << "\n";
        for (const auto& d : devs) {
            oss << sanitize_field(d.id) << "|"
                << kind_to_str(d.kind) << "|"
                << sanitize_field(d.name) << "|"
                << sanitize_field(d.vendor_id) << "|"
                << sanitize_field(d.product_id) << "|"
                << (d.online ? "1" : "0") << "\n";
        }
        std::string resp = oss.str();
        send_all(client.get(), resp.data(), resp.size());
        return;
    }

    if (cmd == "PRINT") {
        std::string dev_id;
        size_t len = 0;
        if (!(iss >> dev_id >> len) || len > 64u * 1024u * 1024u) {
            std::string err = "ERR invalid PRINT syntax\n";
            send_all(client.get(), err.data(), err.size());
            return;
        }
        std::string payload(len, '\0');
        if (len > 0 && !recv_exact(client.get(), payload.data(), len)) {
            return;
        }
        auto devs = list_devices();
        for (const auto& d : devs) {
            if (d.id == dev_id && d.kind == STARNET_DEV_PRINTER) {
                bool ok = submit_print_job(d, payload);
                std::string resp = ok ? "OK PRINTED\n" : "ERR SPOOL_FAILED\n";
                send_all(client.get(), resp.data(), resp.size());
                return;
            }
        }
        std::string err = "ERR PRINTER_NOT_FOUND\n";
        send_all(client.get(), err.data(), err.size());
        return;
    }

    if (cmd == "ATTACH_SERIAL") {
        std::string dev_id;
        uint32_t baud = 115200;
        iss >> dev_id >> baud;
        auto devs = list_devices();
        for (const auto& d : devs) {
            if (d.id == dev_id && d.kind == STARNET_DEV_SERIAL) {
                bridge_serial_session(client.get(), d, baud);
                return;
            }
        }
        std::string err = "ERR SERIAL_NOT_FOUND\n";
        send_all(client.get(), err.data(), err.size());
        return;
    }

    if (cmd == "USB_INFO") {
        std::string dev_id;
        iss >> dev_id;
        auto devs = list_devices();
        for (const auto& d : devs) {
            if (d.id == dev_id && d.kind == STARNET_DEV_USB) {
                std::ostringstream oss;
                oss << "OK USB " << sanitize_field(d.id) << " "
                    << d.vendor_id << ":" << d.product_id << " "
                    << sanitize_field(d.name) << "\n";
                std::string resp = oss.str();
                send_all(client.get(), resp.data(), resp.size());
                return;
            }
        }
        std::string err = "ERR USB_NOT_FOUND\n";
        send_all(client.get(), err.data(), err.size());
        return;
    }

    std::string err = "ERR UNKNOWN_COMMAND\n";
    send_all(client.get(), err.data(), err.size());
}

std::vector<SharedPeripheral> PeripheralClient::list_remote_devices(const std::string& host_ip, uint16_t mux_port) {
    std::vector<SharedPeripheral> out;
    auto sock = tcp_connect(host_ip, mux_port);
    if (!sock.valid()) return out;
    set_socket_recv_timeout(sock.get(), 3000);

    std::string req = "LIST\n";
    if (!send_all(sock.get(), req.data(), req.size())) return out;

    std::string header;
    if (!read_line(sock.get(), header)) return out;
    std::istringstream hiss(header);
    std::string ok;
    size_t count = 0;
    if (!(hiss >> ok >> count) || ok != "OK") return out;

    for (size_t i = 0; i < count; ++i) {
        std::string line;
        if (!read_line(sock.get(), line)) break;
        std::vector<std::string> parts;
        std::stringstream ss(line);
        std::string item;
        while (std::getline(ss, item, '|')) parts.push_back(item);
        if (parts.size() >= 6) {
            SharedPeripheral d;
            d.id = parts[0];
            d.kind = str_to_kind(parts[1]);
            d.name = parts[2];
            d.vendor_id = parts[3];
            d.product_id = parts[4];
            d.online = (parts[5] == "1");
            out.push_back(std::move(d));
        }
    }
    return out;
}

bool PeripheralClient::send_print_job(const std::string& host_ip, uint16_t mux_port,
                                      const std::string& device_id, const std::string& payload) {
    auto sock = tcp_connect(host_ip, mux_port);
    if (!sock.valid()) return false;
    set_socket_recv_timeout(sock.get(), 5000);

    std::ostringstream hdr;
    hdr << "PRINT " << device_id << " " << payload.size() << "\n";
    std::string hstr = hdr.str();
    if (!send_all(sock.get(), hstr.data(), hstr.size())) return false;
    if (!payload.empty() && !send_all(sock.get(), payload.data(), payload.size())) return false;

    std::string resp;
    return read_line(sock.get(), resp) && resp.rfind("OK", 0) == 0;
}

bool PeripheralClient::send_raw_print(const std::string& host_ip, uint16_t raw_print_port,
                                      const std::string& payload) {
    auto sock = tcp_connect(host_ip, raw_print_port);
    if (!sock.valid()) return false;
    return send_all(sock.get(), payload.data(), payload.size());
}

} // namespace starnet
