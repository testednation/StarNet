#include "starnet/config.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/nat_ics_engine.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/peripheral_engine.hpp"
#include "starnet/socket_util.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace {

void print_help() {
    std::cout << "StarNet CLI v" << STARNET_VERSION_STR << "\n"
              << "Usage: starnet [--ipc <endpoint>] <command> [args...]\n\n"
              << "Daemon Control Commands:\n"
              << "  status                             Show live ICS, DHCP, DNS, discovery, share & device status\n"
              << "  peers                              List automatically discovered LAN peers\n"
              << "  leases                             List active DHCP leases\n"
              << "  dns                                List local *.starnet / *.local DNS entries\n"
              << "  shares                             List local shared folders\n"
              << "  share-add <name> <path> [ro|rw]    Export a folder immediately over zero-config HTTP/WebDAV\n"
              << "  devices                            List local auto-shared printers, serial ports, and USB devices\n"
              << "  reconcile                          Re-scan adapters and peripherals immediately\n\n"
              << "Direct Peer & Diagnostics Commands (work even without daemon):\n"
              << "  doctor                             Inspect OS adapters, elevation, and planned auto-ICS topology\n"
              << "  remote-devices <ip> [port]         Query peripherals exported by a remote StarNet peer\n"
              << "  print <ip> <device_id> <file>      Send a file to a remote peer's shared printer\n"
              << "  download <ip> <url_path> <out>     Download a file from a remote peer's file share\n"
              << "  upload <ip> <url_path> <in>        Upload a file to a remote peer's file share\n";
}

int run_doctor() {
    auto hal = starnet::create_platform_net_hal();
    auto cfg = starnet::Config::load_default();
    auto ifaces = hal->list_interfaces();
    auto topo = starnet::NatIcsEngine::plan_topology(ifaces, cfg);

    std::cout << "StarNet Diagnostics (v" << STARNET_VERSION_STR << ")\n";
    std::cout << "  Elevated (Admin/Root): " << (hal->is_elevated() ? "YES" : "NO (run elevated for full ICS/DHCP/DNS)") << "\n";
    std::cout << "  Detected Adapters:     " << ifaces.size() << "\n";
    for (const auto& i : ifaces) {
        std::cout << "    [" << i.if_index << "] " << i.friendly_name
                  << "  up=" << (i.oper_up ? "yes" : "no")
                  << "  ip=" << starnet::format_ipv4(i.ipv4_addr)
                  << "  gw=" << (i.has_default_gateway ? starnet::format_ipv4(i.ipv4_gateway) : "-")
                  << "  mac=" << starnet::format_mac(i.mac)
                  << "  metric=" << i.metric << "\n";
    }
    std::cout << "  Planned WAN Upstream:  "
              << (topo.wan ? (topo.wan->friendly_name + " (" + starnet::format_ipv4(topo.wan->ipv4_addr) + ")") : "none")
              << "\n";
    std::cout << "  Planned Shared LANs:   " << topo.lan_shared.size() << "\n";
    for (const auto& l : topo.lan_shared) {
        std::cout << "    - " << l.friendly_name << " -> " << starnet::format_ipv4(topo.gateway_ip)
                  << "/" << static_cast<int>(topo.prefix_len) << "\n";
    }
    return 0;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_help();
        return 0;
    }

    auto def_cfg = starnet::Config::load_default();
    std::string endpoint = def_cfg.ipc_endpoint;
    int arg_idx = 1;

    if (std::string(argv[arg_idx]) == "--ipc" && arg_idx + 2 < argc) {
        endpoint = argv[arg_idx + 1];
        arg_idx += 2;
    }

    std::string cmd = argv[arg_idx];
    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        print_help();
        return 0;
    }
    if (cmd == "doctor") {
        return run_doctor();
    }

    starnet::SocketRuntime::init();

    if (cmd == "remote-devices") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet remote-devices <ip> [port]\n";
            return 1;
        }
        std::string host = argv[arg_idx + 1];
        uint16_t port = (arg_idx + 2 < argc) ? static_cast<uint16_t>(std::stoul(argv[arg_idx + 2]))
                                             : STARNET_PERIPHERAL_PORT;
        auto devs = starnet::PeripheralClient::list_remote_devices(host, port);
        if (devs.empty()) {
            std::cout << "No remote devices reported by " << host << ":" << port << "\n";
            return 0;
        }
        for (const auto& d : devs) {
            std::cout << d.id << "  name=\"" << d.name << "\"";
            if (!d.vendor_id.empty()) std::cout << "  vid:pid=" << d.vendor_id << ":" << d.product_id;
            std::cout << "\n";
        }
        return 0;
    }

    if (cmd == "print") {
        if (arg_idx + 3 >= argc) {
            std::cerr << "Usage: starnet print <ip> <device_id> <file>\n";
            return 1;
        }
        std::ifstream f(argv[arg_idx + 3], std::ios::binary);
        if (!f.is_open()) {
            std::cerr << "Cannot open file: " << argv[arg_idx + 3] << "\n";
            return 1;
        }
        std::ostringstream ss;
        ss << f.rdbuf();
        bool ok = starnet::PeripheralClient::send_print_job(argv[arg_idx + 1], STARNET_PERIPHERAL_PORT,
                                                            argv[arg_idx + 2], ss.str());
        std::cout << (ok ? "Print job submitted.\n" : "Print job failed.\n");
        return ok ? 0 : 1;
    }

    if (cmd == "download") {
        if (arg_idx + 3 >= argc) {
            std::cerr << "Usage: starnet download <ip> <url_path> <out_file>\n";
            return 1;
        }
        int status = 0;
        auto body = starnet::FileShareClient::http_get(argv[arg_idx + 1], STARNET_FILESHARE_PORT,
                                                       argv[arg_idx + 2], status);
        if (!body.has_value() || status != 200) {
            std::cerr << "Download failed (HTTP " << status << ")\n";
            return 1;
        }
        std::ofstream out(argv[arg_idx + 3], std::ios::binary | std::ios::trunc);
        out.write(body->data(), static_cast<std::streamsize>(body->size()));
        std::cout << "Downloaded " << body->size() << " bytes to " << argv[arg_idx + 3] << "\n";
        return 0;
    }

    if (cmd == "upload") {
        if (arg_idx + 3 >= argc) {
            std::cerr << "Usage: starnet upload <ip> <url_path> <in_file>\n";
            return 1;
        }
        std::ifstream in(argv[arg_idx + 3], std::ios::binary);
        if (!in.is_open()) {
            std::cerr << "Cannot open file: " << argv[arg_idx + 3] << "\n";
            return 1;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        int status = 0;
        bool ok = starnet::FileShareClient::http_put(argv[arg_idx + 1], STARNET_FILESHARE_PORT,
                                                     argv[arg_idx + 2], ss.str(), status);
        std::cout << (ok ? "Upload complete.\n" : ("Upload failed (HTTP " + std::to_string(status) + ")\n"));
        return ok ? 0 : 1;
    }

    // Forward remaining command + args to running starnetd via IPC
    std::ostringstream full_cmd;
    for (int i = arg_idx; i < argc; ++i) {
        if (i > arg_idx) full_cmd << " ";
        full_cmd << argv[i];
    }

    auto resp = starnet::IpcClient::send_command(endpoint, full_cmd.str());
    if (!resp.has_value()) {
        std::cerr << "Cannot connect to StarNet daemon at " << endpoint
                  << ". Start it with 'starnetd --console' or install the Windows service.\n";
        return 1;
    }
    std::cout << *resp;
    return 0;
}
