#include "starnet/config.hpp"
#include "starnet/dhcp_server.hpp"
#include "starnet/discovery_engine.hpp"
#include "starnet/dll_swap_manager.hpp"
#include "starnet/dns_forwarder.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/kvm_engine.hpp"
#include "starnet/log.hpp"
#include "starnet/mesh_overlay.hpp"
#include "starnet/nat_ics_engine.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/netstack_shim.h"
#include "starnet/peripheral_engine.hpp"
#include "starnet/port_forwarder.hpp"
#include "starnet/qr_code.hpp"
#include "starnet/service_host.hpp"
#include "starnet/dhcp_client.hpp"
#include "starnet/smb2_server.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/wifi_80211_protocol.hpp"
#include "starnet/wifi_crypto.hpp"
#include "starnet/windows_net_protocols.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_failures = 0;

#define EXPECT_TRUE(cond)                                                                         \
    do {                                                                                          \
        if (!(cond)) {                                                                            \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " EXPECT_TRUE(" #cond ")\n"; \
            ++g_failures;                                                                         \
        }                                                                                         \
    } while (0)

#define EXPECT_EQ(a, b)                                                                                       \
    do {                                                                                                      \
        auto _va = (a);                                                                                       \
        auto _vb = (b);                                                                                       \
        if (!(_va == _vb)) {                                                                                  \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " EXPECT_EQ(" #a ", " #b ") got '"       \
                      << _va << "' vs '" << _vb << "'\n";                                                     \
            ++g_failures;                                                                                     \
        }                                                                                                     \
    } while (0)

std::vector<uint8_t> build_dhcp_client_packet(uint8_t msg_type, const uint8_t mac[6],
                                              uint32_t req_ip, uint32_t server_id,
                                              const std::string& hostname) {
    std::vector<uint8_t> pkt(236, 0);
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC len
    pkt[4] = 0x12; pkt[5] = 0x34; pkt[6] = 0x56; pkt[7] = 0x78; // xid
    std::memcpy(&pkt[28], mac, 6);

    // Magic cookie
    pkt.push_back(0x63); pkt.push_back(0x82); pkt.push_back(0x53); pkt.push_back(0x63);

    // Option 53: DHCP Message Type
    pkt.push_back(53); pkt.push_back(1); pkt.push_back(msg_type);

    if (req_ip != 0) {
        pkt.push_back(50); pkt.push_back(4);
        pkt.push_back(static_cast<uint8_t>((req_ip >> 24) & 0xFF));
        pkt.push_back(static_cast<uint8_t>((req_ip >> 16) & 0xFF));
        pkt.push_back(static_cast<uint8_t>((req_ip >> 8) & 0xFF));
        pkt.push_back(static_cast<uint8_t>(req_ip & 0xFF));
    }
    if (server_id != 0) {
        pkt.push_back(54); pkt.push_back(4);
        pkt.push_back(static_cast<uint8_t>((server_id >> 24) & 0xFF));
        pkt.push_back(static_cast<uint8_t>((server_id >> 16) & 0xFF));
        pkt.push_back(static_cast<uint8_t>((server_id >> 8) & 0xFF));
        pkt.push_back(static_cast<uint8_t>(server_id & 0xFF));
    }
    if (!hostname.empty()) {
        pkt.push_back(12);
        pkt.push_back(static_cast<uint8_t>(hostname.size()));
        pkt.insert(pkt.end(), hostname.begin(), hostname.end());
    }
    pkt.push_back(255); // END
    return pkt;
}

uint8_t extract_dhcp_msg_type(const std::vector<uint8_t>& pkt) {
    for (size_t i = 240; i < pkt.size(); ) {
        uint8_t opt = pkt[i++];
        if (opt == 0) continue;
        if (opt == 255) break;
        if (i >= pkt.size()) break;
        uint8_t len = pkt[i++];
        if (opt == 53 && len == 1 && i < pkt.size()) return pkt[i];
        i += len;
    }
    return 0;
}

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

class MockNetHal : public starnet::INetHal {
public:
    std::vector<starnet::NetworkInterface> mock_ifaces;
    std::vector<starnet::WifiNetwork> mock_wifi;
    std::vector<starnet::WifiAdapterDiag> mock_diags;
    std::vector<uint16_t> last_fw_tcp;
    std::vector<uint16_t> last_fw_udp;
    bool ip_forwarding_enabled = false;
    bool nat_configured = false;
    bool legacy_ics_disabled = false;
    bool rescue_called = false;
    bool harden_state = false;
    std::string last_connected_ssid;
    std::vector<std::pair<uint32_t, uint32_t>> assigned_ips;

    std::vector<starnet::NetworkInterface> list_interfaces() override { return mock_ifaces; }
    bool configure_static_ipv4(uint32_t if_index, uint32_t ip_host, uint8_t /*prefix_len*/) override {
        assigned_ips.push_back({if_index, ip_host});
        return true;
    }
    bool enable_ip_forwarding(bool enable) override {
        ip_forwarding_enabled = enable;
        return true;
    }
    bool configure_nat(const starnet::NatRuleSpec& /*spec*/) override {
        nat_configured = true;
        return true;
    }
    bool remove_nat(const std::string& /*name*/) override {
        nat_configured = false;
        return true;
    }
    bool ensure_firewall_rules(const std::vector<uint16_t>& tcp, const std::vector<uint16_t>& udp) override {
        last_fw_tcp = tcp;
        last_fw_udp = udp;
        return true;
    }
    bool disable_legacy_windows_ics() override {
        legacy_ics_disabled = true;
        return true;
    }
    bool trigger_wifi_scan() override { return true; }
    std::vector<starnet::WifiNetwork> scan_wifi() override { return mock_wifi; }
    starnet::WifiConnectResult connect_wifi(const std::string& ssid, const std::string&, const std::string&, bool) override {
        last_connected_ssid = ssid;
        return {true, 0, "Connected to " + ssid};
    }
    bool disconnect_wifi(const std::string&) override { return true; }
    std::vector<starnet::WifiProfileInfo> list_wifi_profiles(bool include_keys) override {
        starnet::WifiProfileInfo p{};
        p.name = "HomeWiFi";
        p.ssid = "HomeWiFi";
        p.auth = "WPA2PSK";
        p.key = include_keys ? "SuperSecret99" : "";
        p.auto_connect = true;
        return {p};
    }
    std::vector<starnet::WifiAdapterDiag> diagnose_wifi() override { return mock_diags; }
    starnet::WifiRescueReport rescue_wifi(bool) override {
        rescue_called = true;
        return {true, true, true, true, true, 1, "Wi-Fi revived (1 active adapter(s) ready)", {"Restarted WlanSvc"}};
    }
    bool harden_wifi_power_management(bool enable) override {
        harden_state = enable;
        return true;
    }
    bool flush_dns_cache() override { return true; }
    bool start_interface_watcher(std::function<void()> cb) override {
        watcher_cb = std::move(cb);
        return true;
    }
    void stop_interface_watcher() override { watcher_cb = nullptr; }
    bool is_elevated() const override { return true; }

    std::function<void()> watcher_cb;
};

void test_ipv4_and_mac_utils() {
    uint32_t ip = 0;
    EXPECT_TRUE(starnet::parse_ipv4("192.168.137.1", ip));
    EXPECT_EQ(ip, starnet_ipv4_make(192, 168, 137, 1));
    EXPECT_EQ(starnet::format_ipv4(ip), std::string("192.168.137.1"));

    uint32_t net = 0, mask = 0;
    uint8_t prefix = 0;
    EXPECT_TRUE(starnet::parse_cidr("10.42.0.55/24", net, mask, prefix));
    EXPECT_EQ(net, starnet_ipv4_make(10, 42, 0, 0));
    EXPECT_EQ(mask, starnet_ipv4_make(255, 255, 255, 0));
    EXPECT_EQ(static_cast<int>(prefix), 24);

    starnet_mac_t mac{};
    EXPECT_TRUE(starnet::parse_mac("aa:bb:cc:dd:ee:ff", mac));
    EXPECT_EQ(starnet::format_mac(mac), std::string("aa:bb:cc:dd:ee:ff"));
}

void test_dhcp_dora_and_leases() {
    starnet::DhcpServer dhcp;
    starnet::DhcpConfig cfg;
    cfg.server_ip = starnet_ipv4_make(192, 168, 137, 1);
    cfg.gateway_ip = cfg.server_ip;
    cfg.dns_ip = cfg.server_ip;
    cfg.pool_start = starnet_ipv4_make(192, 168, 137, 50);
    cfg.pool_end = starnet_ipv4_make(192, 168, 137, 60);
    dhcp.configure(cfg);

    std::string callback_host;
    uint32_t callback_ip = 0;
    dhcp.set_lease_callback([&](const starnet::DhcpLease& lease) {
        callback_host = lease.hostname;
        callback_ip = lease.ipv4;
    });

    const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};

    // 1. DISCOVER -> OFFER
    auto disc = build_dhcp_client_packet(1, mac, 0, 0, "gaming-laptop");
    auto offer = dhcp.handle_packet(disc.data(), disc.size());
    EXPECT_TRUE(offer.has_value());
    EXPECT_EQ(static_cast<int>(extract_dhcp_msg_type(*offer)), 2); // DHCPOFFER
    uint32_t offered_ip = read_be32(offer->data() + 16);
    EXPECT_EQ(offered_ip, starnet_ipv4_make(192, 168, 137, 50));

    // 2. REQUEST -> ACK
    auto req = build_dhcp_client_packet(3, mac, offered_ip, cfg.server_ip, "gaming-laptop");
    auto ack = dhcp.handle_packet(req.data(), req.size());
    EXPECT_TRUE(ack.has_value());
    EXPECT_EQ(static_cast<int>(extract_dhcp_msg_type(*ack)), 5); // DHCPACK
    EXPECT_EQ(read_be32(ack->data() + 16), offered_ip);
    EXPECT_EQ(callback_host, std::string("gaming-laptop"));
    EXPECT_EQ(callback_ip, offered_ip);
    EXPECT_EQ(dhcp.list_leases().size(), static_cast<size_t>(1));

    // 3. RELEASE
    auto rel = build_dhcp_client_packet(7, mac, offered_ip, cfg.server_ip, "gaming-laptop");
    auto rel_resp = dhcp.handle_packet(rel.data(), rel.size());
    EXPECT_TRUE(!rel_resp.has_value());
    EXPECT_EQ(dhcp.list_leases().size(), static_cast<size_t>(0));
}

void test_dns_local_and_wire_queries() {
    starnet::DnsForwarder dns;
    starnet::DnsConfig cfg;
    cfg.listen_port = 0; // Ephemeral port for live socket test
    cfg.bind_ip = starnet_ipv4_make(127, 0, 0, 1);
    cfg.local_domain = "starnet";
    dns.configure(cfg);
    dns.set_local_record("workstation", starnet_ipv4_make(192, 168, 137, 77));

    auto q = starnet::DnsForwarder::build_a_query(0xBEEF, "workstation.starnet");
    auto resp = dns.handle_query(q.data(), q.size(), false);
    EXPECT_TRUE(resp.has_value());
    EXPECT_EQ(resp->at(0), static_cast<uint8_t>(0xBE));
    EXPECT_EQ(resp->at(1), static_cast<uint8_t>(0xEF));
    // Last 4 bytes of A response hold the resolved IPv4
    uint32_t ans_ip = read_be32(resp->data() + resp->size() - 4);
    EXPECT_EQ(ans_ip, starnet_ipv4_make(192, 168, 137, 77));

    // Unknown *.starnet returns NXDOMAIN (rcode = 3)
    auto q_nx = starnet::DnsForwarder::build_a_query(0xCAFE, "missing.starnet");
    auto r_nx = dns.handle_query(q_nx.data(), q_nx.size(), false);
    EXPECT_TRUE(r_nx.has_value());
    EXPECT_EQ(static_cast<int>(r_nx->at(3) & 0x0Fu), 3);

    // Live UDP socket + pure-C Winsock2 drop-in shim integration test!
    EXPECT_TRUE(dns.start());
    uint16_t dns_port = dns.bound_port();
    EXPECT_TRUE(dns_port > 0);

    EXPECT_EQ(starnet_shim_init(dns_port), STARNET_OK);
    uint32_t resolved_via_shim = 0;
    EXPECT_EQ(starnet_shim_resolve_ipv4("workstation.starnet", &resolved_via_shim), STARNET_OK);
    EXPECT_EQ(resolved_via_shim, starnet_ipv4_make(192, 168, 137, 77));

    // In-process shim host override + starnet_getaddrinfo
    EXPECT_EQ(starnet_shim_register_host("printerbox.starnet", starnet_ipv4_make(192, 168, 137, 88)), STARNET_OK);
    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    EXPECT_EQ(starnet_getaddrinfo("printerbox.starnet", "9100", &hints, &res), 0);
    EXPECT_TRUE(res != nullptr);
    if (res) {
        auto* sin = reinterpret_cast<sockaddr_in*>(res->ai_addr);
        EXPECT_EQ(ntohl(sin->sin_addr.s_addr), starnet_ipv4_make(192, 168, 137, 88));
        EXPECT_EQ(ntohs(sin->sin_port), static_cast<uint16_t>(9100));
        starnet_freeaddrinfo(res);
    }
    starnet_shim_shutdown();
    dns.stop();
}

void test_nat_table_and_ics_topology() {
    // 1. NAT 5-tuple table
    starnet::NatSessionTable nat(41000, 41010);
    starnet::NatFlowKey k{6, starnet_ipv4_make(192, 168, 137, 50), 54321,
                          starnet_ipv4_make(1, 1, 1, 1), 443};
    auto m1 = nat.translate_outbound(k, starnet_ipv4_make(203, 0, 113, 10));
    auto m2 = nat.translate_outbound(k, starnet_ipv4_make(203, 0, 113, 10));
    EXPECT_EQ(m1.external_port, m2.external_port);
    EXPECT_EQ(nat.active_count(), static_cast<size_t>(1));

    auto in_ok = nat.lookup_inbound(6, m1.external_port, starnet_ipv4_make(1, 1, 1, 1), 443);
    EXPECT_TRUE(in_ok.has_value());
    EXPECT_EQ(in_ok->key.internal_ip, starnet_ipv4_make(192, 168, 137, 50));

    auto in_wrong = nat.lookup_inbound(6, m1.external_port, starnet_ipv4_make(8, 8, 8, 8), 443);
    EXPECT_TRUE(!in_wrong.has_value());

    // 2. Automatic ICS topology selection across Wi-Fi WAN + Ethernet LAN + USB RNDIS
    std::vector<starnet::NetworkInterface> ifaces;
    {
        starnet::NetworkInterface lo;
        lo.if_index = 1; lo.friendly_name = "Loopback"; lo.kind = STARNET_ADAPTER_LOOPBACK; lo.oper_up = true;
        ifaces.push_back(lo);

        starnet::NetworkInterface wifi;
        wifi.if_index = 2; wifi.friendly_name = "Wi-Fi"; wifi.kind = STARNET_ADAPTER_WIFI;
        wifi.oper_up = true; wifi.has_default_gateway = true;
        wifi.ipv4_addr = starnet_ipv4_make(192, 168, 1, 100);
        wifi.ipv4_gateway = starnet_ipv4_make(192, 168, 1, 1);
        wifi.metric = 25;
        ifaces.push_back(wifi);

        starnet::NetworkInterface eth;
        eth.if_index = 3; eth.friendly_name = "Ethernet"; eth.kind = STARNET_ADAPTER_ETHERNET;
        eth.oper_up = true; eth.has_default_gateway = false;
        ifaces.push_back(eth);

        starnet::NetworkInterface usb;
        usb.if_index = 4; usb.friendly_name = "USB RNDIS Gadget"; usb.kind = STARNET_ADAPTER_USB_RNDIS;
        usb.oper_up = true; usb.has_default_gateway = false;
        ifaces.push_back(usb);
    }

    auto cfg = starnet::Config::load_default();
    auto topo = starnet::NatIcsEngine::plan_topology(ifaces, cfg);
    EXPECT_TRUE(topo.wan.has_value());
    EXPECT_EQ(topo.wan->friendly_name, std::string("Wi-Fi"));
    EXPECT_EQ(topo.lan_shared.size(), static_cast<size_t>(2));
}

void test_discovery_beacons_and_mdns() {
    starnet::DiscoveryEngine disc;
    starnet::DiscoveryConfig dcfg;
    dcfg.node_id = "local-node-1";
    dcfg.node_name = "host-pc";
    dcfg.domain = "starnet";
    disc.configure(dcfg);

    starnet::PeerInfo remote;
    remote.node_id = "remote-node-2";
    remote.node_name = "studio-pc";
    remote.domain = "starnet";
    remote.ipv4 = starnet_ipv4_make(192, 168, 137, 55);
    remote.capabilities = STARNET_CAP_FILE_SHARE | STARNET_CAP_PRINTER;
    remote.shares = {"Public", "Projects"};
    remote.devices = {"printer:HP LaserJet"};

    std::string wire = starnet::DiscoveryEngine::serialize_beacon(remote);
    EXPECT_TRUE(disc.ingest_beacon(wire, remote.ipv4));

    auto found = disc.find_peer("studio-pc");
    EXPECT_TRUE(found.has_value());
    EXPECT_EQ(found->ipv4, remote.ipv4);
    EXPECT_EQ(found->shares.size(), static_cast<size_t>(2));
    EXPECT_EQ(found->devices.size(), static_cast<size_t>(1));

    auto mdns_pkt = starnet::DiscoveryEngine::build_mdns_a_response("host-pc.local",
                                                                    starnet_ipv4_make(192, 168, 137, 1));
    EXPECT_TRUE(mdns_pkt.size() > 20);
    EXPECT_EQ(read_be32(mdns_pkt.data() + mdns_pkt.size() - 4), starnet_ipv4_make(192, 168, 137, 1));
}

void test_file_share_http_webdav_roundtrip() {
    fs::path tmp_dir = fs::temp_directory_path() / "starnet_test_share";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir, ec);

    starnet::FileShareEngine fse;
    starnet::ShareFolderConfig s{"Public", tmp_dir.string(), false};
    EXPECT_TRUE(fse.start(0, {s}));
    uint16_t port = fse.bound_port();
    EXPECT_TRUE(port > 0);

    // PUT upload
    int put_status = 0;
    const std::string payload = "Hello StarNet Zero-Config Sharing!";
    EXPECT_TRUE(starnet::FileShareClient::http_put("127.0.0.1", port, "/Public/hello.txt", payload, put_status));
    EXPECT_EQ(put_status, 201);

    // GET download
    int get_status = 0;
    auto downloaded = starnet::FileShareClient::http_get("127.0.0.1", port, "/Public/hello.txt", get_status);
    EXPECT_TRUE(downloaded.has_value());
    EXPECT_EQ(get_status, 200);
    EXPECT_EQ(*downloaded, payload);

    // Path traversal blocked
    int trav_status = 0;
    auto trav = starnet::FileShareClient::http_get("127.0.0.1", port, "/Public/../../etc/passwd", trav_status);
    EXPECT_EQ(trav_status, 404);

    fse.stop();
    fs::remove_all(tmp_dir, ec);
}

void test_peripheral_sharing_end_to_end() {
    starnet::PeripheralEngine pe;
    starnet::SharedPeripheral vprinter;
    vprinter.id = "printer:virtual0";
    vprinter.kind = STARNET_DEV_PRINTER;
    vprinter.name = "StarNet Virtual Laser";
    vprinter.system_path = "StarNet Virtual Laser";
    vprinter.online = true;
    pe.register_virtual_device(vprinter);

    starnet::SharedPeripheral vusb;
    vusb.id = "usb:1234:5678";
    vusb.kind = STARNET_DEV_USB;
    vusb.name = "USB SDR Dongle";
    vusb.vendor_id = "1234";
    vusb.product_id = "5678";
    vusb.online = true;
    pe.register_virtual_device(vusb);

    std::vector<std::string> printed_jobs;
    std::mutex print_mu;
    pe.set_custom_print_sink([&](const starnet::SharedPeripheral& dev, const std::string& data) {
        std::lock_guard<std::mutex> lk(print_mu);
        printed_jobs.push_back(dev.id + ":" + data);
        return true;
    });

    starnet::PeripheralConfig pcfg;
    pcfg.mux_port = 0;
    pcfg.raw_print_port = 0;
    EXPECT_TRUE(pe.start(pcfg));

    uint16_t mux_port = pe.bound_mux_port();
    uint16_t raw_port = pe.bound_raw_print_port();
    EXPECT_TRUE(mux_port > 0);
    EXPECT_TRUE(raw_port > 0);

    auto remote_devs = starnet::PeripheralClient::list_remote_devices("127.0.0.1", mux_port);
    EXPECT_TRUE(remote_devs.size() >= 2);

    // Mux PRINT command
    EXPECT_TRUE(starnet::PeripheralClient::send_print_job("127.0.0.1", mux_port, "printer:virtual0", "RAW-PCL-JOB-1"));
    // Standard JetDirect raw print gateway (port 9100 equivalent)
    EXPECT_TRUE(starnet::PeripheralClient::send_raw_print("127.0.0.1", raw_port, "RAW-9100-JOB-2"));

    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    {
        std::lock_guard<std::mutex> lk(print_mu);
        EXPECT_EQ(printed_jobs.size(), static_cast<size_t>(2));
    }

    pe.stop();
}

void test_full_service_host_and_ipc() {
    auto mock_hal = std::make_unique<MockNetHal>();
    auto* hal_ptr = mock_hal.get();

    starnet::NetworkInterface wan;
    wan.if_index = 10; wan.friendly_name = "Wi-Fi"; wan.kind = STARNET_ADAPTER_WIFI;
    wan.oper_up = true; wan.has_default_gateway = true;
    wan.ipv4_addr = starnet_ipv4_make(192, 168, 1, 20);
    wan.ipv4_gateway = starnet_ipv4_make(192, 168, 1, 1);
    wan.metric = 15;

    starnet::NetworkInterface lan;
    lan.if_index = 20; lan.friendly_name = "Ethernet-Share"; lan.kind = STARNET_ADAPTER_ETHERNET;
    lan.oper_up = true; lan.has_default_gateway = false;

    hal_ptr->mock_ifaces = {wan, lan};

    starnet::Config cfg = starnet::Config::load_default();
    cfg.node_name = "starnet-test-host";
    cfg.dhcp_port = 0;
    cfg.dns_port = 0;
    cfg.discovery_port = 0;
    cfg.mdns_port = 0;
    cfg.file_share_port = 0;
    cfg.smb2_port = 0;
    cfg.gateway_proxy_port = 0;
    cfg.enable_win_protocols = false; // tested directly in dedicated unit test
    cfg.peripheral_port = 0;
    cfg.raw_print_port = 0;
#ifdef _WIN32
    cfg.ipc_endpoint = R"(\\.\pipe\StarNetTestControl)";
#else
    cfg.ipc_endpoint = "/tmp/starnet_test_ctrl.sock";
#endif
    cfg.shares.clear();

    starnet::ServiceHost host(std::move(mock_hal));
    EXPECT_TRUE(host.start(cfg));

    EXPECT_TRUE(hal_ptr->ip_forwarding_enabled);
    EXPECT_TRUE(hal_ptr->nat_configured);
    EXPECT_TRUE(hal_ptr->legacy_ics_disabled);
    EXPECT_EQ(hal_ptr->assigned_ips.size(), static_cast<size_t>(1));

    // Verify IPC round-trip (status + clipboard)
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto status_out = starnet::IpcClient::send_command(cfg.ipc_endpoint, "status");
    EXPECT_TRUE(status_out.has_value());
    EXPECT_TRUE(status_out->find("starnet-test-host.starnet") != std::string::npos);
    EXPECT_TRUE(status_out->find("NAT/ICS:     active") != std::string::npos);

    auto cb_set = starnet::IpcClient::send_command(cfg.ipc_endpoint, "clipboard-set Hello LAN Clipboard");
    EXPECT_TRUE(cb_set.has_value());
    auto cb_get = starnet::IpcClient::send_command(cfg.ipc_endpoint, "clipboard-get");
    EXPECT_TRUE(cb_get.has_value());
    EXPECT_TRUE(cb_get->find("Hello LAN Clipboard") != std::string::npos);

    host.stop();
}

void test_windows_protocols_and_reverse_dns() {
    // 1. Reverse PTR + IPv6 AAAA in DnsForwarder
    starnet::DnsForwarder dns;
    starnet::DnsConfig dcfg;
    dcfg.local_domain = "starnet";
    dns.configure(dcfg);
    dns.set_local_record("nasbox", starnet_ipv4_make(192, 168, 137, 99));
    uint8_t v6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42};
    dns.set_local_ipv6_record("nasbox", v6);

    auto ptr_q = starnet::DnsForwarder::build_ptr_query(0x1122, starnet_ipv4_make(192, 168, 137, 99));
    auto ptr_r = dns.handle_query(ptr_q.data(), ptr_q.size(), false);
    EXPECT_TRUE(ptr_r.has_value());
    EXPECT_EQ(dns.reverse_lookup(starnet_ipv4_make(192, 168, 137, 99)).value_or(""), std::string("nasbox.starnet"));

    // 2. NBNS (NetBIOS UDP 137), LLMNR (5355), WS-Discovery (3702), SSDP (1900)
    starnet::WindowsNetProtocols wp;
    starnet::WindowsNetProtoConfig wcfg;
    wcfg.hostname = "WINHOST";
    wcfg.workgroup = "WORKGROUP";
    wcfg.advertise_ipv4 = starnet_ipv4_make(192, 168, 137, 1);
    wp.configure(wcfg, [&](const std::string& n) { return dns.resolve_local(n); });

    auto nb_q = starnet::WindowsNetProtocols::build_nbns_query(0x4321, "WINHOST");
    auto nb_r = wp.handle_nbns_packet(nb_q.data(), nb_q.size());
    EXPECT_TRUE(nb_r.has_value());
    EXPECT_EQ(read_be32(nb_r->data() + nb_r->size() - 4), starnet_ipv4_make(192, 168, 137, 1));

    auto llmnr_q = starnet::DnsForwarder::build_a_query(0x7788, "nasbox");
    auto llmnr_r = wp.handle_llmnr_packet(llmnr_q.data(), llmnr_q.size());
    EXPECT_TRUE(llmnr_r.has_value());
    EXPECT_EQ(read_be32(llmnr_r->data() + llmnr_r->size() - 4), starnet_ipv4_make(192, 168, 137, 99));

    std::string wsd_probe = "<soap:Envelope><soap:Header><wsa:MessageID>urn:uuid:abc</wsa:MessageID></soap:Header>"
                            "<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>";
    auto wsd_resp = wp.handle_wsd_packet(wsd_probe);
    EXPECT_TRUE(wsd_resp.has_value());
    EXPECT_TRUE(wsd_resp->find("ProbeMatches") != std::string::npos);
    EXPECT_TRUE(wsd_resp->find("WINHOST/WORKGROUP") != std::string::npos);

    auto ssdp_resp = wp.handle_ssdp_packet("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n");
    EXPECT_TRUE(ssdp_resp.has_value());
    EXPECT_TRUE(ssdp_resp->find("upnp:rootdevice") != std::string::npos);
}

void test_port_forwarder_and_socks5_proxy() {
    // Spin up a tiny loopback TCP echo server
    auto echo_listener = starnet::create_tcp_listener(0, starnet_ipv4_make(127, 0, 0, 1));
    EXPECT_TRUE(echo_listener.valid());
    uint16_t echo_port = starnet::get_bound_port(echo_listener.get());
    std::atomic<bool> echo_run{true};
    std::thread echo_thread([&]() {
        while (echo_run.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(echo_listener.get(), &rfds);
            timeval tv{0, 100000};
            if (select(static_cast<int>(echo_listener.get()) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;
            starnet::UniqueSocket c(accept(echo_listener.get(), nullptr, nullptr));
            if (!c.valid()) continue;
            char b[64];
#ifdef _WIN32
            int n = recv(c.get(), b, sizeof(b), 0);
#else
            ssize_t n = recv(c.get(), b, sizeof(b), 0);
#endif
            if (n > 0) starnet::send_all(c.get(), b, static_cast<size_t>(n));
        }
    });

    starnet::PortForwarder pf;
    uint16_t fwd_port = 0;
    EXPECT_TRUE(pf.add_rule("tcp", 0, "127.0.0.1", echo_port, &fwd_port));
    EXPECT_TRUE(fwd_port > 0);

    // Connect through TCP port forwarder
    {
        auto c = starnet::tcp_connect("127.0.0.1", fwd_port);
        EXPECT_TRUE(c.valid());
        const char* msg = "PING-FWD";
        EXPECT_TRUE(starnet::send_all(c.get(), msg, 8));
        char reply[8]{};
        EXPECT_TRUE(starnet::recv_exact(c.get(), reply, 8));
        EXPECT_EQ(std::string(reply, 8), std::string("PING-FWD"));
    }

    // Connect through built-in SOCKS5 gateway proxy
    EXPECT_TRUE(pf.start_gateway_proxy(0));
    uint16_t proxy_port = pf.proxy_bound_port();
    EXPECT_TRUE(proxy_port > 0);
    {
        auto s = starnet::tcp_connect("127.0.0.1", proxy_port);
        EXPECT_TRUE(s.valid());
        uint8_t greet[3] = {0x05, 0x01, 0x00};
        EXPECT_TRUE(starnet::send_all(s.get(), greet, 3));
        uint8_t gresp[2]{};
        EXPECT_TRUE(starnet::recv_exact(s.get(), gresp, 2));
        EXPECT_EQ(static_cast<int>(gresp[0]), 5);
        EXPECT_EQ(static_cast<int>(gresp[1]), 0);

        uint8_t conn_req[10] = {
            0x05, 0x01, 0x00, 0x01,
            127, 0, 0, 1,
            static_cast<uint8_t>(echo_port >> 8),
            static_cast<uint8_t>(echo_port & 0xFF)
        };
        EXPECT_TRUE(starnet::send_all(s.get(), conn_req, 10));
        uint8_t crep[10]{};
        EXPECT_TRUE(starnet::recv_exact(s.get(), crep, 10));
        EXPECT_EQ(static_cast<int>(crep[1]), 0);

        EXPECT_TRUE(starnet::send_all(s.get(), "SOCKS5OK", 8));
        char out[8]{};
        EXPECT_TRUE(starnet::recv_exact(s.get(), out, 8));
        EXPECT_EQ(std::string(out, 8), std::string("SOCKS5OK"));
    }

    pf.stop_all();
    echo_run.store(false);
    echo_thread.join();
}

void test_smb2_server_roundtrip() {
    fs::path tmp_dir = fs::temp_directory_path() / "starnet_smb2_test";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir, ec);

    starnet::Smb2Server smb;
    EXPECT_TRUE(smb.start(0, {{"Public", tmp_dir.string(), false}}));
    uint16_t port = smb.bound_port();
    EXPECT_TRUE(port > 0);

    auto sock = starnet::tcp_connect("127.0.0.1", port);
    EXPECT_TRUE(sock.valid());

    auto send_and_recv_smb2 = [&](uint16_t cmd, uint64_t mid, uint32_t tid, uint64_t sid,
                                  const std::vector<uint8_t>& body) -> std::vector<uint8_t> {
        std::vector<uint8_t> pkt(64 + body.size(), 0);
        pkt[0] = 0xFE; pkt[1] = 'S'; pkt[2] = 'M'; pkt[3] = 'B';
        pkt[4] = 64;
        pkt[12] = static_cast<uint8_t>(cmd & 0xFF);
        pkt[13] = static_cast<uint8_t>((cmd >> 8) & 0xFF);
        for (int i = 0; i < 8; ++i) pkt[24 + i] = static_cast<uint8_t>((mid >> (i * 8)) & 0xFF);
        for (int i = 0; i < 4; ++i) pkt[36 + i] = static_cast<uint8_t>((tid >> (i * 8)) & 0xFF);
        for (int i = 0; i < 8; ++i) pkt[40 + i] = static_cast<uint8_t>((sid >> (i * 8)) & 0xFF);
        if (!body.empty()) std::memcpy(&pkt[64], body.data(), body.size());

        uint32_t sz = static_cast<uint32_t>(pkt.size());
        uint8_t nb[4] = {0, static_cast<uint8_t>((sz >> 16) & 0xFF),
                         static_cast<uint8_t>((sz >> 8) & 0xFF), static_cast<uint8_t>(sz & 0xFF)};
        EXPECT_TRUE(starnet::send_all(sock.get(), nb, 4));
        EXPECT_TRUE(starnet::send_all(sock.get(), pkt.data(), pkt.size()));

        uint8_t rnb[4]{};
        EXPECT_TRUE(starnet::recv_exact(sock.get(), rnb, 4));
        uint32_t rlen = (static_cast<uint32_t>(rnb[1]) << 16) | (static_cast<uint32_t>(rnb[2]) << 8) | rnb[3];
        std::vector<uint8_t> resp(rlen);
        EXPECT_TRUE(starnet::recv_exact(sock.get(), resp.data(), rlen));
        return resp;
    };

    auto rd32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    auto rd64 = [&](const uint8_t* p) -> uint64_t {
        return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
    };

    // 1. NEGOTIATE
    auto neg = send_and_recv_smb2(0x0000, 1, 0, 0, std::vector<uint8_t>(38, 0));
    EXPECT_EQ(rd32(&neg[8]), 0u);

    // 2. SESSION_SETUP
    auto ses = send_and_recv_smb2(0x0001, 2, 0, 0, std::vector<uint8_t>(25, 0));
    EXPECT_EQ(rd32(&ses[8]), 0u);
    uint64_t sid = rd64(&ses[40]);
    EXPECT_TRUE(sid != 0);

    // 3. TREE_CONNECT to \\127.0.0.1\Public
    std::string unc = R"(\\127.0.0.1\Public)";
    std::vector<uint8_t> tc_body(8 + unc.size() * 2, 0);
    tc_body[0] = 9;
    tc_body[4] = 72; // PathOffset
    tc_body[6] = static_cast<uint8_t>(unc.size() * 2);
    for (size_t i = 0; i < unc.size(); ++i) tc_body[8 + i * 2] = static_cast<uint8_t>(unc[i]);
    auto tc = send_and_recv_smb2(0x0003, 3, 0, sid, tc_body);
    EXPECT_EQ(rd32(&tc[8]), 0u);
    uint32_t tid = rd32(&tc[36]);
    EXPECT_TRUE(tid != 0);

    // 4. CREATE "smbtest.txt" (CreateDisposition = 5 OVERWRITE_IF)
    std::string fname = "smbtest.txt";
    std::vector<uint8_t> cr_body(56 + fname.size() * 2, 0);
    cr_body[0] = 57;
    cr_body[36] = 5;   // CreateDisposition = FILE_OVERWRITE_IF
    cr_body[44] = 120; // NameOffset (64 + 56)
    cr_body[46] = static_cast<uint8_t>(fname.size() * 2);
    for (size_t i = 0; i < fname.size(); ++i) cr_body[56 + i * 2] = static_cast<uint8_t>(fname[i]);
    auto cr = send_and_recv_smb2(0x0005, 4, tid, sid, cr_body);
    EXPECT_EQ(rd32(&cr[8]), 0u);
    uint64_t fid = rd64(&cr[128]);
    EXPECT_TRUE(fid != 0);

    // 5. WRITE "StarNet-SMB2-OK"
    const std::string data = "StarNet-SMB2-OK";
    std::vector<uint8_t> wr_body(48 + data.size(), 0);
    wr_body[0] = 49;
    wr_body[2] = 112; // DataOffset (64 + 48)
    wr_body[4] = static_cast<uint8_t>(data.size());
    for (int i = 0; i < 8; ++i) wr_body[16 + i] = static_cast<uint8_t>((fid >> (i * 8)) & 0xFF);
    std::memcpy(&wr_body[48], data.data(), data.size());
    auto wr = send_and_recv_smb2(0x0009, 5, tid, sid, wr_body);
    EXPECT_EQ(rd32(&wr[8]), 0u);
    EXPECT_EQ(rd32(&wr[68]), static_cast<uint32_t>(data.size()));

    // 6. READ back
    std::vector<uint8_t> rd_body(48, 0);
    rd_body[0] = 49;
    rd_body[4] = 64; // Length
    for (int i = 0; i < 8; ++i) rd_body[16 + i] = static_cast<uint8_t>((fid >> (i * 8)) & 0xFF);
    auto rd = send_and_recv_smb2(0x0008, 6, tid, sid, rd_body);
    EXPECT_EQ(rd32(&rd[8]), 0u);
    uint32_t got_len = rd32(&rd[68]);
    EXPECT_EQ(got_len, static_cast<uint32_t>(data.size()));
    std::string got_str(reinterpret_cast<const char*>(&rd[80]), got_len);
    EXPECT_EQ(got_str, data);

    // 7. CLOSE
    std::vector<uint8_t> cl_body(24, 0);
    cl_body[0] = 24;
    for (int i = 0; i < 8; ++i) cl_body[8 + i] = static_cast<uint8_t>((fid >> (i * 8)) & 0xFF);
    auto cl = send_and_recv_smb2(0x0006, 7, tid, sid, cl_body);
    EXPECT_EQ(rd32(&cl[8]), 0u);

    smb.stop();
    fs::remove_all(tmp_dir, ec);
}

void test_hal_parity_and_clipboard() {
    auto hal = starnet::create_platform_net_hal();
    starnet_mac_t mac{{0x02, 0xaa, 0xbb, 0xcc, 0x12, 0x34}};
    uint32_t apipa = hal->allocate_apipa_address(1, mac);
    EXPECT_EQ((apipa >> 16) & 0xFFFFu, static_cast<uint32_t>((169u << 8) | 254u));

    auto ping = hal->ping_ipv4(starnet_ipv4_make(127, 0, 0, 1), 1000);
    EXPECT_TRUE(ping.success);

    // C shim starnet_getnameinfo test
    EXPECT_EQ(starnet_shim_init(0), STARNET_OK);
    EXPECT_EQ(starnet_shim_register_host("alpha.starnet", starnet_ipv4_make(192, 168, 137, 42)), STARNET_OK);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(4450);
    sin.sin_addr.s_addr = htonl(starnet_ipv4_make(192, 168, 137, 42));
    char hbuf[128]{};
    char sbuf[32]{};
    EXPECT_EQ(starnet_getnameinfo(reinterpret_cast<sockaddr*>(&sin), sizeof(sin),
                                  hbuf, sizeof(hbuf), sbuf, sizeof(sbuf), 0), 0);
    EXPECT_EQ(std::string(hbuf), std::string("alpha.starnet"));
    starnet_shim_shutdown();
}

void test_dll_swap_manager_and_sha256() {
    // 1. NIST FIPS 180-4 SHA-256 test vectors
    EXPECT_EQ(starnet::DllSwapManager::sha256_bytes("", 0),
              std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    EXPECT_EQ(starnet::DllSwapManager::sha256_bytes("abc", 3),
              std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    fs::path root = fs::temp_directory_path() / "starnet_dll_swap_test";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "sys", ec);
    fs::create_directories(root / "proxies", ec);
    fs::create_directories(root / "state", ec);

    auto write_str = [](const fs::path& p, const std::string& content) {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(content.data(), static_cast<std::streamsize>(content.size()));
    };
    auto read_str = [](const fs::path& p) -> std::string {
        std::ifstream f(p, std::ios::binary);
        std::ostringstream ss;
        ss << f.rdbuf();
        return ss.str();
    };

    const std::string orig_wlan = "ORIGINAL-MICROSOFT-WLANAPI-BINARY-DATA";
    const std::string proxy_wlan = "STARNET-DROPIN-WLANAPI-PROXY-BINARY";
    const std::string orig_dns = "ORIGINAL-MICROSOFT-DNSAPI-BINARY-DATA";
    const std::string proxy_dns = "STARNET-DROPIN-DNSAPI-PROXY-BINARY";

    fs::path target_wlan = root / "sys" / "wlanapi.dll";
    fs::path src_wlan = root / "proxies" / "starnet_wlanapi_proxy.dll";
    fs::path target_dns = root / "sys" / "dnsapi.dll";
    fs::path src_dns = root / "proxies" / "starnet_dnsapi_proxy.dll";

    write_str(target_wlan, orig_wlan);
    write_str(src_wlan, proxy_wlan);
    write_str(target_dns, orig_dns);
    write_str(src_dns, proxy_dns);

    // 2. Apply default rename (wlanapi.dll -> wlanapi.starnet_orig.dll)
    starnet::DllSwapManager mgr((root / "state").string());
    auto r1 = mgr.apply_swap(target_wlan.string(), src_wlan.string());
    EXPECT_TRUE(r1.ok);
    EXPECT_EQ(read_str(target_wlan), proxy_wlan);
    EXPECT_EQ(read_str(root / "sys" / "wlanapi.starnet_orig.dll"), orig_wlan);
    EXPECT_TRUE(fs::exists(r1.record.backup_copy_path));

    // 3. Apply custom rename (dnsapi.dll -> dnsapi_ms_orig.dll)
    auto r2 = mgr.apply_swap(target_dns.string(), src_dns.string(), "dnsapi_ms_orig.dll");
    EXPECT_TRUE(r2.ok);
    EXPECT_EQ(read_str(target_dns), proxy_dns);
    EXPECT_EQ(read_str(root / "sys" / "dnsapi_ms_orig.dll"), orig_dns);

    // 4. Reload manifest from a fresh manager instance
    starnet::DllSwapManager mgr_reloaded((root / "state").string());
    EXPECT_EQ(mgr_reloaded.list_swaps().size(), static_cast<size_t>(2));

    // 5. Restore wlanapi.dll individually and verify exact SHA-256 + cleanup
    auto u1 = mgr_reloaded.restore_one(target_wlan.string());
    EXPECT_TRUE(u1.ok);
    EXPECT_EQ(read_str(target_wlan), orig_wlan);
    EXPECT_TRUE(!fs::exists(root / "sys" / "wlanapi.starnet_orig.dll"));
    EXPECT_EQ(mgr_reloaded.list_swaps().size(), static_cast<size_t>(1));

    // 6. Simulate missing in-place renamed file -> restore_all() recovers from verified secondary backup!
    fs::remove(root / "sys" / "dnsapi_ms_orig.dll", ec);
    auto rest_all = mgr_reloaded.restore_all();
    EXPECT_EQ(rest_all.size(), static_cast<size_t>(1));
    EXPECT_TRUE(rest_all[0].ok);
    EXPECT_EQ(read_str(target_dns), orig_dns);
    EXPECT_EQ(mgr_reloaded.list_swaps().size(), static_cast<size_t>(0));

    fs::remove_all(root, ec);
}

void test_qr_code_and_wlan_xml_builder() {
    // 1. Standard Wi-Fi QR payload escaping & ISO/IEC 18004 QR matrix validation
    std::string payload = starnet::QrCode::format_wifi_payload("Cafe;Guest:Net", "P@ss\\word;1", "WPA2-PSK", false);
    EXPECT_EQ(payload, std::string("WIFI:T:WPA;S:Cafe\\;Guest\\:Net;P:P@ss\\\\word\\;1;;"));

    auto qr = starnet::QrCode::encode_text(payload);
    EXPECT_TRUE(!qr.empty());
    EXPECT_TRUE(qr.version >= 1 && qr.version <= 10);
    EXPECT_EQ(qr.size, 17 + 4 * qr.version);
    // Verify top-left 7x7 finder pattern dark center (3,3) and border (0,0)
    EXPECT_TRUE(qr.get(0, 0));
    EXPECT_TRUE(qr.get(3, 3));
    EXPECT_TRUE(!qr.get(1, 1));
    std::string term = starnet::QrCode::render_unicode_terminal(qr, 2);
    EXPECT_TRUE(term.size() > 100);

    // 2. WLANProfile XML builder (WPA2-PSK, WPA3-SAE, Open, Hidden)
    std::string xml_wpa2 = starnet::build_wlan_profile_xml("Home&Lab", "My<Pass>", "WPA2-PSK", true);
    EXPECT_TRUE(xml_wpa2.find("<name>Home&amp;Lab</name>") != std::string::npos);
    EXPECT_TRUE(xml_wpa2.find("<keyMaterial>My&lt;Pass&gt;</keyMaterial>") != std::string::npos);
    EXPECT_TRUE(xml_wpa2.find("<nonBroadcast>true</nonBroadcast>") != std::string::npos);
    EXPECT_TRUE(xml_wpa2.find("<authentication>WPA2PSK</authentication>") != std::string::npos);

    std::string xml_wpa3 = starnet::build_wlan_profile_xml("Fast6E", "SecretPass123", "WPA3-SAE", false);
    EXPECT_TRUE(xml_wpa3.find("<authentication>WPA3SAE</authentication>") != std::string::npos);

    std::string xml_open = starnet::build_wlan_profile_xml("PublicWifi", "", "OPEN", false);
    EXPECT_TRUE(xml_open.find("<authentication>open</authentication>") != std::string::npos);
    EXPECT_TRUE(xml_open.find("<sharedKey>") == std::string::npos);

    // 3. IPC hex round-trip with spaces and symbols
    std::string weird = "My Wi-Fi | 5GHz (Guest)";
    EXPECT_EQ(starnet::ipc_hex_decode(starnet::ipc_hex_encode(weird)), weird);
}

void test_ics_subnet_collision_and_firewall_ports() {
    starnet::Config cfg = starnet::Config::load_default();
    starnet::NetworkInterface wan;
    wan.if_index = 1;
    wan.friendly_name = "Wi-Fi";
    wan.kind = STARNET_ADAPTER_WIFI;
    wan.oper_up = true;
    wan.has_default_gateway = true;
    wan.ipv4_addr = starnet_ipv4_make(192, 168, 137, 42); // Collides with default 192.168.137.0/24!
    wan.ipv4_mask = starnet_prefix_to_mask(24);
    wan.ipv4_gateway = starnet_ipv4_make(192, 168, 137, 1);

    starnet::NetworkInterface lan;
    lan.if_index = 2;
    lan.friendly_name = "Ethernet";
    lan.kind = STARNET_ADAPTER_ETHERNET;
    lan.oper_up = true;
    lan.has_default_gateway = false;

    auto topo = starnet::NatIcsEngine::plan_topology({wan, lan}, cfg);
    EXPECT_TRUE(topo.wan.has_value());
    EXPECT_EQ(topo.gateway_ip, starnet_ipv4_make(192, 168, 138, 1)); // Auto-shifted!

    // Verify all configured TCP/UDP firewall ports (including SMB2, proxy, NBNS/LLMNR/WSD/SSDP)
    auto mock = std::make_unique<MockNetHal>();
    auto* raw_mock = mock.get();
    raw_mock->mock_ifaces = {wan, lan};
    starnet::DhcpServer dhcp;
    starnet::DnsForwarder dns;
    starnet::NatIcsEngine ics(*raw_mock, dhcp, dns);
    cfg.dhcp_port = 0;
    cfg.dns_port = 0;
    cfg.enable_dns = false;
    ics.reconcile();
    bool has_smb2 = std::find(raw_mock->last_fw_tcp.begin(), raw_mock->last_fw_tcp.end(), cfg.smb2_port) != raw_mock->last_fw_tcp.end();
    bool has_proxy = std::find(raw_mock->last_fw_tcp.begin(), raw_mock->last_fw_tcp.end(), cfg.gateway_proxy_port) != raw_mock->last_fw_tcp.end();
    bool has_nbns = std::find(raw_mock->last_fw_udp.begin(), raw_mock->last_fw_udp.end(), cfg.nbns_port) != raw_mock->last_fw_udp.end();
    EXPECT_TRUE(has_smb2);
    EXPECT_TRUE(has_proxy);
    EXPECT_TRUE(has_nbns);
    ics.stop();
}

void test_streaming_transfer_pin_image_clip_and_speedtest() {
    fs::path root = fs::temp_directory_path() / "starnet_v14_share_test";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "shared", ec);

    starnet::FileShareEngine fs_eng;
    fs_eng.set_pairing_pin("482910");
    EXPECT_TRUE(fs_eng.start(0, {{"Public", (root / "shared").string(), false}}));
    uint16_t port = fs_eng.bound_port();
    EXPECT_TRUE(port > 0);

    // 1. Unauthenticated PUT rejected with 401 when PIN is set
    int status = 0;
    EXPECT_TRUE(!starnet::FileShareClient::http_put("127.0.0.1", port, "/Public/test.bin", "hello", status, "wrong"));
    EXPECT_EQ(status, 401);

    // 2. Streaming file upload & download with valid PIN
    fs::path src_file = root / "upload_src.bin";
    fs::path dst_file = root / "download_dst.bin";
    std::string payload(256 * 1024, 'Z'); // 256 KB multi-chunk stream
    for (size_t i = 0; i < payload.size(); i += 1021) payload[i] = static_cast<char>('A' + (i % 26));
    {
        std::ofstream f(src_file, std::ios::binary | std::ios::trunc);
        f.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }
    uint64_t last_done = 0;
    EXPECT_TRUE(starnet::FileShareClient::http_put_file(
        "127.0.0.1", port, "/Public/streamed.bin", src_file.string(), status,
        [&](uint64_t done, uint64_t) { last_done = done; }, "482910"));
    EXPECT_EQ(status, 201);
    EXPECT_EQ(last_done, static_cast<uint64_t>(payload.size()));

    uint64_t dl_bytes = 0;
    EXPECT_TRUE(starnet::FileShareClient::http_get_to_file(
        "127.0.0.1", port, "/Public/streamed.bin", dst_file.string(), status, &dl_bytes, "482910"));
    EXPECT_EQ(status, 200);
    EXPECT_EQ(dl_bytes, static_cast<uint64_t>(payload.size()));

    // 3. Image clipboard sync round-trip
    std::string fake_png = "\x89PNG\r\n\x1a\nSTARNET_IMG_DATA";
    EXPECT_TRUE(starnet::FileShareClient::http_put("127.0.0.1", port, "/__starnet/clipboard_image", fake_png, status, "482910"));
    auto got_img = starnet::FileShareClient::http_get("127.0.0.1", port, "/__starnet/clipboard_image", status, "482910");
    EXPECT_TRUE(got_img.has_value());
    EXPECT_EQ(*got_img, fake_png);

    // 4. Built-in LAN Speedtest
    auto sp = starnet::FileShareClient::run_speedtest("127.0.0.1", port, 1, "482910");
    EXPECT_TRUE(sp.ok);
    EXPECT_TRUE(sp.download_mbps > 0.0);
    EXPECT_TRUE(sp.upload_mbps > 0.0);

    fs_eng.stop();
    fs::remove_all(root, ec);
}

void test_v14_wifi_ipc_wol_and_swap_repair() {
    // 1. ServiceHost Unbreakable Wi-Fi IPC commands + WoL + DNS flush + PIN
    auto mock = std::make_unique<MockNetHal>();
    auto* raw_mock = mock.get();
    starnet::WifiNetwork wn;
    wn.ssid = "Office 5G";
    wn.signal_quality = 88;
    wn.secured = true;
    wn.connected = true;
    wn.has_profile = true;
    wn.auth = "WPA2-PSK";
    wn.cipher = "AES";
    wn.band = "5GHz";
    wn.channel = 36;
    wn.bssid = "aa:bb:cc:dd:ee:01";
    raw_mock->mock_wifi.push_back(wn);

    starnet::WifiAdapterDiag diag;
    diag.description = "Intel(R) Wi-Fi 6E AX211";
    diag.wlansvc_running = false;
    diag.pnp_problem_code = 10;
    diag.diagnosis = "Win11 driver crash (Code 10)";
    raw_mock->mock_diags.push_back(diag);

    starnet::ServiceHost host(std::move(mock));
    starnet::Config cfg = starnet::Config::load_default();
    cfg.auto_ics = false;
    cfg.enable_dns = false;
    cfg.enable_discovery = false;
    cfg.enable_file_sharing = false;
    cfg.enable_smb2 = false;
    cfg.enable_gateway_proxy = false;
    cfg.enable_win_protocols = false;
    cfg.enable_peripheral_sharing = false;
    cfg.ipc_endpoint.clear();
    EXPECT_TRUE(host.start(cfg));

    std::string scan_raw = host.handle_control_command("wifi-scan-raw active");
    EXPECT_TRUE(scan_raw.find(starnet::ipc_hex_encode("Office 5G") + "|88|WPA2-PSK") != std::string::npos);

    std::string conn_resp = host.handle_control_command(
        "wifi-connect-hex " + starnet::ipc_hex_encode("Cafe Net") + " " + starnet::ipc_hex_encode("pass1234") + " WPA2-PSK 0");
    EXPECT_TRUE(conn_resp.rfind("OK ", 0) == 0);
    EXPECT_EQ(raw_mock->last_connected_ssid, std::string("Cafe Net"));

    std::string qr_resp = host.handle_control_command("wifi-qr-hex " + starnet::ipc_hex_encode("HomeWiFi"));
    EXPECT_TRUE(qr_resp.find("WIFI:T:WPA;S:HomeWiFi;P:SuperSecret99;;") != std::string::npos);

    std::string rescue_resp = host.handle_control_command("wifi-rescue deep");
    EXPECT_TRUE(rescue_resp.rfind("OK ", 0) == 0);
    EXPECT_TRUE(raw_mock->rescue_called);

    std::string harden_resp = host.handle_control_command("wifi-harden on");
    EXPECT_TRUE(harden_resp.rfind("OK ", 0) == 0);
    EXPECT_TRUE(raw_mock->harden_state);

    std::string flush_resp = host.handle_control_command("flushdns");
    EXPECT_TRUE(flush_resp.rfind("OK ", 0) == 0);

    // Discovery MAC caching for Wake-on-LAN
    starnet::PeerInfo peer;
    peer.node_id = "peer-wol-1";
    peer.node_name = "MediaPC";
    peer.mac = "11:22:33:44:55:66";
    peer.ipv4 = starnet_ipv4_make(192, 168, 137, 88);
    EXPECT_TRUE(host.discovery().ingest_beacon(starnet::DiscoveryEngine::serialize_beacon(peer), peer.ipv4));
    auto mac_opt = host.discovery().lookup_known_mac("MediaPC");
    EXPECT_TRUE(mac_opt.has_value());
    EXPECT_EQ(*mac_opt, std::string("11:22:33:44:55:66"));

    host.stop();

    // 2. DllSwapManager duplicate guard + Windows Update drift detect & repair
    fs::path root = fs::temp_directory_path() / "starnet_swap_repair_test";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "sys", ec);
    fs::create_directories(root / "state", ec);

    auto write_str = [](const fs::path& p, const std::string& c) {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(c.data(), static_cast<std::streamsize>(c.size()));
    };
    fs::path target = root / "sys" / "wlanapi.dll";
    fs::path proxy = root / "proxy.dll";
    write_str(target, "ORIG-V1");
    write_str(proxy, "PROXY-V14");

    starnet::DllSwapManager mgr((root / "state").string());
    EXPECT_TRUE(mgr.apply_swap(target.string(), proxy.string()).ok);

    // Simulate Windows Update overwriting target with new MS binary
    write_str(target, "NEW-WINDOWS-UPDATE-WLANAPI-V2");
    auto drift = mgr.verify_and_repair(false);
    EXPECT_EQ(drift.size(), static_cast<size_t>(1));
    EXPECT_TRUE(!drift[0].ok);

    auto repaired = mgr.verify_and_repair(true);
    EXPECT_EQ(repaired.size(), static_cast<size_t>(1));
    EXPECT_TRUE(repaired[0].ok);
    EXPECT_TRUE(mgr.verify_and_repair(false)[0].ok);

    // Duplicate guard: refusing to swap a file whose hash already matches proxy
    fs::path target2 = root / "sys" / "already_proxy.dll";
    write_str(target2, "PROXY-V14");
    EXPECT_TRUE(!mgr.apply_swap(target2.string(), proxy.string()).ok);

    fs::remove_all(root, ec);
}

void test_mesh_overlay_rfc_crypto_and_tunnel() {
    // 1. Official RFC 7748 Section 6.1 X25519 test vector
    auto alice_priv = starnet::MeshOverlay::hex_to_key("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    auto bob_priv   = starnet::MeshOverlay::hex_to_key("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    EXPECT_TRUE(alice_priv.has_value() && bob_priv.has_value());

    auto alice_pub = starnet::MeshOverlay::x25519_public_from_private(*alice_priv);
    auto bob_pub   = starnet::MeshOverlay::x25519_public_from_private(*bob_priv);
    EXPECT_EQ(starnet::MeshOverlay::key_to_hex(alice_pub),
              std::string("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    EXPECT_EQ(starnet::MeshOverlay::key_to_hex(bob_pub),
              std::string("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));

    auto shared_ab = starnet::MeshOverlay::x25519_scalarmult(*alice_priv, bob_pub);
    auto shared_ba = starnet::MeshOverlay::x25519_scalarmult(*bob_priv, alice_pub);
    EXPECT_EQ(starnet::MeshOverlay::key_to_hex(shared_ab),
              std::string("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
    EXPECT_EQ(starnet::MeshOverlay::key_to_hex(shared_ba),
              std::string("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));

    // 2. Official RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD test vector
    auto key = starnet::MeshOverlay::hex_to_key("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    EXPECT_TRUE(key.has_value());
    starnet::Nonce12 nonce{0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    const uint8_t aad[12] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
    const std::string pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    starnet::Tag16 tag{};
    auto ct = starnet::MeshOverlay::chacha20_poly1305_encrypt(
        *key, nonce, aad, sizeof(aad), reinterpret_cast<const uint8_t*>(pt.data()), pt.size(), tag);

    const uint8_t expected_tag[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    };
    EXPECT_EQ(std::memcmp(tag.data(), expected_tag, 16), 0);

    auto dec = starnet::MeshOverlay::chacha20_poly1305_decrypt(*key, nonce, aad, sizeof(aad), ct.data(), ct.size(), tag);
    EXPECT_TRUE(dec.has_value());
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(dec->data()), dec->size()), pt);

    // Tamper detection check
    ct[0] ^= 0xFF;
    EXPECT_TRUE(!starnet::MeshOverlay::chacha20_poly1305_decrypt(*key, nonce, aad, sizeof(aad), ct.data(), ct.size(), tag).has_value());

    // 3. Live two-node encrypted UDP MeshOverlay round-trip
    starnet::MeshOverlay node_a, node_b;
    std::mutex mu;
    std::string received_msg;
    EXPECT_TRUE(node_a.start(0));
    EXPECT_TRUE(node_b.start(0, [&](const std::string&, const std::vector<uint8_t>& data) {
        std::lock_guard<std::mutex> lk(mu);
        received_msg.assign(reinterpret_cast<const char*>(data.data()), data.size());
    }));
    EXPECT_TRUE(node_a.add_peer("node-b", "127.0.0.1", node_b.bound_port(), node_b.public_key_hex()));
    EXPECT_TRUE(node_b.add_peer("node-a", "127.0.0.1", node_a.bound_port(), node_a.public_key_hex()));

    const std::string secret_frame = "STARNET-ENCRYPTED-MESH-FRAME-OK";
    EXPECT_TRUE(node_a.send_frame("node-b", reinterpret_cast<const uint8_t*>(secret_frame.data()), secret_frame.size()));
    for (int i = 0; i < 20; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        std::lock_guard<std::mutex> lk(mu);
        if (!received_msg.empty()) break;
    }
    EXPECT_EQ(received_msg, secret_frame);
    node_a.stop();
    node_b.stop();
}

void test_v150_adblock_multiwan_wol_kvm_explorer_bootguard() {
    // 1. Native DNS Ad/Tracker Blocker + Query Log
    starnet::DnsForwarder dns;
    starnet::DnsConfig dcfg;
    dcfg.local_domain = "starnet";
    dcfg.enable_adblock = true;
    dns.configure(dcfg);
    auto ad_q = starnet::DnsForwarder::build_a_query(0x4242, "sub.doubleclick.net");
    auto ad_r = dns.handle_query(ad_q.data(), ad_q.size(), false);
    EXPECT_TRUE(ad_r.has_value());
    EXPECT_EQ(read_be32(ad_r->data() + ad_r->size() - 4), 0u); // Sinkholed to 0.0.0.0
    EXPECT_EQ(dns.blocked_queries_count(), 1ull);
    EXPECT_TRUE(!dns.recent_queries().empty() && dns.recent_queries().back().blocked);

    // 2. Multi-WAN Auto-Failover Topology Planner
    starnet::NetworkInterface wan1;
    wan1.if_index = 1; wan1.friendly_name = "Ethernet-WAN"; wan1.kind = STARNET_ADAPTER_ETHERNET;
    wan1.oper_up = true; wan1.has_default_gateway = true; wan1.metric = 10;
    wan1.ipv4_addr = starnet_ipv4_make(10, 0, 0, 2); wan1.ipv4_gateway = starnet_ipv4_make(10, 0, 0, 1);

    starnet::NetworkInterface wan2;
    wan2.if_index = 2; wan2.friendly_name = "USB-Tether-Backup"; wan2.kind = STARNET_ADAPTER_USB_RNDIS;
    wan2.oper_up = true; wan2.has_default_gateway = true; wan2.metric = 35;
    wan2.ipv4_addr = starnet_ipv4_make(172, 20, 10, 2); wan2.ipv4_gateway = starnet_ipv4_make(172, 20, 10, 1);

    starnet::NetworkInterface lan;
    lan.if_index = 3; lan.friendly_name = "LAN-Share"; lan.kind = STARNET_ADAPTER_ETHERNET;
    lan.oper_up = true; lan.has_default_gateway = false;

    auto cfg = starnet::Config::load_default();
    auto topo1 = starnet::NatIcsEngine::plan_topology({wan1, wan2, lan}, cfg);
    EXPECT_TRUE(topo1.wan.has_value() && topo1.wan->if_index == 1u);
    EXPECT_EQ(topo1.backup_wans.size(), static_cast<size_t>(1));
    EXPECT_EQ(topo1.lan_shared.size(), static_cast<size_t>(1));

    // Simulate primary WAN down -> backup USB tethering automatically promoted!
    wan1.oper_up = false;
    auto topo2 = starnet::NatIcsEngine::plan_topology({wan1, wan2, lan}, cfg);
    EXPECT_TRUE(topo2.wan.has_value() && topo2.wan->if_index == 2u);

    // 3. Wake-on-LAN 102-byte Magic Packet
    starnet_mac_t mac{{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}};
    auto wol = starnet::build_wol_magic_packet(mac);
    EXPECT_EQ(wol.size(), static_cast<size_t>(102));
    EXPECT_EQ(wol[0], 0xFF); EXPECT_EQ(wol[5], 0xFF);
    EXPECT_EQ(wol[6], 0xAA); EXPECT_EQ(wol[101], 0xFF);

    // 4. Software KVM wire codec & loopback delivery
    starnet::KvmEngine kvm;
    std::mutex kmu;
    starnet::KvmEvent got_ev{};
    bool got = false;
    EXPECT_TRUE(kvm.start(0, [&](const starnet::KvmEvent& ev) {
        std::lock_guard<std::mutex> lk(kmu);
        got_ev = ev;
        got = true;
    }));
    EXPECT_TRUE(starnet::KvmEngine::send_event("127.0.0.1", kvm.bound_port(),
                                               {starnet::KvmEventType::MouseMove, 42, -17, 0}));
    for (int i = 0; i < 20; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        std::lock_guard<std::mutex> lk(kmu);
        if (got) break;
    }
    EXPECT_TRUE(got);
    EXPECT_EQ(got_ev.dx, 42);
    EXPECT_EQ(got_ev.dy, -17);
    kvm.stop();

    // 5. Explorer Network Pane UPnP/WSD XML endpoints & WSD Hello / SSDP NOTIFY
    starnet::FileShareEngine fse;
    fse.set_device_identity("WORKSTATION-1", "test-uuid-1234");
    EXPECT_TRUE(fse.start(0, {}));
    int st = 0;
    auto upnp = starnet::FileShareClient::http_get("127.0.0.1", fse.bound_port(), "/__starnet/upnp-device.xml", st);
    EXPECT_EQ(st, 200);
    EXPECT_TRUE(upnp.has_value() && upnp->find("WORKSTATION-1 (StarNet)") != std::string::npos);

    auto wsd_meta = starnet::FileShareClient::http_get("127.0.0.1", fse.bound_port(), "/__starnet/wsd-meta", st);
    EXPECT_EQ(st, 200);
    EXPECT_TRUE(wsd_meta.has_value() && wsd_meta->find("<wsdp:FriendlyName>WORKSTATION-1</wsdp:FriendlyName>") != std::string::npos);

    fse.set_clipboard("Clip-1");
    fse.set_clipboard("Clip-2");
    auto hist = starnet::FileShareClient::http_get("127.0.0.1", fse.bound_port(), "/__starnet/clipboard/history", st);
    EXPECT_EQ(st, 200);
    EXPECT_TRUE(hist.has_value() && hist->find("Clip-1") != std::string::npos && hist->find("Clip-2") != std::string::npos);
    fse.stop();

    starnet::WindowsNetProtocols wnp;
    auto hello = wnp.build_wsd_hello("WORKSTATION-1", "u1", starnet_ipv4_make(192, 168, 137, 10), 47891);
    EXPECT_TRUE(hello.find("/__starnet/wsd-meta") != std::string::npos);
    auto notify = wnp.build_ssdp_notify_alive("WORKSTATION-1", "u1", starnet_ipv4_make(192, 168, 137, 10), 47891);
    EXPECT_TRUE(notify.find("/__starnet/upnp-device.xml") != std::string::npos);

    // 6. Per-App Split-Tunnel Policy & Boot-Safe Auto-Rollback Watchdog
    fs::path root = fs::temp_directory_path() / "starnet_v150_guard_test";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "app", ec);
    fs::create_directories(root / "sys", ec);
    fs::create_directories(root / "state", ec);

    {
        std::ofstream f(root / "proxy.dll", std::ios::binary); f << "PROXY-BYTES";
        std::ofstream o(root / "sys" / "iphlpapi.dll", std::ios::binary); o << "ORIG-IPHLPAPI";
    }
    starnet::DllSwapManager mgr((root / "state").string());
    auto ab = mgr.apply_app_bind((root / "app").string(), (root / "proxy.dll").string(), "192.168.1.5", true, "127.0.0.1:47893");
    EXPECT_TRUE(ab.ok);
    EXPECT_TRUE(fs::exists(root / "app" / "ws2_32.dll"));
    EXPECT_TRUE(fs::exists(root / "app" / "starnet_app_policy.ini"));
    EXPECT_TRUE(mgr.remove_app_bind((root / "app").string()).ok);
    EXPECT_TRUE(!fs::exists(root / "app" / "starnet_app_policy.ini"));

    // Boot-guard auto-rollback on 2 consecutive startup failures
    EXPECT_TRUE(mgr.apply_swap((root / "sys" / "iphlpapi.dll").string(), (root / "proxy.dll").string()).ok);
    mgr.arm_boot_guard();
    EXPECT_TRUE(!mgr.record_boot_failure_and_maybe_rollback(2)); // 1st failure
    EXPECT_TRUE(mgr.record_boot_failure_and_maybe_rollback(2));  // 2nd failure -> auto rollback!
    EXPECT_EQ(mgr.list_swaps().size(), static_cast<size_t>(0));
    fs::remove_all(root, ec);
}

void test_v15_autonomous_80211_crypto_handshake_vault_and_dhcp_client() {
    using namespace starnet::wifi;

    // 1. IEEE 802.11i / RFC 6070 PBKDF2-HMAC-SHA1 test vector:
    //    password="password", ssid="IEEE", 4096 rounds ->
    //    f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e
    std::array<uint8_t, 32> pmk{};
    EXPECT_TRUE(derive_wpa_pmk("password", "IEEE", pmk));
    static constexpr uint8_t kExpectedPmk[32] = {
        0xf4,0x2c,0x6f,0xc5,0x2d,0xf0,0xeb,0xef,0x9e,0xbb,0x4b,0x90,0xb3,0x8a,0x5f,0x90,
        0x2e,0x83,0xfe,0x1b,0x13,0x5a,0x70,0xe2,0x3a,0xed,0x76,0x2e,0x97,0x10,0xa1,0x2e
    };
    EXPECT_TRUE(std::memcmp(pmk.data(), kExpectedPmk, 32) == 0);

    // 2. FIPS 197 AES-128 known vector (encrypt + decrypt roundtrip)
    static constexpr uint8_t kAesKey[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static constexpr uint8_t kAesPt[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static constexpr uint8_t kAesCtExp[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    uint8_t ct[16]{}, pt_back[16]{};
    aes128_encrypt_block(kAesKey, kAesPt, ct);
    EXPECT_TRUE(std::memcmp(ct, kAesCtExp, 16) == 0);
    aes128_decrypt_block(kAesKey, ct, pt_back);
    EXPECT_TRUE(std::memcmp(pt_back, kAesPt, 16) == 0);

    // 3. RFC 3394 AES-128 Key Wrap & Key Unwrap official test vector
    static constexpr uint8_t kWrapExp[24] = {
        0x1f,0xa6,0x8b,0x0a,0x81,0x12,0xb4,0x47,0xae,0xf3,0x4b,0xd8,
        0xfb,0x5a,0x7b,0x82,0x9d,0x3e,0x86,0x23,0x71,0xd2,0xcf,0xe5
    };
    std::vector<uint8_t> wrapped, unwrapped;
    EXPECT_TRUE(aes128_key_wrap(kAesKey, kAesPt, 16, wrapped));
    EXPECT_EQ(wrapped.size(), static_cast<size_t>(24));
    EXPECT_TRUE(std::memcmp(wrapped.data(), kWrapExp, 24) == 0);
    EXPECT_TRUE(aes128_key_unwrap(kAesKey, wrapped.data(), wrapped.size(), unwrapped));
    EXPECT_EQ(unwrapped.size(), static_cast<size_t>(16));
    EXPECT_TRUE(std::memcmp(unwrapped.data(), kAesPt, 16) == 0);

    // 4. RFC 4493 AES-128-CMAC official test vector (key=2b7e..., empty msg -> bb1d6929e95937287fa37d129b756746)
    static constexpr uint8_t kCmacKey[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    static constexpr uint8_t kCmacEmptyExp[16] = {
        0xbb,0x1d,0x69,0x29,0xe9,0x59,0x37,0x28,0x7f,0xa3,0x7d,0x12,0x9b,0x75,0x67,0x46
    };
    auto cmac_empty = aes128_cmac(kCmacKey, nullptr, 0);
    EXPECT_TRUE(std::memcmp(cmac_empty.data(), kCmacEmptyExp, 16) == 0);

    // 5. IEEE 802.11 Beacon IE Parser & RSN IE Builder
    auto rsn = build_rsn_ie(Dot11Cipher::CCMP128, Dot11Cipher::CCMP128, Dot11Akm::Wpa2Psk);
    std::vector<uint8_t> beacon_ies;
    std::string ssid = "StarNet-Direct-Test";
    beacon_ies.push_back(0); // SSID IE
    beacon_ies.push_back(static_cast<uint8_t>(ssid.size()));
    beacon_ies.insert(beacon_ies.end(), ssid.begin(), ssid.end());
    beacon_ies.push_back(3); beacon_ies.push_back(1); beacon_ies.push_back(6); // DS Channel 6
    beacon_ies.insert(beacon_ies.end(), rsn.begin(), rsn.end());

    auto parsed = parse_beacon_ies(beacon_ies.data(), beacon_ies.size());
    EXPECT_EQ(parsed.ssid, ssid);
    EXPECT_EQ(parsed.ds_channel, static_cast<uint32_t>(6));
    EXPECT_TRUE(parsed.has_rsn);
    EXPECT_EQ(parsed.auth_string(), std::string("WPA2-PSK"));
    EXPECT_EQ(parsed.cipher_string(), std::string("AES"));

    // 6. Full End-to-End AP Simulator <-> WpaSupplicantStateMachine 4-Way Handshake + GTK Unwrap + Group Rekey
    const uint8_t ap_mac[6]  = {0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33};
    const uint8_t sta_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x44, 0x55};
    const std::string pass = "SuperSecretWiFi2026!";

    uint8_t anonce[32], snonce[32];
    for (int i = 0; i < 32; ++i) {
        anonce[i] = static_cast<uint8_t>(0x10 + i);
        snonce[i] = static_cast<uint8_t>(0x80 + i);
    }

    WpaSupplicantStateMachine sup;
    sup.init(ssid, pass, sta_mac, ap_mac, Dot11Akm::Wpa2Psk, Dot11Cipher::CCMP128, Dot11Cipher::CCMP128);
    sup.set_fixed_snonce_for_test(snonce);

    // Helper: AP constructs an Ethernet EAPOL-Key frame
    auto make_ap_frame = [&](uint16_t key_info, uint64_t replay, const uint8_t* nonce,
                             const std::vector<uint8_t>& kdata, const uint8_t* kck_for_mic) {
        const size_t body = 95 + kdata.size();
        std::vector<uint8_t> f(14 + 4 + body, 0);
        std::memcpy(f.data(), sta_mac, 6);
        std::memcpy(f.data() + 6, ap_mac, 6);
        f[12] = 0x88; f[13] = 0x8E;
        uint8_t* ep = f.data() + 14;
        ep[0] = 0x02; ep[1] = 0x03;
        ep[2] = static_cast<uint8_t>((body >> 8) & 0xFF);
        ep[3] = static_cast<uint8_t>(body & 0xFF);
        uint8_t* kd = ep + 4;
        kd[0] = 0x02; // RSN
        kd[1] = static_cast<uint8_t>((key_info >> 8) & 0xFF);
        kd[2] = static_cast<uint8_t>(key_info & 0xFF);
        kd[3] = 0; kd[4] = 16; // CCMP 16 bytes
        for (int i = 7; i >= 0; --i) { kd[5 + i] = static_cast<uint8_t>(replay & 0xFF); replay >>= 8; }
        if (nonce) std::memcpy(kd + 13, nonce, 32);
        kd[93] = static_cast<uint8_t>((kdata.size() >> 8) & 0xFF);
        kd[94] = static_cast<uint8_t>(kdata.size() & 0xFF);
        if (!kdata.empty()) std::memcpy(kd + 95, kdata.data(), kdata.size());
        if (kck_for_mic) {
            auto mic = WpaSupplicantStateMachine::compute_eapol_mic(2, kck_for_mic, ep, 4 + body);
            std::memcpy(kd + 77, mic.data(), 16);
        }
        return f;
    };

    // AP derives its own matching PMK + PTK
    std::array<uint8_t, 32> ap_pmk{};
    EXPECT_TRUE(derive_wpa_pmk(pass, ssid, ap_pmk));
    auto ap_ptk = derive_wpa_ptk(ap_pmk, ap_mac, sta_mac, anonce, snonce, false, false);

    // Step A: AP sends Msg 1/4 (Ver 2, Pairwise=1, Ack=1 -> 0x008A)
    auto msg1 = make_ap_frame(0x008Au, 1, anonce, {}, nullptr);
    auto r1 = sup.process_rx_frame(msg1.data(), msg1.size());
    EXPECT_TRUE(r1.consumed);
    EXPECT_TRUE(r1.send_frame);
    EXPECT_TRUE(sup.state() == HandshakeState::SentMsg2);
    // Verify Supplicant's Msg 2/4 MIC with AP's KCK!
    EXPECT_TRUE(r1.tx_frame.size() > 14 + 4 + 95);
    std::vector<uint8_t> m2_ep(r1.tx_frame.begin() + 14, r1.tx_frame.end());
    std::array<uint8_t, 16> m2_rx_mic{};
    std::memcpy(m2_rx_mic.data(), m2_ep.data() + 4 + 77, 16);
    std::memset(m2_ep.data() + 4 + 77, 0, 16);
    auto m2_exp_mic = WpaSupplicantStateMachine::compute_eapol_mic(2, ap_ptk.kck.data(), m2_ep.data(), m2_ep.size());
    EXPECT_TRUE(constant_time_equal(m2_rx_mic.data(), m2_exp_mic.data(), 16));

    // Step B: AP wraps a 16-byte GTK inside GTK KDE + pads to 8-byte multiple + sends Msg 3/4
    const uint8_t ap_gtk[16] = {
        0xCA,0xFE,0xBA,0xBE,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC
    };
    std::vector<uint8_t> kde = {0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, 0x01 /*key_id=1*/, 0x00};
    kde.insert(kde.end(), ap_gtk, ap_gtk + 16); // total 24 bytes (already multiple of 8)
    std::vector<uint8_t> wrapped_gtk;
    EXPECT_TRUE(aes128_key_wrap(ap_ptk.kek.data(), kde.data(), kde.size(), wrapped_gtk));

    // Msg 3/4 Key Info: Ver 2 | Pairwise(0x0008) | Install(0x0040) | Ack(0x0080) | MIC(0x0100) | Secure(0x0200) | Encrypted(0x1000) = 0x13CA
    auto msg3 = make_ap_frame(0x13CAu, 2, anonce, wrapped_gtk, ap_ptk.kck.data());
    auto r3 = sup.process_rx_frame(msg3.data(), msg3.size());
    EXPECT_TRUE(r3.consumed);
    EXPECT_TRUE(r3.send_frame);
    EXPECT_TRUE(r3.ptk_installed);
    EXPECT_TRUE(r3.gtk_installed);
    EXPECT_TRUE(r3.handshake_complete);
    EXPECT_TRUE(sup.state() == HandshakeState::Completed);
    EXPECT_TRUE(std::memcmp(sup.ptk().tk.data(), ap_ptk.tk.data(), 16) == 0);
    EXPECT_EQ(sup.gtk().key_id, static_cast<uint8_t>(1));
    EXPECT_EQ(sup.gtk().key_len, static_cast<size_t>(16));
    EXPECT_TRUE(std::memcmp(sup.gtk().key.data(), ap_gtk, 16) == 0);

    // Step C: AP rotates Group Key (Group Msg 1/2: Pairwise=0, Ack=1, MIC=1, Secure=1, Encrypted=1 -> 0x1382)
    const uint8_t new_gtk[16] = {
        0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xA0,0xB0,0xC0,0xD0,0xE0,0xF0,0x01
    };
    std::vector<uint8_t> kde2 = {0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, 0x02 /*key_id=2*/, 0x00};
    kde2.insert(kde2.end(), new_gtk, new_gtk + 16);
    std::vector<uint8_t> wrapped_gtk2;
    EXPECT_TRUE(aes128_key_wrap(ap_ptk.kek.data(), kde2.data(), kde2.size(), wrapped_gtk2));
    uint8_t zero_nonce[32]{};
    auto gmsg1 = make_ap_frame(0x1382u, 3, zero_nonce, wrapped_gtk2, ap_ptk.kck.data());
    auto rg = sup.process_rx_frame(gmsg1.data(), gmsg1.size());
    EXPECT_TRUE(rg.consumed);
    EXPECT_TRUE(rg.send_frame);
    EXPECT_TRUE(rg.gtk_installed);
    EXPECT_EQ(sup.gtk().key_id, static_cast<uint8_t>(2));
    EXPECT_TRUE(std::memcmp(sup.gtk().key.data(), new_gtk, 16) == 0);

    // Step D: Wrong passphrase must fail Msg 3/4 MIC verification!
    WpaSupplicantStateMachine bad_sup;
    bad_sup.init(ssid, "WrongPassword123", sta_mac, ap_mac, Dot11Akm::Wpa2Psk, Dot11Cipher::CCMP128, Dot11Cipher::CCMP128);
    bad_sup.set_fixed_snonce_for_test(snonce);
    bad_sup.process_rx_frame(msg1.data(), msg1.size());
    auto rbad = bad_sup.process_rx_frame(msg3.data(), msg3.size());
    EXPECT_TRUE(!rbad.handshake_complete);
    EXPECT_TRUE(bad_sup.state() == HandshakeState::Failed);

    // 7. Standalone Encrypted Local Wi-Fi Profile Vault
    fs::path vpath = fs::temp_directory_path() / "starnet_test_vault.dat";
    std::error_code ec;
    fs::remove(vpath, ec);
    {
        WifiProfileVault vault(vpath.string());
        VaultWifiProfile vp;
        vp.ssid = "HomeWiFi-5G";
        vp.passphrase = "UltraSecretPass99";
        vp.auth = "WPA2-PSK";
        vp.cipher = "AES";
        EXPECT_TRUE(vault.save_profile(vp));

        // Verify raw file on disk does NOT contain plaintext passphrase
        std::ifstream vf(vpath, std::ios::binary);
        std::string disk_bytes((std::istreambuf_iterator<char>(vf)), std::istreambuf_iterator<char>());
        EXPECT_TRUE(disk_bytes.find("UltraSecretPass99") == std::string::npos);

        auto loaded = vault.get_profile("HomeWiFi-5G");
        EXPECT_TRUE(loaded.has_value());
        EXPECT_EQ(loaded->passphrase, std::string("UltraSecretPass99"));
        EXPECT_EQ(vault.list_profiles().size(), static_cast<size_t>(1));
        EXPECT_TRUE(vault.delete_profile("HomeWiFi-5G"));
        EXPECT_EQ(vault.list_profiles().size(), static_cast<size_t>(0));
    }
    fs::remove(vpath, ec);

    // 8. From-Scratch RFC 2131 DHCPv4 Client + L2 Ethernet/IPv4/UDP Framer
    const uint32_t xid = 0xAABB1122u;
    auto disc = DhcpClientProtocol::build_discover(sta_mac, xid, "StarNetPC");
    auto l2_disc = DhcpClientProtocol::wrap_l2_broadcast_frame(sta_mac, disc, 42);
    EXPECT_TRUE(l2_disc.size() >= 14 + 20 + 8 + 300);
    EXPECT_EQ(l2_disc[12], static_cast<uint8_t>(0x08));
    EXPECT_EQ(l2_disc[13], static_cast<uint8_t>(0x00));

    // Synthesize a router's L2 DHCP OFFER frame and verify unwrap + parse
    std::vector<uint8_t> offer_dhcp(240, 0);
    offer_dhcp[0] = 2; // BOOTREPLY
    offer_dhcp[4] = 0xAA; offer_dhcp[5] = 0xBB; offer_dhcp[6] = 0x11; offer_dhcp[7] = 0x22;
    offer_dhcp[16] = 192; offer_dhcp[17] = 168; offer_dhcp[18] = 50; offer_dhcp[19] = 42; // yiaddr
    offer_dhcp[236] = 0x63; offer_dhcp[237] = 0x82; offer_dhcp[238] = 0x53; offer_dhcp[239] = 0x63;
    // Opt 53 = OFFER(2), Opt 1 = 255.255.255.0, Opt 3 = 192.168.50.1, Opt 6 = 1.1.1.1, Opt 54 = 192.168.50.1, End
    std::vector<uint8_t> opts = {
        53, 1, 2,
        1, 4, 255, 255, 255, 0,
        3, 4, 192, 168, 50, 1,
        6, 4, 1, 1, 1, 1,
        54, 4, 192, 168, 50, 1,
        255
    };
    offer_dhcp.insert(offer_dhcp.end(), opts.begin(), opts.end());
    // Wrap into Ethernet + IPv4 + UDP (67 -> 68)
    size_t ulen = 8 + offer_dhcp.size();
    size_t ilen = 20 + ulen;
    std::vector<uint8_t> l2_offer(14 + ilen, 0);
    std::memcpy(l2_offer.data(), sta_mac, 6);
    std::memcpy(l2_offer.data() + 6, ap_mac, 6);
    l2_offer[12] = 0x08; l2_offer[13] = 0x00;
    l2_offer[14] = 0x45; l2_offer[14 + 9] = 17;
    l2_offer[14 + 20 + 0] = 0; l2_offer[14 + 20 + 1] = 67; // src port 67
    l2_offer[14 + 20 + 2] = 0; l2_offer[14 + 20 + 3] = 68; // dst port 68
    l2_offer[14 + 20 + 4] = static_cast<uint8_t>((ulen >> 8) & 0xFF);
    l2_offer[14 + 20 + 5] = static_cast<uint8_t>(ulen & 0xFF);
    std::memcpy(l2_offer.data() + 14 + 20 + 8, offer_dhcp.data(), offer_dhcp.size());

    std::vector<uint8_t> unwrapped_dhcp;
    EXPECT_TRUE(DhcpClientProtocol::unwrap_l2_dhcp_reply(l2_offer.data(), l2_offer.size(), sta_mac, unwrapped_dhcp));
    auto parsed_offer = DhcpClientProtocol::parse_reply(unwrapped_dhcp.data(), unwrapped_dhcp.size(), xid);
    EXPECT_TRUE(parsed_offer.has_value());
    EXPECT_TRUE(parsed_offer->valid);
    EXPECT_EQ(parsed_offer->offered_ip, starnet_ipv4_make(192, 168, 50, 42));
    EXPECT_EQ(parsed_offer->gateway_ip, starnet_ipv4_make(192, 168, 50, 1));
    EXPECT_EQ(DhcpClientProtocol::mask_to_prefix_len(parsed_offer->subnet_mask), static_cast<uint8_t>(24));
    EXPECT_EQ(parsed_offer->dns_servers.size(), static_cast<size_t>(1));
    EXPECT_EQ(parsed_offer->dns_servers[0], starnet_ipv4_make(1, 1, 1, 1));
}

void test_v170_wpa3_sae_wifi7_channels_dnscrypt_stun_pcap_backup_and_webui() {
    using namespace starnet::wifi;

    // 1. NIST P-256 ECC & WPA3-SAE Dragonfly (Hunt-and-Peck + H2E) AP <-> STA agreement
    const uint8_t ap_mac[6]  = {0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22};
    const uint8_t sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t r_sta[32]  = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,
                                0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10,0x11};
    const uint8_t m_sta[32]  = {0x21,0x32,0x43,0x54,0x65,0x76,0x87,0x98,0xA9,0xBA,0xCB,0xDC,0xED,0xFE,0x0F,0x1E,
                                0x2D,0x3C,0x4B,0x5A,0x69,0x78,0x87,0x96,0xA5,0xB4,0xC3,0xD2,0xE1,0xF0,0x11,0x22};
    const uint8_t r_ap[32]   = {0x55,0x44,0x33,0x22,0x11,0x00,0x99,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00,
                                0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0,0x01,0x02};
    const uint8_t m_ap[32]   = {0x77,0x66,0x55,0x44,0x33,0x22,0x11,0xFF,0xEE,0xDD,0xCC,0xBB,0xAA,0x99,0x88,0x77,
                                0x66,0x55,0x44,0x33,0x22,0x11,0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0x13,0x37};

    for (bool use_h2e : {false, true}) {
        SaePeerState sta{}, ap{};
        EXPECT_TRUE(sae_generate_commit(sta, sta_mac, ap_mac, "StarNet-WPA3-Secret!", "StarNet6E", use_h2e, r_sta, m_sta));
        EXPECT_TRUE(sae_generate_commit(ap,  ap_mac, sta_mac, "StarNet-WPA3-Secret!", "StarNet6E", use_h2e, r_ap,  m_ap));
        EXPECT_TRUE(p256_point_is_on_curve(sta.pwe));
        EXPECT_TRUE(p256_point_is_on_curve(sta.own_commit.element));
        EXPECT_TRUE(sae_process_peer_commit(sta, ap.own_commit));
        EXPECT_TRUE(sae_process_peer_commit(ap,  sta.own_commit));
        EXPECT_TRUE(sta.pmk == ap.pmk);
        EXPECT_TRUE(sta.kck == ap.kck);
        EXPECT_TRUE(sta.pmkid == ap.pmkid);
        auto c_sta = sae_compute_confirm(sta, 1);
        auto c_ap  = sae_compute_confirm(ap, 1);
        EXPECT_TRUE(sae_verify_peer_confirm(sta, c_ap));
        EXPECT_TRUE(sae_verify_peer_confirm(ap,  c_sta));
        // Wrong passphrase must fail Confirm verification
        SaePeerState bad{};
        EXPECT_TRUE(sae_generate_commit(bad, sta_mac, ap_mac, "WrongPassword123", "StarNet6E", use_h2e, r_sta, m_sta));
        EXPECT_TRUE(sae_process_peer_commit(bad, ap.own_commit));
        EXPECT_TRUE(!sae_verify_peer_confirm(bad, c_ap));
    }

    // 2. Wi-Fi 7 (320 MHz) & Wi-Fi 6E (6 GHz) Beacon IE decoding + Channel Congestion Analyzer
    std::vector<uint8_t> wifi7_ies = {
        0, 9, 'S','t','a','r','W','i','F','i','7',
        45, 2, 0x02, 0x00,                      // HT Cap (40 MHz)
        191, 4, 0x04, 0x00, 0x00, 0x00,         // VHT Cap (160 MHz)
        255, 7, 36, 0x00, 0x00, 0x02, 0, 0, 0,  // HE Op with 6 GHz bit (bit 17)
        255, 7, 106, 0x01, 0x04, 0, 0, 0, 0     // EHT Op (Wi-Fi 7, 320 MHz)
    };
    auto rsn3 = build_rsn_ie(Dot11Cipher::CCMP128, Dot11Cipher::CCMP128, Dot11Akm::Wpa3Sae);
    wifi7_ies.insert(wifi7_ies.end(), rsn3.begin(), rsn3.end());
    auto p7 = parse_beacon_ies(wifi7_ies.data(), wifi7_ies.size());
    EXPECT_EQ(p7.ssid, std::string("StarWiFi7"));
    EXPECT_EQ(p7.auth_string(), std::string("WPA3-SAE"));
    EXPECT_EQ(p7.wifi_generation("6GHz"), std::string("Wi-Fi 7"));
    EXPECT_EQ(p7.channel_width_mhz, static_cast<uint16_t>(320));
    EXPECT_TRUE(p7.has_6ghz_op);

    std::string b6; uint32_t c6 = 0;
    freq_khz_to_band_channel(5935u, b6, c6);
    EXPECT_EQ(b6, std::string("6GHz"));
    EXPECT_EQ(c6, 2u);
    freq_khz_to_band_channel(6135000u, b6, c6);
    EXPECT_EQ(b6, std::string("6GHz"));
    EXPECT_EQ(c6, 37u);

    std::vector<starnet::WifiNetwork> sample_nets;
    for (int k = 0; k < 4; ++k) {
        starnet::WifiNetwork w;
        w.ssid = "BusyCh1_" + std::to_string(k);
        w.band = "2.4GHz"; w.channel = 1; w.signal_quality = 90;
        sample_nets.push_back(w);
    }
    {
        starnet::WifiNetwork w;
        w.ssid = "BusyCh6"; w.band = "2.4GHz"; w.channel = 6; w.signal_quality = 80;
        sample_nets.push_back(w);
    }
    auto crep = analyze_channel_congestion(sample_nets);
    EXPECT_EQ(crep.best_24ghz_channel, 11u); // Ch 1 and Ch 6 are busy -> Ch 11 is cleanest!

    // 3. XChaCha20-Poly1305 + DNSCrypt v2 seal/unseal + sdns:// stamp parser
    auto csk = starnet::MeshOverlay::generate_private_key();
    auto rsk = starnet::MeshOverlay::generate_private_key();
    auto rpk = starnet::MeshOverlay::x25519_public_from_private(rsk);
    std::array<uint8_t, 8> cmagic = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t cnonce[12] = {10,11,12,13,14,15,16,17,18,19,20,21};
    auto qpkt = starnet::DnsForwarder::build_a_query(0x4242, "example.com");
    auto sealed = starnet::DnsForwarder::dnscrypt_seal_query(cmagic, csk, rpk, cnonce, qpkt.data(), qpkt.size());
    EXPECT_TRUE(sealed.size() >= 8 + 32 + 12 + 16 + 256);

    // Simulate resolver decrypting query & sealing response back with same shared key
    starnet::Key32 cpk_from_wire{};
    std::memcpy(cpk_from_wire.data(), sealed.data() + 8, 32);
    auto r_shared_raw = starnet::MeshOverlay::x25519_scalarmult(rsk, cpk_from_wire);
    uint8_t z16[16]{};
    auto r_shared = starnet::MeshOverlay::hchacha20(r_shared_raw, z16);
    starnet::Nonce24 q_n24{};
    std::memcpy(q_n24.data(), sealed.data() + 40, 12);
    starnet::Tag16 q_tag{};
    std::memcpy(q_tag.data(), sealed.data() + 52, 16);
    auto r_plain = starnet::MeshOverlay::xchacha20_poly1305_decrypt(
        r_shared, q_n24, nullptr, 0, sealed.data() + 68, sealed.size() - 68, q_tag);
    EXPECT_TRUE(r_plain.has_value());

    std::vector<uint8_t> padded_resp = qpkt;
    padded_resp.push_back(0x80u);
    padded_resp.resize(256, 0);
    starnet::Nonce24 r_n24{};
    std::memcpy(r_n24.data(), cnonce, 12);
    for (int i = 0; i < 12; ++i) r_n24[12 + i] = static_cast<uint8_t>(0xA0 + i);
    starnet::Tag16 r_tag{};
    auto r_ct = starnet::MeshOverlay::xchacha20_poly1305_encrypt(
        r_shared, r_n24, nullptr, 0, padded_resp.data(), padded_resp.size(), r_tag);
    std::vector<uint8_t> resp_wire = {'r','6','f','n','v','W','J','8'};
    resp_wire.insert(resp_wire.end(), r_n24.begin(), r_n24.end());
    resp_wire.insert(resp_wire.end(), r_tag.begin(), r_tag.end());
    resp_wire.insert(resp_wire.end(), r_ct.begin(), r_ct.end());

    auto unsealed = starnet::DnsForwarder::dnscrypt_unseal_response(csk, rpk, cnonce, resp_wire.data(), resp_wire.size());
    EXPECT_TRUE(unsealed.has_value());
    EXPECT_TRUE(*unsealed == qpkt);
    // Tampering response must fail authentication
    resp_wire.back() ^= 0xFFu;
    EXPECT_TRUE(!starnet::DnsForwarder::dnscrypt_unseal_response(csk, rpk, cnonce, resp_wire.data(), resp_wire.size()).has_value());

    // 4. RFC 5389 STUN Binding + XOR-MAPPED-ADDRESS & UPnP-IGD SOAP
    const uint8_t txid[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    auto sreq = starnet::MeshOverlay::stun_build_binding_request(txid);
    EXPECT_EQ(sreq.size(), static_cast<size_t>(20));
    uint32_t pub_ip = starnet_ipv4_make(203, 0, 113, 42);
    uint16_t pub_port = 51820;
    uint32_t xip = pub_ip ^ 0x2112A442u;
    uint16_t xport = static_cast<uint16_t>(pub_port ^ 0x2112u);
    std::vector<uint8_t> sresp = {
        0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42,
        1,2,3,4,5,6,7,8,9,10,11,12,
        0x00, 0x20, 0x00, 0x08, 0x00, 0x01,
        static_cast<uint8_t>((xport >> 8) & 0xFF), static_cast<uint8_t>(xport & 0xFF),
        static_cast<uint8_t>((xip >> 24) & 0xFF), static_cast<uint8_t>((xip >> 16) & 0xFF),
        static_cast<uint8_t>((xip >> 8) & 0xFF), static_cast<uint8_t>(xip & 0xFF)
    };
    auto sr = starnet::MeshOverlay::stun_parse_binding_response(sresp.data(), sresp.size(), txid);
    EXPECT_TRUE(sr.ok);
    EXPECT_EQ(sr.public_ip, pub_ip);
    EXPECT_EQ(sr.public_port, pub_port);
    auto soap = starnet::MeshOverlay::build_upnp_add_port_mapping_soap(47895, 47895, "192.168.1.50");
    EXPECT_TRUE(soap.find("AddPortMapping") != std::string::npos);

    // 5. Wireshark .pcap writer + Encrypted .snbak backup/restore
    fs::path pcap_dir = fs::temp_directory_path() / "starnet_v170_pcap_test";
    fs::create_directories(pcap_dir);
    std::string pcap_path = (pcap_dir / "capture.pcap").string();
    {
        PcapWriter pw;
        EXPECT_TRUE(pw.open(pcap_path));
        const uint8_t frame[20] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0x02,0x00,0x00,0x00,0x00,0x01, 0x88,0x8E, 1,3,0,2,0,0};
        EXPECT_TRUE(pw.write_packet(frame, sizeof(frame)));
        EXPECT_EQ(pw.packet_count(), 1ULL);
        pw.close();
    }
    {
        std::ifstream pf(pcap_path, std::ios::binary);
        uint32_t magic = 0;
        pf.read(reinterpret_cast<char*>(&magic), 4);
        EXPECT_EQ(magic, 0xa1b2c3d4u);
    }
    std::error_code ec;
    fs::remove_all(pcap_dir, ec);

    std::map<std::string, std::string> orig_blobs = {{"wifi_vault", "secret-vault-data"}, {"meta", "v1.7.0"}};
    std::vector<uint8_t> bak;
    EXPECT_TRUE(pack_encrypted_backup(orig_blobs, "MasterPass#2026", bak));
    std::map<std::string, std::string> restored_blobs;
    EXPECT_TRUE(unpack_encrypted_backup(bak.data(), bak.size(), "MasterPass#2026", restored_blobs));
    EXPECT_EQ(restored_blobs["wifi_vault"], std::string("secret-vault-data"));
    EXPECT_TRUE(!unpack_encrypted_backup(bak.data(), bak.size(), "WrongPass", restored_blobs));
    bak.back() ^= 0x55u;
    EXPECT_TRUE(!unpack_encrypted_backup(bak.data(), bak.size(), "MasterPass#2026", restored_blobs));

    // 6. Per-App QoS & Firewall Kill-Switch policy writing
    fs::path app_path = fs::temp_directory_path() / "starnet_v170_app_qos";
    fs::path dsm_path = fs::temp_directory_path() / "starnet_v170_dsm_qos";
    fs::create_directories(app_path);
    fs::create_directories(dsm_path);
    std::string app_dir = app_path.string();
    std::string fake_proxy = (app_path / "fake_ws2.dll").string();
    { std::ofstream f(fake_proxy, std::ios::binary); f << "MZfake"; }
    starnet::DllSwapManager dsm(dsm_path.string());
    auto ab = dsm.apply_app_bind(app_dir, fake_proxy, "192.168.1.50", true, "", 512, true);
    EXPECT_TRUE(ab.ok);
    {
        std::ifstream pf((app_path / "starnet_app_policy.ini").string());
        std::string content((std::istreambuf_iterator<char>(pf)), std::istreambuf_iterator<char>());
        EXPECT_TRUE(content.find("max_kbps=512") != std::string::npos);
        EXPECT_TRUE(content.find("block_all=1") != std::string::npos);
    }
    fs::remove_all(app_path, ec);
    fs::remove_all(dsm_path, ec);

    // 7. LAN Web Control Panel (/_starnet/ & /_starnet/api/cmd) HTTP roundtrip
    starnet::FileShareEngine fse;
    fse.set_control_handler([](const std::string& cmd) -> std::string {
        if (cmd == "status") return "OK StarNet-Web-Test\n";
        return "OK " + cmd + "\n";
    });
    EXPECT_TRUE(fse.start(0, {}));
    uint16_t fport = fse.bound_port();
    int st_code = 0;
    auto web_html = starnet::FileShareClient::http_get("127.0.0.1", fport, "/_starnet/", st_code);
    EXPECT_TRUE(web_html.has_value());
    EXPECT_EQ(st_code, 200);
    if (web_html) {
        EXPECT_TRUE(web_html->find("StarNet Control Panel") != std::string::npos);
    }
    fse.stop();

    // 8. Live Adapter Detection & Unified wifi-mode Persistence Verification
    auto hal = starnet::create_platform_net_hal();
    auto ifaces = hal->list_interfaces();
    EXPECT_TRUE(!ifaces.empty());
    hal->set_wifi_engine_mode(starnet::WifiEngineMode::DirectOnly);
    EXPECT_EQ(starnet::wifi_engine_mode_name(hal->wifi_engine_mode()), std::string("direct"));
    hal->set_wifi_engine_mode(starnet::WifiEngineMode::Auto);
    EXPECT_EQ(starnet::wifi_engine_mode_name(hal->wifi_engine_mode()), std::string("auto"));
}

void test_v170_malformed_packet_fuzz_suite() {
    using namespace starnet::wifi;

    uint64_t seed = 0x537461724E657437ULL;
    auto next_byte = [&]() -> uint8_t {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        return static_cast<uint8_t>(seed & 0xFFu);
    };

    const uint8_t sta[6] = {0x02, 1, 2, 3, 4, 5};
    const uint8_t ap[6]  = {0xDE, 0xAD, 0xBE, 0xEF, 0, 1};
    WpaSupplicantStateMachine sup;
    sup.init("FuzzNet", "FuzzPassphrase123", sta, ap);
    starnet::DnsForwarder dns;
    starnet::DnsConfig dcfg;
    dcfg.local_domain = "starnet";
    dns.configure(dcfg);
    auto k1 = starnet::MeshOverlay::generate_private_key();
    auto k2 = starnet::MeshOverlay::x25519_public_from_private(k1);
    uint8_t n12[12]{};

    for (int iter = 0; iter < 400; ++iter) {
        size_t len = static_cast<size_t>(next_byte() % 220);
        std::vector<uint8_t> pkt(len);
        for (size_t i = 0; i < len; ++i) pkt[i] = next_byte();

        // Fuzz every protocol parser with arbitrary truncated/mutated frames — must NEVER crash or leak!
        auto parsed_ie = parse_beacon_ies(pkt.data(), pkt.size());
        (void)parsed_ie.auth_string();
        (void)parsed_ie.wifi_generation();

        (void)sup.process_rx_frame(pkt.data(), pkt.size());

        std::vector<uint8_t> dhcp_out;
        (void)DhcpClientProtocol::unwrap_l2_dhcp_reply(pkt.data(), pkt.size(), sta, dhcp_out);
        (void)DhcpClientProtocol::parse_reply(pkt.data(), pkt.size(), 0x12345678u);

        (void)dns.handle_query(pkt.data(), pkt.size(), false);
        (void)starnet::DnsForwarder::dnscrypt_unseal_response(k1, k2, n12, pkt.data(), pkt.size());
        (void)starnet::MeshOverlay::stun_parse_binding_response(pkt.data(), pkt.size(), n12);

        std::map<std::string, std::string> dummy_blobs;
        (void)unpack_encrypted_backup(pkt.data(), pkt.size(), "pass", dummy_blobs);
    }

    // Also fuzz sdns:// stamp parser with malformed base64/truncated inputs
    EXPECT_TRUE(!starnet::DnsForwarder::parse_sdns_stamp("sdns://!!!invalid").valid);
    EXPECT_TRUE(!starnet::DnsForwarder::parse_sdns_stamp("sdns://AQ").valid);
    EXPECT_TRUE(!starnet::DnsForwarder::parse_sdns_stamp("not-a-stamp").valid);
}

void test_v180_all_features_and_fuzz() {
    using namespace starnet::wifi;

    // 1. 802.1X Enterprise XML (PEAP & TTLS), WPA3 PMKCache XML, and PMKID Fast-Reconnect Cache
    starnet::WifiEnterpriseSpec peap{};
    peap.ssid = "eduroam";
    peap.username = "alice@uni.edu";
    peap.password = "CampusPass!99";
    peap.eap_method = "PEAP";
    peap.ca_thumbprint = "AA11BB22";
    peap.auth = "WPA2";
    auto peap_xml = starnet::build_wlan_enterprise_profile_xml(peap);
    auto peap_user = starnet::build_wlan_eap_user_credentials_xml(peap);
    EXPECT_TRUE(peap_xml.find("<useOneX>true</useOneX>") != std::string::npos);
    EXPECT_TRUE(peap_xml.find("<Type>25</Type>") != std::string::npos);
    EXPECT_TRUE(peap_xml.find("AA11BB22") != std::string::npos);
    EXPECT_TRUE(peap_user.find("alice@uni.edu") != std::string::npos);

    starnet::WifiEnterpriseSpec ttls = peap;
    ttls.eap_method = "TTLS";
    ttls.auth = "WPA3";
    auto ttls_xml = starnet::build_wlan_enterprise_profile_xml(ttls);
    EXPECT_TRUE(ttls_xml.find("WPA3ENT192") != std::string::npos);
    EXPECT_TRUE(ttls_xml.find("EapTtls") != std::string::npos);

    auto wpa3_xml = starnet::build_wlan_profile_xml("Home6E", "SecretPass123", "WPA3-SAE", false);
    EXPECT_TRUE(wpa3_xml.find("<PMKCacheMode>enabled</PMKCacheMode>") != std::string::npos);

    PmkidCache pcache;
    const uint8_t bssid[6] = {0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33};
    std::array<uint8_t, 32> pmk{};
    derive_wpa_pmk("FastRoamPass", "CorpWiFi", pmk);
    const uint8_t sta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    auto pmkid = compute_pmkid_wpa2(pmk, bssid, sta);
    pcache.put("CorpWiFi", bssid, pmk.data(), pmkid.data(), Dot11Akm::Wpa2Psk, 1000);
    EXPECT_EQ(pcache.size(), size_t(1));
    auto hit = pcache.find("CorpWiFi", bssid, 1500);
    EXPECT_TRUE(hit.has_value());
    EXPECT_TRUE(!pcache.find("CorpWiFi", bssid, 1000 + 13 * 3600).has_value()); // Expired after 12h TTL
    auto rsn_pmkid = PmkidCache::build_rsn_ie_with_pmkid(Dot11Akm::Wpa2Psk, Dot11Cipher::CCMP128,
                                                         Dot11Cipher::CCMP128, pmkid.data());
    EXPECT_TRUE(rsn_pmkid.size() >= 40);
    EXPECT_EQ(rsn_pmkid[0], uint8_t(48));

    // 2. Pure-C++ Linux nl80211 NL80211_ATTR_BSS Parser
    auto push_nla = [](std::vector<uint8_t>& buf, uint16_t type, const uint8_t* payload, size_t plen) {
        uint16_t nla_len = static_cast<uint16_t>(4 + plen);
        size_t aligned = (static_cast<size_t>(nla_len) + 3u) & ~size_t(3u);
        size_t base = buf.size();
        buf.resize(base + aligned, 0);
        buf[base + 0] = static_cast<uint8_t>(nla_len & 0xFF);
        buf[base + 1] = static_cast<uint8_t>((nla_len >> 8) & 0xFF);
        buf[base + 2] = static_cast<uint8_t>(type & 0xFF);
        buf[base + 3] = static_cast<uint8_t>((type >> 8) & 0xFF);
        if (plen > 0) std::memcpy(buf.data() + base + 4, payload, plen);
    };
    std::vector<uint8_t> nl_bss;
    push_nla(nl_bss, 1 /* BSSID */, bssid, 6);
    uint32_t freq_5g = 5180u;
    push_nla(nl_bss, 2 /* FREQ */, reinterpret_cast<const uint8_t*>(&freq_5g), 4);
    int32_t sig_mbm = -5400;
    push_nla(nl_bss, 7 /* SIGNAL_MBM */, reinterpret_cast<const uint8_t*>(&sig_mbm), 4);
    uint32_t assoc_st = 1u;
    push_nla(nl_bss, 9 /* STATUS */, reinterpret_cast<const uint8_t*>(&assoc_st), 4);
    std::vector<uint8_t> ies = {0, 8, 'L','i','n','u','x','6','G','H'};
    auto rsn = build_rsn_ie(Dot11Cipher::CCMP128, Dot11Cipher::CCMP128, Dot11Akm::Wpa2Psk);
    ies.insert(ies.end(), rsn.begin(), rsn.end());
    push_nla(nl_bss, 6 /* IEs */, ies.data(), ies.size());

    starnet::WifiNetwork parsed_nl{};
    EXPECT_TRUE(parse_nl80211_bss_nlattrs(nl_bss.data(), nl_bss.size(), parsed_nl));
    EXPECT_EQ(parsed_nl.ssid, std::string("Linux6GH"));
    EXPECT_EQ(parsed_nl.bssid, std::string("AA:BB:CC:11:22:33"));
    EXPECT_EQ(parsed_nl.channel, 36u);
    EXPECT_EQ(parsed_nl.band, std::string("5GHz"));
    EXPECT_EQ(parsed_nl.rssi_dbm, -54);
    EXPECT_TRUE(parsed_nl.connected);
    EXPECT_TRUE(parsed_nl.secured);

    // 3. SecurityGuard: Rogue AP / Evil-Twin Downgrade & Default Gateway ARP Spoofing
    SecurityGuard guard;
    starnet::WifiNetwork legit{};
    legit.ssid = "OfficeSecure"; legit.bssid = "10:20:30:40:50:60";
    legit.secured = true; legit.auth = "WPA3-SAE"; legit.cipher = "AES"; legit.channel = 36;
    EXPECT_EQ(guard.inspect_wifi_scan({legit}, 100).size(), size_t(0));
    starnet::WifiNetwork evil = legit;
    evil.bssid = "DE:AD:BE:EF:00:99"; evil.secured = false; evil.auth = "OPEN"; evil.cipher = "NONE";
    auto wifi_alerts = guard.inspect_wifi_scan({evil}, 105);
    EXPECT_EQ(wifi_alerts.size(), size_t(1));
    EXPECT_EQ(wifi_alerts[0].kind, std::string("ROGUE_AP_DOWNGRADE"));

    uint32_t gw_ip = starnet_ipv4_make(192, 168, 1, 1);
    starnet::ArpEntry a1{}; a1.ipv4 = gw_ip; a1.mac = {{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}};
    EXPECT_EQ(guard.inspect_arp_table(gw_ip, {a1}, 100).size(), size_t(0));
    starnet::ArpEntry a2{}; a2.ipv4 = gw_ip; a2.mac = {{0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB}};
    auto arp_alerts = guard.inspect_arp_table(gw_ip, {a2}, 110);
    EXPECT_EQ(arp_alerts.size(), size_t(1));
    EXPECT_EQ(arp_alerts[0].kind, std::string("ARP_SPOOF_GATEWAY"));
    EXPECT_EQ(guard.recent_alerts().size(), size_t(2));

    // 4. SMB3 AES-128-CMAC Signing / Verification + Tamper Detection
    std::vector<uint8_t> smb_pkt(80, 0);
    smb_pkt[0] = 0xFE; smb_pkt[1] = 'S'; smb_pkt[2] = 'M'; smb_pkt[3] = 'B';
    smb_pkt[4] = 64;
    const uint8_t smb_key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    EXPECT_TRUE(starnet::Smb2Server::sign_smb3_packet(smb_pkt, smb_key));
    EXPECT_TRUE(starnet::Smb2Server::verify_smb3_packet(smb_pkt.data(), smb_pkt.size(), smb_key));
    smb_pkt[70] ^= 0x01;
    EXPECT_TRUE(!starnet::Smb2Server::verify_smb3_packet(smb_pkt.data(), smb_pkt.size(), smb_key));

    // 5. Phone-to-PC Drag-and-Drop Upload + Inline SVG QR in FileShareEngine (Dual-Stack IPv6)
    fs::path drop_dir = fs::temp_directory_path() / "starnet_v180_drop_test";
    std::error_code ec;
    fs::remove_all(drop_dir, ec);
    fs::create_directories(drop_dir);
    starnet::FileShareEngine fse;
    EXPECT_TRUE(fse.start(0, {{"Public", drop_dir.string(), false}}));
    uint16_t fport = fse.bound_port();
    int st = 0;
    auto qr_svg = starnet::FileShareClient::http_get("127.0.0.1", fport, "/_starnet/qr.svg", st);
    EXPECT_TRUE(qr_svg.has_value());
    EXPECT_EQ(st, 200);
    if (qr_svg) EXPECT_TRUE(qr_svg->find("<svg") != std::string::npos);

    int up_st = 0;
    EXPECT_TRUE(starnet::FileShareClient::http_put("127.0.0.1", fport, "/_starnet/upload?name=phone_note.txt",
                                                   "Dropped from Phone!", up_st));
    EXPECT_EQ(up_st, 201);
    {
        std::ifstream f((drop_dir / "phone_note.txt").string());
        std::string got((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        EXPECT_EQ(got, std::string("Dropped from Phone!"));
    }
    fse.stop();
    fs::remove_all(drop_dir, ec);

    // 6. Encrypted Mesh TCP Port-Forwarding Tunnel + Peer Relay + Keepalive
    // Start a tiny local TCP echo server to prove real bytes flow end-to-end over X25519+ChaCha20-Poly1305 Mesh!
    auto echo_listener = starnet::create_tcp_listener(0, starnet_ipv4_make(127, 0, 0, 1));
    EXPECT_TRUE(echo_listener.valid());
    uint16_t echo_port = starnet::get_bound_port(echo_listener.get());
    std::atomic<bool> echo_stop{false};
    std::thread echo_thr([&]() {
        starnet::set_socket_recv_timeout(echo_listener.get(), 200);
        while (!echo_stop.load()) {
            fd_set rfds; FD_ZERO(&rfds); FD_SET(echo_listener.get(), &rfds);
            timeval tv{0, 100000};
            if (select(static_cast<int>(echo_listener.get()) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;
            sockaddr_in p{};
#ifdef _WIN32
            int pl = sizeof(p);
#else
            socklen_t pl = sizeof(p);
#endif
            auto cfd = accept(echo_listener.get(), reinterpret_cast<sockaddr*>(&p), &pl);
            if (cfd == STARNET_INVALID_SOCKET) continue;
            starnet::UniqueSocket cs(cfd);
            starnet::set_socket_recv_timeout(cs.get(), 1500);
            char buf[64]{};
#ifdef _WIN32
            int n = recv(cs.get(), buf, sizeof(buf), 0);
#else
            ssize_t n = recv(cs.get(), buf, sizeof(buf), 0);
#endif
            if (n > 0) starnet::send_all(cs.get(), buf, static_cast<size_t>(n));
        }
    });

    starnet::MeshOverlay mesh_a, mesh_b;
    EXPECT_TRUE(mesh_a.start(0));
    EXPECT_TRUE(mesh_b.start(0));
    EXPECT_TRUE(mesh_a.add_peer("nodeB", "127.0.0.1", mesh_b.bound_port(), mesh_b.public_key_hex()));
    EXPECT_TRUE(mesh_b.add_peer("nodeA", "127.0.0.1", mesh_a.bound_port(), mesh_a.public_key_hex()));
    EXPECT_TRUE(mesh_a.send_keepalive_all());
    uint16_t tun_port = mesh_a.start_tcp_tunnel(0, "nodeB", "127.0.0.1", echo_port);
    EXPECT_TRUE(tun_port != 0);
    {
        auto tc = starnet::tcp_connect("127.0.0.1", tun_port, 2000);
        EXPECT_TRUE(tc.valid());
        starnet::set_socket_recv_timeout(tc.get(), 2000);
        const std::string ping_msg = "STARNET-MESH-TCP-OK";
        EXPECT_TRUE(starnet::send_all(tc.get(), ping_msg.data(), ping_msg.size()));
        std::string reply(ping_msg.size(), '\0');
        EXPECT_TRUE(starnet::recv_exact(tc.get(), reply.data(), reply.size()));
        EXPECT_EQ(reply, ping_msg);
    }
    echo_stop.store(true);
    mesh_a.stop();
    mesh_b.stop();
    if (echo_thr.joinable()) echo_thr.join();

    // 7. Custom DNS A + AAAA Records, Pure-C++ parse_ipv6, and AdBlock Allowlist Precedence
    uint8_t ip6_out[16]{};
    EXPECT_TRUE(starnet::parse_ipv6("fd00::50", ip6_out));
    EXPECT_EQ(ip6_out[0], uint8_t(0xFD));
    EXPECT_EQ(ip6_out[15], uint8_t(0x50));
    EXPECT_TRUE(!starnet::parse_ipv6("not::an::ipv6::addr", ip6_out));

    starnet::DnsForwarder dns;
    starnet::DnsConfig dcfg;
    dcfg.local_domain = "starnet";
    dns.configure(dcfg);
    EXPECT_TRUE(dns.set_custom_record("nas.lan", "192.168.50.10"));
    EXPECT_TRUE(dns.set_custom_record("nas.lan", "fd00::50"));
    auto q4 = starnet::DnsForwarder::build_a_query(0x1111, "nas.lan");
    auto r4 = dns.handle_query(q4.data(), q4.size(), false);
    EXPECT_TRUE(r4.has_value() && r4->size() >= 16);
    auto q6 = starnet::DnsForwarder::build_aaaa_query(0x2222, "nas.lan");
    auto r6 = dns.handle_query(q6.data(), q6.size(), false);
    EXPECT_TRUE(r6.has_value() && r6->size() >= 28);

    dns.set_adblock_enabled(true);
    dns.add_blocked_domain("tracker.example.com");
    EXPECT_TRUE(dns.is_domain_blocked("sub.tracker.example.com"));
    dns.add_allowed_domain("sub.tracker.example.com");
    EXPECT_TRUE(!dns.is_domain_blocked("sub.tracker.example.com"));
    EXPECT_TRUE(dns.is_domain_blocked("other.tracker.example.com"));

    // 8. Updater Semver Comparator, SHA256SUMS Verifier, Config v1.8.0 INI, & Hardware Self-Test
    EXPECT_TRUE(starnet::compare_semver("1.7.0", "v1.8.0") < 0);
    EXPECT_EQ(starnet::compare_semver("v1.8.0", "1.8.0"), 0);
    EXPECT_TRUE(starnet::compare_semver("1.8.1", "1.8.0") > 0);

    const std::string payload = "StarNet-Binary-Payload";
    auto digest = sha256(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
    static const char* kH = "0123456789abcdef";
    std::string hex;
    for (uint8_t b : digest) { hex.push_back(kH[b >> 4]); hex.push_back(kH[b & 0xF]); }
    std::string sums = hex + "  StarNet-Setup-1.8.0-Unified.exe\n";
    EXPECT_TRUE(starnet::verify_sha256_sums_entry(
        sums, "StarNet-Setup-1.8.0-Unified.exe",
        reinterpret_cast<const uint8_t*>(payload.data()), payload.size()));
    EXPECT_TRUE(!starnet::verify_sha256_sums_entry(
        sums, "StarNet-Setup-1.8.0-Unified.exe",
        reinterpret_cast<const uint8_t*>("Tampered"), 8));

    auto hal = starnet::create_platform_net_hal();
    auto hw_rows = hal->test_wifi_hardware();
    EXPECT_TRUE(!hw_rows.empty());

    // 9. Fuzz nl80211 parser & SMB3 signature verifier (200 deterministic mutated inputs)
    uint64_t fseed = 0x51A8E7180ULL;
    for (int iter = 0; iter < 200; ++iter) {
        fseed ^= fseed << 13; fseed ^= fseed >> 7; fseed ^= fseed << 17;
        size_t len = static_cast<size_t>(fseed % 180);
        std::vector<uint8_t> junk(len);
        for (size_t i = 0; i < len; ++i) {
            fseed ^= fseed << 13; fseed ^= fseed >> 7; fseed ^= fseed << 17;
            junk[i] = static_cast<uint8_t>(fseed & 0xFF);
        }
        starnet::WifiNetwork dummy{};
        (void)parse_nl80211_bss_nlattrs(junk.data(), junk.size(), dummy);
        (void)starnet::Smb2Server::verify_smb3_packet(junk.data(), junk.size(), smb_key);
    }
}

void test_v190_universal_lan_radar_and_instant_drop() {
    std::cout << "[TEST] Universal LAN Device Radar, LocalSend v2, Instant Drop & /drop Web UI...\n";

    // 1. OUI MAC Vendor & Device Type classification
    EXPECT_TRUE(starnet::DiscoveryEngine::lookup_mac_vendor("00:03:93:11:22:33") == "Apple");
    EXPECT_TRUE(starnet::DiscoveryEngine::lookup_mac_vendor("00:12:47:aa:bb:cc") == "Samsung");
    EXPECT_TRUE(starnet::DiscoveryEngine::lookup_mac_vendor("00:11:32:01:02:03") == "Synology");
    EXPECT_TRUE(starnet::DiscoveryEngine::lookup_mac_vendor("B8:27:EB:44:55:66") == "Raspberry Pi");
    EXPECT_TRUE(starnet::DiscoveryEngine::lookup_mac_vendor("02:11:22:33:44:55") == "Mobile/Private MAC");
    EXPECT_TRUE(starnet::DiscoveryEngine::classify_device_type("Alex-iPhone", "Apple") == "Phone");
    EXPECT_TRUE(starnet::DiscoveryEngine::classify_device_type("MacBook-Pro", "Apple") == "Apple");
    EXPECT_TRUE(starnet::DiscoveryEngine::classify_device_type("DS920+", "Synology") == "NAS");
    EXPECT_TRUE(starnet::DiscoveryEngine::classify_device_type("LaserJet", "HP", "_ipp._tcp.local") == "Printer");

    // 2. LocalSend v2 multicast announcement build + parse roundtrip
    std::string ls_json = starnet::DiscoveryEngine::build_localsend_announcement("Galaxy-S24", "fp-gal-24", 53317, true);
    auto ls_dev = starnet::DiscoveryEngine::parse_localsend_announcement(ls_json, starnet_ipv4_make(192, 168, 1, 55));
    EXPECT_TRUE(ls_dev.has_value());
    EXPECT_TRUE(ls_dev->id == "ls:fp-gal-24");
    EXPECT_TRUE(ls_dev->name == "Galaxy-S24");
    EXPECT_TRUE(ls_dev->protocol == "localsend");
    EXPECT_TRUE(ls_dev->port == 53317);
    EXPECT_TRUE(ls_dev->can_direct_push == true);

    // 3. Passive mDNS response parsing
    auto mdns_resp = starnet::DiscoveryEngine::build_mdns_a_response("macbook-air.local", starnet_ipv4_make(192, 168, 1, 42));
    std::string parsed_name, parsed_svc;
    uint32_t parsed_ip = 0;
    EXPECT_TRUE(starnet::DiscoveryEngine::parse_mdns_response_device(
        mdns_resp.data(), mdns_resp.size(), starnet_ipv4_make(192, 168, 1, 42),
        parsed_name, parsed_svc, parsed_ip));
    EXPECT_TRUE(parsed_name == "macbook-air");
    EXPECT_TRUE(parsed_ip == starnet_ipv4_make(192, 168, 1, 42));

    // 4. Unified DiscoveryEngine LAN Radar merging & priority ranking
    starnet::DiscoveryEngine disc;
    starnet::DiscoveryConfig dcfg;
    dcfg.node_id = "self-node-190";
    dcfg.node_name = "HostPC";
    dcfg.advertise_ipv4 = starnet_ipv4_make(192, 168, 1, 10);
    disc.configure(dcfg);

    starnet::PeerInfo remote_pc;
    remote_pc.node_id = "peer-pc-2";
    remote_pc.node_name = "Workstation-2";
    remote_pc.ipv4 = starnet_ipv4_make(192, 168, 1, 20);
    remote_pc.file_share_port = 49160;
    EXPECT_TRUE(disc.ingest_beacon(starnet::DiscoveryEngine::serialize_beacon(remote_pc), remote_pc.ipv4));
    EXPECT_TRUE(disc.ingest_localsend_announcement(ls_json, starnet_ipv4_make(192, 168, 1, 55)));
    disc.register_web_client("iphone99", "My iPhone (Safari)", starnet_ipv4_make(192, 168, 1, 66), "Phone/Browser");
    disc.ingest_mdns_device(starnet_ipv4_make(192, 168, 1, 42), "MacBook-Air", "_airplay._tcp.local");
    disc.ingest_arp_entry(starnet_ipv4_make(192, 168, 1, 77), "00:11:32:01:02:03", dcfg.advertise_ipv4);
    // Duplicate IP on ARP for an already-known StarNet PC should be deduplicated
    disc.ingest_arp_entry(starnet_ipv4_make(192, 168, 1, 20), "00:1B:21:11:22:33", dcfg.advertise_ipv4);

    auto all_devs = disc.list_all_lan_devices();
    EXPECT_TRUE(all_devs.size() == 5);
    EXPECT_TRUE(all_devs[0].protocol == "starnet");
    EXPECT_TRUE(all_devs[1].protocol == "web-drop");
    EXPECT_TRUE(all_devs[2].protocol == "localsend");
    EXPECT_TRUE(all_devs[3].protocol == "mdns");
    EXPECT_TRUE(all_devs[4].protocol == "arp");
    EXPECT_TRUE(all_devs[4].device_type == "NAS");

    // 5. Live FileShareEngine: /drop UI, /_starnet/drop/* radar + Instant Drop + LocalSend v2 HTTP E2E
    fs::path base_dir = fs::temp_directory_path() / "starnet_v190_test";
    fs::path share_dir = base_dir / "share";
    fs::path src_dir = base_dir / "src";
    std::error_code ec;
    fs::remove_all(base_dir, ec);
    fs::create_directories(share_dir, ec);
    fs::create_directories(src_dir, ec);

    std::string sample_file = (src_dir / "drop_sample.txt").string();
    const std::string payload = "Hello from StarNet v1.9.0 Universal LAN Drop & LocalSend v2!";
    {
        std::ofstream sf(sample_file, std::ios::binary | std::ios::trunc);
        sf.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }

    starnet::FileShareEngine fs_eng;
    fs_eng.set_device_identity("TestPC-190", "uuid-190");
    fs_eng.set_web_client_hello_handler([&](const std::string& cid, const std::string& name, uint32_t ip, const std::string& dt) {
        disc.register_web_client(cid, name, ip, dt);
    });
    fs_eng.set_lan_radar_provider([&]() -> std::string {
        auto ds = disc.list_all_lan_devices();
        return "[{\"id\":\"test\",\"count\":" + std::to_string(ds.size()) + "}]";
    });

    starnet::ShareFolderConfig sc;
    sc.name = "Public";
    sc.path = share_dir.string();
    sc.read_only = false;
    EXPECT_TRUE(fs_eng.start(0, {sc}));
    uint16_t port = fs_eng.bound_port();
    EXPECT_TRUE(port > 0);

    int st = 0;
    // GET /drop AirDrop UI
    auto drop_html = starnet::FileShareClient::http_get("127.0.0.1", port, "/drop", st);
    EXPECT_TRUE(st == 200 && drop_html.has_value() && drop_html->find("StarNet Drop") != std::string::npos);

    // GET /api/localsend/v2/info
    auto ls_info = starnet::FileShareClient::http_get("127.0.0.1", port, "/api/localsend/v2/info", st);
    EXPECT_TRUE(st == 200 && ls_info.has_value() && ls_info->find("TestPC-190") != std::string::npos);

    // Create Instant Drop offer -> download via GET /drop/<token> + QR SVG
    auto offer = fs_eng.create_drop_offer(sample_file, "web:iphone99", "TestPC-190");
    EXPECT_TRUE(offer.has_value());
    auto dl = starnet::FileShareClient::http_get("127.0.0.1", port, "/drop/" + offer->token, st);
    EXPECT_TRUE(st == 200 && dl.has_value() && *dl == payload);
    auto qr_svg = starnet::FileShareClient::http_get("127.0.0.1", port, "/drop/" + offer->token + "/qr.svg", st);
    EXPECT_TRUE(st == 200 && qr_svg.has_value() && qr_svg->find("<svg") != std::string::npos);

    // Radar endpoint surfaces the targeted offer for iphone99
    auto radar = starnet::FileShareClient::http_get("127.0.0.1", port, "/_starnet/drop/radar?cid=iphone99", st);
    EXPECT_TRUE(st == 200 && radar.has_value() && radar->find(offer->token) != std::string::npos);

    // Full LocalSend v2 HTTP Client -> Server end-to-end streaming transfer!
    std::string ls_src = (src_dir / "localsend_in.txt").string();
    const std::string ls_data = "Direct LocalSend v2 protocol file transfer payload 0123456789!";
    {
        std::ofstream lf(ls_src, std::ios::binary | std::ios::trunc);
        lf.write(ls_data.data(), static_cast<std::streamsize>(ls_data.size()));
    }
    int ls_status = 0;
    EXPECT_TRUE(starnet::FileShareClient::localsend_send_file("127.0.0.1", port, ls_src, "UnitTestPhone", ls_status));
    EXPECT_TRUE(ls_status == 200);
    // Verify received file on server share matches byte-for-byte
    {
        std::ifstream rf((share_dir / "localsend_in.txt").string(), std::ios::binary);
        std::string got((std::istreambuf_iterator<char>(rf)), std::istreambuf_iterator<char>());
        EXPECT_TRUE(got == ls_data);
    }

    fs_eng.stop();
    fs::remove_all(base_dir, ec);

    // 6. Malformed packet fuzzing for mDNS response parser & LocalSend JSON parser (200 iterations)
    uint64_t seed = 0x190BEEFCAFE12345ull;
    for (int iter = 0; iter < 200; ++iter) {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        size_t len = static_cast<size_t>(seed % 200);
        std::vector<uint8_t> junk(len);
        for (size_t i = 0; i < len; ++i) {
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            junk[i] = static_cast<uint8_t>(seed & 0xFF);
        }
        std::string dn, ds;
        uint32_t dip = 0;
        (void)starnet::DiscoveryEngine::parse_mdns_response_device(junk.data(), junk.size(), 0x0A000002u, dn, ds, dip);
        std::string jstr(reinterpret_cast<const char*>(junk.data()), junk.size());
        (void)starnet::DiscoveryEngine::parse_localsend_announcement(jstr, 0x0A000002u);
    }
}

} // namespace

int main() {
    starnet::Logger::instance().set_level(starnet::LogLevel::Warn);
    starnet::SocketRuntime::init();

    std::cout << "Running StarNet v" << STARNET_VERSION_STR << " automated test suite...\n";
    test_ipv4_and_mac_utils();
    test_dhcp_dora_and_leases();
    test_dns_local_and_wire_queries();
    test_nat_table_and_ics_topology();
    test_discovery_beacons_and_mdns();
    test_file_share_http_webdav_roundtrip();
    test_peripheral_sharing_end_to_end();
    test_full_service_host_and_ipc();
    test_windows_protocols_and_reverse_dns();
    test_port_forwarder_and_socks5_proxy();
    test_smb2_server_roundtrip();
    test_hal_parity_and_clipboard();
    test_dll_swap_manager_and_sha256();
    test_qr_code_and_wlan_xml_builder();
    test_ics_subnet_collision_and_firewall_ports();
    test_streaming_transfer_pin_image_clip_and_speedtest();
    test_v14_wifi_ipc_wol_and_swap_repair();
    test_mesh_overlay_rfc_crypto_and_tunnel();
    test_v150_adblock_multiwan_wol_kvm_explorer_bootguard();
    test_v15_autonomous_80211_crypto_handshake_vault_and_dhcp_client();
    test_v170_wpa3_sae_wifi7_channels_dnscrypt_stun_pcap_backup_and_webui();
    test_v170_malformed_packet_fuzz_suite();
    test_v180_all_features_and_fuzz();
    test_v190_universal_lan_radar_and_instant_drop();

    starnet::SocketRuntime::shutdown();

    if (g_failures == 0) {
        std::cout << "ALL STARNET TESTS PASSED!\n";
        return 0;
    }
    std::cerr << g_failures << " test assertion(s) failed.\n";
    return 1;
}
