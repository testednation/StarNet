#include "starnet/config.hpp"
#include "starnet/dhcp_server.hpp"
#include "starnet/discovery_engine.hpp"
#include "starnet/dns_forwarder.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/log.hpp"
#include "starnet/nat_ics_engine.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/netstack_shim.h"
#include "starnet/peripheral_engine.hpp"
#include "starnet/service_host.hpp"
#include "starnet/socket_util.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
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
    bool ip_forwarding_enabled = false;
    bool nat_configured = false;
    bool legacy_ics_disabled = false;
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
    bool ensure_firewall_rules(const std::vector<uint16_t>&, const std::vector<uint16_t>&) override {
        return true;
    }
    bool disable_legacy_windows_ics() override {
        legacy_ics_disabled = true;
        return true;
    }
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
    cfg.mdns_port = 0; // disable privileged 5353 in unprivileged test
    cfg.file_share_port = 0;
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

    // Verify IPC round-trip
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto status_out = starnet::IpcClient::send_command(cfg.ipc_endpoint, "status");
    EXPECT_TRUE(status_out.has_value());
    EXPECT_TRUE(status_out->find("starnet-test-host.starnet") != std::string::npos);
    EXPECT_TRUE(status_out->find("NAT/ICS:     active") != std::string::npos);

    host.stop();
}

} // namespace

int main() {
    starnet::Logger::instance().set_level(starnet::LogLevel::Warn);
    starnet::SocketRuntime::init();

    std::cout << "Running StarNet automated test suite...\n";
    test_ipv4_and_mac_utils();
    test_dhcp_dora_and_leases();
    test_dns_local_and_wire_queries();
    test_nat_table_and_ics_topology();
    test_discovery_beacons_and_mdns();
    test_file_share_http_webdav_roundtrip();
    test_peripheral_sharing_end_to_end();
    test_full_service_host_and_ipc();

    starnet::SocketRuntime::shutdown();

    if (g_failures == 0) {
        std::cout << "ALL STARNET TESTS PASSED!\n";
        return 0;
    }
    std::cerr << g_failures << " test assertion(s) failed.\n";
    return 1;
}
