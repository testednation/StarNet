#pragma once

#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace starnet {

struct SharedPeripheral {
    std::string id;            // Stable ID e.g. "printer:0", "serial:COM3", "usb:1d6b:0002"
    starnet_peripheral_kind_t kind = STARNET_DEV_UNKNOWN;
    std::string name;          // Friendly device name
    std::string system_path;   // OS path (printer name, \\.\COM3, /dev/ttyUSB0, USB instance ID)
    std::string vendor_id;     // USB VID if applicable
    std::string product_id;    // USB PID if applicable
    bool online = true;
};

struct PeripheralConfig {
    uint16_t mux_port = STARNET_PERIPHERAL_PORT;
    uint16_t raw_print_port = STARNET_RAW_PRINT_PORT;
    bool enable_raw_print = true;
    bool share_printers = true;
    bool share_serial = true;
    bool share_usb = true;
};

class PeripheralEngine {
public:
    using PrintSinkCallback = std::function<bool(const SharedPeripheral&, const std::string&)>;

    PeripheralEngine() = default;
    ~PeripheralEngine();

    bool start(const PeripheralConfig& cfg);
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t bound_mux_port() const { return bound_mux_port_.load(); }
    uint16_t bound_raw_print_port() const { return bound_raw_print_port_.load(); }

    // Re-scan local host hardware (Printers, COM/Serial, USB)
    std::vector<SharedPeripheral> refresh_devices();
    std::vector<SharedPeripheral> list_devices() const;
    std::vector<std::string> device_summaries() const;

    // Register a custom/virtual peripheral (useful for custom bridges & automated tests)
    void register_virtual_device(const SharedPeripheral& dev);
    void set_custom_print_sink(PrintSinkCallback sink);

private:
    void mux_accept_loop();
    void raw_print_accept_loop();
    void handle_mux_client(UniqueSocket client);
    void handle_raw_print_client(UniqueSocket client);

    bool submit_print_job(const SharedPeripheral& dev, const std::string& payload);
    void bridge_serial_session(starnet_socket_t sock, const SharedPeripheral& dev, uint32_t baud);

    static std::vector<SharedPeripheral> enumerate_printers();
    static std::vector<SharedPeripheral> enumerate_serial_ports();
    static std::vector<SharedPeripheral> enumerate_usb_devices();

    PeripheralConfig cfg_{};
    mutable std::mutex mu_;
    std::vector<SharedPeripheral> devices_;
    std::vector<SharedPeripheral> virtual_devices_;
    PrintSinkCallback custom_print_sink_;

    UniqueSocket mux_listener_;
    UniqueSocket raw_print_listener_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_mux_port_{0};
    std::atomic<uint16_t> bound_raw_print_port_{0};
    std::thread mux_thread_;
    std::thread raw_print_thread_;
};

class PeripheralClient {
public:
    static std::vector<SharedPeripheral> list_remote_devices(const std::string& host_ip, uint16_t mux_port);
    static bool send_print_job(const std::string& host_ip, uint16_t mux_port,
                               const std::string& device_id, const std::string& payload);
    static bool send_raw_print(const std::string& host_ip, uint16_t raw_print_port,
                               const std::string& payload);
};

} // namespace starnet
