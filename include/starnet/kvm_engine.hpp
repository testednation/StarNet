#pragma once

#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace starnet {

enum class KvmEventType : uint8_t {
    MouseMove = 1,
    MouseButton = 2,
    MouseWheel = 3,
    KeyEvent = 4
};

struct KvmEvent {
    KvmEventType type = KvmEventType::MouseMove;
    int32_t dx = 0;       // Relative mouse dx or virtual-key code
    int32_t dy = 0;       // Relative mouse dy or wheel delta
    uint32_t flags = 0;   // Bit 0: down(1)/up(0); bits 1..3: button (1=left,2=right,3=mid)
};

// Lightweight Zero-Dependency Software KVM (Shared Mouse & Keyboard over LAN TCP 47894)
// Injects input via Win32 SendInput on Windows (XP SP3 - Win11), or callback for tests/Linux.
class KvmEngine {
public:
    using EventCallback = std::function<void(const KvmEvent&)>;

    KvmEngine() = default;
    ~KvmEngine();

    bool start(uint16_t port = 47894, EventCallback on_event = nullptr);
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t bound_port() const { return bound_port_.load(); }
    uint64_t received_events() const { return received_events_.load(); }

    // Wire codec (16-byte fixed frame: 'SNKV' + type + flags + dx + dy)
    static std::vector<uint8_t> encode_event(const KvmEvent& ev);
    static bool decode_event(const uint8_t* data, size_t len, KvmEvent& out);

    // Send one or more KVM input events to a remote StarNet peer
    static bool send_event(const std::string& host, uint16_t port, const KvmEvent& ev);

    // Apply received event to OS input queue (Win32 SendInput)
    static void inject_os_input(const KvmEvent& ev);

private:
    void accept_loop();
    void handle_client(UniqueSocket client);

    mutable std::mutex mu_;
    EventCallback on_event_;
    UniqueSocket listener_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::atomic<uint64_t> received_events_{0};
    std::thread worker_;
};

} // namespace starnet
