#include "starnet/kvm_engine.hpp"
#include "starnet/log.hpp"

#include <cstring>

#ifdef _WIN32
#include <windows.h>
#endif

namespace starnet {

namespace {

void put_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

uint32_t get_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

} // namespace

KvmEngine::~KvmEngine() {
    stop();
}

std::vector<uint8_t> KvmEngine::encode_event(const KvmEvent& ev) {
    std::vector<uint8_t> buf(16, 0);
    buf[0] = 'S'; buf[1] = 'N'; buf[2] = 'K'; buf[3] = 'V';
    buf[4] = static_cast<uint8_t>(ev.type);
    buf[5] = static_cast<uint8_t>(ev.flags & 0xFFu);
    buf[6] = static_cast<uint8_t>((ev.flags >> 8) & 0xFFu);
    buf[7] = static_cast<uint8_t>((ev.flags >> 16) & 0xFFu);
    put_le32(buf.data() + 8, static_cast<uint32_t>(ev.dx));
    put_le32(buf.data() + 12, static_cast<uint32_t>(ev.dy));
    return buf;
}

bool KvmEngine::decode_event(const uint8_t* data, size_t len, KvmEvent& out) {
    if (!data || len < 16) return false;
    if (data[0] != 'S' || data[1] != 'N' || data[2] != 'K' || data[3] != 'V') return false;
    out.type = static_cast<KvmEventType>(data[4]);
    out.flags = static_cast<uint32_t>(data[5]) | (static_cast<uint32_t>(data[6]) << 8) |
                (static_cast<uint32_t>(data[7]) << 16);
    out.dx = static_cast<int32_t>(get_le32(data + 8));
    out.dy = static_cast<int32_t>(get_le32(data + 12));
    return true;
}

void KvmEngine::inject_os_input(const KvmEvent& ev) {
#ifdef _WIN32
    INPUT inp{};
    if (ev.type == KvmEventType::MouseMove) {
        inp.type = INPUT_MOUSE;
        inp.mi.dx = ev.dx;
        inp.mi.dy = ev.dy;
        inp.mi.dwFlags = MOUSEEVENTF_MOVE;
        SendInput(1, &inp, sizeof(INPUT));
    } else if (ev.type == KvmEventType::MouseButton) {
        inp.type = INPUT_MOUSE;
        bool down = (ev.flags & 1u) != 0;
        uint32_t btn = (ev.flags >> 1) & 0x7u;
        if (btn == 2) inp.mi.dwFlags = down ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
        else if (btn == 3) inp.mi.dwFlags = down ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
        else inp.mi.dwFlags = down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
        SendInput(1, &inp, sizeof(INPUT));
    } else if (ev.type == KvmEventType::MouseWheel) {
        inp.type = INPUT_MOUSE;
        inp.mi.dwFlags = MOUSEEVENTF_WHEEL;
        inp.mi.mouseData = static_cast<DWORD>(ev.dy);
        SendInput(1, &inp, sizeof(INPUT));
    } else if (ev.type == KvmEventType::KeyEvent) {
        inp.type = INPUT_KEYBOARD;
        inp.ki.wVk = static_cast<WORD>(ev.dx & 0xFFFF);
        inp.ki.dwFlags = ((ev.flags & 1u) == 0) ? KEYEVENTF_KEYUP : 0;
        SendInput(1, &inp, sizeof(INPUT));
    }
#else
    (void)ev;
#endif
}

bool KvmEngine::start(uint16_t port, EventCallback on_event) {
    if (running_.load()) return true;
    {
        std::lock_guard<std::mutex> lk(mu_);
        on_event_ = std::move(on_event);
    }
    listener_ = create_tcp_listener(port, 0);
    if (!listener_.valid()) {
        log_warn("KVM", "Failed to bind Software KVM TCP port " + std::to_string(port));
        return false;
    }
    bound_port_.store(get_bound_port(listener_.get()));
    running_.store(true);
    worker_ = std::thread(&KvmEngine::accept_loop, this);
    log_info("KVM", "Software KVM listener active on TCP " + std::to_string(bound_port_.load()));
    return true;
}

void KvmEngine::stop() {
    if (!running_.exchange(false)) return;
    if (worker_.joinable()) worker_.join();
    listener_.reset();
    bound_port_.store(0);
}

void KvmEngine::accept_loop() {
    while (running_.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listener_.get(), &rfds);
        timeval tv{0, 150000};
        if (select(static_cast<int>(listener_.get()) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

        UniqueSocket c(accept(listener_.get(), nullptr, nullptr));
        if (!c.valid()) continue;
        set_socket_recv_timeout(c.get(), 1000);
        handle_client(std::move(c));
    }
}

void KvmEngine::handle_client(UniqueSocket client) {
    uint8_t frame[16];
    while (running_.load() && recv_exact(client.get(), frame, 16)) {
        KvmEvent ev{};
        if (!decode_event(frame, 16, ev)) break;
        received_events_.fetch_add(1);
        EventCallback cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            cb = on_event_;
        }
        if (cb) {
            cb(ev);
        } else {
            inject_os_input(ev);
        }
    }
}

bool KvmEngine::send_event(const std::string& host, uint16_t port, const KvmEvent& ev) {
    auto s = tcp_connect(host, port, 1500);
    if (!s.valid()) return false;
    auto wire = encode_event(ev);
    return send_all(s.get(), wire.data(), wire.size());
}

} // namespace starnet
