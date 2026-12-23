#include "starnet/config.hpp"
#include "starnet/log.hpp"
#include "starnet/service_host.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <iostream>
#include <string>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

std::atomic<bool> g_stop_requested{false};

void signal_handler(int) {
    g_stop_requested.store(true);
}

void print_usage() {
    std::cout << "StarNet Daemon v" << STARNET_VERSION_STR << "\n"
              << "Usage: starnetd [options]\n"
              << "  --console                     Run interactively in the console\n"
              << "  --config <path>               Load configuration from INI file\n"
              << "  --write-default-config <path> Write a default starnet.ini file and exit\n"
#ifdef _WIN32
              << "  --install                     Install as an automatic Windows Service\n"
              << "  --uninstall                   Remove the Windows Service\n"
              << "  --start                       Start the installed Windows Service\n"
              << "  --stop                        Stop the installed Windows Service\n"
#endif
              << "  --help                        Show this help message\n";
}

} // namespace

int main(int argc, char* argv[]) {
    bool console_mode = false;
    std::string config_path;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        } else if (arg == "--console") {
            console_mode = true;
        } else if (arg == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--write-default-config" && i + 1 < argc) {
            std::string out_path = argv[++i];
            auto cfg = starnet::Config::load_default();
            if (cfg.save_to_file(out_path)) {
                std::cout << "Wrote default StarNet config to " << out_path << "\n";
                return 0;
            }
            std::cerr << "Failed to write config to " << out_path << "\n";
            return 1;
        }
#ifdef _WIN32
        else if (arg == "--install") {
            char exe_buf[MAX_PATH] = {};
            GetModuleFileNameA(nullptr, exe_buf, MAX_PATH);
            if (starnet::ServiceHost::install_windows_service(exe_buf, config_path)) {
                std::cout << "Installed StarNetService successfully.\n";
                return 0;
            }
            std::cerr << "Failed to install StarNetService (run as Administrator).\n";
            return 1;
        } else if (arg == "--uninstall") {
            if (starnet::ServiceHost::uninstall_windows_service()) {
                std::cout << "Uninstalled StarNetService successfully.\n";
                return 0;
            }
            std::cerr << "Failed to uninstall StarNetService (run as Administrator).\n";
            return 1;
        } else if (arg == "--start") {
            if (starnet::ServiceHost::start_windows_service()) {
                std::cout << "Started StarNetService.\n";
                return 0;
            }
            std::cerr << "Failed to start StarNetService.\n";
            return 1;
        } else if (arg == "--stop") {
            if (starnet::ServiceHost::stop_windows_service()) {
                std::cout << "Stopped StarNetService.\n";
                return 0;
            }
            std::cerr << "Failed to stop StarNetService.\n";
            return 1;
        }
#endif
    }

    starnet::Config cfg = config_path.empty()
                              ? starnet::Config::load_default()
                              : starnet::Config::load_from_file(config_path);

#ifdef _WIN32
    if (!console_mode) {
        // Attempt to start as a Windows Service; if launched directly from a terminal, fall back to console mode
        int rc = starnet::ServiceHost::run_as_windows_service(cfg);
        if (rc == 0) return 0;
        if (GetLastError() != ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            return rc;
        }
        starnet::log_info("StarNet", "Not launched by Windows SCM — running in interactive console mode.");
    }
#else
    (void)console_mode;
#endif

    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    starnet::ServiceHost host;
    if (!host.start(cfg)) {
        starnet::log_error("StarNet", "Failed to start StarNet ServiceHost.");
        return 1;
    }

    starnet::log_info("StarNet", "Press Ctrl+C to stop.");
    while (!g_stop_requested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    host.stop();
    return 0;
}
