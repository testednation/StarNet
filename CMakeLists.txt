cmake_minimum_required(VERSION 3.20)
project(StarNet VERSION 1.6.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(STARNET_BUILD_TESTS "Build automated test suite" ON)
option(STARNET_WINXP "Build Windows XP SP3 (0x0501) compatible 32-bit binaries" OFF)

if(WIN32)
    add_compile_definitions(
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        UNICODE
        _UNICODE
    )
    if(STARNET_WINXP)
        add_compile_definitions(
            STARNET_WINXP=1
            _WIN32_WINNT=0x0501
            WINVER=0x0501
            NTDDI_VERSION=0x05010300
        )
    else()
        # Windows 7 SP1 (0x0601) baseline ABI so win64/win32 binaries run natively on Windows 7, 8, 8.1, 10, and 11
        add_compile_definitions(
            _WIN32_WINNT=0x0601
            WINVER=0x0601
            NTDDI_VERSION=0x06010000
        )
    endif()
endif()

if(MSVC)
    add_compile_options(/W4 /utf-8)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

set(STARNET_XP_COMPAT_OBJS)
if(WIN32 AND STARNET_WINXP)
    add_library(starnet_xp_compat OBJECT src/hal/xp_compat.c)
    set(STARNET_XP_COMPAT_OBJS $<TARGET_OBJECTS:starnet_xp_compat>)
endif()

set(STARNET_WIN_RESOURCES)
if(WIN32)
    set(STARNET_WIN_RESOURCES resources/starnet.rc)
endif()

set(STARNET_CORE_SOURCES
    src/core/log.cpp
    src/core/config.cpp
    src/core/socket_util.cpp
    src/core/dll_swap_manager.cpp
    src/core/mesh_overlay.cpp
    src/core/qr_code.cpp
    src/ics/dhcp_server.cpp
    src/ics/dns_forwarder.cpp
    src/ics/nat_ics_engine.cpp
    src/ics/port_forwarder.cpp
    src/discovery/discovery_engine.cpp
    src/discovery/windows_net_protocols.cpp
    src/sharing/file_share_engine.cpp
    src/sharing/smb2_server.cpp
    src/sharing/peripheral_engine.cpp
    src/sharing/kvm_engine.cpp
    src/service/ipc_control.cpp
    src/service/service_host.cpp
    src/wifi/wifi_crypto.cpp
    src/wifi/wifi_80211_protocol.cpp
    src/wifi/dhcp_client.cpp
    src/wifi/ndis_direct_wifi_win32.cpp
    src/hal/net_hal_common.cpp
)

if(WIN32)
    list(APPEND STARNET_CORE_SOURCES src/hal/net_hal_win32.cpp)
else()
    list(APPEND STARNET_CORE_SOURCES src/hal/net_hal_posix.cpp)
endif()

add_library(starnet_core STATIC ${STARNET_CORE_SOURCES})
target_include_directories(starnet_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(WIN32)
    target_link_libraries(starnet_core PUBLIC
        ws2_32
        iphlpapi
        advapi32
        setupapi
        winspool
        ole32
        oleaut32
        shell32
        netapi32
    )
else()
    find_package(Threads REQUIRED)
    target_link_libraries(starnet_core PUBLIC Threads::Threads)
endif()

# Drop-in pure-C Winsock2 / networking shim library
add_library(starnet_ws2_shim SHARED
    src/shim/netstack_shim.c
    ${STARNET_XP_COMPAT_OBJS}
)
target_include_directories(starnet_ws2_shim PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_definitions(starnet_ws2_shim PRIVATE STARNET_SHIM_EXPORTS)
if(WIN32)
    target_link_libraries(starnet_ws2_shim PRIVATE ws2_32)
    set_target_properties(starnet_ws2_shim PROPERTIES PREFIX "")
endif()

# Drop-in Windows networking DLL proxies & Explorer COM Shell Namespace Extension
if(WIN32)
    set(WLAN_PROXY_SRCS   src/proxies/wlanapi_proxy.c  ${STARNET_XP_COMPAT_OBJS})
    set(DNS_PROXY_SRCS    src/proxies/dnsapi_proxy.c   ${STARNET_XP_COMPAT_OBJS})
    set(IPHLP_PROXY_SRCS  src/proxies/iphlpapi_proxy.c ${STARNET_XP_COMPAT_OBJS})
    set(WS2_PROXY_SRCS    src/proxies/ws2_32_proxy.c   ${STARNET_XP_COMPAT_OBJS})
    set(SHELL_EXT_SRCS    src/shell/starnet_shell_ext.cpp src/shell/starnet_shell_ext.def
                          ${STARNET_XP_COMPAT_OBJS} ${STARNET_WIN_RESOURCES})
    if(MSVC)
        list(APPEND WLAN_PROXY_SRCS  src/proxies/wlanapi_proxy.def)
        list(APPEND DNS_PROXY_SRCS   src/proxies/dnsapi_proxy.def)
        list(APPEND IPHLP_PROXY_SRCS src/proxies/iphlpapi_proxy.def)
        list(APPEND WS2_PROXY_SRCS   src/proxies/ws2_32_proxy.def)
    endif()

    add_library(starnet_wlanapi_proxy SHARED ${WLAN_PROXY_SRCS})
    target_link_libraries(starnet_wlanapi_proxy PRIVATE kernel32)
    set_target_properties(starnet_wlanapi_proxy PROPERTIES PREFIX "")

    add_library(starnet_dnsapi_proxy SHARED ${DNS_PROXY_SRCS})
    target_link_libraries(starnet_dnsapi_proxy PRIVATE ws2_32 kernel32)
    set_target_properties(starnet_dnsapi_proxy PROPERTIES PREFIX "")

    add_library(starnet_iphlpapi_proxy SHARED ${IPHLP_PROXY_SRCS})
    target_link_libraries(starnet_iphlpapi_proxy PRIVATE kernel32)
    set_target_properties(starnet_iphlpapi_proxy PROPERTIES PREFIX "")

    add_library(starnet_ws2_32_proxy SHARED ${WS2_PROXY_SRCS})
    target_link_libraries(starnet_ws2_32_proxy PRIVATE kernel32)
    set_target_properties(starnet_ws2_32_proxy PROPERTIES PREFIX "")

    add_library(starnet_shell_ext SHARED ${SHELL_EXT_SRCS})
    target_link_libraries(starnet_shell_ext PRIVATE ole32 shell32 shlwapi advapi32 user32 gdi32 uuid)
    set_target_properties(starnet_shell_ext PROPERTIES PREFIX "")

    if(MINGW)
        target_link_options(starnet_wlanapi_proxy PRIVATE -Wl,--kill-at)
        target_link_options(starnet_dnsapi_proxy PRIVATE -Wl,--kill-at)
        target_link_options(starnet_iphlpapi_proxy PRIVATE -Wl,--kill-at)
        target_link_options(starnet_ws2_32_proxy PRIVATE -Wl,--kill-at)
        target_link_options(starnet_shell_ext PRIVATE -Wl,--kill-at -Wl,--enable-stdcall-fixup)
    endif()
endif()

# Background networking & sharing service daemon
add_executable(starnetd
    src/service/main_daemon.cpp
    ${STARNET_XP_COMPAT_OBJS}
    ${STARNET_WIN_RESOURCES}
)
target_link_libraries(starnetd PRIVATE starnet_core)

# Command-line management tool
add_executable(starnet
    src/cli/main_cli.cpp
    ${STARNET_XP_COMPAT_OBJS}
    ${STARNET_WIN_RESOURCES}
)
target_link_libraries(starnet PRIVATE starnet_core starnet_ws2_shim)

# Native Win32 System Tray + Drag-and-Drop Device Flyout GUI
if(WIN32)
    add_executable(starnet_tray WIN32
        src/tray/starnet_tray.cpp
        ${STARNET_XP_COMPAT_OBJS}
        ${STARNET_WIN_RESOURCES}
    )
    target_link_libraries(starnet_tray PRIVATE
        starnet_core
        user32
        gdi32
        shell32
        comdlg32
    )
endif()

if(STARNET_BUILD_TESTS)
    enable_testing()
    add_executable(starnet_tests
        tests/test_starnet.cpp
        ${STARNET_XP_COMPAT_OBJS}
    )
    target_link_libraries(starnet_tests PRIVATE starnet_core starnet_ws2_shim)
    add_test(NAME starnet_unit_and_integration COMMAND starnet_tests)
endif()

set(STARNET_INSTALL_TARGETS starnetd starnet starnet_ws2_shim)
if(WIN32)
    list(APPEND STARNET_INSTALL_TARGETS
        starnet_tray
        starnet_wlanapi_proxy
        starnet_dnsapi_proxy
        starnet_iphlpapi_proxy
        starnet_ws2_32_proxy
        starnet_shell_ext
    )
endif()

install(TARGETS ${STARNET_INSTALL_TARGETS}
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)
install(DIRECTORY include/starnet DESTINATION include)
