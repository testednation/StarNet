cmake_minimum_required(VERSION 3.20)
project(StarNet VERSION 1.1.0 LANGUAGES C CXX)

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
    src/ics/dhcp_server.cpp
    src/ics/dns_forwarder.cpp
    src/ics/nat_ics_engine.cpp
    src/ics/port_forwarder.cpp
    src/discovery/discovery_engine.cpp
    src/discovery/windows_net_protocols.cpp
    src/sharing/file_share_engine.cpp
    src/sharing/smb2_server.cpp
    src/sharing/peripheral_engine.cpp
    src/service/ipc_control.cpp
    src/service/service_host.cpp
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
    list(APPEND STARNET_INSTALL_TARGETS starnet_tray)
endif()

install(TARGETS ${STARNET_INSTALL_TARGETS}
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)
install(DIRECTORY include/starnet DESTINATION include)
