#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"

echo "[StarNet] Building x64 (Windows Vista/7/10/11 64-bit)..."
cmake -S "${ROOT_DIR}" -B "${ROOT_DIR}/build-win64" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="${ROOT_DIR}/cmake/mingw-w64-x86_64.cmake" \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "${ROOT_DIR}/build-win64"

echo "[StarNet] Building x86 (Windows Vista/7/10/11 32-bit)..."
cmake -S "${ROOT_DIR}" -B "${ROOT_DIR}/build-win32" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="${ROOT_DIR}/cmake/mingw-w64-i686.cmake" \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "${ROOT_DIR}/build-win32"

echo "[StarNet] Building winxp (Windows XP SP3 / Server 2003 32-bit)..."
cmake -S "${ROOT_DIR}" -B "${ROOT_DIR}/build-winxp" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="${ROOT_DIR}/cmake/mingw-w64-i686-xp.cmake" \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "${ROOT_DIR}/build-winxp"

echo "[StarNet] Staging dist/ tree for Inno Setup..."
rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}/win64" "${DIST_DIR}/win32" "${DIST_DIR}/winxp"

for arch in win64 win32 winxp; do
  for bin in starnetd.exe starnet.exe starnet_tray.exe starnet_ws2_shim.dll starnet_wlanapi_proxy.dll starnet_dnsapi_proxy.dll; do
    cp "${ROOT_DIR}/build-${arch}/${bin}" "${DIST_DIR}/${arch}/${bin}"
  done
done

echo "[StarNet] Verifying Windows XP SP3 binary import tables (zero Vista+ imports)..."
FORBIDDEN_REGEX='(GetTickCount64|inet_pton|inet_ntop|CreateUnicastIpAddressEntry|InitializeUnicastIpAddressEntry|NotifyIpInterfaceChange|CancelMibChangeNotify2|GetFinalPathNameByHandle|CreateSymbolicLink|InitializeSRWLock|AcquireSRWLock|InitializeConditionVariable|SleepConditionVariable|InitOnceExecuteOnce|CancelIoEx)'
for bin in starnetd.exe starnet.exe starnet_tray.exe starnet_ws2_shim.dll starnet_wlanapi_proxy.dll starnet_dnsapi_proxy.dll; do
  if i686-w64-mingw32-objdump -p "${DIST_DIR}/winxp/${bin}" | grep -E "${FORBIDDEN_REGEX}"; then
    echo "ERROR: Forbidden Vista+ import found in winxp/${bin}!" >&2
    exit 1
  fi
done
echo "[StarNet] XP SP3 import table check PASSED for all binaries!"
echo "[StarNet] Ready for Inno Setup: iscc /DDistDir=dist installer/StarNetSetup.iss"
