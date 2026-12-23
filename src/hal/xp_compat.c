#ifdef STARNET_WINXP

#include <windows.h>
#include <stdint.h>
#include <string.h>

/*
 * Windows XP SP3 (5.1) Runtime Compatibility Shims for MinGW-w64 i686.
 *
 * Modern MinGW-w64 libwinpthread references __imp__GetTickCount64@0 which does
 * not exist in Windows XP's KERNEL32.dll. Providing this IAT pointer here and
 * linking it before -lkernel32 eliminates the hard Vista+ import while using
 * native GetTickCount64 dynamically when running on Vista/7/10/11.
 */
static ULONGLONG WINAPI starnet_xp_GetTickCount64(void) {
    typedef ULONGLONG (WINAPI *pfn_gtc64_t)(void);
    static pfn_gtc64_t s_fn = NULL;
    static volatile LONG s_resolved = 0;

    if (!s_resolved) {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) {
            FARPROC proc = GetProcAddress(k32, "GetTickCount64");
            if (proc) {
                memcpy(&s_fn, &proc, sizeof(s_fn));
            }
        }
        InterlockedExchange(&s_resolved, 1);
    }
    if (s_fn) {
        return s_fn();
    }

    /* 64-bit rollover-safe fallback on Windows XP using 32-bit GetTickCount() */
    static volatile LONG s_spin = 0;
    static DWORD s_last = 0;
    static ULONGLONG s_high = 0;

    while (InterlockedExchange(&s_spin, 1) != 0) {
        Sleep(0);
    }
    DWORD now = GetTickCount();
    if (now < s_last) {
        s_high += 0x100000000ULL;
    }
    s_last = now;
    ULONGLONG result = s_high | (ULONGLONG)now;
    InterlockedExchange(&s_spin, 0);
    return result;
}

#if defined(__i386__) || defined(_M_IX86)
__attribute__((used))
ULONGLONG (WINAPI * const starnet_imp_GetTickCount64)(void)
    __asm__("__imp__GetTickCount64@0") = starnet_xp_GetTickCount64;
#endif

#endif /* STARNET_WINXP */
