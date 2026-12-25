/*
 * StarNet Windows Explorer Shell Namespace Extension (starnet_shell_ext.dll)
 *
 * Pure Win32 COM implementation (zero ATL/MFC/external dependencies, XP SP3 - Win11).
 * Exposes live StarNet LAN peers directly inside:
 *   - Windows Explorer "Network" / "My Network Places" pane (NetworkNeighborhood\NameSpace)
 *   - Windows Explorer Navigation Pane (System.IsPinnedToNameSpaceTree)
 *   - "This PC" / "My Computer" (MyComputer\NameSpace)
 *
 * CLSID: {7E4A91B2-5C3D-4F88-9A12-3D6E8F0B4C51}
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <olectl.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shellapi.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace {

// {7E4A91B2-5C3D-4F88-9A12-3D6E8F0B4C51}
static const GUID CLSID_StarNetNamespace = {
    0x7e4a91b2, 0x5c3d, 0x4f88, {0x9a, 0x12, 0x3d, 0x6e, 0x8f, 0x0b, 0x4c, 0x51}
};
static const wchar_t* kClsidStr = L"{7E4A91B2-5C3D-4F88-9A12-3D6E8F0B4C51}";
static const wchar_t* kDisplayName = L"StarNet Network";
static const char* kPipeName = R"(\\.\pipe\StarNetControl)";

static HMODULE g_module = nullptr;
static std::atomic<long> g_dll_refs{0};

constexpr DWORD kPidlMagic = 0x45504E53u; // 'SNPE'

#pragma pack(push, 1)
struct StarNetPidlItem {
    USHORT cb;
    DWORD magic;
    USHORT file_share_port;
    USHORT peripheral_port;
    USHORT share_count;
    USHORT device_count;
    char name[64];
    char ip[32];
};
#pragma pack(pop)

struct PeerEntry {
    std::string name;
    std::string ip;
    USHORT fs_port = 47891;
    USHORT periph_port = 47892;
    USHORT shares = 0;
    USHORT devices = 0;
};

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

HRESULT set_strret_wstr(STRRET* pName, const std::wstring& text) {
    if (!pName) return E_POINTER;
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    wchar_t* mem = static_cast<wchar_t*>(CoTaskMemAlloc(bytes));
    if (!mem) return E_OUTOFMEMORY;
    std::memcpy(mem, text.c_str(), bytes);
    pName->uType = STRRET_WSTR;
    pName->pOleStr = mem;
    return S_OK;
}

LPITEMIDLIST create_peer_pidl(const PeerEntry& peer) {
    const size_t total = sizeof(StarNetPidlItem) + sizeof(USHORT);
    auto* buf = static_cast<BYTE*>(CoTaskMemAlloc(total));
    if (!buf) return nullptr;
    std::memset(buf, 0, total);

    auto* item = reinterpret_cast<StarNetPidlItem*>(buf);
    item->cb = static_cast<USHORT>(sizeof(StarNetPidlItem));
    item->magic = kPidlMagic;
    item->file_share_port = peer.fs_port;
    item->peripheral_port = peer.periph_port;
    item->share_count = peer.shares;
    item->device_count = peer.devices;
    std::strncpy(item->name, peer.name.c_str(), sizeof(item->name) - 1);
    std::strncpy(item->ip, peer.ip.c_str(), sizeof(item->ip) - 1);
    return reinterpret_cast<LPITEMIDLIST>(buf);
}

const StarNetPidlItem* as_starnet_item(LPCITEMIDLIST pidl) {
    if (!pidl || pidl->mkid.cb < sizeof(StarNetPidlItem)) return nullptr;
    const auto* item = reinterpret_cast<const StarNetPidlItem*>(pidl);
    return (item->magic == kPidlMagic) ? item : nullptr;
}

LPITEMIDLIST clone_pidl(LPCITEMIDLIST src) {
    if (!src) return nullptr;
    size_t cb = 0;
    const BYTE* p = reinterpret_cast<const BYTE*>(src);
    for (;;) {
        USHORT len = *reinterpret_cast<const USHORT*>(p);
        cb += len;
        if (len == 0) break;
        p += len;
    }
    cb += sizeof(USHORT);
    auto* dst = static_cast<BYTE*>(CoTaskMemAlloc(cb));
    if (!dst) return nullptr;
    std::memcpy(dst, src, cb);
    return reinterpret_cast<LPITEMIDLIST>(dst);
}

std::vector<PeerEntry> query_starnetd_peers() {
    std::vector<PeerEntry> out;
    HANDLE pipe = CreateFileA(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        if (WaitNamedPipeA(kPipeName, 250)) {
            pipe = CreateFileA(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        }
    }
    if (pipe != INVALID_HANDLE_VALUE) {
        const char* cmd = "peers-raw\n";
        DWORD written = 0;
        WriteFile(pipe, cmd, static_cast<DWORD>(std::strlen(cmd)), &written, nullptr);

        std::string resp;
        char buf[2048];
        DWORD got = 0;
        while (ReadFile(pipe, buf, sizeof(buf), &got, nullptr) && got > 0) {
            resp.append(buf, got);
            if (resp.size() > 65536) break;
        }
        CloseHandle(pipe);

        std::istringstream iss(resp);
        std::string line;
        while (std::getline(iss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            std::vector<std::string> cols;
            std::istringstream ls(line);
            std::string tok;
            while (std::getline(ls, tok, '|')) cols.push_back(tok);
            if (cols.size() >= 7) {
                PeerEntry pe;
                pe.name = cols[0];
                pe.ip = cols[2];
                pe.fs_port = static_cast<USHORT>(std::atoi(cols[3].c_str()));
                pe.periph_port = static_cast<USHORT>(std::atoi(cols[4].c_str()));
                pe.shares = static_cast<USHORT>(std::atoi(cols[5].c_str()));
                pe.devices = static_cast<USHORT>(std::atoi(cols[6].c_str()));
                out.push_back(std::move(pe));
            }
        }
    }

    // Always include local StarNet node entry so Explorer shows live local shares even before remote peers join
    char host[64]{};
    DWORD hlen = sizeof(host);
    GetComputerNameA(host, &hlen);
    PeerEntry local;
    local.name = std::string(host[0] ? host : "This-PC") + " (Local StarNet)";
    local.ip = "127.0.0.1";
    local.fs_port = 47891;
    local.periph_port = 47892;
    local.shares = 1;
    out.push_back(std::move(local));
    return out;
}

void open_peer_webdav(HWND hwnd, const StarNetPidlItem* item) {
    if (!item) return;
    std::string url = "http://" + std::string(item->ip) + ":" + std::to_string(item->file_share_port) + "/";
    ShellExecuteW(hwnd, L"open", utf8_to_wide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void open_peer_unc(HWND hwnd, const StarNetPidlItem* item) {
    if (!item) return;
    std::string unc = "\\\\" + std::string(item->ip) + "\\Public";
    ShellExecuteW(hwnd, L"open", utf8_to_wide(unc).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void copy_text_to_clipboard(HWND hwnd, const std::wstring& text) {
    if (!OpenClipboard(hwnd)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hg) {
        void* p = GlobalLock(hg);
        if (p) {
            std::memcpy(p, text.c_str(), bytes);
            GlobalUnlock(hg);
            SetClipboardData(CF_UNICODETEXT, hg);
        } else {
            GlobalFree(hg);
        }
    }
    CloseClipboard();
}

// ============================================================================
// IEnumIDList implementation
// ============================================================================
class StarNetEnumIDList final : public IEnumIDList {
public:
    explicit StarNetEnumIDList(std::vector<PeerEntry> peers) : peers_(std::move(peers)) {
        g_dll_refs.fetch_add(1);
    }
    ~StarNetEnumIDList() { g_dll_refs.fetch_sub(1); }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IEnumIDList)) {
            *ppv = static_cast<IEnumIDList*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(refs_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = static_cast<ULONG>(refs_.fetch_sub(1) - 1);
        if (r == 0) delete this;
        return r;
    }

    HRESULT STDMETHODCALLTYPE Next(ULONG celt, LPITEMIDLIST* rgelt, ULONG* pceltFetched) override {
        if (!rgelt) return E_POINTER;
        ULONG fetched = 0;
        while (fetched < celt && index_ < peers_.size()) {
            LPITEMIDLIST pidl = create_peer_pidl(peers_[index_++]);
            if (!pidl) break;
            rgelt[fetched++] = pidl;
        }
        if (pceltFetched) *pceltFetched = fetched;
        return (fetched == celt) ? S_OK : S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE Skip(ULONG celt) override {
        index_ = (index_ + celt < peers_.size()) ? (index_ + celt) : peers_.size();
        return (index_ < peers_.size()) ? S_OK : S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE Reset() override {
        index_ = 0;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Clone(IEnumIDList** ppenum) override {
        if (!ppenum) return E_POINTER;
        auto* c = new StarNetEnumIDList(peers_);
        c->index_ = index_;
        *ppenum = c;
        return S_OK;
    }

private:
    std::atomic<long> refs_{1};
    std::vector<PeerEntry> peers_;
    size_t index_ = 0;
};

// ============================================================================
// IExtractIconW implementation (serves embedded StarNet icon to Explorer)
// ============================================================================
class StarNetExtractIcon final : public IExtractIconW {
public:
    StarNetExtractIcon() { g_dll_refs.fetch_add(1); }
    ~StarNetExtractIcon() { g_dll_refs.fetch_sub(1); }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IExtractIconW)) {
            *ppv = static_cast<IExtractIconW*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(refs_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = static_cast<ULONG>(refs_.fetch_sub(1) - 1);
        if (r == 0) delete this;
        return r;
    }

    HRESULT STDMETHODCALLTYPE GetIconLocation(UINT uFlags, PWSTR pszIconFile, UINT cchMax,
                                              int* piIndex, UINT* pwFlags) override {
        (void)uFlags;
        if (!pszIconFile || !piIndex || !pwFlags) return E_POINTER;
        GetModuleFileNameW(g_module, pszIconFile, cchMax);
        *piIndex = 0;
        *pwFlags = GIL_PERINSTANCE;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Extract(PCWSTR pszFile, UINT nIconIndex, HICON* phiconLarge,
                                      HICON* phiconSmall, UINT nIconSize) override {
        (void)pszFile; (void)nIconIndex; (void)phiconLarge; (void)phiconSmall; (void)nIconSize;
        return S_FALSE; // Let Explorer extract directly from our DLL's embedded icon resource
    }

private:
    std::atomic<long> refs_{1};
};

// ============================================================================
// IContextMenu implementation (double-click & right-click actions in Explorer)
// ============================================================================
class StarNetContextMenu final : public IContextMenu {
public:
    explicit StarNetContextMenu(const StarNetPidlItem& item) : item_(item) {
        g_dll_refs.fetch_add(1);
    }
    ~StarNetContextMenu() { g_dll_refs.fetch_sub(1); }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IContextMenu)) {
            *ppv = static_cast<IContextMenu*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(refs_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = static_cast<ULONG>(refs_.fetch_sub(1) - 1);
        if (r == 0) delete this;
        return r;
    }

    HRESULT STDMETHODCALLTYPE QueryContextMenu(HMENU hmenu, UINT indexMenu, UINT idCmdFirst,
                                               UINT idCmdLast, UINT uFlags) override {
        (void)idCmdLast;
        if (uFlags & CMF_DEFAULTONLY) {
            InsertMenuW(hmenu, indexMenu, MF_BYPOSITION | MF_STRING, idCmdFirst + 0, L"&Open StarNet Shared Folders");
            SetMenuDefaultItem(hmenu, idCmdFirst + 0, FALSE);
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 1);
        }
        InsertMenuW(hmenu, indexMenu + 0, MF_BYPOSITION | MF_STRING, idCmdFirst + 0, L"&Open StarNet Shared Folders (WebDAV)");
        InsertMenuW(hmenu, indexMenu + 1, MF_BYPOSITION | MF_STRING, idCmdFirst + 1, L"Browse &SMB Network Share (\\\\IP\\Public)");
        InsertMenuW(hmenu, indexMenu + 2, MF_BYPOSITION | MF_STRING, idCmdFirst + 2, L"&Copy Device IP Address");
        SetMenuDefaultItem(hmenu, idCmdFirst + 0, FALSE);
        return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 3);
    }

    HRESULT STDMETHODCALLTYPE InvokeCommand(LPCMINVOKECOMMANDINFO pici) override {
        if (!pici) return E_POINTER;
        if (HIWORD(pici->lpVerb) != 0) {
            if (lstrcmpiA(pici->lpVerb, "open") == 0) {
                open_peer_webdav(pici->hwnd, &item_);
                return S_OK;
            }
            return E_INVALIDARG;
        }
        UINT id = LOWORD(pici->lpVerb);
        if (id == 0) {
            open_peer_webdav(pici->hwnd, &item_);
            return S_OK;
        }
        if (id == 1) {
            open_peer_unc(pici->hwnd, &item_);
            return S_OK;
        }
        if (id == 2) {
            copy_text_to_clipboard(pici->hwnd, utf8_to_wide(item_.ip));
            return S_OK;
        }
        return E_INVALIDARG;
    }

    HRESULT STDMETHODCALLTYPE GetCommandString(UINT_PTR idCmd, UINT uType, UINT* pReserved,
                                               CHAR* pszName, UINT cchMax) override {
        (void)pReserved;
        if (uType == GCS_VERBA && idCmd == 0 && pszName && cchMax > 4) {
            std::strncpy(pszName, "open", cchMax - 1);
            pszName[cchMax - 1] = '\0';
            return S_OK;
        }
        return E_NOTIMPL;
    }

private:
    std::atomic<long> refs_{1};
    StarNetPidlItem item_;
};

// ============================================================================
// IShellFolder2 + IPersistFolder2 implementation
// ============================================================================
class StarNetShellFolder final : public IShellFolder2, public IPersistFolder2 {
public:
    StarNetShellFolder() { g_dll_refs.fetch_add(1); }
    ~StarNetShellFolder() {
        if (root_pidl_) CoTaskMemFree(root_pidl_);
        g_dll_refs.fetch_sub(1);
    }

    // IUnknown
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IShellFolder) ||
            IsEqualIID(riid, IID_IShellFolder2)) {
            *ppv = static_cast<IShellFolder2*>(this);
            AddRef();
            return S_OK;
        }
        if (IsEqualIID(riid, IID_IPersist) || IsEqualIID(riid, IID_IPersistFolder) ||
            IsEqualIID(riid, IID_IPersistFolder2)) {
            *ppv = static_cast<IPersistFolder2*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(refs_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = static_cast<ULONG>(refs_.fetch_sub(1) - 1);
        if (r == 0) delete this;
        return r;
    }

    // IPersist / IPersistFolder / IPersistFolder2
    HRESULT STDMETHODCALLTYPE GetClassID(CLSID* pClassID) override {
        if (!pClassID) return E_POINTER;
        *pClassID = CLSID_StarNetNamespace;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Initialize(LPCITEMIDLIST pidl) override {
        if (root_pidl_) { CoTaskMemFree(root_pidl_); root_pidl_ = nullptr; }
        root_pidl_ = clone_pidl(pidl);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetCurFolder(LPITEMIDLIST* ppidl) override {
        if (!ppidl) return E_POINTER;
        *ppidl = clone_pidl(root_pidl_);
        return *ppidl ? S_OK : S_FALSE;
    }

    // IShellFolder
    HRESULT STDMETHODCALLTYPE ParseDisplayName(HWND, IBindCtx*, LPWSTR, ULONG*, LPITEMIDLIST*, ULONG*) override {
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE EnumObjects(HWND, SHCONTF grfFlags, IEnumIDList** ppenumIDList) override {
        if (!ppenumIDList) return E_POINTER;
        if ((grfFlags & (SHCONTF_NONFOLDERS | SHCONTF_FOLDERS)) == 0) {
            *ppenumIDList = nullptr;
            return S_FALSE;
        }
        *ppenumIDList = new StarNetEnumIDList(query_starnetd_peers());
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE BindToObject(LPCITEMIDLIST, IBindCtx*, REFIID, void** ppv) override {
        if (ppv) *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE BindToStorage(LPCITEMIDLIST, IBindCtx*, REFIID, void** ppv) override {
        if (ppv) *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE CompareIDs(LPARAM lParam, LPCITEMIDLIST pidl1, LPCITEMIDLIST pidl2) override {
        const auto* a = as_starnet_item(pidl1);
        const auto* b = as_starnet_item(pidl2);
        if (!a || !b) return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0);
        int cmp = 0;
        switch (LOWORD(lParam)) {
            case 1: cmp = lstrcmpiA(a->ip, b->ip); break;
            default: cmp = lstrcmpiA(a->name, b->name); break;
        }
        return MAKE_HRESULT(SEVERITY_SUCCESS, 0, static_cast<unsigned short>(cmp < 0 ? -1 : (cmp > 0 ? 1 : 0)));
    }

    HRESULT STDMETHODCALLTYPE CreateViewObject(HWND hwndOwner, REFIID riid, void** ppv) override {
        (void)hwndOwner;
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualIID(riid, IID_IShellView)) {
            SFV_CREATE sfv{};
            sfv.cbSize = sizeof(sfv);
            sfv.pshf = static_cast<IShellFolder*>(this);
            sfv.psvOuter = nullptr;
            sfv.psfvcb = nullptr;
            return SHCreateShellFolderView(&sfv, reinterpret_cast<IShellView**>(ppv));
        }
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE GetAttributesOf(UINT cidl, LPCITEMIDLIST* apidl, SFGAOF* rgfInOut) override {
        (void)cidl; (void)apidl;
        if (!rgfInOut) return E_POINTER;
        *rgfInOut &= (SFGAO_CANLINK | SFGAO_HASPROPSHEET);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetUIObjectOf(HWND hwndOwner, UINT cidl, LPCITEMIDLIST* apidl,
                                            REFIID riid, UINT* rgfReserved, void** ppv) override {
        (void)hwndOwner; (void)rgfReserved;
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (cidl == 0 || !apidl) return E_INVALIDARG;
        const auto* item = as_starnet_item(apidl[0]);
        if (!item) return E_INVALIDARG;

        if (IsEqualIID(riid, IID_IContextMenu)) {
            *ppv = static_cast<IContextMenu*>(new StarNetContextMenu(*item));
            return S_OK;
        }
        if (IsEqualIID(riid, IID_IExtractIconW)) {
            *ppv = static_cast<IExtractIconW*>(new StarNetExtractIcon());
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE GetDisplayNameOf(LPCITEMIDLIST pidl, SHGDNF uFlags, STRRET* pName) override {
        const auto* item = as_starnet_item(pidl);
        if (!item) return E_INVALIDARG;
        if (uFlags & SHGDN_FORPARSING) {
            std::string url = "http://" + std::string(item->ip) + ":" + std::to_string(item->file_share_port) + "/";
            return set_strret_wstr(pName, utf8_to_wide(url));
        }
        return set_strret_wstr(pName, utf8_to_wide(item->name));
    }

    HRESULT STDMETHODCALLTYPE SetNameOf(HWND, LPCITEMIDLIST, LPCWSTR, SHGDNF, LPITEMIDLIST*) override {
        return E_NOTIMPL;
    }

    // IShellFolder2
    HRESULT STDMETHODCALLTYPE GetDefaultSearchGUID(GUID*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE EnumSearches(IEnumExtraSearch** ppenum) override {
        if (ppenum) *ppenum = nullptr;
        return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetDefaultColumn(DWORD, ULONG* pSort, ULONG* pDisplay) override {
        if (pSort) *pSort = 0;
        if (pDisplay) *pDisplay = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetDefaultColumnState(UINT iColumn, SHCOLSTATEF* pcsFlags) override {
        if (!pcsFlags || iColumn >= 4) return E_INVALIDARG;
        *pcsFlags = SHCOLSTATE_TYPE_STR | SHCOLSTATE_ONBYDEFAULT;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetDetailsEx(LPCITEMIDLIST, const SHCOLUMNID*, VARIANT*) override {
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE GetDetailsOf(LPCITEMIDLIST pidl, UINT iColumn, SHELLDETAILS* psd) override {
        if (!psd || iColumn >= 4) return E_INVALIDARG;
        psd->fmt = LVCFMT_LEFT;
        if (!pidl) {
            static const wchar_t* kCols[4] = {L"StarNet Device", L"IP Address", L"Shared Resources", L"Share Endpoint"};
            static const int kWidths[4] = {24, 16, 22, 28};
            psd->cxChar = kWidths[iColumn];
            return set_strret_wstr(&psd->str, kCols[iColumn]);
        }
        const auto* item = as_starnet_item(pidl);
        if (!item) return E_INVALIDARG;
        switch (iColumn) {
            case 0: return set_strret_wstr(&psd->str, utf8_to_wide(item->name));
            case 1: return set_strret_wstr(&psd->str, utf8_to_wide(item->ip));
            case 2: {
                std::wstring info = std::to_wstring(item->share_count) + L" share(s), " +
                                    std::to_wstring(item->device_count) + L" device(s)";
                return set_strret_wstr(&psd->str, info);
            }
            case 3: {
                std::string ep = "http://" + std::string(item->ip) + ":" + std::to_string(item->file_share_port) + "/";
                return set_strret_wstr(&psd->str, utf8_to_wide(ep));
            }
            default: return E_INVALIDARG;
        }
    }

    HRESULT STDMETHODCALLTYPE MapColumnToSCID(UINT, SHCOLUMNID*) override { return E_NOTIMPL; }

private:
    std::atomic<long> refs_{1};
    LPITEMIDLIST root_pidl_ = nullptr;
};

// ============================================================================
// IClassFactory
// ============================================================================
class StarNetClassFactory final : public IClassFactory {
public:
    StarNetClassFactory() { g_dll_refs.fetch_add(1); }
    ~StarNetClassFactory() { g_dll_refs.fetch_sub(1); }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(refs_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = static_cast<ULONG>(refs_.fetch_sub(1) - 1);
        if (r == 0) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* folder = new StarNetShellFolder();
        HRESULT hr = folder->QueryInterface(riid, ppv);
        folder->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL fLock) override {
        if (fLock) g_dll_refs.fetch_add(1);
        else g_dll_refs.fetch_sub(1);
        return S_OK;
    }

private:
    std::atomic<long> refs_{1};
};

// Registry helpers (write to HKLM when elevated, fallback to HKCU per-user)
bool reg_set_str(HKEY root, const wchar_t* subkey, const wchar_t* valname, const wchar_t* data) {
    HKEY hk = nullptr;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    DWORD bytes = static_cast<DWORD>((wcslen(data) + 1) * sizeof(wchar_t));
    LONG rc = RegSetValueExW(hk, valname, 0, REG_SZ, reinterpret_cast<const BYTE*>(data), bytes);
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

bool reg_set_dword(HKEY root, const wchar_t* subkey, const wchar_t* valname, DWORD val) {
    HKEY hk = nullptr;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = RegSetValueExW(hk, valname, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&val), sizeof(val));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

void delete_reg_tree_compat(HKEY root, const wchar_t* subkey) {
    // SHDeleteKeyW is XP SP3+ safe (shlwapi.dll) and avoids Vista+ RegDeleteTreeW!
    SHDeleteKeyW(root, subkey);
}

} // namespace

extern "C" {

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = hinst;
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow(void) {
    return (g_dll_refs.load() <= 0) ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (!IsEqualCLSID(rclsid, CLSID_StarNetNamespace)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    auto* factory = new StarNetClassFactory();
    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

STDAPI DllRegisterServer(void) {
    wchar_t dll_path[MAX_PATH]{};
    GetModuleFileNameW(g_module, dll_path, MAX_PATH);
    std::wstring icon_val = std::wstring(dll_path) + L",0";

    // Try HKLM first (system-wide), fall back to HKCU if not elevated
    HKEY root = HKEY_LOCAL_MACHINE;
    std::wstring clsid_key = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + kClsidStr;
    if (!reg_set_str(root, clsid_key.c_str(), nullptr, kDisplayName)) {
        root = HKEY_CURRENT_USER;
        if (!reg_set_str(root, clsid_key.c_str(), nullptr, kDisplayName)) {
            return SELFREG_E_CLASS;
        }
    }

    reg_set_str(root, clsid_key.c_str(), L"InfoTip", L"StarNet LAN Devices, Shared Folders & Peripherals");
    reg_set_dword(root, clsid_key.c_str(), L"System.IsPinnedToNameSpaceTree", 1);
    reg_set_dword(root, clsid_key.c_str(), L"SortOrderIndex", 0x42);

    std::wstring inproc = clsid_key + L"\\InprocServer32";
    reg_set_str(root, inproc.c_str(), nullptr, dll_path);
    reg_set_str(root, inproc.c_str(), L"ThreadingModel", L"Apartment");

    std::wstring def_icon = clsid_key + L"\\DefaultIcon";
    reg_set_str(root, def_icon.c_str(), nullptr, icon_val.c_str());

    std::wstring sf = clsid_key + L"\\ShellFolder";
    // SFGAO_FOLDER | SFGAO_HASSUBFOLDER | SFGAO_BROWSABLE = 0xA8000000
    reg_set_dword(root, sf.c_str(), L"Attributes", 0xA8000000u);
    reg_set_dword(root, sf.c_str(), L"FolderValueFlags", 0x28u);

    // 1. Register inside Windows Explorer "Network" / "My Network Places" pane!
    std::wstring net_ns = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\NetworkNeighborhood\\NameSpace\\") + kClsidStr;
    reg_set_str(root, net_ns.c_str(), nullptr, kDisplayName);

    // 2. Register in Explorer Navigation Pane (Desktop\NameSpace, hidden from Desktop clutter)
    std::wstring desk_ns = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\") + kClsidStr;
    reg_set_str(root, desk_ns.c_str(), nullptr, kDisplayName);
    reg_set_dword(root, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel", kClsidStr, 1);

    // 3. Register under "This PC" / "My Computer"
    std::wstring pc_ns = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\") + kClsidStr;
    reg_set_str(root, pc_ns.c_str(), nullptr, kDisplayName);

    // Approve shell extension
    reg_set_str(root, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved", kClsidStr, kDisplayName);

    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return S_OK;
}

STDAPI DllUnregisterServer(void) {
    HKEY roots[2] = {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER};
    for (HKEY root : roots) {
        delete_reg_tree_compat(root, (std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + kClsidStr).c_str());
        delete_reg_tree_compat(root, (std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\NetworkNeighborhood\\NameSpace\\") + kClsidStr).c_str());
        delete_reg_tree_compat(root, (std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\") + kClsidStr).c_str());
        delete_reg_tree_compat(root, (std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\") + kClsidStr).c_str());

        HKEY hk = nullptr;
        if (RegOpenKeyExW(root, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved", 0, KEY_WRITE, &hk) == ERROR_SUCCESS) {
            RegDeleteValueW(hk, kClsidStr);
            RegCloseKey(hk);
        }
        if (RegOpenKeyExW(root, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel", 0, KEY_WRITE, &hk) == ERROR_SUCCESS) {
            RegDeleteValueW(hk, kClsidStr);
            RegCloseKey(hk);
        }
    }
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return S_OK;
}

} // extern "C"
