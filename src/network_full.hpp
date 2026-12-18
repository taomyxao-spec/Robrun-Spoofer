// network_full.hpp — comprehensive stealth network state wipe
// Covers DNS, ARP, NetBIOS, Winsock, TCP/IP stack, WLAN profiles,
// NetworkList profiles/signatures/NLA cache, hosts, proxy.
// Uses direct Win32 APIs and silent CreateProcessW (no cmd.exe / _wsystem).
#pragma once
#include <Windows.h>
#include <string>
#include <vector>
#include <cstring>
#include "obf.hpp"

namespace netwipe {

inline std::wstring system32_cmd(const wchar_t* args) {
    wchar_t sys[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sys, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return std::wstring(args);
    return std::wstring(sys) + L"\\" + args;
}

inline void run_silent(const wchar_t* exe_and_args, DWORD timeout_ms = 5000) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring cmd(exe_and_args);
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, timeout_ms);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

inline void flush_dns_inproc() {
    HMODULE dh = LoadLibraryW(L"dnsapi.dll");
    if (!dh) return;
    using FnFlush = BOOL(WINAPI*)(void);
    if (auto fn = reinterpret_cast<FnFlush>(GetProcAddress(dh, "DnsFlushResolverCache")))
        fn();
    FreeLibrary(dh);
}

inline void delete_subkeys_only(HKEY root, const wchar_t* subkey) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return;
    std::vector<std::wstring> children;
    wchar_t name[256]{};
    for (DWORD i = 0; ; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hk, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        children.emplace_back(name, len);
    }
    RegCloseKey(hk);
    for (const auto& c : children) {
        std::wstring full = std::wstring(subkey) + L"\\" + c;
        RegDeleteTreeW(root, full.c_str());
    }
}

inline void scrub_hosts_ac_entries() {
    wchar_t sys[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sys, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;
    std::wstring hosts = std::wstring(sys) + L"\\drivers\\etc\\hosts";

    HANDLE hr = CreateFileW(hosts.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hr == INVALID_HANDLE_VALUE) return;

    DWORD sz = GetFileSize(hr, nullptr);
    if (sz == INVALID_FILE_SIZE || sz > (2u << 20)) {
        CloseHandle(hr);
        return;
    }
    std::string content(sz, '\0');
    DWORD got = 0;
    BOOL ok = (sz == 0) ? TRUE : ReadFile(hr, content.data(), sz, &got, nullptr);
    CloseHandle(hr);
    if (!ok) return;
    content.resize(got);

    // Preserve user/Docker/dev hosts entries; only remove lines targeting AC/game/telemetry domains.
    auto contains_icase = [](const std::string& hay, const char* needle) {
        size_t nl = strlen(needle);
        if (hay.size() < nl) return false;
        for (size_t i = 0; i + nl <= hay.size(); ++i) {
            bool match = true;
            for (size_t j = 0; j < nl; ++j) {
                char a = hay[i + j];
                char b = needle[j];
                if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
                if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
                if (a != b) { match = false; break; }
            }
            if (match) return true;
        }
        return false;
    };

    std::string filtered;
    filtered.reserve(content.size());
    bool changed = false;
    size_t pos = 0;
    while (pos < content.size()) {
        size_t eol = content.find('\n', pos);
        std::string line = (eol == std::string::npos)
            ? content.substr(pos)
            : content.substr(pos, eol - pos + 1);
        pos = (eol == std::string::npos) ? content.size() : eol + 1;

        if (contains_icase(line, "easyanticheat") ||
            contains_icase(line, "kefir") ||
            contains_icase(line, "sentry.io") ||
            contains_icase(line, "epicgames")) {
            changed = true;
            continue;
        }
        filtered += line;
    }

    if (!changed) return;

    DWORD attrs = GetFileAttributesW(hosts.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(hosts.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);

    HANDLE hw = CreateFileW(hosts.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hw != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hw, filtered.data(), static_cast<DWORD>(filtered.size()), &w, nullptr);
        CloseHandle(hw);
    }
}

inline void delete_wlan_profiles_direct() {
    HMODULE hWlan = LoadLibraryW(L"wlanapi.dll");
    if (!hWlan) return;

    struct WLAN_INTERFACE_INFO {
        GUID InterfaceGuid;
        WCHAR strInterfaceDescription[256];
        DWORD isState;
    };
    struct WLAN_INTERFACE_INFO_LIST {
        DWORD dwNumberOfItems;
        DWORD dwIndex;
        WLAN_INTERFACE_INFO InterfaceInfo[1];
    };
    struct WLAN_PROFILE_INFO {
        WCHAR strProfileName[256];
        DWORD dwFlags;
    };
    struct WLAN_PROFILE_INFO_LIST {
        DWORD dwNumberOfItems;
        DWORD dwIndex;
        WLAN_PROFILE_INFO ProfileInfo[1];
    };

    using FnOpen  = DWORD(WINAPI*)(DWORD, PVOID, PDWORD, PHANDLE);
    using FnClose = DWORD(WINAPI*)(HANDLE, PVOID);
    using FnEnum  = DWORD(WINAPI*)(HANDLE, PVOID, WLAN_INTERFACE_INFO_LIST**);
    using FnProf  = DWORD(WINAPI*)(HANDLE, const GUID*, PVOID, WLAN_PROFILE_INFO_LIST**);
    using FnDel   = DWORD(WINAPI*)(HANDLE, const GUID*, LPCWSTR, PVOID);
    using FnFree  = VOID(WINAPI*)(PVOID);

    auto pOpen  = reinterpret_cast<FnOpen>(GetProcAddress(hWlan, "WlanOpenHandle"));
    auto pClose = reinterpret_cast<FnClose>(GetProcAddress(hWlan, "WlanCloseHandle"));
    auto pEnum  = reinterpret_cast<FnEnum>(GetProcAddress(hWlan, "WlanEnumInterfaces"));
    auto pProf  = reinterpret_cast<FnProf>(GetProcAddress(hWlan, "WlanGetProfileList"));
    auto pDel   = reinterpret_cast<FnDel>(GetProcAddress(hWlan, "WlanDeleteProfile"));
    auto pFree  = reinterpret_cast<FnFree>(GetProcAddress(hWlan, "WlanFreeMemory"));

    if (pOpen && pClose && pEnum && pProf && pDel && pFree) {
        DWORD neg = 0;
        HANDLE client = nullptr;
        if (pOpen(2, nullptr, &neg, &client) == ERROR_SUCCESS && client) {
            WLAN_INTERFACE_INFO_LIST* ifList = nullptr;
            if (pEnum(client, nullptr, &ifList) == ERROR_SUCCESS && ifList) {
                for (DWORD i = 0; i < ifList->dwNumberOfItems; ++i) {
                    const GUID& guid = ifList->InterfaceInfo[i].InterfaceGuid;
                    WLAN_PROFILE_INFO_LIST* pList = nullptr;
                    if (pProf(client, &guid, nullptr, &pList) == ERROR_SUCCESS && pList) {
                        for (DWORD j = 0; j < pList->dwNumberOfItems; ++j)
                            pDel(client, &guid, pList->ProfileInfo[j].strProfileName, nullptr);
                        pFree(pList);
                    }
                }
                pFree(ifList);
            }
            pClose(client, nullptr);
        }
    }
    FreeLibrary(hWlan);
}

inline void full_wipe() {
    // In-process DNS resolver cache flush (fast, works even without spawning ipconfig).
    flush_dns_inproc();
    run_silent(system32_cmd(NYX_OBFW(L"ipconfig.exe /flushdns").c_str()).c_str(), 4000);

    // Do NOT run ipconfig /release or /renew: on PCs with static IPs, PPPoE,
    // VPN adapters, Hyper-V/WSL switches, or IPv6 disabled, those commands
    // hang for 10-40s and can leave the machine without internet connectivity.
    run_silent(system32_cmd(NYX_OBFW(L"arp.exe -d *").c_str()).c_str(), 4000);
    run_silent(system32_cmd(NYX_OBFW(L"nbtstat.exe -R").c_str()).c_str(), 4000);
    run_silent(system32_cmd(NYX_OBFW(L"nbtstat.exe -RR").c_str()).c_str(), 4000);

    // NetworkList — delete only subkeys under Signatures & NLA cache (preserves
    // parent keys, netprofm handles, Private network profiles, and Wi-Fi passwords).
    delete_subkeys_only(HKEY_LOCAL_MACHINE, NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged").c_str());
    delete_subkeys_only(HKEY_LOCAL_MACHINE, NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Managed").c_str());
    delete_subkeys_only(HKEY_LOCAL_MACHINE, NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Nla\\Cache\\Intranet").c_str());

    // Strip only AC/game/telemetry lines from hosts while preserving Docker/dev/user entries.
    scrub_hosts_ac_entries();
}

} // namespace netwipe
