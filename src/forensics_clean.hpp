// forensics_clean.hpp — Prefetch / ShimCache / AmCache / BAM / MUICache / UserAssist / USN
// Fills Spofniger gaps "No AmCache/ShimCache cleaning", "No BAM cleaning", "USN journal left intact"
#pragma once
#include <Windows.h>
#include <string>
#include <vector>
#include <filesystem>

namespace forensics {
namespace fs = std::filesystem;

inline int wipe_prefetch(const std::vector<std::wstring>& needles) {
    int n = 0;
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    fs::path pf = fs::path(win) / L"Prefetch";
    std::error_code ec;
    for (auto& e : fs::directory_iterator(pf, ec)) {
        auto name = e.path().filename().wstring();
        std::wstring up = name;
        for (auto& c: up) c = (wchar_t)towupper(c);
        for (auto& k : needles) {
            std::wstring uk = k;
            for (auto& c: uk) c = (wchar_t)towupper(c);
            if (up.find(uk) != std::wstring::npos) {
                std::error_code e2; fs::remove(e.path(), e2);
                if (!e2) ++n;
                break;
            }
        }
    }
    return n;
}

// Clear AppCompatCache (ShimCache) entirely. Windows regenerates on shutdown.
inline bool clear_shimcache() {
    HKEY h;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
        0, KEY_SET_VALUE | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return false;
    LONG r = RegDeleteValueW(h, L"AppCompatCache");
    RegCloseKey(h);
    return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND;
}

inline int clear_reg_matching_values(HKEY hKey, const std::vector<std::wstring>& needles) {
    int n = 0;
    std::vector<wchar_t> name(16384);
    std::vector<std::wstring> kill;
    DWORD vidx = 0;
    for (;;) {
        DWORD nlen = static_cast<DWORD>(name.size());
        DWORD type = 0;
        LSTATUS st = RegEnumValueW(hKey, vidx, name.data(), &nlen, nullptr, &type, nullptr, nullptr);
        if (st == ERROR_MORE_DATA) {
            if (name.size() < 65536) {
                name.resize(65536);
                continue;
            }
            ++vidx;
            continue;
        }
        if (st != ERROR_SUCCESS) break;
        ++vidx;

        std::wstring w(name.data(), nlen);
        std::wstring up = w;
        for (auto& c : up) c = static_cast<wchar_t>(towupper(c));
        for (const auto& k : needles) {
            std::wstring uk = k;
            for (auto& c : uk) c = static_cast<wchar_t>(towupper(c));
            if (up.find(uk) != std::wstring::npos) {
                kill.push_back(std::move(w));
                break;
            }
        }
    }
    for (const auto& k : kill) {
        if (RegDeleteValueW(hKey, k.c_str()) == ERROR_SUCCESS) ++n;
    }
    return n;
}

// Remove per-user BAM / DAM entries referencing any of the needles.
inline int clear_bam(const std::vector<std::wstring>& needles) {
    int n = 0;
    static const wchar_t* kRoots[] = {
        L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
        L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings",
        L"SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings"
    };
    for (const wchar_t* root : kRoots) {
        HKEY hUS = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, root, 0, KEY_READ | KEY_WOW64_64KEY, &hUS) != ERROR_SUCCESS)
            continue;
        wchar_t sid[256]; DWORD idx = 0, slen = 256;
        while (RegEnumKeyExW(hUS, idx++, sid, &slen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            HKEY hSid = nullptr;
            if (RegOpenKeyExW(hUS, sid, 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hSid) == ERROR_SUCCESS) {
                n += clear_reg_matching_values(hSid, needles);
                RegCloseKey(hSid);
            }
            slen = 256;
        }
        RegCloseKey(hUS);
    }
    return n;
}

// Clear MUICache entries referencing needles (both HKCU and all HKU *_Classes hives).
inline int clear_muicache(const std::vector<std::wstring>& needles) {
    int n = 0;
    const wchar_t* kMuiSub = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache";
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kMuiSub, 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS) {
        n += clear_reg_matching_values(h, needles);
        RegCloseKey(h);
    }

    wchar_t sid[256]{};
    DWORD idx = 0;
    for (;;) {
        DWORD slen = static_cast<DWORD>(std::size(sid));
        if (RegEnumKeyExW(HKEY_USERS, idx++, sid, &slen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        std::wstring s(sid, slen);
        if (!s.ends_with(L"_Classes"))
            continue;
        std::wstring sub = s + L"\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache";
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_USERS, sub.c_str(), 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            n += clear_reg_matching_values(hk, needles);
            RegCloseKey(hk);
        }
    }
    return n;
}

inline bool is_pending_rename_queued(const std::wstring& target_upper) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
        0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, cb = 0;
    bool found = false;
    if (RegQueryValueExW(h, L"PendingFileRenameOperations", nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
        type == REG_MULTI_SZ && cb > 4 && cb <= (4u << 20)) {
        const size_t total_chars = cb / sizeof(wchar_t);
        std::vector<wchar_t> buf(total_chars + 1, L'\0');
        if (RegQueryValueExW(h, L"PendingFileRenameOperations", nullptr, &type,
                reinterpret_cast<LPBYTE>(buf.data()), &cb) == ERROR_SUCCESS) {
            // PendingFileRenameOperations stores (src, dst) pairs where a delete
            // has an empty dst (creating an embedded "\0\0"), so walk by offset
            // instead of stopping at the first empty string.
            size_t off = 0;
            while (off < total_chars) {
                if (buf[off] == L'\0') {
                    ++off;
                    continue;
                }
                std::wstring entry(&buf[off]);
                off += entry.size() + 1;
                std::wstring up = entry;
                for (auto& c : up) c = static_cast<wchar_t>(towupper(c));
                if (up.find(target_upper) != std::wstring::npos) {
                    found = true;
                    break;
                }
            }
        }
    }
    RegCloseKey(h);
    return found;
}

// Rotate Amcache.hve — can't be deleted while mounted; rename offline-style
inline bool rotate_amcache() {
    wchar_t win[MAX_PATH]{};
    if (GetWindowsDirectoryW(win, MAX_PATH) == 0) return false;
    fs::path src = fs::path(win) / L"AppCompat" / L"Programs" / L"Amcache.hve";
    std::error_code ec;
    if (!fs::exists(src, ec)) return false;
    if (is_pending_rename_queued(L"\\APPCOMPAT\\PROGRAMS\\AMCACHE.HVE"))
        return true;
    auto bak = src; bak += L".bak";
    return MoveFileExW(src.c_str(), bak.c_str(), MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING) != FALSE;
}

// Delete USN journal on fixed NTFS drive
inline bool delete_usn(wchar_t drive = L'C') {
    wchar_t root[] = L"C:\\";
    root[0] = drive;
    if (GetDriveTypeW(root) != DRIVE_FIXED) return false;
    wchar_t fsName[32]{};
    if (!GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, fsName, 32))
        return false;
    if (_wcsicmp(fsName, L"NTFS") != 0) return false;

    wchar_t path[] = L"\\\\.\\C:";
    path[4] = drive;
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DELETE_USN_JOURNAL_DATA d{};
    d.UsnJournalID = 0;
    d.DeleteFlags = USN_DELETE_FLAG_DELETE | USN_DELETE_FLAG_NOTIFY;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_DELETE_USN_JOURNAL, &d, sizeof(d),
        nullptr, 0, &ret, nullptr);
    CloseHandle(h);
    return ok != 0;
}

// Clear all classic/operational event logs in-process via wevtapi.dll (no cmd.exe / wevtutil.exe spawn)
inline void clear_eventlogs() {
    // Classic logs fallback
    static const wchar_t* kClassic[] = { L"Application", L"Security", L"System", L"Setup", L"Windows PowerShell" };
    for (const wchar_t* l : kClassic) {
        if (HANDLE h = OpenEventLogW(nullptr, l)) {
            ClearEventLogW(h, nullptr);
            CloseEventLog(h);
        }
    }

    HMODULE hWevt = LoadLibraryW(L"wevtapi.dll");
    if (!hWevt) return;

    using EVT_HANDLE = HANDLE;
    using FnOpenEnum = EVT_HANDLE(WINAPI*)(EVT_HANDLE, DWORD);
    using FnNextChan = BOOL(WINAPI*)(EVT_HANDLE, DWORD, LPWSTR, PDWORD);
    using FnClearLog = BOOL(WINAPI*)(EVT_HANDLE, LPCWSTR, LPCWSTR, DWORD);
    using FnClose    = BOOL(WINAPI*)(EVT_HANDLE);

    auto pOpenEnum = reinterpret_cast<FnOpenEnum>(GetProcAddress(hWevt, "EvtOpenChannelEnum"));
    auto pNextChan = reinterpret_cast<FnNextChan>(GetProcAddress(hWevt, "EvtNextChannelPath"));
    auto pClearLog = reinterpret_cast<FnClearLog>(GetProcAddress(hWevt, "EvtClearLog"));
    auto pClose    = reinterpret_cast<FnClose>(GetProcAddress(hWevt, "EvtClose"));

    if (pOpenEnum && pNextChan && pClearLog && pClose) {
        EVT_HANDLE hEnum = pOpenEnum(nullptr, 0);
        if (hEnum) {
            std::vector<wchar_t> path(512, L'\0');
            for (;;) {
                DWORD used = 0;
                if (!pNextChan(hEnum, static_cast<DWORD>(path.size()), path.data(), &used)) {
                    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && used > path.size() && used <= 8192) {
                        path.resize(used);
                        if (!pNextChan(hEnum, static_cast<DWORD>(path.size()), path.data(), &used))
                            break;
                    } else {
                        break;
                    }
                }
                std::wstring chan(path.data());
                // Skip Analytic/Debug channels: EvtClearLog rejects active Analytic/Debug channels.
                auto ends_with_icase = [&](const wchar_t* sfx) {
                    size_t sl = wcslen(sfx);
                    return chan.size() >= sl && _wcsicmp(chan.c_str() + (chan.size() - sl), sfx) == 0;
                };
                if (ends_with_icase(L"/Analytic") || ends_with_icase(L"/Debug"))
                    continue;
                pClearLog(nullptr, chan.c_str(), nullptr, 0);
            }
            pClose(hEnum);
        }
    }
    FreeLibrary(hWevt);
}

} // namespace forensics
