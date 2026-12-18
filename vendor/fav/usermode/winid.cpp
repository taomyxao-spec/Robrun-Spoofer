#include "usermode.h"
#include <bcrypt.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#pragma comment(lib, "bcrypt.lib")

/* Windows identity vector.
 *
 * MachineGuid and ProductId are already written by the kernel path. This adds
 * the values that make a fresh install look coherent - SQM MachineId,
 * InstallDate (REG_DWORD), InstallTime (REG_QWORD) - and keeps the originals
 * in a journal so Restore puts the machine back exactly as it was. */

namespace {

constexpr wchar_t kCrypt[]     = L"SOFTWARE\\Microsoft\\Cryptography";
constexpr wchar_t kCrypt32[]   = L"SOFTWARE\\WOW6432Node\\Microsoft\\Cryptography";
constexpr wchar_t kCurrent[]   = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
constexpr wchar_t kCurrent32[] = L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion";
constexpr wchar_t kSqm[]       = L"SOFTWARE\\Microsoft\\SQMClient";
constexpr wchar_t kSqm32[]     = L"SOFTWARE\\WOW6432Node\\Microsoft\\SQMClient";
constexpr wchar_t kJournal[]   = L"winid.dat";
constexpr uint32_t kMagic      = 0x44494E57; // 'WIND'
constexpr uint32_t kVersion    = 1;

struct WinId {
    wchar_t machineGuid[64];
    wchar_t productId[64];
    wchar_t sqmId[64];
    wchar_t installDate[32];
    wchar_t installTime[32];
};

bool ReadStr(HKEY root, const wchar_t *sub, const wchar_t *name, wchar_t *dst, DWORD chars)
{
    dst[0] = 0;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return false;

    DWORD cb = chars * sizeof(wchar_t);
    DWORD type = 0;
    LSTATUS st = RegQueryValueExW(k, name, nullptr, &type,
                                  reinterpret_cast<LPBYTE>(dst), &cb);
    RegCloseKey(k);

    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        dst[0] = 0;
        return false;
    }
    dst[chars - 1] = 0;
    return true;
}

bool ReadIntAsStr(HKEY root, const wchar_t *sub, const wchar_t *name, wchar_t *dst, DWORD chars)
{
    dst[0] = 0;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return false;

    BYTE raw[128]{};
    DWORD cb = sizeof(raw);
    DWORD type = 0;
    LSTATUS st = RegQueryValueExW(k, name, nullptr, &type, raw, &cb);
    RegCloseKey(k);
    if (st != ERROR_SUCCESS)
        return false;

    if (type == REG_DWORD && cb >= sizeof(DWORD)) {
        DWORD v = 0;
        memcpy(&v, raw, sizeof(v));
        swprintf_s(dst, chars, L"%u", static_cast<unsigned>(v));
        return true;
    }
    if (type == REG_QWORD && cb >= sizeof(uint64_t)) {
        uint64_t v = 0;
        memcpy(&v, raw, sizeof(v));
        swprintf_s(dst, chars, L"%llu", static_cast<unsigned long long>(v));
        return true;
    }
    if ((type == REG_SZ || type == REG_EXPAND_SZ) && cb >= sizeof(wchar_t)) {
        size_t wlen = (std::min)(static_cast<size_t>(chars - 1), cb / sizeof(wchar_t));
        memcpy(dst, raw, wlen * sizeof(wchar_t));
        dst[wlen] = 0;
        return true;
    }
    return false;
}

bool WriteStr(HKEY root, const wchar_t *sub, const wchar_t *name, const wchar_t *value)
{
    HKEY k = nullptr;
    if (RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;

    LSTATUS st = RegSetValueExW(k, name, 0, REG_SZ,
                                reinterpret_cast<const BYTE *>(value),
                                static_cast<DWORD>((wcslen(value) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return st == ERROR_SUCCESS;
}

bool WriteDword(HKEY root, const wchar_t *sub, const wchar_t *name, DWORD value)
{
    HKEY k = nullptr;
    if (RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;

    LSTATUS st = RegSetValueExW(k, name, 0, REG_DWORD,
                                reinterpret_cast<const BYTE *>(&value), sizeof(value));
    RegCloseKey(k);
    return st == ERROR_SUCCESS;
}

bool WriteQword(HKEY root, const wchar_t *sub, const wchar_t *name, uint64_t value)
{
    HKEY k = nullptr;
    if (RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;

    LSTATUS st = RegSetValueExW(k, name, 0, REG_QWORD,
                                reinterpret_cast<const BYTE *>(&value), sizeof(value));
    RegCloseKey(k);
    return st == ERROR_SUCCESS;
}

void Capture(WinId &w)
{
    memset(&w, 0, sizeof(w));
    ReadStr(HKEY_LOCAL_MACHINE, kCrypt, L"MachineGuid", w.machineGuid, 64);
    ReadStr(HKEY_LOCAL_MACHINE, kCurrent, L"ProductId", w.productId, 64);
    ReadStr(HKEY_LOCAL_MACHINE, kSqm, L"MachineId", w.sqmId, 64);
    ReadIntAsStr(HKEY_LOCAL_MACHINE, kCurrent, L"InstallDate", w.installDate, 32);
    ReadIntAsStr(HKEY_LOCAL_MACHINE, kCurrent, L"InstallTime", w.installTime, 32);
}

bool Save(const WinId &w)
{
    struct Blob {
        uint32_t magic;
        uint32_t version;
        WinId    value;
    } blob{ kMagic, kVersion, w };
    return JournalWrite(kJournal, &blob, sizeof(blob));
}

bool Load(WinId &w)
{
    std::vector<BYTE> raw;
    if (!JournalRead(kJournal, raw) || raw.size() != sizeof(uint32_t) * 2 + sizeof(WinId))
        return false;

    struct Blob {
        uint32_t magic;
        uint32_t version;
        WinId    value;
    } blob{};
    memcpy(&blob, raw.data(), sizeof(blob));

    if (blob.magic != kMagic || blob.version != kVersion)
        return false;

    w = blob.value;
    return true;
}

std::wstring NewGuid()
{
    GUID g{};
    if (CoCreateGuid(&g) != S_OK)
        return L"";
    return GuidToString(g);
}

// InstallDate is seconds since the Unix epoch (REG_DWORD), InstallTime is a
// FILETIME in 100 ns ticks (REG_QWORD). Both are chosen inside the last year.
void MakeInstallStamps(DWORD &date, uint64_t &time)
{
    LARGE_INTEGER now{};
    GetSystemTimeAsFileTime(reinterpret_cast<FILETIME *>(&now));

    uint32_t rnd = 0;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&rnd), sizeof(rnd),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        rnd = static_cast<uint32_t>(GetTickCount64());

    const uint64_t day = 864000000000ULL; // 100 ns ticks in a day
    const uint64_t back = day * (30 + (rnd % 300));
    uint64_t ft = (now.QuadPart > static_cast<LONGLONG>(back))
        ? static_cast<uint64_t>(now.QuadPart) - back
        : static_cast<uint64_t>(now.QuadPart);

    uint64_t secs = ft / 10000000ULL;
    secs = (secs > 11644473600ULL) ? (secs - 11644473600ULL) : 1700000000ULL;

    date = static_cast<DWORD>(secs);
    time = ft;
}

} // namespace

bool WinIdJournalExists(void)
{
    return JournalExists(kJournal);
}

bool WinIdApply(const SPOOF_PROFILE &p, std::wstring &err)
{
    WinId original{};
    Capture(original);

    // Overwrite the journal only when there is none: a second apply must not
    // replace the true originals with an already-spoofed set.
    if (!JournalExists(kJournal) && !Save(original)) {
        // A missing journal is not fatal for the forward path, but the restore
        // will not be exact. Report it instead of pretending.
        err = L"original identity could not be journaled";
    }

    bool ok = true;

    if (p.MachineGuid[0]) {
        ok &= WriteStr(HKEY_LOCAL_MACHINE, kCrypt, L"MachineGuid", p.MachineGuid);
        WriteStr(HKEY_LOCAL_MACHINE, kCrypt32, L"MachineGuid", p.MachineGuid);
    }

    if (p.ProductId[0])
        ok &= WriteStr(HKEY_LOCAL_MACHINE, kCurrent, L"ProductId", p.ProductId);

    std::wstring sqm = NewGuid();
    if (!sqm.empty()) {
        ok &= WriteStr(HKEY_LOCAL_MACHINE, kSqm, L"MachineId", sqm.c_str());
        WriteStr(HKEY_LOCAL_MACHINE, kSqm32, L"MachineId", sqm.c_str());
    }

    DWORD date = 0;
    uint64_t time = 0;
    MakeInstallStamps(date, time);
    ok &= WriteDword(HKEY_LOCAL_MACHINE, kCurrent, L"InstallDate", date);
    ok &= WriteQword(HKEY_LOCAL_MACHINE, kCurrent, L"InstallTime", time);
    WriteDword(HKEY_LOCAL_MACHINE, kCurrent32, L"InstallDate", date);
    WriteQword(HKEY_LOCAL_MACHINE, kCurrent32, L"InstallTime", time);

    if (!ok)
        err = L"one or more identity values were rejected";
    return ok;
}

bool WinIdRestore(std::wstring &err)
{
    WinId w{};
    if (!Load(w)) {
        err = L"no Windows identity journal";
        return false;
    }

    bool ok = true;
    if (w.machineGuid[0]) {
        ok &= WriteStr(HKEY_LOCAL_MACHINE, kCrypt, L"MachineGuid", w.machineGuid);
        WriteStr(HKEY_LOCAL_MACHINE, kCrypt32, L"MachineGuid", w.machineGuid);
    }
    if (w.productId[0])
        ok &= WriteStr(HKEY_LOCAL_MACHINE, kCurrent, L"ProductId", w.productId);
    if (w.sqmId[0]) {
        ok &= WriteStr(HKEY_LOCAL_MACHINE, kSqm, L"MachineId", w.sqmId);
        WriteStr(HKEY_LOCAL_MACHINE, kSqm32, L"MachineId", w.sqmId);
    }
    if (w.installDate[0]) {
        wchar_t *endp = nullptr;
        unsigned long d = wcstoul(w.installDate, &endp, 10);
        if (endp && *endp == L'\0') {
            ok &= WriteDword(HKEY_LOCAL_MACHINE, kCurrent, L"InstallDate", static_cast<DWORD>(d));
            WriteDword(HKEY_LOCAL_MACHINE, kCurrent32, L"InstallDate", static_cast<DWORD>(d));
        }
    }
    if (w.installTime[0]) {
        wchar_t *endp = nullptr;
        unsigned long long t = wcstoull(w.installTime, &endp, 10);
        if (endp && *endp == L'\0') {
            ok &= WriteQword(HKEY_LOCAL_MACHINE, kCurrent, L"InstallTime", static_cast<uint64_t>(t));
            WriteQword(HKEY_LOCAL_MACHINE, kCurrent32, L"InstallTime", static_cast<uint64_t>(t));
        }
    }

    if (!ok) {
        err = L"restore partially failed - run as administrator";
        return false;
    }

    JournalRemove(kJournal);
    return true;
}
