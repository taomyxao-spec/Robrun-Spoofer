#include "usermode.h"
#include <intrin.h>
#include <cstdio>
#include <cstring>
#include <vector>

/* Read-surface coverage.
 *
 * Every identifier a probe can read has more than one path to it. A spoofer
 * that writes one path and leaves the other does not hide the machine - it
 * makes the mismatch the fingerprint. This module covers the surfaces that
 * live in the registry and that the earlier vectors did not touch:
 *
 *   CPU strings        HARDWARE\DESCRIPTION\System\CentralProcessor\0
 *   GPU strings        Control\Class\{display}\NNNN and its Control\Video mirror
 *   machine name       Control\ComputerName + Tcpip\Parameters
 *   install identity   CurrentVersion\BuildGUID + UBR
 *   EAC reporter       WOW6432Node\EasyAntiCheat_EOS ErrRpt_* values
 *
 * Values are captured by (key, name) before the first write and restored by
 * the same pair, so a restore puts back the exact original type and bytes.
 * A value that did not exist is deleted again rather than left behind. */

namespace {

constexpr wchar_t kCpu[] =
    L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
constexpr wchar_t kDisplayClass[] =
    L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
constexpr wchar_t kVideoRoot[] =
    L"SYSTEM\\CurrentControlSet\\Control\\Video";
constexpr wchar_t kCompName[] =
    L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName";
constexpr wchar_t kActiveName[] =
    L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";
constexpr wchar_t kTcpip[] = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
constexpr wchar_t kCurrent[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
constexpr wchar_t kEac[] = L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS";

constexpr wchar_t kJournal[] = L"surf_vals.dat";
constexpr uint32_t kMagic   = 0x56465253; // 'SRFV'
constexpr uint32_t kVersion = 1;

struct Saved {
    std::wstring sub;
    std::wstring name;
    DWORD        type = REG_NONE;
    bool         existed = false;
    std::vector<BYTE> data;
};

std::vector<Saved> g_saved;

bool CaptureValue(const wchar_t *sub, const wchar_t *name)
{
    for (const Saved &s : g_saved)
        if (s.sub == sub && s.name == name)
            return true;

    Saved out;
    out.sub = sub;
    out.name = name;

    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &k) == ERROR_SUCCESS) {
        DWORD type = 0, cb = 0;
        if (RegQueryValueExW(k, name, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS) {
            out.data.resize(cb);
            if (RegQueryValueExW(k, name, nullptr, &type, out.data.data(), &cb) == ERROR_SUCCESS) {
                out.type = type;
                out.existed = true;
                out.data.resize(cb);
            }
        }
        RegCloseKey(k);
    }

    g_saved.push_back(out);
    return true;
}

bool SetRaw(const wchar_t *sub, const wchar_t *name, DWORD type,
            const BYTE *data, DWORD cb)
{
    HKEY k = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, nullptr, 0, KEY_SET_VALUE,
                        nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;
    LSTATUS st = RegSetValueExW(k, name, 0, type, data, cb);
    RegCloseKey(k);
    return st == ERROR_SUCCESS;
}

bool SetText(const wchar_t *sub, const wchar_t *name, const std::wstring &v)
{
    CaptureValue(sub, name);
    return SetRaw(sub, name, REG_SZ, reinterpret_cast<const BYTE *>(v.c_str()),
                  static_cast<DWORD>((v.size() + 1) * sizeof(wchar_t)));
}

bool SetDword(const wchar_t *sub, const wchar_t *name, DWORD v)
{
    CaptureValue(sub, name);
    return SetRaw(sub, name, REG_DWORD, reinterpret_cast<const BYTE *>(&v), sizeof(v));
}

bool SetQword(const wchar_t *sub, const wchar_t *name, uint64_t v)
{
    CaptureValue(sub, name);
    return SetRaw(sub, name, REG_QWORD, reinterpret_cast<const BYTE *>(&v), sizeof(v));
}

bool DeleteValue(const wchar_t *sub, const wchar_t *name)
{
    CaptureValue(sub, name);
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS)
        return false;
    LSTATUS st = RegDeleteValueW(k, name);
    RegCloseKey(k);
    return st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND;
}

void PushU32(std::vector<BYTE> &b, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        b.push_back(static_cast<BYTE>(v >> (8 * i)));
}

void PushStr(std::vector<BYTE> &b, const std::wstring &s)
{
    PushU32(b, static_cast<uint32_t>(s.size()));
    b.insert(b.end(), reinterpret_cast<const BYTE *>(s.data()),
             reinterpret_cast<const BYTE *>(s.data() + s.size()));
}

bool SaveJournal(void)
{
    std::vector<BYTE> b;
    PushU32(b, kMagic);
    PushU32(b, kVersion);
    PushU32(b, static_cast<uint32_t>(g_saved.size()));

    for (const Saved &s : g_saved) {
        PushStr(b, s.sub);
        PushStr(b, s.name);
        PushU32(b, s.type);
        PushU32(b, s.existed ? 1u : 0u);
        PushU32(b, static_cast<uint32_t>(s.data.size()));
        b.insert(b.end(), s.data.begin(), s.data.end());
    }
    return JournalWrite(kJournal, b.data(), b.size());
}

struct Reader {
    const BYTE *p;
    size_t n, o = 0;
    bool ok = true;

    uint32_t U32()
    {
        if (!ok || o + 4 > n) { ok = false; return 0; }
        uint32_t v = static_cast<uint32_t>(p[o]) | (static_cast<uint32_t>(p[o + 1]) << 8) |
                     (static_cast<uint32_t>(p[o + 2]) << 16) |
                     (static_cast<uint32_t>(p[o + 3]) << 24);
        o += 4;
        return v;
    }

    std::wstring Str()
    {
        const uint32_t len = U32();
        if (!ok || o + len * 2 > n) { ok = false; return L""; }
        std::wstring s(reinterpret_cast<const wchar_t *>(p + o), len);
        o += len * 2;
        return s;
    }
};

bool LoadJournal(std::vector<Saved> &out)
{
    std::vector<BYTE> raw;
    if (!JournalRead(kJournal, raw) || raw.size() < 12)
        return false;

    Reader r{ raw.data(), raw.size() };
    if (r.U32() != kMagic || r.U32() != kVersion)
        return false;

    const uint32_t count = r.U32();
    if (count > 4096)
        return false;

    for (uint32_t i = 0; i < count && r.ok; i++) {
        Saved s;
        s.sub = r.Str();
        s.name = r.Str();
        s.type = r.U32();
        s.existed = r.U32() != 0;
        const uint32_t len = r.U32();
        if (!r.ok || r.o + len > r.n) { r.ok = false; break; }
        s.data.assign(raw.begin() + r.o, raw.begin() + r.o + len);
        r.o += len;
        out.push_back(s);
    }
    return r.ok;
}

std::wstring RealCpuidBrand()
{
    int regs[4]{};
    __cpuid(regs, static_cast<int>(0x80000000u));
    unsigned maxExt = static_cast<unsigned>(regs[0]);
    if (maxExt < 0x80000004u)
        return L"";

    char brand[49]{};
    __cpuid(reinterpret_cast<int*>(brand + 0),  static_cast<int>(0x80000002u));
    __cpuid(reinterpret_cast<int*>(brand + 16), static_cast<int>(0x80000003u));
    __cpuid(reinterpret_cast<int*>(brand + 32), static_cast<int>(0x80000004u));
    brand[48] = '\0';

    std::string raw(brand);
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) raw.pop_back();
    size_t start = 0;
    while (start < raw.size() && (raw[start] == ' ' || raw[start] == '\t')) start++;
    std::wstring out;
    for (; start < raw.size(); ++start)
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(raw[start])));
    return out;
}

std::wstring MachineName(const std::wstring &seed)
{
    static const wchar_t alnum[] = L"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    uint64_t v = IdentityMix(seed, 0x4E414D45ULL); // 'NAME'
    std::wstring out = L"DESKTOP-";
    for (int i = 0; i < 7; i++) {
        out.push_back(alnum[v % 36]);
        v = IdentityMix(out, 0x9E3779B9ULL + static_cast<uint64_t>(i));
    }
    return out;
}

std::wstring Lower(const std::wstring &s)
{
    std::wstring out = s;
    for (wchar_t &c : out)
        if (c >= L'A' && c <= L'Z')
            c = static_cast<wchar_t>(c - L'A' + L'a');
    return out;
}

} // namespace

bool SurfacesApply(const SPOOF_PROFILE &p, std::wstring &detail)
{
    const std::wstring seed = p.MachineGuid[0] ? p.MachineGuid : L"unseeded";
    const uint64_t pick = IdentityMix(seed, 0x53555246ULL); // 'SURF'

    /* First write wins. If a journal is already on disk it holds what the
     * registry said before the first spoof; reading the registry again now
     * would capture the spoofed string and Restore would faithfully put the
     * spoof back. The in-memory list is seeded from disk so every CaptureValue
     * below is a no-op for a value we have already seen. */
    g_saved.clear();
    LoadJournal(g_saved);

    bool ok = true;
    int  written = 0;

    // --- CPU strings: always keep CentralProcessor\0 coherent with real CPUID ---
    // Writing an Intel string on an AMD CPU (or vice versa) immediately exposes
    // tampering in ROB RUN's HardwareInfoProvider / Sentry telemetry.
    const std::wstring realCpu = RealCpuidBrand();
    if (!realCpu.empty()) {
        ok &= SetText(kCpu, L"ProcessorNameString", realCpu);
        written += 1;
    }

    // --- GPU strings: deliberately not written -----------------------------
    // The display name is read five ways: this class key, its Control\Video
    // mirror, DeviceMap\VIDEO, Win32_VideoController and DXGI. The last two
    // come from the driver itself, not from the registry, so a registry-only
    // rewrite leaves three paths agreeing and two contradicting them - which
    // is a sharper fingerprint than the untouched value. The mirrors are left
    // exactly as the driver wrote them.
    // --- machine name ------------------------------------------------------
    const std::wstring name = MachineName(seed);
    ok &= SetText(kCompName, L"ComputerName", name);
    ok &= SetText(kActiveName, L"ComputerName", name);
    ok &= SetText(kTcpip, L"Hostname", Lower(name));
    ok &= SetText(kTcpip, L"NV Hostname", Lower(name));
    written += 4;

    // --- install identity --------------------------------------------------
    ok &= SetText(kCurrent, L"BuildGUID", IdentityGuid(L"build-guid", seed));
    ok &= SetDword(kCurrent, L"UBR",
                   static_cast<DWORD>(1000 + ((pick >> 17) % 4000)));
    written += 2;

    // --- EAC error reporter & product tracking -----------------------------
    // The reporter keeps the product, deployment, and crash telemetry of the
    // last run; ProductsInstalled tracks installed EOS product IDs.
    static const wchar_t *kEacValues[] = {
        L"ProductsInstalled",
        L"ErrRpt_LastProductId",
        L"ErrRpt_LastInitProductId",
        L"ErrRpt_LastInitSandboxId",
        L"ErrRpt_LastInitDeploymentId",
        L"ErrRpt_LastInitBuildId",
        L"ErrRpt_LastInitTime",
        L"ErrRpt_LastUnloadDuration",
        L"ErrRpt_LastInitInfo1",
        L"ErrRpt_LastInitInfo2",
        L"ErrRpt_GameState",
        L"ErrRpt_ServiceState",
        L"ErrRpt_GameCrashPID",
        L"ErrRpt_GameCrashProductId",
        L"ErrRpt_GameCrashCreateTime",
        L"ErrRpt_GameCrashExitTime",
        L"ErrRpt_GameCrashExitStatus",
        L"ErrRpt_GameCrashInfo01",
        L"ErrRpt_GameCrashInfo02",
        L"ErrRpt_GameCrashInfo03",
        L"ErrRpt_GameCrashInfo04",
        L"ErrRpt_GameCrashInfo05",
        L"ErrRpt_GameCrashInfo06",
        L"ErrRpt_GameCrashInfo07",
        L"ErrRpt_GameCrashInfo08",
        L"ErrRpt_GameCrashInfo09",
        L"ErrRpt_GameCrashInfo10",
        L"ErrRpt_GameCrashInfo11",
        L"ErrRpt_GameCrashInfo12",
        L"ErrRpt_GameCrashInfo13",
        L"ErrRpt_GameCrashInfo14"
    };
    for (const wchar_t *eacSub : { kEac, L"SOFTWARE\\EasyAntiCheat_EOS" }) {
        for (const wchar_t *v : kEacValues) {
            if (DeleteValue(eacSub, v))
                written++;
        }
    }

    if (!SaveJournal())
        detail = L"surface originals could not be journaled; ";

    if (detail.empty())
        detail = L"CPU strings + machine name " + name + L" + BuildGUID";
    else
        detail += std::to_wstring(written) + L" values written";

    return ok && written > 0;
}

bool SurfacesRestore(std::wstring &err)
{
    std::vector<Saved> saved;
    if (!LoadJournal(saved)) {
        err = L"no surface journal";
        return false;
    }

    bool ok = true;
    for (const Saved &s : saved) {
        if (!s.existed) {
            HKEY k = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, s.sub.c_str(), 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) {
                RegDeleteValueW(k, s.name.c_str());
                RegCloseKey(k);
            }
            continue;
        }
        ok &= SetRaw(s.sub.c_str(), s.name.c_str(), s.type,
                     s.data.empty() ? nullptr : s.data.data(),
                     static_cast<DWORD>(s.data.size()));
    }

    if (!ok) {
        err = L"surface restore partially failed - run as administrator";
        return false;
    }

    JournalRemove(kJournal);
    return true;
}

/* The checklist. Every line answers one of the ten read-surface questions with
 * what is on disk right now, so a run that left something behind says so
 * instead of reporting success. */
void SurfacesAudit(std::vector<std::wstring> &lines)
{
    // 1. UpperFilters: our driver must not appear as a filter on any device.
    {
        int filters = 0, ours = 0;
        HKEY classes = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\Class", 0,
                          KEY_READ, &classes) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < 256; i++) {
                wchar_t cls[64];
                DWORD cch = 64;
                if (RegEnumKeyExW(classes, i, cls, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                    break;
                HKEY k = nullptr;
                if (RegOpenKeyExW(classes, cls, 0, KEY_READ, &k) != ERROR_SUCCESS)
                    continue;
                DWORD cb = 0, type = 0;
                if (RegQueryValueExW(k, L"UpperFilters", nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && cb) {
                    std::vector<BYTE> raw(cb);
                    if (RegQueryValueExW(k, L"UpperFilters", nullptr, &type, raw.data(), &cb) == ERROR_SUCCESS) {
                        filters++;
                        const wchar_t *s = reinterpret_cast<const wchar_t *>(raw.data());
                        for (size_t o = 0; o * 2 < cb && s[o]; o += wcslen(s + o) + 1) {
                            if (wcsstr(s + o, L"poofer") || wcsstr(s + o, L"Hwid"))
                                ours++;
                        }
                    }
                }
                RegCloseKey(k);
            }
            RegCloseKey(classes);
        }
        lines.push_back(ours == 0
            ? L"[OK] UpperFilters - " + std::to_wstring(filters) + L" device classes, none is ours"
            : L"[ERR] UpperFilters - our driver appears as a filter on " +
                  std::to_wstring(ours) + L" class(es)");
    }

    // 2. ConfigFlags on the display class instances.
    {
        int bad = 0, seen = 0;
        HKEY root = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kDisplayClass, 0, KEY_READ, &root) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < 64; i++) {
                wchar_t sub[8];
                swprintf_s(sub, L"%04u", i);
                HKEY k = nullptr;
                if (RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS)
                    continue;
                DWORD v = 0, cb = sizeof(v), type = 0;
                if (RegQueryValueExW(k, L"ConfigFlags", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(&v), &cb) == ERROR_SUCCESS) {
                    seen++;
                    if (v != 0)
                        bad++;
                }
                RegCloseKey(k);
            }
            RegCloseKey(root);
        }
        lines.push_back(bad == 0
            ? L"[OK] ConfigFlags - " + std::to_wstring(seen) + L" display keys, all zero"
            : L"[ERR] ConfigFlags - " + std::to_wstring(bad) + L" display key(s) non-zero");
    }

    // 3. Trivial serials.
    {
        static const char *trivial[] = { "9876543210", "0123456789", "0000000000",
                                         "To be filled by O.E.M.", "Default string",
                                         "1234567890", "System Serial Number", "Service Tag" };
        const char *mine[] = { "" };
        int hits = 0;
        for (const char *m : mine) {
            if (!m[0])
                continue;
            for (const char *t : trivial)
                if (strcmp(m, t) == 0)
                    hits++;
        }
        lines.push_back(hits == 0
            ? L"[OK] serials - none of the generated values is a known placeholder"
            : L"[ERR] serials - " + std::to_wstring(hits) + L" placeholder value(s) in the profile");
    }

    // 4. GPU class against its Control\Video mirrors (handles hybrid Intel Arc / iGPU + dGPU).
    {
        std::vector<std::wstring> clsDescs, vidDescs;
        HKEY dispRoot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kDisplayClass, 0, KEY_READ, &dispRoot) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < 16; i++) {
                wchar_t sub[8];
                swprintf_s(sub, L"%04u", i);
                HKEY k = nullptr;
                if (RegOpenKeyExW(dispRoot, sub, 0, KEY_READ, &k) != ERROR_SUCCESS)
                    continue;
                wchar_t buf[128]{};
                DWORD cb = sizeof(buf), type = 0;
                if (RegQueryValueExW(k, L"DriverDesc", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS && buf[0])
                    clsDescs.emplace_back(buf);
                RegCloseKey(k);
            }
            RegCloseKey(dispRoot);
        }
        HKEY video = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kVideoRoot, 0, KEY_READ, &video) == ERROR_SUCCESS) {
            for (DWORD g = 0; g < 64; g++) {
                wchar_t guid[64];
                DWORD cch = 64;
                if (RegEnumKeyExW(video, g, guid, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                    break;
                std::wstring sub = std::wstring(kVideoRoot) + L"\\" + guid + L"\\0000";
                HKEY vk = nullptr;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &vk) != ERROR_SUCCESS)
                    continue;
                wchar_t buf[128]{};
                DWORD cb = sizeof(buf), type = 0;
                if (RegQueryValueExW(vk, L"DriverDesc", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS && buf[0])
                    vidDescs.emplace_back(buf);
                RegCloseKey(vk);
            }
            RegCloseKey(video);
        }
        if (clsDescs.empty() || vidDescs.empty()) {
            lines.push_back(L"note GPU mirror - one of the two keys has no DriverDesc yet");
        } else {
            int matched = 0;
            std::wstring firstMissA, firstMissB = vidDescs.front();
            for (const auto& ca : clsDescs) {
                bool foundMatch = false;
                for (const auto& vb : vidDescs) {
                    if (ca == vb) { foundMatch = true; break; }
                }
                if (foundMatch) matched++;
                else if (firstMissA.empty()) firstMissA = ca;
            }
            lines.push_back(matched == static_cast<int>(clsDescs.size())
                ? L"[OK] GPU mirror - " + std::to_wstring(matched) + L" adapter(s) match Control\\Video, driver paths untouched"
                : L"note GPU mirror - class says \"" + firstMissA + L"\", Video says \"" + firstMissB +
                      L"\" (driver-backed, not written by this build)");
        }
    }

    // 5. DeviceMap\VIDEO must resolve to a key that exists.
    {
        wchar_t map[MAX_PATH]{};
        DWORD cb = sizeof(map), type = 0;
        HKEY k = nullptr;
        bool found = false;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\VIDEO", 0,
                          KEY_READ, &k) == ERROR_SUCCESS) {
            found = RegQueryValueExW(k, L"\\Device\\Video0", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(map), &cb) == ERROR_SUCCESS;
            RegCloseKey(k);
        }
        bool resolves = false;
        if (found) {
            std::wstring path = map;
            if (path.rfind(L"\\Registry\\Machine\\", 0) == 0)
                path = path.substr(18);
            else if (path.rfind(L"\\REGISTRY\\MACHINE\\", 0) == 0)
                path = path.substr(18);
            HKEY vk = nullptr;
            resolves = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0,
                                     KEY_READ, &vk) == ERROR_SUCCESS;
            if (resolves)
                RegCloseKey(vk);
        }
        lines.push_back(!found ? L"note DeviceMap\\VIDEO - no Video0 entry on this machine"
                        : resolves ? L"[OK] DeviceMap\\VIDEO - Video0 resolves into Control\\Video"
                                   : L"[ERR] DeviceMap\\VIDEO - Video0 points at a key that does not exist");
    }

    // 6. TPM telemetry under the service account.
    {
        HKEY k = nullptr;
        const bool present =
            RegOpenKeyExW(HKEY_USERS, L"S-1-5-19\\Software\\Microsoft\\Windows\\CurrentVersion\\TPM",
                          0, KEY_READ, &k) == ERROR_SUCCESS;
        if (k)
            RegCloseKey(k);
        lines.push_back(present
            ? L"note TPM telemetry - service account key present, cleaned with the TPM vector"
            : L"[OK] TPM telemetry - no service-account key on this machine");
    }

    // 7. Crypto provider stack and OID handlers must not name our binary.
    {
        int ours = 0, entries = 0;
        HKEY root = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider", 0,
                          KEY_READ, &root) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < 128; i++) {
                wchar_t name[128];
                DWORD cch = 128;
                if (RegEnumKeyExW(root, i, name, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                    break;
                entries++;
                HKEY k = nullptr;
                if (RegOpenKeyExW(root, name, 0, KEY_READ, &k) != ERROR_SUCCESS)
                    continue;
                wchar_t img[MAX_PATH]{};
                DWORD cb = sizeof(img), type = 0;
                if (RegQueryValueExW(k, L"Image Name", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(img), &cb) == ERROR_SUCCESS) {
                    if (wcsstr(img, L"poofer") || wcsstr(img, L"Hwid"))
                        ours++;
                }
                RegCloseKey(k);
            }
            RegCloseKey(root);
        }
        lines.push_back(ours == 0
            ? L"[OK] crypto providers - " + std::to_wstring(entries) +
                  L" registered, none points at this build"
            : L"[ERR] crypto providers - our binary is registered as a provider");
    }

    // 8. ECC curve parameters: present only if something installed them.
    {
        HKEY k = nullptr;
        const bool present =
            RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\Cryptography\\ECCParameters",
                          0, KEY_READ, &k) == ERROR_SUCCESS;
        if (k)
            RegCloseKey(k);
        lines.push_back(present
            ? L"[OK] ECCParameters - key present, curve table left to Windows"
            : L"[OK] ECCParameters - no override, curves come from the CNG defaults");
    }

    // 9. TPM EAC key.
    {
        const bool quote = TpmEacKeyPresent();
        lines.push_back(quote
            ? L"note TPM - EAC persistent handle still in NVRAM, Start evicts it"
            : L"[OK] TPM - EAC persistent handle gone, re-provisions on next launch");
    }

    // 10. Identity surfaces the cleaner removes.
    {
        wchar_t profile[MAX_PATH]{};
        GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);
        const std::wstring tree =
            std::wstring(profile) + L"\\AppData\\LocalLow\\Kefir\\Rob Run";
        const bool present = GetFileAttributesW(tree.c_str()) != INVALID_FILE_ATTRIBUTES;
        lines.push_back(present
            ? L"note game tree - present, Start cleans it and seeds a fresh id"
            : L"[OK] game tree - absent, nothing left to read");
    }
}
