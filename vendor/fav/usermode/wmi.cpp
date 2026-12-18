#include "usermode.h"
#include "smbios_table.hpp"
#include "hwid_corpus.hpp"
#include <cstdio>
#include <string>
#include <vector>
#include <random>

/* WMI hardware identity.
 *
 * Win32_BIOS, Win32_BaseBoard and Win32_ComputerSystemProduct are served from
 * the firmware table by mssmbios, so user mode cannot rewrite the class values
 * themselves. What it can rewrite is the two registry surfaces those classes
 * are mirrored into and that game probes read directly:
 *
 *   HKLM\HARDWARE\DESCRIPTION\System\BIOS
 *   HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation
 *
 * SystemInformation also carries ComputerHardwareId(s) - the GUIDs Windows
 * derives from the SMBIOS fields and several titles hash as a machine id. They
 * are regenerated from the same seed as everything else, so the machine keeps
 * one coherent story instead of a fresh set every launch.
 *
 * Both keys are journaled before the first write, so Restore puts the real
 * strings back rather than guessing them. */

namespace {

constexpr wchar_t kBIOS[]    = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
constexpr wchar_t kSysInfo[] = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";

constexpr wchar_t kJournalBios[] = L"wmi_bios.dat";
constexpr wchar_t kJournalInfo[] = L"wmi_info.dat";

bool SetStr(const wchar_t *sub, const wchar_t *name, const std::wstring &value)
{
    HKEY k = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
                        nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;

    LSTATUS st = RegSetValueExW(k, name, 0, REG_SZ,
                                reinterpret_cast<const BYTE *>(value.c_str()),
                                static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return st == ERROR_SUCCESS;
}

bool SetMulti(const wchar_t *sub, const wchar_t *name,
              const std::vector<std::wstring> &values)
{
    std::wstring blob;
    for (const std::wstring &v : values) {
        blob += v;
        blob.push_back(L'\0');
    }
    blob.push_back(L'\0');

    HKEY k = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
                        nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;

    LSTATUS st = RegSetValueExW(k, name, 0, REG_MULTI_SZ,
                                reinterpret_cast<const BYTE *>(blob.data()),
                                static_cast<DWORD>(blob.size() * sizeof(wchar_t)));
    RegCloseKey(k);
    return st == ERROR_SUCCESS;
}

bool JournalOnce(const wchar_t *sub, const wchar_t *name)
{
    if (JournalExists(name))
        return true;

    std::wstring err;
    // A missing journal is not fatal forward - the write still applies - but
    // Restore will not be exact, so the caller reports it.
    return JournalSaveRegistry(HKEY_LOCAL_MACHINE, sub, name, err);
}

/* Read live Type 0/1/2 strings from RSMB so HARDWARE\DESCRIPTION\System\BIOS
 * and Control\SystemInformation ALWAYS match the active kernel SMBIOS table
 * (no ASRock/MSI string contradicting a Gigabyte/ASUS/etc. SMBIOS table). */
struct LiveSmbiosMeta {
    bool         valid = false;
    std::wstring biosVendor;
    std::wstring biosVersion;
    std::wstring biosDate;
    std::wstring sysMfg;
    std::wstring sysProduct;
    std::wstring sysVersion;
    std::wstring sysFamily;
    std::wstring sysSku;
    std::wstring bbMfg;
    std::wstring bbProduct;
    std::wstring sysSerial;
    std::wstring bbSerial;
    std::wstring chassisSerial;
    std::vector<BYTE> rsmbRaw;
};

std::wstring NarrowToWideTrim(const char *s, size_t maxLen)
{
    if (!s || maxLen == 0) return L"";
    std::string raw(s, strnlen(s, maxLen));
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t' || raw.back() == '\r' || raw.back() == '\n'))
        raw.pop_back();
    size_t i = 0;
    while (i < raw.size() && (raw[i] == ' ' || raw[i] == '\t')) ++i;
    std::wstring w;
    for (; i < raw.size(); ++i)
        w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(raw[i])));
    return w;
}

std::wstring AsciiToWide(const char *s, size_t cap)
{
    if (!s || cap == 0)
        return L"";
    size_t n = strnlen(s, cap);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t'))
        --n;
    std::wstring w;
    w.reserve(n);
    for (size_t i = 0; i < n; ++i)
        w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(s[i])));
    return w;
}

std::wstring GetSmbiosStr(const BYTE *strStart, const BYTE *limit, BYTE idx)
{
    if (idx == 0) return L"";
    const BYTE *p = strStart;
    BYTE cur = 1;
    while (p < limit && *p != 0) {
        size_t len = strnlen(reinterpret_cast<const char *>(p), static_cast<size_t>(limit - p));
        if (cur == idx)
            return NarrowToWideTrim(reinterpret_cast<const char *>(p), len);
        p += len + 1;
        cur++;
    }
    return L"";
}

LiveSmbiosMeta ReadLiveSmbios()
{
    LiveSmbiosMeta out;
    UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (sz < 16 || sz > 0x40000)
        return out;
    out.rsmbRaw.resize(sz);
    if (GetSystemFirmwareTable('RSMB', 0, out.rsmbRaw.data(), sz) != sz) {
        out.rsmbRaw.clear();
        return out;
    }

    const BYTE *p = out.rsmbRaw.data() + 8;
    const BYTE *end = out.rsmbRaw.data() + out.rsmbRaw.size();
    while (p + 4 <= end) {
        BYTE type = p[0], len = p[1];
        if (len < 4 || p + len > end) break;
        const BYTE *strStart = p + len;
        const BYTE *next = strStart;
        while (next + 1 < end && !(next[0] == 0 && next[1] == 0)) ++next;
        next += 2;
        if (next > end) break;

        if (type == 0 && len >= 9) {
            out.biosVendor  = GetSmbiosStr(strStart, next, p[4]);
            out.biosVersion = GetSmbiosStr(strStart, next, p[5]);
            out.biosDate    = GetSmbiosStr(strStart, next, p[8]);
            out.valid = true;
        } else if (type == 1 && len >= 8) {
            out.sysMfg     = GetSmbiosStr(strStart, next, p[4]);
            out.sysProduct = GetSmbiosStr(strStart, next, p[5]);
            out.sysVersion = GetSmbiosStr(strStart, next, p[6]);
            out.sysSerial  = GetSmbiosStr(strStart, next, p[7]);
            if (len >= 0x1B) {
                out.sysSku    = GetSmbiosStr(strStart, next, p[0x19]);
                out.sysFamily = GetSmbiosStr(strStart, next, p[0x1A]);
            }
            out.valid = true;
        } else if (type == 2 && len >= 8) {
            out.bbMfg     = GetSmbiosStr(strStart, next, p[4]);
            out.bbProduct = GetSmbiosStr(strStart, next, p[5]);
            out.bbSerial  = GetSmbiosStr(strStart, next, p[7]);
            out.valid = true;
        } else if (type == 3 && len >= 8) {
            out.chassisSerial = GetSmbiosStr(strStart, next, p[7]);
        }
        p = next;
    }
    return out;
}

/* mssmbios caches the firmware table in this value and re-serves it after a
 * winmgmt restart. Writing back the bytes that were just read keeps a boot
 * cache; writing back the *rewritten* bytes makes Win32_BIOS / Win32_BaseBoard /
 * Win32_ComputerSystemProduct report the spoofed machine for the rest of the
 * session, which is what a checker queries. */
void SyncMssmbiosRegistryData(const std::vector<BYTE> &rsmbRaw)
{
    if (rsmbRaw.size() <= 8) return;
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data",
                      0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return;

    DWORD type = 0, cb = 0;
    if (RegQueryValueExW(k, L"SMBiosData", nullptr, &type, nullptr, &cb) != ERROR_SUCCESS ||
        type != REG_BINARY || cb <= 8)
    {
        RegCloseKey(k);
        return;
    }

    /* Header layout is RawSMBIOSData: four version bytes, then the table
     * length at offset 4. Update the length so consumers walk the new table
     * instead of the old length. */
    std::vector<BYTE> value = rsmbRaw;
    const DWORD payload = static_cast<DWORD>(value.size() - 8);
    std::memcpy(value.data() + 4, &payload, sizeof(payload));
    RegSetValueExW(k, L"SMBiosData", 0, REG_BINARY, value.data(), static_cast<DWORD>(value.size()));
    RegCloseKey(k);
}

std::string NarrowFromAscii(const char *s, size_t cap)
{
    if (!s) return {};
    return std::string(s, strnlen(s, cap));
}

/* Re-serialise the live table with the sampled identity. The kernel pass does
 * the same thing to physical memory; this copy exists so the WMI cache can be
 * written even when the physical-table patch is unavailable on the running
 * build - the two surfaces must never disagree. */
std::vector<BYTE> BuildPatchedSmbios(const SPOOF_PROFILE &p, const std::vector<BYTE> &raw)
{
    if (raw.size() <= 8 || !p.IdentityValid)
        return {};

    aegis::smbios::Identity id{};
    id.bios_vendor = NarrowFromAscii(p.BiosVendor, sizeof(p.BiosVendor));
    id.bios_version = NarrowFromAscii(p.BiosVersion, sizeof(p.BiosVersion));
    id.bios_date = NarrowFromAscii(p.BiosDate, sizeof(p.BiosDate));
    id.sys_mfg = NarrowFromAscii(p.SysMfg, sizeof(p.SysMfg));
    id.sys_product = NarrowFromAscii(p.SysProduct, sizeof(p.SysProduct));
    id.sys_version = NarrowFromAscii(p.SysVersion, sizeof(p.SysVersion));
    id.sys_family = NarrowFromAscii(p.SysFamily, sizeof(p.SysFamily));
    id.sys_sku = NarrowFromAscii(p.SysSku, sizeof(p.SysSku));
    id.board_mfg = NarrowFromAscii(p.BoardMfg, sizeof(p.BoardMfg));
    id.board_product = NarrowFromAscii(p.BoardProduct, sizeof(p.BoardProduct));
    id.board_version = id.sys_version;
    id.board_asset = NarrowFromAscii(p.ChassisAsset, sizeof(p.ChassisAsset));
    id.sys_serial = NarrowFromAscii(p.SmbiosSystemSerial, sizeof(p.SmbiosSystemSerial));
    id.board_serial = NarrowFromAscii(p.SmbiosBaseboardSerial, sizeof(p.SmbiosBaseboardSerial));
    id.chassis_serial = NarrowFromAscii(p.SmbiosChassisSerial, sizeof(p.SmbiosChassisSerial));
    id.chassis_asset = id.board_asset;
    id.uuid = NarrowFromAscii(p.Uuid, sizeof(p.Uuid));

    // Mirror sin_bridge.cpp: firmware on boards that expose no memory subsystem
    // gets synthesised Type 17 structures. The kernel and WMI rewrites must add
    // the same ones or the two tables differ in length and content.
    const bool use_ddr4 = hwid_corpus::IsDdr4BoardName(id.board_product);
    id.dimm_manufacturer = "Samsung";
    id.dimm_is_ddr4 = use_ddr4;
    id.dimm_part = use_ddr4 ? "M378A2K43CB1-CTD" : "M323R2GA3BB0-CQK";
    id.dimm_count = 2;

    std::vector<uint8_t> payload(raw.begin() + 8, raw.end());

    // Same derivation as the kernel table rewrite (sin_mapper.cpp): Type 4 and
    // Type 17 values are generated from the identity UUID so the WMI cache and
    // the physical table carry identical DIMM/CPU serials. Two independent
    // entropy draws produced two different tables for the same machine.
    std::mt19937_64 rng = id.uuid.empty()
        ? aegis::smbios::RandomRng()
        : aegis::smbios::IdentityRng(id.uuid);

    const aegis::smbios::Result result = aegis::smbios::Rebuild(payload, &id, rng, true);
    if (!result.ok || payload.empty())
        return {};

    std::vector<BYTE> out(8 + payload.size());
    std::memcpy(out.data(), raw.data(), 8);
    std::memcpy(out.data() + 8, payload.data(), payload.size());
    return out;
}

} // namespace

bool WmiIdentityApply(const SPOOF_PROFILE &p, std::wstring &detail)
{
    const std::wstring seed = p.MachineGuid[0] ? p.MachineGuid : L"unseeded";
    const LiveSmbiosMeta live = ReadLiveSmbios();

    /* Rewrite the table before it goes back into the mssmbios cache. If RSMB
     * still hands back the pre-patch table (the physical rewrite is not always
     * visible through this API in the same session), syncing it unchanged
     * would overwrite the cache with the original machine and WMI would answer
     * with the spoofed registry on one path and the real firmware on another. */
    std::vector<BYTE> patched = live.rsmbRaw;
    if (live.valid)
    {
        std::vector<BYTE> candidate = BuildPatchedSmbios(p, live.rsmbRaw);
        if (!candidate.empty())
            patched = std::move(candidate);
    }

    bool ok = true;
    int  written = 0;

    if (!JournalOnce(kBIOS, kJournalBios))
        detail = L"BIOS key could not be journaled; ";

    if (!JournalOnce(kSysInfo, kJournalInfo))
        detail += L"SystemInformation could not be journaled; ";

    /* The registry mirror must describe the same board as the physical table.
     * When the profile carries a sampled identity, that identity is authoritative
     * and live RSMB is only a fallback, so a kernel pass that did not run cannot
     * leave the registry saying one thing and the firmware table another. */
    const bool from_profile = p.IdentityValid != 0;

    const std::wstring v_biosVendor  = from_profile ? AsciiToWide(p.BiosVendor, sizeof(p.BiosVendor))  : live.biosVendor;
    const std::wstring v_biosVersion = from_profile ? AsciiToWide(p.BiosVersion, sizeof(p.BiosVersion)) : live.biosVersion;
    const std::wstring v_biosDate    = from_profile ? AsciiToWide(p.BiosDate, sizeof(p.BiosDate))       : live.biosDate;
    const std::wstring v_sysMfg      = from_profile ? AsciiToWide(p.SysMfg, sizeof(p.SysMfg))           : live.sysMfg;
    const std::wstring v_sysProduct  = from_profile ? AsciiToWide(p.SysProduct, sizeof(p.SysProduct))   : live.sysProduct;
    const std::wstring v_sysVersion  = from_profile ? AsciiToWide(p.SysVersion, sizeof(p.SysVersion))   : live.sysVersion;
    const std::wstring v_sysFamily   = from_profile ? AsciiToWide(p.SysFamily, sizeof(p.SysFamily))     : live.sysFamily;
    const std::wstring v_bbMfg       = from_profile ? AsciiToWide(p.BoardMfg, sizeof(p.BoardMfg))       : live.bbMfg;
    const std::wstring v_bbProduct   = from_profile ? AsciiToWide(p.BoardProduct, sizeof(p.BoardProduct)) : live.bbProduct;
    const std::wstring v_sysSerial   = from_profile ? AsciiToWide(p.SmbiosSystemSerial, sizeof(p.SmbiosSystemSerial))       : live.sysSerial;
    const std::wstring v_bbSerial    = from_profile ? AsciiToWide(p.SmbiosBaseboardSerial, sizeof(p.SmbiosBaseboardSerial)) : live.bbSerial;
    const std::wstring v_chassisSerial = from_profile ? AsciiToWide(p.SmbiosChassisSerial, sizeof(p.SmbiosChassisSerial))   : live.chassisSerial;

    if (from_profile || live.valid) {
        if (!v_sysMfg.empty())      { ok &= SetStr(kBIOS, L"SystemManufacturer", v_sysMfg); ok &= SetStr(kSysInfo, L"SystemManufacturer", v_sysMfg); written += 2; }
        if (!v_sysProduct.empty())  { ok &= SetStr(kBIOS, L"SystemProductName", v_sysProduct); ok &= SetStr(kSysInfo, L"SystemProductName", v_sysProduct); written += 2; }
        if (!v_sysVersion.empty())  { ok &= SetStr(kBIOS, L"SystemVersion", v_sysVersion); written++; }
        if (!v_sysFamily.empty())   { ok &= SetStr(kBIOS, L"SystemFamily", v_sysFamily); written++; }
        if (!v_bbMfg.empty())       { ok &= SetStr(kBIOS, L"BaseBoardManufacturer", v_bbMfg); written++; }
        if (!v_bbProduct.empty())   { ok &= SetStr(kBIOS, L"BaseBoardProduct", v_bbProduct); written++; }
        if (!v_biosVendor.empty())  { ok &= SetStr(kBIOS, L"BIOSVendor", v_biosVendor); written++; }
        if (!v_biosVersion.empty()) { ok &= SetStr(kBIOS, L"BIOSVersion", v_biosVersion); ok &= SetStr(kSysInfo, L"BIOSVersion", v_biosVersion); written += 2; }
        if (!v_biosDate.empty())    { ok &= SetStr(kBIOS, L"BIOSReleaseDate", v_biosDate); ok &= SetStr(kSysInfo, L"BIOSReleaseDate", v_biosDate); written += 2; }
        if (!v_sysSerial.empty())   { ok &= SetStr(kBIOS, L"SystemSerialNumber", v_sysSerial); written++; }
        if (!v_bbSerial.empty())    { ok &= SetStr(kBIOS, L"BaseBoardSerialNumber", v_bbSerial); written++; }
        if (!v_chassisSerial.empty()) { ok &= SetStr(kBIOS, L"ChassisSerialNumber", v_chassisSerial); written++; }
        if (from_profile && p.SysSku[0]) { ok &= SetStr(kBIOS, L"SystemSKU", AsciiToWide(p.SysSku, sizeof(p.SysSku))); written++; }
        if (live.valid)
            SyncMssmbiosRegistryData(patched);
    }

    // ComputerHardwareId is the single value Windows picks as "the" hardware
    // id; ComputerHardwareIds is the full derived set. Both are rebuilt from
    // the machine seed so they stay put between launches.
    std::vector<std::wstring> ids;
    ids.push_back(IdentityGuid(L"hwid-main", seed));
    for (int i = 0; i < 5; i++) {
        wchar_t tag[32];
        swprintf_s(tag, L"hwid-set-%d", i);
        ids.push_back(IdentityGuid(tag, seed));
    }

    ok &= SetStr(kSysInfo, L"ComputerHardwareId", ids[0]);
    std::vector<std::wstring> rest(ids.begin() + 1, ids.end());
    ok &= SetMulti(kSysInfo, L"ComputerHardwareIds", rest);
    written += 2;

    if (detail.empty())
        detail = L"SMBIOS/BIOS synced + SystemInformation + " +
                 std::to_wstring(ids.size()) + L" hardware GUIDs";
    else
        detail += std::to_wstring(written) + L" values written";

    return ok && written > 0;
}

/* Roll the firmware-facing mirror back to the values the running firmware
 * actually exposes. This is the repair path for a failed kernel SMBIOS swap:
 * the registry and mssmbios cache must never advertise a board the physical
 * table does not carry. WMI saying LENOVO while RSMB says Gigabyte is a split
 * a checker reads as tampering - worse than no spoof at all. MachineGuid,
 * ProductId and the derived hardware GUIDs are deliberately left alone; only
 * the firmware strings are restored. */
bool WmiIdentityRestoreLive(std::wstring &detail)
{
    const LiveSmbiosMeta live = ReadLiveSmbios();
    if (!live.valid || live.rsmbRaw.empty()) {
        detail = L"live RSMB unavailable";
        return false;
    }

    bool ok = true;
    int written = 0;

    auto set = [&](const wchar_t *name, const std::wstring &value) {
        if (value.empty()) return;
        ok &= SetStr(kBIOS, name, value);
        ++written;
    };

    set(L"BIOSVendor", live.biosVendor);
    set(L"BIOSVersion", live.biosVersion);
    set(L"BIOSReleaseDate", live.biosDate);
    set(L"SystemManufacturer", live.sysMfg);
    set(L"SystemProductName", live.sysProduct);
    set(L"SystemVersion", live.sysVersion);
    set(L"SystemFamily", live.sysFamily);
    set(L"SystemSKU", live.sysSku);
    set(L"BaseBoardManufacturer", live.bbMfg);
    set(L"BaseBoardProduct", live.bbProduct);
    set(L"SystemSerialNumber", live.sysSerial);
    set(L"BaseBoardSerialNumber", live.bbSerial);
    set(L"ChassisSerialNumber", live.chassisSerial);

    // SystemInformation mirrors the same firmware strings for WMI consumers.
    if (!live.sysMfg.empty())      { ok &= SetStr(kSysInfo, L"SystemManufacturer", live.sysMfg); ++written; }
    if (!live.sysProduct.empty())  { ok &= SetStr(kSysInfo, L"SystemProductName", live.sysProduct); ++written; }
    if (!live.biosVersion.empty()) { ok &= SetStr(kSysInfo, L"BIOSVersion", live.biosVersion); ++written; }
    if (!live.biosDate.empty())    { ok &= SetStr(kSysInfo, L"BIOSReleaseDate", live.biosDate); ++written; }

    SyncMssmbiosRegistryData(live.rsmbRaw);

    detail = L"firmware mirror reverted to live RSMB (" +
             std::to_wstring(written) + L" values)";
    return ok && written > 0;
}

bool WmiIdentityRestore(std::wstring &err)
{
    bool any = false;
    bool ok = true;

    if (JournalExists(kJournalBios)) {
        std::wstring e;
        ok &= JournalRestoreRegistry(HKEY_LOCAL_MACHINE, kJournalBios, e);
        if (!ok)
            err = e;
        any = true;
    }
    if (JournalExists(kJournalInfo)) {
        std::wstring e;
        ok &= JournalRestoreRegistry(HKEY_LOCAL_MACHINE, kJournalInfo, e);
        if (!ok)
            err = e;
        any = true;
    }

    if (!any) {
        err = L"no WMI identity journal";
        return false;
    }
    if (!ok) {
        err = L"WMI identity restored partially - run as administrator";
        return false;
    }
    return true;
}
