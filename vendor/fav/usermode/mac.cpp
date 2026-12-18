#include "usermode.h"
#include "realistic_ids.hpp"
#include <devguid.h>
#include <setupapi.h>
#include <cstdio>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

constexpr wchar_t kNetClass[] =
    L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
constexpr DWORD kNcfPhysical = 0x4;

std::wstring MacToText(const std::vector<BYTE> &mac)
{
    wchar_t buf[16];
    swprintf_s(buf, L"%02X%02X%02X%02X%02X%02X",
               mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::wstring(buf);
}

bool StartsWithInsensitive(const wchar_t *s, const wchar_t *prefix)
{
    if (!s || !prefix)
        return false;
    size_t len = wcslen(prefix);
    return _wcsnicmp(s, prefix, len) == 0;
}

bool ContainsInsensitive(const wchar_t *s, const wchar_t *needle)
{
    if (!s || !needle || !*needle)
        return false;
    size_t nlen = wcslen(needle);
    for (const wchar_t *p = s; *p; ++p) {
        if (_wcsnicmp(p, needle, nlen) == 0)
            return true;
    }
    return false;
}

bool IsPhysicalDeviceInstance(const wchar_t *instId)
{
    if (!instId || !*instId)
        return false;
    bool okBus = StartsWithInsensitive(instId, L"PCI\\") ||
                 StartsWithInsensitive(instId, L"USB\\") ||
                 StartsWithInsensitive(instId, L"BTH\\");
    if (!okBus)
        return false;
    static const wchar_t *kBlocked[] = {
        L"tap", L"wintun", L"wireguard", L"vpn", L"vmware", L"vbox", L"kdnic", L"loopback"
    };
    for (const wchar_t *tag : kBlocked) {
        if (ContainsInsensitive(instId, tag))
            return false;
    }
    return true;
}

bool IsPhysicalAdapterKey(HKEY k)
{
    wchar_t componentId[256]{};
    DWORD cbComp = sizeof(componentId);
    DWORD typeComp = 0;
    if (RegQueryValueExW(k, L"ComponentId", nullptr, &typeComp,
                         reinterpret_cast<LPBYTE>(componentId), &cbComp) != ERROR_SUCCESS ||
        typeComp != REG_SZ || componentId[0] == L'\0')
        return false;

    DWORD characteristics = 0;
    DWORD cbChar = sizeof(characteristics);
    DWORD typeChar = 0;
    if (RegQueryValueExW(k, L"Characteristics", nullptr, &typeChar,
                         reinterpret_cast<LPBYTE>(&characteristics), &cbChar) != ERROR_SUCCESS ||
        typeChar != REG_DWORD || (characteristics & kNcfPhysical) == 0)
        return false;

    if (ContainsInsensitive(componentId, L"ms_") ||
        ContainsInsensitive(componentId, L"tap") ||
        ContainsInsensitive(componentId, L"wintun") ||
        ContainsInsensitive(componentId, L"wireguard") ||
        ContainsInsensitive(componentId, L"vpn") ||
        ContainsInsensitive(componentId, L"vmware") ||
        ContainsInsensitive(componentId, L"vbox"))
        return false;

    // Require a valid NetCfgInstanceId that is actually bound in NDIS (skips dormant/disabled NICs).
    wchar_t guidBuf[64]{};
    DWORD cbGuid = sizeof(guidBuf), typeGuid = 0;
    if (RegQueryValueExW(k, L"NetCfgInstanceId", nullptr, &typeGuid,
                         reinterpret_cast<LPBYTE>(guidBuf), &cbGuid) != ERROR_SUCCESS ||
        typeGuid != REG_SZ || guidBuf[0] == L'\0')
        return false;

    wchar_t instId[256]{};
    DWORD cbInst = sizeof(instId);
    DWORD typeInst = 0;
    if (RegQueryValueExW(k, L"DeviceInstanceID", nullptr, &typeInst,
                         reinterpret_cast<LPBYTE>(instId), &cbInst) == ERROR_SUCCESS &&
        typeInst == REG_SZ && instId[0] != L'\0') {
        if (!IsPhysicalDeviceInstance(instId))
            return false;
    }

    return true;
}

std::string ReadAdapterDescNarrow(HKEY k)
{
    wchar_t desc[256]{};
    DWORD cb = sizeof(desc), type = 0;
    if (RegQueryValueExW(k, L"DriverDesc", nullptr, &type, reinterpret_cast<LPBYTE>(desc), &cb) == ERROR_SUCCESS &&
        type == REG_SZ) {
        std::string out;
        for (size_t i = 0; desc[i]; ++i)
            out.push_back(desc[i] < 128 ? static_cast<char>(desc[i]) : ' ');
        return out;
    }
    return {};
}

bool IsWirelessAdapterKey(HKEY k)
{
    DWORD ifType = 0, cb = sizeof(ifType), type = 0;
    if (RegQueryValueExW(k, L"*IfType", nullptr, &type, reinterpret_cast<LPBYTE>(&ifType), &cb) == ERROR_SUCCESS &&
        type == REG_DWORD && ifType == 71 /* IF_TYPE_IEEE80211 */)
        return true;
    std::string d = ReadAdapterDescNarrow(k);
    return ContainsInsensitive(std::wstring(d.begin(), d.end()).c_str(), L"wi-fi") ||
           ContainsInsensitive(std::wstring(d.begin(), d.end()).c_str(), L"wireless") ||
           ContainsInsensitive(std::wstring(d.begin(), d.end()).c_str(), L"802.11") ||
           ContainsInsensitive(std::wstring(d.begin(), d.end()).c_str(), L"wi-fi direct");
}

bool ParseGuidBraced(const wchar_t *s, GUID &out)
{
    if (!s || !*s)
        return false;
    unsigned long d1 = 0;
    unsigned int d2 = 0, d3 = 0;
    unsigned int b[8]{};
    const wchar_t *p = (*s == L'{') ? (s + 1) : s;
    if (swscanf_s(p, L"%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  &d1, &d2, &d3,
                  &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) != 11)
        return false;
    out.Data1 = d1;
    out.Data2 = static_cast<unsigned short>(d2);
    out.Data3 = static_cast<unsigned short>(d3);
    for (int i = 0; i < 8; ++i)
        out.Data4[i] = static_cast<unsigned char>(b[i]);
    return true;
}

} // namespace

bool ApplyMacOverride(const std::vector<BYTE> &mac, std::wstring &err,
                      std::vector<AppliedMacEntry> *out_applied)
{
    if (out_applied)
        out_applied->clear();
    if (mac.size() != 6) {
        err = L"mac must be 6 bytes";
        return false;
    }

    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetClass, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) {
        err = L"network class key not readable";
        return false;
    }

    int written = 0;

    for (DWORD i = 0; ; i++) {
        wchar_t sub[64]{};
        DWORD subLen = _countof(sub);
        if (RegEnumKeyExW(root, i, sub, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        if (subLen == 0 || sub[0] < L'0' || sub[0] > L'9')
            continue;

        HKEY k = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
            continue;

        if (IsPhysicalAdapterKey(k)) {
            std::string desc = ReadAdapterDescNarrow(k);
            wchar_t compId[128]{};
            DWORD cbComp = sizeof(compId), typeComp = 0;
            bool isBtPan = (RegQueryValueExW(k, L"ComponentId", nullptr, &typeComp,
                                             reinterpret_cast<LPBYTE>(compId), &cbComp) == ERROR_SUCCESS &&
                            typeComp == REG_SZ && ContainsInsensitive(compId, L"bthpan"));
            const bool isWireless = IsWirelessAdapterKey(k);
            auto oui = realistic::oui_for(desc);
            std::vector<BYTE> uniqueMac(6);
            // Intel/Windows Wi-Fi drivers (Netwtw10/12/14) & Bluetooth PAN ignore NetworkAddress
            // unless the Locally Administered bit (0x02) is set on byte 0.
            uniqueMac[0] = (isWireless || isBtPan)
                ? static_cast<BYTE>((oui[0] & 0xFCu) | 0x02u)
                : static_cast<BYTE>(oui[0] & 0xFCu);
            uniqueMac[1] = oui[1];
            uniqueMac[2] = oui[2];
            uniqueMac[3] = static_cast<BYTE>(mac[3] ^ (written * 0x37));
            uniqueMac[4] = static_cast<BYTE>(mac[4] ^ (written * 0x5D));
            uniqueMac[5] = static_cast<BYTE>(mac[5] ^ (written * 0x91));
            std::wstring value = MacToText(uniqueMac);

            RegDeleteValueW(k, L"OriginalNetworkAddress");
            RegDeleteValueW(k, L"InstallTimeStamp");
            RegDeleteValueW(k, L"NetworkInterfaceInstallTimestamp");
            LSTATUS st = RegSetValueExW(k, L"NetworkAddress", 0, REG_SZ,
                                        reinterpret_cast<const BYTE *>(value.c_str()),
                                        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
            if (st == ERROR_SUCCESS) {
                written++;
                if (out_applied) {
                    wchar_t guidBuf[64]{};
                    DWORD cbGuid = sizeof(guidBuf), typeGuid = 0;
                    GUID g{};
                    if (RegQueryValueExW(k, L"NetCfgInstanceId", nullptr, &typeGuid,
                                         reinterpret_cast<LPBYTE>(guidBuf), &cbGuid) == ERROR_SUCCESS &&
                        typeGuid == REG_SZ && ParseGuidBraced(guidBuf, g)) {
                        AppliedMacEntry entry{};
                        entry.adapter_guid = g;
                        memcpy(entry.mac, uniqueMac.data(), 6);
                        entry.desc = desc;
                        out_applied->push_back(entry);
                    }
                }
            }
        }
        RegCloseKey(k);
    }

    RegCloseKey(root);

    if (written == 0) {
        err = L"no physical adapters found under the network class key";
        return false;
    }
    return true;
}

bool ClearMacOverride(std::wstring &err)
{
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetClass, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) {
        err = L"network class key not readable";
        return false;
    }

    int removed = 0;
    for (DWORD i = 0; ; i++) {
        wchar_t sub[64]{};
        DWORD subLen = _countof(sub);
        if (RegEnumKeyExW(root, i, sub, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        if (subLen == 0 || sub[0] < L'0' || sub[0] > L'9')
            continue;

        HKEY k = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
            continue;

        if (RegDeleteValueW(k, L"NetworkAddress") == ERROR_SUCCESS)
            removed++;
        RegCloseKey(k);
    }

    RegCloseKey(root);

    if (removed == 0)
        err = L"no NetworkAddress overrides present";
    return removed > 0;
}

bool RestartNetworkAdapters(void)
{
    HDEVINFO set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE)
        return false;

    bool any = false;
    SP_DEVINFO_DATA dd{};
    dd.cbSize = sizeof(dd);

    for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &dd); i++) {
        wchar_t instId[256]{};
        if (!SetupDiGetDeviceInstanceIdW(set, &dd, instId, _countof(instId), nullptr))
            continue;
        if (!IsPhysicalDeviceInstance(instId))
            continue;

        SP_PROPCHANGE_PARAMS pc{};
        pc.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        pc.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
        pc.StateChange = DICS_PROPCHANGE;
        pc.Scope = DICS_FLAG_GLOBAL;
        pc.HwProfile = 0;

        if (SetupDiSetClassInstallParamsW(set, &dd,
                                          &pc.ClassInstallHeader, sizeof(pc))) {
            if (SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, set, &dd))
                any = true;
        }
    }

    SetupDiDestroyDeviceInfoList(set);
    return any;
}
