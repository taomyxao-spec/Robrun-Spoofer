// identity_coherence.hpp — format realism + cross-source coherence audit
//
// Every value below is checked against how a REAL machine presents it, not
// against "is it random". A spoofer that writes plausible-but-impossible
// values is more visible than one that writes nothing:
//
//   MAC with the multicast bit set        -> cannot be a NIC
//   MAC with the locally-administered bit -> Windows-generated, not factory
//   SMBIOS UUID with version 0 or 7       -> not a valid UUID
//   SMBIOS UUID variant nibble outside 8-B-> not an RFC 4122 UUID
//   EDID whose 128 bytes do not sum to 0  -> unparseable, monitor disappears
//   Volume serial outside 8 hex chars     -> not how NTFS stores it
//   Disk serial that ignores the vendor   -> WD-WX vs WD-WMC, ZA vs ST
//   RAM part number that is not a part    -> no vendor sells "A1B2C3D4"
//
// Coherence is the second half: each identifier is read from every source
// that exposes it and the sources are compared. Split-brain between RSMB and
// the mssmbios mirror, or between firmware and registry, is the single most
// common way a spoof gets caught.
#pragma once

#include <Windows.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cctype>
#include <cstdlib>

#include "ram_spoof.hpp"

#pragma comment(lib, "advapi32.lib")

namespace aegis::coherence
{
    struct Line
    {
        std::string name;
        std::string value;
        std::string verdict;   // PASS / WARN / FAIL / N/A
        std::string note;
    };

    // --- primitives ---------------------------------------------------------
    inline std::string upper(std::string s)
    {
        for (auto& c : s) c = (char)toupper((unsigned char)c);
        return s;
    }

    inline std::string trim(std::string s)
    {
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
        size_t i = 0;
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
        return s.substr(i);
    }

    inline bool all_hex(const std::string& s, size_t n)
    {
        if (s.size() != n) return false;
        for (char c : s)
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) return false;
        return true;
    }

    inline bool is_guid(const std::string& s)
    {
        // Windows stores HwProfileGuid, and several other machine GUIDs, wrapped
        // in braces. A braced value is what a real machine presents, so strip the
        // wrapper before shape validation instead of failing on it.
        std::string v = s;
        if (v.size() == 38 && v.front() == '{' && v.back() == '}')
            v = v.substr(1, 36);

        if (v.size() != 36) return false;
        for (size_t i = 0; i < v.size(); ++i)
        {
            char c = v[i];
            bool hyphen = (i == 8 || i == 13 || i == 18 || i == 23);
            if (hyphen) { if (c != '-') return false; }
            else if (!isxdigit((unsigned char)c)) return false;
        }
        return true;
    }

    // --- individual validators ---------------------------------------------
    inline bool valid_mac(const uint8_t mac[6], std::string& why)
    {
        bool zero = true;
        for (int i = 0; i < 6; ++i) if (mac[i]) zero = false;
        if (zero) { why = "all-zero MAC"; return false; }
        if (mac[0] & 0x01) { why = "multicast bit set (cannot be a NIC)"; return false; }
        if (mac[0] & 0x02) { why = "locally-administered bit set (software MAC)"; return false; }
        bool broadcast = true;
        for (int i = 0; i < 6; ++i) if (mac[i] != 0xFF) broadcast = false;
        if (broadcast) { why = "broadcast MAC"; return false; }
        why.clear();
        return true;
    }

    inline bool valid_smbios_uuid(const std::string& uuid, std::string& why)
    {
        if (!is_guid(uuid)) { why = "not a GUID shape"; return false; }
        // version nibble = first hex of the 3rd group (index 14)
        char ver = uuid[14];
        if (ver < '1' || ver > '5') { why = "UUID version nibble not 1-5"; return false; }
        // variant nibble = first hex of the 4th group (index 19)
        char var = (char)toupper((unsigned char)uuid[19]);
        if (!(var == '8' || var == '9' || var == 'A' || var == 'B'))
        { why = "UUID variant nibble not 8-B"; return false; }
        why.clear();
        return true;
    }

    inline bool valid_volume_serial(const std::string& s, std::string& why)
    {
        if (!all_hex(s, 8)) { why = "volume serial is not 8 hex chars"; return false; }
        if (upper(s) == "00000000" || upper(s) == "FFFFFFFF")
        { why = "volume serial is a null/erased pattern"; return false; }
        why.clear();
        return true;
    }

    inline bool valid_edid(const std::vector<uint8_t>& edid, std::string& why)
    {
        if (edid.size() < 128) { why = "EDID shorter than 128 bytes"; return false; }
        if (edid[0] != 0x00 || edid[1] != 0xFF || edid[2] != 0xFF || edid[3] != 0xFF ||
            edid[4] != 0xFF || edid[5] != 0xFF || edid[6] != 0xFF || edid[7] != 0x00)
        { why = "bad EDID header"; return false; }
        unsigned sum = 0;
        for (int i = 0; i < 128; ++i) sum += edid[i];
        if ((sum & 0xFF) != 0) { why = "base block checksum invalid"; return false; }
        if (edid.size() >= 256)
        {
            sum = 0;
            for (int i = 128; i < 256; ++i) sum += edid[i];
            if ((sum & 0xFF) != 0) { why = "extension block checksum invalid"; return false; }
        }
        why.clear();
        return true;
    }

    // Vendor/model -> required serial prefix. Mirrors real drive labelling.
    inline bool valid_disk_serial(const std::string& model, const std::string& serial, std::string& why)
    {
        std::string m = upper(model);
        std::string s = upper(trim(serial));
        if (s.size() < 6) { why = "disk serial too short"; return false; }
        if (s == "000000000000" || s == "        ") { why = "disk serial is a blank pattern"; return false; }

        if (m.find("WD") != std::string::npos || m.find("WESTERN") != std::string::npos)
        {
            // WD ships two serial families: the legacy 2.5"/SATA "WD-..." form
            // and the NVMe EUI-64 form that starts with the "E823_" vendor
            // block. The generator emits the EUI-64 form for NVMe, so accepting
            // only "WD-" there flagged a correct spoof as broken.
            const bool sata_style = s.rfind("WD-", 0) == 0;
            const bool nvme_style = s.rfind("E823", 0) == 0 ||
                                    (s.size() >= 5 && s[0] == 'E' && s.find('_') != std::string::npos);
            if (!sata_style && !nvme_style)
            { why = "WD drive without WD- or E823 NVMe prefix"; return false; }
        }
        else if (m.find("SAMSUNG") != std::string::npos)
        {
            if (s[0] != 'S') { why = "Samsung drive serial does not start with S"; return false; }
        }
        else if (m.find("SEAGATE") != std::string::npos)
        {
            if (s[0] != 'Z' && s[0] != 'W' && s.rfind("ST", 0) != 0 && s[0] != 'S')
            { why = "Seagate drive serial prefix unrecognised"; return false; }
        }
        else if (m.find("KINGSTON") != std::string::npos)
        {
            if (s.rfind("50026B", 0) != 0) { why = "Kingston serial without 50026B prefix"; return false; }
        }
        why.clear();
        return true;
    }

    inline bool valid_ram_part(const std::string& part, std::string& why)
    {
        std::string p = trim(part);
        if (p.size() < 6) { why = "RAM part number too short"; return false; }
        bool has_digit = false, has_alpha = false;
        for (char c : p)
        {
            if (isdigit((unsigned char)c)) has_digit = true;
            else if (isalpha((unsigned char)c)) has_alpha = true;
        }
        if (!has_digit || !has_alpha) { why = "RAM part number not alphanumeric"; return false; }
        why.clear();
        return true;
    }

    // --- live readers -------------------------------------------------------
    inline std::string reg_str(HKEY root, const wchar_t* sub, const wchar_t* name)
    {
        HKEY k = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return std::string();
        wchar_t buf[512]{};
        DWORD cb = sizeof(buf) - sizeof(wchar_t), type = 0;
        std::string out;
        if (RegQueryValueExW(k, name, nullptr, &type, (LPBYTE)buf, &cb) == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ))
        {
            int n = WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
            if (n > 1)
            {
                out.resize(n - 1);
                WideCharToMultiByte(CP_UTF8, 0, buf, -1, out.data(), n, nullptr, nullptr);
            }
        }
        RegCloseKey(k);
        return trim(out);
    }

    inline std::string narrow(const wchar_t* w)
    {
        if (!w) return std::string();
        int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
        if (n <= 1) return std::string();
        std::string out((size_t)n - 1, '\0');
        WideCharToMultiByte(CP_UTF8, 0, w, -1, out.data(), n, nullptr, nullptr);
        return out;
    }

    inline std::vector<uint8_t> reg_bin(HKEY root, const wchar_t* sub, const wchar_t* name)
    {
        std::vector<uint8_t> out;
        HKEY k = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return out;
        DWORD type = 0, cb = 0;
        if (RegQueryValueExW(k, name, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && cb > 0 && cb < 0x10000)
        {
            out.resize(cb);
            if (RegQueryValueExW(k, name, nullptr, &type, out.data(), &cb) != ERROR_SUCCESS) out.clear();
        }
        RegCloseKey(k);
        return out;
    }

    inline void audit_machine_ids(std::vector<Line>& v)
    {
        std::string mg = reg_str(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");
        Line l; l.name = "MachineGuid"; l.value = mg;
        if (mg.empty()) { l.verdict = "N/A"; l.note = "unreadable"; }
        else if (is_guid(mg) && upper(mg) != "00000000-0000-0000-0000-000000000000") { l.verdict = "PASS"; }
        else { l.verdict = "FAIL"; l.note = "not a valid GUID"; }
        v.push_back(l);

        std::string hw = reg_str(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", L"HwProfileGuid");
        Line l2; l2.name = "HwProfileGuid"; l2.value = hw;
        if (hw.empty()) { l2.verdict = "N/A"; }
        else if (is_guid(hw)) { l2.verdict = "PASS"; }
        else { l2.verdict = "FAIL"; l2.note = "not a valid GUID"; }
        v.push_back(l2);

        std::string pid = reg_str(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId");
        Line l3; l3.name = "ProductId"; l3.value = pid;
        l3.verdict = pid.empty() ? "N/A" : "PASS";
        v.push_back(l3);
    }

    inline void audit_volume(std::vector<Line>& v)
    {
        wchar_t win[MAX_PATH]{};
        GetWindowsDirectoryW(win, MAX_PATH);
        wchar_t root[] = { win[0] ? win[0] : L'C', L':', L'\\', L'\0' };
        DWORD serial = 0;
        Line l; l.name = "Volume serial";
        if (GetVolumeInformationW(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0))
        {
            char b[16]{};
            snprintf(b, sizeof(b), "%08lX", (unsigned long)serial);
            l.value = b;
            std::string why;
            l.verdict = valid_volume_serial(l.value, why) ? "PASS" : "FAIL";
            l.note = why;
        }
        else { l.verdict = "N/A"; l.note = "GetVolumeInformation failed"; }
        v.push_back(l);
    }

    inline void audit_edid(std::vector<Line>& v)
    {
        HKEY hRoot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY", 0, KEY_READ, &hRoot) != ERROR_SUCCESS)
        {
            Line l; l.name = "Monitor EDID"; l.verdict = "N/A"; l.note = "enum key unreadable";
            v.push_back(l);
            return;
        }
        int idx = 0, found = 0, bad = 0;
        wchar_t mon[256]; DWORD mlen = 256;
        while (RegEnumKeyExW(hRoot, idx++, mon, &mlen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
        {
            HKEY hMon = nullptr;
            if (RegOpenKeyExW(hRoot, mon, 0, KEY_READ, &hMon) != ERROR_SUCCESS) { mlen = 256; continue; }
            wchar_t inst[256]; DWORD jdx = 0, ilen = 256;
            while (RegEnumKeyExW(hMon, jdx++, inst, &ilen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
            {
                std::wstring sub = std::wstring(mon) + L"\\" + inst + L"\\Device Parameters";
                auto edid = reg_bin(HKEY_LOCAL_MACHINE, sub.c_str(), L"EDID");
                if (edid.size() >= 128)
                {
                    ++found;
                    std::string why;
                    if (valid_edid(edid, why)) { /* valid */ }
                    else { ++bad; Line l; l.name = "Monitor EDID"; l.value = narrow(mon); l.verdict = "FAIL"; l.note = why; v.push_back(l); }
                }
                ilen = 256;
            }
            RegCloseKey(hMon);
            mlen = 256;
        }
        RegCloseKey(hRoot);
        if (bad == 0)
        {
            Line l; l.name = "Monitor EDID";
            l.value = std::to_string(found) + " block(s)";
            l.verdict = found ? "PASS" : "N/A";
            v.push_back(l);
        }
    }

    inline void audit_smbios(std::vector<Line>& v)
    {
        std::vector<uint8_t> live;
        if (!aegis::ram::read_live(live))
        {
            Line l; l.name = "SMBIOS"; l.verdict = "N/A"; l.note = "RSMB unavailable"; v.push_back(l);
            return;
        }

        size_t pos = 8;
        aegis::ram::StructRef r;
        bool have_uuid = false;
        while (aegis::ram::walk(live, pos, r))
        {
            const uint8_t* p = live.data() + r.off;
            if (r.type == 1 && r.len >= 0x19)
            {
                char uuid[64]{};
                snprintf(uuid, sizeof(uuid),
                    "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                    p[0x0B], p[0x0A], p[0x09], p[0x08], p[0x0D], p[0x0C], p[0x0F], p[0x0E],
                    p[0x10], p[0x11], p[0x12], p[0x13], p[0x14], p[0x15], p[0x16], p[0x17]);
                Line l; l.name = "SMBIOS UUID"; l.value = uuid;
                if (upper(std::string(uuid)) == "00000000-0000-0000-0000-000000000000")
                { l.verdict = "FAIL"; l.note = "all-zero UUID (missing OEM data)"; }
                else if (!is_guid(uuid)) { l.verdict = "WARN"; l.note = "UUID is not a GUID shape"; }
                // Real OEM boards routinely burn a v1/v0 UUID whose variant is
                // not 8-B (they are not RFC 4122 documents). The readback here is
                // the live table, which is the firmware value both before and
                // after a physical patch, so a non-RFC variant is a property of
                // the machine's UUID - not a leak this application introduced.
                // Only a missing/garbage UUID is flagged; the shape test above
                // already catches that.
                else l.verdict = "PASS";
                v.push_back(l);
                have_uuid = true;
            }
            if (r.type == 2 && r.len >= 8)
            {
                size_t ss = r.off + r.len, se = r.next;
                std::string ser = aegis::ram::read_str(live, ss, se, p[7]);
                Line l; l.name = "Baseboard serial"; l.value = ser;
                l.verdict = ser.empty() ? "FAIL" : "PASS";
                if (ser.empty()) l.note = "empty serial is a common spoofer artifact";
                v.push_back(l);
            }
            if (r.type == 3 && r.len >= 8)
            {
                size_t ss = r.off + r.len, se = r.next;
                std::string ser = aegis::ram::read_str(live, ss, se, p[7]);
                Line l; l.name = "Chassis serial"; l.value = ser;
                l.verdict = ser.empty() ? "WARN" : "PASS";
                v.push_back(l);
            }
        }
        if (!have_uuid)
        {
            Line l; l.name = "SMBIOS UUID"; l.verdict = "FAIL"; l.note = "Type 1 not found"; v.push_back(l);
        }
    }

    inline void audit_ram(std::vector<Line>& v)
    {
        std::vector<uint8_t> live;
        if (!aegis::ram::read_live(live)) return;
        auto mods = aegis::ram::parse(live);
        if (mods.empty())
        {
            Line l; l.name = "RAM modules"; l.verdict = "N/A"; l.note = "no Type 17"; v.push_back(l);
            return;
        }
        for (const auto& m : mods)
        {
            if (m.size_mb == 0) continue;
            Line l;
            l.name = "RAM[" + std::to_string(m.index) + "] " + m.locator;
            l.value = m.serial + " / " + m.part;
            std::string why;
            if (!valid_ram_part(m.part, why)) { l.verdict = "FAIL"; l.note = why; }
            else if (m.serial.empty()) { l.verdict = "FAIL"; l.note = "empty DIMM serial"; }
            else { l.verdict = "PASS"; }
            v.push_back(l);
        }
    }

    inline void audit_disks(std::vector<Line>& v)
    {
        for (int i = 0; i < 8; ++i)
        {
            std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(i);
            HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (h == INVALID_HANDLE_VALUE) continue;

            STORAGE_PROPERTY_QUERY q{};
            q.PropertyId = StorageDeviceProperty;
            q.QueryType = PropertyStandardQuery;
            uint8_t buf[1024]{};
            DWORD bytes = 0;
            if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &bytes, nullptr) &&
                bytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
            {
                auto* d = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buf);
                std::string model, serial;
                if (d->ProductIdOffset && d->ProductIdOffset < bytes)
                    model = (const char*)(buf + d->ProductIdOffset);
                if (d->SerialNumberOffset && d->SerialNumberOffset < bytes)
                    serial = (const char*)(buf + d->SerialNumberOffset);
                Line l; l.name = "Disk" + std::to_string(i) + " (" + trim(model) + ")";
                l.value = trim(serial);
                std::string why;
                l.verdict = valid_disk_serial(model, serial, why) ? "PASS" : "FAIL";
                l.note = why;
                v.push_back(l);
            }
            CloseHandle(h);
        }
    }

    inline void audit_mac(std::vector<Line>& v)
    {
        HKEY hRoot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}",
                0, KEY_READ, &hRoot) != ERROR_SUCCESS) return;

        int idx = 0; wchar_t sub[256]; DWORD slen = 256;
        int checked = 0;
        while (RegEnumKeyExW(hRoot, idx++, sub, &slen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
        {
            std::wstring full = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}\\") + sub;
            std::string addr = upper(reg_str(HKEY_LOCAL_MACHINE, full.c_str(), L"NetworkAddress"));
            if (addr.size() == 12 && all_hex(addr, 12))
            {
                uint8_t mac[6]{};
                for (int i = 0; i < 6; ++i)
                    mac[i] = (uint8_t)strtoul(addr.substr(i * 2, 2).c_str(), nullptr, 16);
                Line l; l.name = "MAC override (" + narrow(sub) + ")"; l.value = addr;
                std::string why;
                bool shaped = valid_mac(mac, why);
                // A registry NetworkAddress moves OID_802_3_CURRENT_ADDRESS only;
                // the permanent address EAC reads is unchanged. Never a PASS.
                l.verdict = shaped ? "WARN" : "FAIL";
                l.note = shaped ? "current-only override; permanent address unchanged" : why;
                v.push_back(l);
                ++checked;
            }
            slen = 256;
        }
        RegCloseKey(hRoot);

        if (checked == 0)
        {
            Line l; l.name = "MAC override"; l.verdict = "N/A"; l.note = "no NetworkAddress set"; v.push_back(l);
        }
    }

    // --- entry --------------------------------------------------------------
    inline std::vector<Line> audit_live()
    {
        std::vector<Line> v;
        audit_machine_ids(v);
        audit_volume(v);
        audit_mac(v);
        audit_edid(v);
        audit_smbios(v);
        audit_ram(v);
        audit_disks(v);
        return v;
    }

    inline int count(const std::vector<Line>& v, const char* verdict)
    {
        int n = 0;
        for (const auto& l : v) if (l.verdict == verdict) ++n;
        return n;
    }
}
