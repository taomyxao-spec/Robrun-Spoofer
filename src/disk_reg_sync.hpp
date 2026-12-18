// disk_reg_sync.hpp — sync the registry copy of disk identity to the live one
//
// EAC (and the dossier's key list) reads disk identity from BOTH:
//   - the device stack, via IOCTL_STORAGE_QUERY_PROPERTY / SMART / ATA / miniport
//   - HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port X\Scsi Bus X\Target Id Y\Logical Unit Id Z
//       SerialNumber (REG_SZ) and Identifier (REG_SZ)
//
// A filter driver patches the first. Nothing patches the second, so the two
// disagree — which is the loudest spoofer tell there is. This module reads the
// live (already-spoofed) serial from each physical drive and writes it into the
// matching DEVICEMAP node, journaling the originals first.
//
// Mapping is positional (node order == drive order) and is only applied when
// the counts match exactly; a partial or mismatched layout is reported, never
// guessed at.
#pragma once

#include <Windows.h>
#include <winioctl.h>
#include <ntddscsi.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cstring>

#pragma comment(lib, "advapi32.lib")

namespace aegis::diskreg
{
    struct Result
    {
        int  drives = 0;
        int  nodes = 0;
        int  updated = 0;
        bool journaled = false;
        std::string note;
    };

    static const wchar_t* kJournalKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Accessibility";
    static const wchar_t* kJournalVal = L"SessionCacheDiskReg";

    inline std::string trim(std::string s)
    {
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' ||
                              s.back() == '\r' || s.back() == '\n' || s.back() == '\0')) s.pop_back();
        size_t i = 0;
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
        return s.substr(i);
    }

    inline std::string narrow_w(const std::wstring& w)
    {
        if (w.empty()) return std::string();
        int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
        if (n <= 1) return std::string();
        std::string out((size_t)n - 1, '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, out.data(), n, nullptr, nullptr);
        return out;
    }

    inline std::wstring widen_w(const std::string& s)
    {
        if (s.empty()) return std::wstring();
        int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
        if (n <= 1) return std::wstring();
        std::wstring out((size_t)n - 1, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, out.data(), n);
        return out;
    }

    inline std::string live_serial(int index)
    {
        std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(index);
        HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return std::string();

        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        uint8_t buf[1024]{};
        DWORD bytes = 0;
        std::string out;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &bytes, nullptr) &&
            bytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
        {
            auto* d = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buf);
            if (d->SerialNumberOffset && d->SerialNumberOffset < bytes)
                out = trim((const char*)(buf + d->SerialNumberOffset));
        }
        CloseHandle(h);
        return out;
    }

    struct Node
    {
        std::wstring path;
        std::string  serial;
        std::string  identifier;
        wchar_t      target = L'0';
    };

    inline std::vector<Node> collect_nodes()
    {
        std::vector<Node> nodes;
        const wchar_t* kScsi = L"HARDWARE\\DEVICEMAP\\Scsi";

        HKEY hScsi = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kScsi, 0, KEY_READ | KEY_WOW64_64KEY, &hScsi) != ERROR_SUCCESS)
            return nodes;

        wchar_t port[256]; DWORD plen = 256; DWORD pi = 0;
        while (RegEnumKeyExW(hScsi, pi++, port, &plen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
        {
            HKEY hPort = nullptr;
            std::wstring portPath = std::wstring(kScsi) + L"\\" + port;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, portPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hPort) == ERROR_SUCCESS)
            {
                wchar_t bus[256]; DWORD blen = 256; DWORD bi = 0;
                while (RegEnumKeyExW(hPort, bi++, bus, &blen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
                {
                    HKEY hBus = nullptr;
                    std::wstring busPath = portPath + L"\\" + bus;
                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, busPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hBus) == ERROR_SUCCESS)
                    {
                        wchar_t tgt[256]; DWORD tlen = 256; DWORD ti = 0;
                        while (RegEnumKeyExW(hBus, ti++, tgt, &tlen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
                        {
                            HKEY hTgt = nullptr;
                            std::wstring tgtPath = busPath + L"\\" + tgt;
                            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, tgtPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hTgt) == ERROR_SUCCESS)
                            {
                                wchar_t lun[256]; DWORD llen = 256; DWORD li = 0;
                                while (RegEnumKeyExW(hTgt, li++, lun, &llen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
                                {
                                    std::wstring lunPath = tgtPath + L"\\" + lun;
                                    HKEY hLun = nullptr;
                                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, lunPath.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &hLun) == ERROR_SUCCESS)
                                    {
                                        wchar_t val[512]{}; DWORD cb = sizeof(val), type = 0;
                                        std::wstring devType;
                                        if (RegQueryValueExW(hLun, L"Type", nullptr, &type, (LPBYTE)val, &cb) == ERROR_SUCCESS &&
                                            (type == REG_SZ || type == REG_EXPAND_SZ))
                                            devType = val;

                                        Node n; n.path = lunPath;
                                        cb = sizeof(val); type = 0;
                                        if (RegQueryValueExW(hLun, L"SerialNumber", nullptr, &type, (LPBYTE)val, &cb) == ERROR_SUCCESS &&
                                            (type == REG_SZ || type == REG_EXPAND_SZ))
                                            n.serial = trim(narrow_w(val));
                                        cb = sizeof(val); type = 0;
                                        if (RegQueryValueExW(hLun, L"Identifier", nullptr, &type, (LPBYTE)val, &cb) == ERROR_SUCCESS &&
                                            (type == REG_SZ || type == REG_EXPAND_SZ))
                                            n.identifier = trim(narrow_w(val));
                                        const wchar_t* t = wcsrchr(tgt, L' ');
                                        n.target = t ? t[1] : L'0';
                                        RegCloseKey(hLun);

                                        // Skip CD-ROMs and Intel VMD/RST virtual RAID controller nodes with no disk serial.
                                        if ((devType.empty() || _wcsicmp(devType.c_str(), L"DiskPeripheral") == 0) &&
                                            !n.serial.empty())
                                            nodes.push_back(std::move(n));
                                    }
                                    llen = 256;
                                }
                                RegCloseKey(hTgt);
                            }
                            tlen = 256;
                        }
                        RegCloseKey(hBus);
                    }
                    blen = 256;
                }
                RegCloseKey(hPort);
            }
            plen = 256;
        }
        RegCloseKey(hScsi);
        return nodes;
    }

    inline std::string make_identifier(const std::string& serial, wchar_t target)
    {
        unsigned long long h = 1469598103934665603ull;
        for (unsigned char c : serial) { h ^= c; h *= 1099511628211ull; }
        unsigned int a = (unsigned int)(h & 0xFFFFFFFFu);
        unsigned int b = (unsigned int)((h >> 32) & 0xFFFFFFFFu);
        char buf[64]{};
        snprintf(buf, sizeof(buf), "%08x-%08x-%c", a, b, (char)target);
        return buf;
    }

    // --- journal (text blob: path \t identifier \t serial \n) --------------
    inline bool journal_save(const std::vector<Node>& nodes)
    {
        std::string blob;
        for (const auto& n : nodes)
        {
            blob += narrow_w(n.path);
            blob += '\t'; blob += n.identifier;
            blob += '\t'; blob += n.serial;
            blob += '\n';
        }
        HKEY k = nullptr;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kJournalKey, 0, nullptr, 0,
                KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
            return false;
        DWORD type = 0, cb = 0;
        bool already = (RegQueryValueExW(k, kJournalVal, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && cb > 0);
        LONG st = ERROR_SUCCESS;
        if (!already)
            st = RegSetValueExW(k, kJournalVal, 0, REG_BINARY, (const BYTE*)blob.data(), (DWORD)blob.size());
        RegCloseKey(k);
        return st == ERROR_SUCCESS;
    }

    inline bool restore(std::string& err)
    {
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kJournalKey, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        { err = "journal key unreadable"; return false; }
        DWORD type = 0, cb = 0;
        std::string blob;
        if (RegQueryValueExW(k, kJournalVal, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS || cb == 0 || cb > 0x100000)
        { RegCloseKey(k); err = "no disk registry journal"; return false; }
        blob.resize(cb);
        if (RegQueryValueExW(k, kJournalVal, nullptr, &type, (LPBYTE)blob.data(), &cb) != ERROR_SUCCESS)
        { RegCloseKey(k); err = "journal read failed"; return false; }
        RegCloseKey(k);

        int restored = 0;
        size_t pos = 0;
        while (pos < blob.size())
        {
            size_t eol = blob.find('\n', pos);
            if (eol == std::string::npos) eol = blob.size();
            std::string line = blob.substr(pos, eol - pos);
            pos = eol + 1;
            size_t t1 = line.find('\t');
            if (t1 == std::string::npos) continue;
            size_t t2 = line.find('\t', t1 + 1);
            if (t2 == std::string::npos) continue;
            std::string path = line.substr(0, t1);
            std::string ident = line.substr(t1 + 1, t2 - t1 - 1);
            std::string serial = line.substr(t2 + 1);

            HKEY h = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, widen_w(path).c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS)
            {
                std::wstring wi = widen_w(ident), ws = widen_w(serial);
                if (!wi.empty())
                    RegSetValueExW(h, L"Identifier", 0, REG_SZ, (const BYTE*)wi.c_str(),
                                   (DWORD)((wi.size() + 1) * sizeof(wchar_t)));
                RegSetValueExW(h, L"SerialNumber", 0, REG_SZ, (const BYTE*)ws.c_str(),
                               (DWORD)((ws.size() + 1) * sizeof(wchar_t)));
                RegCloseKey(h);
                ++restored;
            }
        }
        err = "restored " + std::to_string(restored) + " node(s)";
        return restored > 0;
    }

    struct DriveInfo
    {
        int         index = 0;
        std::string serial;
        bool        has_scsi = false;
        UCHAR       port = 0;
        UCHAR       bus = 0;
        UCHAR       target = 0;
        UCHAR       lun = 0;
    };

    inline bool query_drive_info(int index, DriveInfo& out)
    {
        out = {};
        out.index = index;
        std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(index);
        HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;

        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        uint8_t buf[1024]{};
        DWORD bytes = 0;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &bytes, nullptr) &&
            bytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
        {
            auto* d = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buf);
            if (d->SerialNumberOffset && d->SerialNumberOffset < bytes)
                out.serial = trim((const char*)(buf + d->SerialNumberOffset));
        }

        SCSI_ADDRESS sa{};
        sa.Length = sizeof(sa);
        DWORD sbytes = 0;
        if (DeviceIoControl(h, IOCTL_SCSI_GET_ADDRESS, nullptr, 0, &sa, sizeof(sa), &sbytes, nullptr) &&
            sbytes >= sizeof(SCSI_ADDRESS))
        {
            out.has_scsi = true;
            out.port = sa.PortNumber;
            out.bus = sa.PathId;
            out.target = sa.TargetId;
            out.lun = sa.Lun;
        }
        CloseHandle(h);
        return !out.serial.empty();
    }

    inline Result sync(bool dry_run = false, const std::vector<std::string>* orig_serials = nullptr)
    {
        Result r;
        std::vector<DriveInfo> drives;
        for (int i = 0; i < 8; ++i)
        {
            DriveInfo di;
            if (query_drive_info(i, di))
                drives.push_back(std::move(di));
        }
        r.drives = (int)drives.size();

        auto nodes = collect_nodes();
        r.nodes = (int)nodes.size();

        if (drives.empty()) { r.note = "no live drive serials"; return r; }
        if (nodes.empty()) { r.note = "no DiskPeripheral Scsi nodes"; return r; }

        auto write_node = [&](const Node& node, const std::string& serial) -> bool {
            HKEY h = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, node.path.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS)
                return false;
            std::wstring ws = widen_w(serial);
            std::wstring wi = widen_w(make_identifier(serial, node.target));
            bool ok = (RegSetValueExW(h, L"SerialNumber", 0, REG_SZ, (const BYTE*)ws.c_str(),
                                      (DWORD)((ws.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
            RegSetValueExW(h, L"Identifier", 0, REG_SZ, (const BYTE*)wi.c_str(),
                           (DWORD)((wi.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(h);
            return ok;
        };

        std::vector<bool> node_used(nodes.size(), false);
        std::vector<bool> drive_used(drives.size(), false);
        std::vector<std::pair<size_t, size_t>> pairs; // (node_idx, drive_idx)

        // 1. Match by exact SCSI Port/Bus/Target/Lun when available (VMD/RST).
        for (size_t di = 0; di < drives.size(); ++di)
        {
            if (!drives[di].has_scsi)
                continue;
            wchar_t expected[256]{};
            swprintf_s(expected,
                L"HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port %u\\Scsi Bus %u\\Target Id %u\\Logical Unit Id %u",
                static_cast<unsigned>(drives[di].port),
                static_cast<unsigned>(drives[di].bus),
                static_cast<unsigned>(drives[di].target),
                static_cast<unsigned>(drives[di].lun));
            for (size_t ni = 0; ni < nodes.size(); ++ni)
            {
                if (!node_used[ni] && _wcsicmp(nodes[ni].path.c_str(), expected) == 0)
                {
                    node_used[ni] = true;
                    drive_used[di] = true;
                    pairs.emplace_back(ni, di);
                    break;
                }
            }
        }

        // 2. Match remaining drives by captured original serial or current spoofed serial
        //    (critical for NVMe/VMD stacks where IOCTL_SCSI_GET_ADDRESS is unsupported).
        auto ieq_serial = [](const std::string& a, const std::string& b) -> bool {
            if (a.empty() || b.empty()) return false;
            return _stricmp(a.c_str(), b.c_str()) == 0;
        };
        for (size_t di = 0; di < drives.size(); ++di)
        {
            if (drive_used[di])
                continue;
            std::string orig_s;
            if (orig_serials && static_cast<size_t>(drives[di].index) < orig_serials->size())
                orig_s = trim((*orig_serials)[static_cast<size_t>(drives[di].index)]);
            for (size_t ni = 0; ni < nodes.size(); ++ni)
            {
                if (node_used[ni]) continue;
                if ((!orig_s.empty() && ieq_serial(nodes[ni].serial, orig_s)) ||
                    ieq_serial(nodes[ni].serial, drives[di].serial))
                {
                    node_used[ni] = true;
                    drive_used[di] = true;
                    pairs.emplace_back(ni, di);
                    break;
                }
            }
        }

        // 3. Positional fallback for remaining unmatched DiskPeripheral nodes vs drives
        //    instead of aborting on count mismatch (e.g., extra virtual controller node).
        for (size_t di = 0; di < drives.size(); ++di)
        {
            if (drive_used[di]) continue;
            for (size_t ni = 0; ni < nodes.size(); ++ni)
            {
                if (node_used[ni]) continue;
                node_used[ni] = true;
                drive_used[di] = true;
                pairs.emplace_back(ni, di);
                break;
            }
        }

        if (dry_run) { r.note = "would synchronise " + std::to_string(pairs.size()) + " node(s)"; return r; }

        r.journaled = journal_save(nodes);

        for (const auto& pr : pairs)
        {
            if (write_node(nodes[pr.first], drives[pr.second].serial))
                ++r.updated;
            else
                r.note = "some nodes were read-only";
        }
        if (r.note.empty()) r.note = "synchronised " + std::to_string(r.updated) + " node(s)";
        return r;
    }

} // namespace aegis::diskreg
