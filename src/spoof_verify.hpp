// spoof_verify.hpp — post-apply cross-path verification
//
// The failure mode that burns people is not "the spoof did not apply". It is
// "the spoof applied to three of the four paths EAC reads". EAC does not read
// a disk serial once; it reads it through STORAGE_QUERY_PROPERTY, SMART and
// ATA PASS-THROUGH and compares them. If one path still returns the real
// drive and the others return the fake one, the mismatch itself is the signal.
//
// This module re-reads each identifier through every path the OS offers and
// reports whether they agree. Run it AFTER the spoof and BEFORE the launcher.
//
// Deliberately winsock-free: every check below is registry, firmware table or
// IOCTL based, so this header can be included from any translation unit whose
// include order is already settled.
#pragma once

#include <Windows.h>
#include <winioctl.h>
#include <ntddscsi.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "ram_spoof.hpp"
#include "identity_coherence.hpp"

namespace aegis::verify
{
    struct Check
    {
        std::string name;
        std::string detail;
        bool        ok = false;
        bool        applicable = true;
    };

    inline std::string trim(std::string s)
    {
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' ||
                              s.back() == '\n' || s.back() == '\0')) s.pop_back();
        size_t i = 0;
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
        return s.substr(i);
    }

    // ATA PASS-THROUGH is laid out identically in every Windows SDK that ships it.
    #pragma pack(push, 8)
    struct AtaPassThrough
    {
        USHORT  Length;
        USHORT  AtaFlags;
        UCHAR   PathId;
        UCHAR   TargetId;
        UCHAR   Lun;
        UCHAR   ReservedAsUchar;
        ULONG   DataTransferLength;
        ULONG   TimeOutValue;
        ULONG   ReservedAsUlong;
        ULONG_PTR DataBufferOffset;
        UCHAR   PreviousTaskFile[8];
        UCHAR   CurrentTaskFile[8];
    };
    #pragma pack(pop)

    static const DWORD kIoctlAtaPassThrough =
        CTL_CODE(IOCTL_SCSI_BASE, 0x040b, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);

    // --- per-path disk serial ----------------------------------------------
    inline std::string serial_storage_query(HANDLE h)
    {
        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        uint8_t buf[2048]{};
        DWORD bytes = 0;
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &bytes, nullptr))
            return std::string();
        if (bytes < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return std::string();
        auto* d = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buf);
        if (!d->SerialNumberOffset || d->SerialNumberOffset >= bytes) return std::string();
        return trim((const char*)(buf + d->SerialNumberOffset));
    }

    inline std::string serial_smart(HANDLE h)
    {
        std::vector<uint8_t> buf(FIELD_OFFSET(SENDCMDOUTPARAMS, bBuffer) + 512, 0);
        SENDCMDINPARAMS in{};
        in.irDriveRegs.bCommandReg = 0xEC; // IDENTIFY DEVICE
        in.irDriveRegs.bDriveHeadReg = 0xA0;
        in.irDriveRegs.bSectorCountReg = 1;
        in.irDriveRegs.bSectorNumberReg = 1;
        in.cBufferSize = 512;
        DWORD bytes = 0;
        if (!DeviceIoControl(h, SMART_RCV_DRIVE_DATA, &in, sizeof(in) - 1,
                buf.data(), (DWORD)buf.size(), &bytes, nullptr))
            return std::string();
        if (bytes < FIELD_OFFSET(SENDCMDOUTPARAMS, bBuffer) + 40) return std::string();
        auto* out = reinterpret_cast<SENDCMDOUTPARAMS*>(buf.data());
        // ATA IDENTIFY words 10-19, byte-swapped within each word.
        char raw[21]{};
        for (int i = 0; i < 20; i += 2)
        {
            raw[i]     = (char)out->bBuffer[20 + i + 1];
            raw[i + 1] = (char)out->bBuffer[20 + i];
        }
        return trim(raw);
    }

    inline std::string serial_ata_passthrough(HANDLE h)
    {
        struct { AtaPassThrough p; uint8_t data[512]; } buf{};
        buf.p.Length = sizeof(AtaPassThrough);
        buf.p.AtaFlags = 0x02; // ATA_FLAGS_DATA_IN
        buf.p.DataTransferLength = 512;
        buf.p.TimeOutValue = 10;
        buf.p.DataBufferOffset = sizeof(AtaPassThrough);
        buf.p.CurrentTaskFile[6] = 0xEC;

        DWORD bytes = 0;
        if (!DeviceIoControl(h, kIoctlAtaPassThrough, &buf, sizeof(buf), &buf, sizeof(buf), &bytes, nullptr))
            return std::string();
        if (bytes < sizeof(AtaPassThrough) + 40) return std::string();

        char raw[21]{};
        for (int i = 0; i < 20; i += 2)
        {
            raw[i]     = (char)buf.data[20 + i + 1];
            raw[i + 1] = (char)buf.data[20 + i];
        }
        return trim(raw);
    }

    inline std::string serial_nvme_protocol(HANDLE h)
    {
        const DWORD total = FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters) +
                            sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) + 4096;
        std::vector<uint8_t> buf(total, 0);
        auto* q = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(buf.data());
        q->PropertyId = StorageDeviceProtocolSpecificProperty;
        q->QueryType = PropertyStandardQuery;
        auto* psd = reinterpret_cast<STORAGE_PROTOCOL_SPECIFIC_DATA*>(q->AdditionalParameters);
        psd->ProtocolType = ProtocolTypeNvme;
        psd->DataType = 1; // NVMeDataTypeIdentify
        psd->ProtocolDataRequestValue = 1; // CNS = 1 Controller
        psd->ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
        psd->ProtocolDataLength = 4096;

        DWORD bytes = 0;
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, buf.data(), total,
                buf.data(), total, &bytes, nullptr))
            return std::string();
        if (bytes < sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR) + 24)
            return std::string();
        auto* desc = reinterpret_cast<STORAGE_PROTOCOL_DATA_DESCRIPTOR*>(buf.data());
        const size_t baseOff = FIELD_OFFSET(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
        const size_t relOff = desc->ProtocolSpecificData.ProtocolDataOffset;
        if (relOff < sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) || baseOff + relOff + 24 > bytes)
            return std::string();
        const char* sn = reinterpret_cast<const char*>(buf.data() + baseOff + relOff + 4);
        return trim(std::string(sn, 20));
    }

    // --- checks -------------------------------------------------------------
    inline Check disk_uniformity()
    {
        Check c; c.name = "Disk serial / multi-path agreement";
        int drives = 0;
        std::string firstMismatch;

        for (int i = 0; i < 8; ++i)
        {
            std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(i);
            HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (h == INVALID_HANDLE_VALUE) continue;
            ++drives;

            std::string a = serial_storage_query(h);
            std::string b = serial_smart(h);
            std::string d = serial_ata_passthrough(h);
            std::string n = serial_nvme_protocol(h);
            CloseHandle(h);

            // Compare only the paths that actually answered. A path that does
            // not respond (NVMe to ATA IDENTIFY) is not a disagreement.
            std::vector<std::string> seen;
            if (!a.empty()) seen.push_back(a);
            if (!b.empty()) seen.push_back(b);
            if (!d.empty()) seen.push_back(d);
            if (!n.empty()) seen.push_back(n);
            if (seen.size() < 2) continue;

            for (size_t k = 1; k < seen.size(); ++k)
            {
                bool match = (seen[k] == seen[0]);
                // NVMe Identify Controller SN is strictly 20 bytes while StorageDeviceProperty
                // can expose a 40-char IEEE EUI-64/NGUID serial; compare the 20-char prefix cleanly.
                if (!match && (seen[0].size() > 20 || seen[k].size() > 20))
                {
                    match = (trim(seen[0].substr(0, 20)) == trim(seen[k].substr(0, 20)));
                }
                if (!match)
                {
                    firstMismatch = "PhysicalDrive" + std::to_string(i) +
                                    ": '" + seen[0] + "' vs '" + seen[k] + "'";
                    break;
                }
            }
            if (!firstMismatch.empty()) break;
        }

        if (drives == 0)
        {
            c.applicable = false;
            c.detail = "no physical drives opened (run elevated)";
            return c;
        }
        c.ok = firstMismatch.empty();
        c.detail = c.ok ? (std::to_string(drives) + " drive(s), all answering paths agree")
                        : ("SPLIT: " + firstMismatch);
        return c;
    }

    // A registry NetworkAddress changes OID_802_3_CURRENT_ADDRESS only. The
    // permanent address EAC reads comes back unchanged, so a registry-only MAC
    // spoof leaves a guaranteed split. Flag it rather than call it a pass.
    inline Check mac_consistency()
    {
        Check c; c.name = "MAC / permanent vs current";

        const wchar_t* kClass =
            L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";

        HKEY hRoot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kClass, 0, KEY_READ, &hRoot) != ERROR_SUCCESS)
        {
            c.applicable = false; c.detail = "NIC class key unreadable"; return c;
        }

        int adapters = 0, overrides = 0;
        std::string detail;
        wchar_t sub[256]; DWORD slen = 256; int idx = 0;
        while (RegEnumKeyExW(hRoot, idx++, sub, &slen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
        {
            std::wstring full = std::wstring(kClass) + L"\\" + sub;
            std::string addr = aegis::coherence::upper(
                aegis::coherence::reg_str(HKEY_LOCAL_MACHINE, full.c_str(), L"NetworkAddress"));
            if (!addr.empty())
            {
                ++adapters;
                if (addr.size() == 12 && aegis::coherence::all_hex(addr, 12))
                {
                    ++overrides;
                    detail = "registry NetworkAddress set (" + addr +
                             ") - changes current only, permanent unchanged";
                }
                else
                {
                    detail = "NetworkAddress present but malformed";
                    ++overrides;
                }
            }
            slen = 256;
        }
        RegCloseKey(hRoot);

        c.ok = (overrides == 0);
        if (adapters == 0 && overrides == 0)
            c.detail = "no software MAC override; permanent address reads as burned in";
        else
            c.detail = detail;
        return c;
    }

    inline Check ram_mirror()
    {
        Check c; c.name = "RAM / firmware vs WMI mirror";
        auto lines = aegis::ram::audit();
        bool split = false;
        std::string detail;
        for (const auto& l : lines)
        {
            if (l.find("SPLIT-BRAIN") != std::string::npos) { split = true; detail = l; break; }
        }
        c.ok = !split;
        c.detail = split ? detail : (lines.empty() ? "no Type 17 data" : "Type 17 sources agree");
        if (lines.empty()) c.applicable = false;
        return c;
    }

    inline Check edid_valid()
    {
        Check c; c.name = "EDID / checksum valid";
        HKEY hRoot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY", 0, KEY_READ, &hRoot) != ERROR_SUCCESS)
        { c.applicable = false; c.detail = "enum key unreadable"; return c; }

        // The reason is kept from the first *failing* block. Reusing one buffer
        // meant a later valid block cleared it, which is why a real failure was
        // reported with an empty explanation.
        int good = 0, bad = 0; std::string why, first_bad; std::wstring first_bad_name;
        wchar_t mon[256]; DWORD mlen = 256; int idx = 0;
        while (RegEnumKeyExW(hRoot, idx++, mon, &mlen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
        {
            HKEY hMon = nullptr;
            if (RegOpenKeyExW(hRoot, mon, 0, KEY_READ, &hMon) == ERROR_SUCCESS)
            {
                wchar_t inst[256]; DWORD jdx = 0, ilen = 256;
                while (RegEnumKeyExW(hMon, jdx++, inst, &ilen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
                {
                    std::wstring sub = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\") +
                                       mon + L"\\" + inst + L"\\Device Parameters";
                    auto edid = aegis::coherence::reg_bin(HKEY_LOCAL_MACHINE, sub.c_str(), L"EDID");
                    if (edid.size() >= 128)
                    {
                        // Skip Windows dummy/non-PnP entries that lack a real EDID header.
                        if (edid[0] != 0x00 || edid[1] != 0xFF || edid[2] != 0xFF || edid[3] != 0xFF ||
                            edid[4] != 0xFF || edid[5] != 0xFF || edid[6] != 0xFF || edid[7] != 0x00)
                        {
                            ilen = 256;
                            continue;
                        }
                        why.clear();
                        if (aegis::coherence::valid_edid(edid, why))
                        {
                            ++good;
                        }
                        else
                        {
                            ++bad;
                            if (first_bad.empty())
                            {
                                first_bad = why;
                                first_bad_name = inst;
                            }
                        }
                    }
                    ilen = 256;
                }
                RegCloseKey(hMon);
            }
            mlen = 256;
        }
        RegCloseKey(hRoot);

        if (good + bad == 0) { c.applicable = false; c.detail = "no EDID values"; return c; }
        c.ok = (bad == 0);
        c.detail = std::to_string(good) + " valid, " + std::to_string(bad) + " invalid";
        if (bad)
        {
            c.detail += " (" + first_bad;
            if (!first_bad_name.empty())
                c.detail += " on " + std::string(first_bad_name.begin(), first_bad_name.end());
            c.detail += ")";
        }
        return c;
    }

    inline std::vector<Check> run_all()
    {
        return { disk_uniformity(), mac_consistency(), ram_mirror(), edid_valid() };
    }

    inline bool all_ok(const std::vector<Check>& v)
    {
        for (const auto& c : v) if (c.applicable && !c.ok) return false;
        return true;
    }
}
