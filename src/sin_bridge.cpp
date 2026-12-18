#include "sin_bridge.h"
#include "sin_mapper.h"
#include "hwid_corpus.hpp"
#include "obf.hpp"

#include <Windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <cstdio>
#include <cstring>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_UNSUCCESSFUL
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001L)
#endif
#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

namespace aegis::sin_bridge
{
    namespace
    {
        std::string StatusString(NTSTATUS status)
        {
            char buffer[24]{};
            std::snprintf(buffer, sizeof(buffer), "0x%08lX", static_cast<unsigned long>(status));
            return buffer;
        }
    }

    bool map_stealth_kernel(
        const uint8_t* disk_pe,
        size_t disk_size,
        const SPOOF_PROFILE& profile,
        const aegis::sin::KernelOffsets& k_off,
        const aegis::sin::NdisOffsets& ndis_off,
        const std::vector<aegis::sin::NdisAdapterTarget>& mac_targets,
        bool spoof_smbios,
        bool map_hwid_spoofer,
        const uint8_t* hwid_pe,
        size_t hwid_size,
        StealthKernelResult& out,
        const std::function<void(const std::string&)>& on_log)
    {
        auto step_log = [&](const std::string& msg) {
            if (on_log) on_log(msg);
        };
        out = {};
        out.master_status = STATUS_UNSUCCESSFUL;
        out.hwid_status = STATUS_SUCCESS;
        bool disk_ok = true;

        step_log("[*]   Phase 3.1: Initializing SinMapper physmem provider...");
        aegis::sin::Mapper mapper;
        mapper.SetKernelOffsets(k_off);
        if (!mapper.Initialize())
        {
            out.error = mapper.LastError();
            return false;
        }

        if (disk_pe && disk_size > 0)
        {
            step_log("[*]   Phase 3.2: Mapping/updating stealth disk filter...");
            STEALTH_DISK_ARGS args{};
            args.Profile = profile;
            args.Profile.Active = 1;

            for (DWORD d = 0; d < SPOOF_MAX_DISK; ++d)
            {
                wchar_t pbuf[32]{};
                std::swprintf(pbuf, 32, L"\\\\.\\PhysicalDrive%u", d);
                HANDLE hd = CreateFileW(pbuf, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (hd == INVALID_HANDLE_VALUE)
                    continue;
                {
                    STORAGE_PROPERTY_QUERY qs{};
                    qs.PropertyId = StorageDeviceProperty;
                    qs.QueryType = PropertyStandardQuery;
                    uint8_t dbuf[1024]{};
                    DWORD dgot = 0;
                    if (DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &qs, sizeof(qs), dbuf, sizeof(dbuf), &dgot, nullptr) &&
                        dgot >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
                    {
                        const auto* ddesc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(dbuf);
                        if (ddesc->SerialNumberOffset != 0 && ddesc->SerialNumberOffset < dgot)
                        {
                            const char* raw = reinterpret_cast<const char*>(dbuf + ddesc->SerialNumberOffset);
                            size_t maxlen = dgot - ddesc->SerialNumberOffset;
                            size_t slen = 0;
                            while (slen < maxlen && slen < SPOOF_STR_LEN - 1 && raw[slen] != '\0') ++slen;
                            while (slen > 0 && (raw[slen - 1] == ' ' || raw[slen - 1] == '\t')) --slen;
                            size_t beg = 0;
                            while (beg < slen && (raw[beg] == ' ' || raw[beg] == '\t')) ++beg;
                            if (slen > beg && (slen - beg) >= 6)
                            {
                                size_t clen = slen - beg;
                                std::memcpy(args.DiskOrigSerial[d], raw + beg, clen);
                                args.DiskOrigSerial[d][clen] = '\0';
                            }
                        }
                    }
                }
                STORAGE_PROPERTY_QUERY q{};
                q.PropertyId = StorageDeviceIdProperty;
                q.QueryType = PropertyStandardQuery;
                uint8_t idbuf[1024]{};
                DWORD got = 0;
                if (DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), idbuf, sizeof(idbuf), &got, nullptr) &&
                    got >= sizeof(STORAGE_DEVICE_ID_DESCRIPTOR))
                {
                    const auto* desc = reinterpret_cast<const STORAGE_DEVICE_ID_DESCRIPTOR*>(idbuf);
                    const ULONG cnt = desc->NumberOfIdentifiers;
                    DWORD off = FIELD_OFFSET(STORAGE_DEVICE_ID_DESCRIPTOR, Identifiers);
                    const uint8_t* best_ptr = nullptr;
                    USHORT best_len = 0;
                    int best_score = -1;
                    uint8_t parsed_eui[16]{};
                    USHORT parsed_eui_len = 0;
                    auto hex_nibble = [](char c) -> int {
                        if (c >= '0' && c <= '9') return c - '0';
                        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                        return -1;
                    };
                    for (ULONG idx = 0; idx < cnt && idx < 32; ++idx)
                    {
                        if (off + FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) > got)
                            break;
                        const auto* ident = reinterpret_cast<const STORAGE_IDENTIFIER*>(idbuf + off);
                        if (ident->IdentifierSize >= 8 &&
                            off + FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) + ident->IdentifierSize <= got)
                        {
                            bool non_trivial = false;
                            for (USHORT k = 1; k < ident->IdentifierSize; ++k)
                            {
                                if (ident->Identifier[k] != ident->Identifier[0])
                                {
                                    non_trivial = true;
                                    break;
                                }
                            }
                            if (non_trivial)
                            {
                                // Prefer raw binary NGUID/EUI-64/WWN bytes (Type 2/3/10) over formatted ASCII strings.
                                int score = 10;
                                if (ident->CodeSet == StorageIdCodeSetBinary &&
                                    (ident->Type == 2 || ident->Type == 3 || ident->Type == 10))
                                    score = 300;
                                else if (ident->Type != StorageIdTypeVendorId && ident->Type != 8 /*ScsiNameString*/)
                                    score = 200;
                                else if (ident->Type == 8 /*ScsiNameString*/)
                                {
                                    // If formatted as "eui.<16..32 hex chars>", decode raw binary bytes!
                                    const char* s = reinterpret_cast<const char*>(ident->Identifier);
                                    if (ident->IdentifierSize >= 20 &&
                                        (s[0] == 'e' || s[0] == 'E') &&
                                        (s[1] == 'u' || s[1] == 'U') &&
                                        (s[2] == 'i' || s[2] == 'I') && s[3] == '.')
                                    {
                                        USHORT hex_cnt = 0;
                                        while (4 + hex_cnt * 2 + 1 < ident->IdentifierSize && hex_cnt < 16)
                                        {
                                            int hi = hex_nibble(s[4 + hex_cnt * 2]);
                                            int lo = hex_nibble(s[4 + hex_cnt * 2 + 1]);
                                            if (hi < 0 || lo < 0) break;
                                            parsed_eui[hex_cnt++] = static_cast<uint8_t>((hi << 4) | lo);
                                        }
                                        if (hex_cnt >= 8 && 250 > best_score)
                                        {
                                            best_score = 250;
                                            parsed_eui_len = hex_cnt;
                                            best_ptr = parsed_eui;
                                            best_len = parsed_eui_len;
                                        }
                                    }
                                    score = 80;
                                }
                                score += (ident->IdentifierSize > 32 ? 32 : ident->IdentifierSize);
                                if (score > best_score)
                                {
                                    best_score = score;
                                    best_ptr = ident->Identifier;
                                    best_len = ident->IdentifierSize;
                                }
                            }
                        }
                        if (ident->NextOffset == 0)
                            break;
                        DWORD next = off + ident->NextOffset;
                        if (next <= off || next > got)
                            break;
                        off = next;
                    }
                    if (best_ptr && best_len >= 8)
                    {
                        UCHAR fpLen = static_cast<UCHAR>((best_len > 16) ? 16 : best_len);
                        const uint8_t* src = (best_len > 16 && best_score < 200)
                            ? (best_ptr + best_len - 16)
                            : best_ptr;
                        std::memcpy(args.DiskIdFp[d], src, fpLen);
                        args.DiskIdFpLen[d] = fpLen;
                    }
                }
                CloseHandle(hd);
            }

            NTSTATUS st = STATUS_UNSUCCESSFUL;
            bool updated = false;
            if (!mapper.MapOrUpdateStealthDisk(disk_pe, disk_size, args, &st, &updated))
            {
                // The disk hook is one vector. SMBIOS and NDIS are independent
                // dispatches through the same provider, so a disk failure must
                // not cancel them - the run reports the failure at the end.
                disk_ok = false;
                out.error = mapper.LastError();
                if (out.error.empty())
                    out.error = NYX_OBF("Bridge: stealth disk mapping failed (") + StatusString(st) + ")";
                step_log(NYX_OBF("[!] ") + out.error + NYX_OBF(" - SMBIOS/NDIS vectors continue."));
            }
            else
            {
                out.master_status = st;
                out.updated_existing_disk_hook = updated;
            }

            // If an existing hook was updated in-place, g_PendingRefresh is only processed inside
            // DiskDeviceControlHook. Flush it synchronously via an IRP that classpnp routes through
            // DispatchTable (IOCTL_DISK_GET_DRIVE_GEOMETRY) so cached descriptors & VPBs update
            // immediately before Phase 4 verification runs.
            if (updated)
            {
                for (DWORD d = 0; d < SPOOF_MAX_DISK; ++d)
                {
                    wchar_t pbuf[32]{};
                    std::swprintf(pbuf, 32, L"\\\\.\\PhysicalDrive%u", d);
                    HANDLE hd = CreateFileW(pbuf, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                    if (hd != INVALID_HANDLE_VALUE)
                    {
                        DISK_GEOMETRY geo{};
                        DWORD br = 0;
                        DeviceIoControl(hd, IOCTL_DISK_GET_DRIVE_GEOMETRY, nullptr, 0, &geo, sizeof(geo), &br, nullptr);
                        CloseHandle(hd);
                        break;
                    }
                }
            }
        }

        if (spoof_smbios && k_off.smbios_phys_rva && k_off.smbios_len_rva)
        {
            step_log("[*]   Phase 3.3: Rewriting SMBIOS firmware table...");
            aegis::sin::SmbiosSerials sm{};
            aegis::sin::SmbiosIdentity identity{};
            const aegis::sin::SmbiosIdentity* identity_ptr = nullptr;

            if (profile.IdentityValid)
            {
                identity.bios_vendor = profile.BiosVendor;
                identity.bios_version = profile.BiosVersion;
                identity.bios_date = profile.BiosDate;
                identity.sys_mfg = profile.SysMfg;
                identity.sys_product = profile.SysProduct;
                identity.sys_version = profile.SysVersion;
                identity.sys_family = profile.SysFamily;
                identity.sys_sku = profile.SysSku;
                identity.board_mfg = profile.BoardMfg;
                identity.board_product = profile.BoardProduct;
                identity.board_version = profile.SysVersion;
                identity.board_asset = profile.ChassisAsset;
                identity.sys_serial = profile.SmbiosSystemSerial;
                identity.board_serial = profile.SmbiosBaseboardSerial;
                identity.chassis_serial = profile.SmbiosChassisSerial;
                identity.chassis_asset = profile.ChassisAsset;

                char uuid[40]{};
                size_t n = 0;
                while (profile.Uuid[n] && n + 1 < sizeof(uuid))
                {
                    uuid[n] = static_cast<char>(profile.Uuid[n]);
                    ++n;
                }
                identity.uuid.assign(uuid, n);

                // Firmware on this class of board reports no memory subsystem at
                // all. Without a Type 17 the DIMM serials have nowhere to live and
                // Win32_PhysicalMemory stays empty, so the table gains them, matching
                // DDR4 vs DDR5 to the board family.
                const bool use_ddr4 = hwid_corpus::IsDdr4BoardName(identity.board_product);
                identity.dimm_manufacturer = "Samsung";
                identity.dimm_is_ddr4 = use_ddr4;
                identity.dimm_part = use_ddr4 ? "M378A2K43CB1-CTD" : "M323R2GA3BB0-CQK";
                identity.dimm_count = 2;

                identity_ptr = &identity;
            }

            if (mapper.SpoofSmbios(k_off.smbios_phys_rva, k_off.smbios_len_rva, &sm, identity_ptr))
            {
                out.smbios_ok = true;
                out.smbios.system_serial = std::move(sm.system_serial);
                out.smbios.baseboard_serial = std::move(sm.baseboard_serial);
                out.smbios.chassis_serial = std::move(sm.chassis_serial);
                out.smbios.dimm_serials = std::move(sm.dimm_serials);
            }
        }

        if (!mac_targets.empty())
        {
            step_log("[*]   Phase 3.4: Patching NDIS miniport MACs...");
            out.ndis_macs_patched = mapper.SpoofNdisMacs(ndis_off, mac_targets);
        }

        if (map_hwid_spoofer && hwid_pe && hwid_size > 0)
        {
            NTSTATUS hst = STATUS_UNSUCCESSFUL;
            const ULONG64 base = mapper.MapDriver(
                hwid_pe, hwid_size, 0, 0, true, false, nullptr, &hst);
            out.hwid_status = hst;
            if (!base || !NT_SUCCESS(hst))
            {
                out.error = mapper.LastError();
                if (out.error.empty())
                    out.error = NYX_OBF("Bridge: secondary kernel pass failed (") + StatusString(hst) + ")";
                mapper.CleanMapperTraces(&out.trace_detail);
                mapper.Shutdown();
                return false;
            }
        }

        step_log("[*]   Phase 3.5: Cleaning mapper traces (PiDDB/CI/MmUnloadedDrivers)...");
        out.piddb_and_ci_cleaned = mapper.CleanMapperTraces(&out.trace_detail);
        step_log("[*]   Phase 3.6: Shutting down SinMapper physmem provider...");
        mapper.Shutdown();
        if (disk_ok)
        {
            for (int d = 0; d < 8; ++d)
            {
                char dev_path[32]{};
                std::snprintf(dev_path, sizeof(dev_path), "\\\\.\\PhysicalDrive%d", d);
                HANDLE hDev = CreateFileA(dev_path, FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (hDev != INVALID_HANDLE_VALUE)
                {
                    DISK_GEOMETRY geom{};
                    DWORD br = 0;
                    DeviceIoControl(hDev, IOCTL_DISK_GET_DRIVE_GEOMETRY, nullptr, 0, &geom, sizeof(geom), &br, nullptr);
                    CloseHandle(hDev);
                    break;
                }
            }
        }
        out.ok = disk_ok;
        return disk_ok;
    }

    int patch_ndis_macs_only(
        const aegis::sin::KernelOffsets& k_off,
        const aegis::sin::NdisOffsets& ndis_off,
        const std::vector<aegis::sin::NdisAdapterTarget>& mac_targets,
        std::string& out_error)
    {
        out_error.clear();
        if (mac_targets.empty())
            return 0;
        if (!ndis_off.miniport_list_rva)
        {
            out_error = NYX_OBF("ndis miniport list unresolved (miniport_list_rva=0)");
            return 0;
        }

        aegis::sin::Mapper mapper;
        mapper.SetKernelOffsets(k_off);
        if (!mapper.Initialize())
        {
            out_error = mapper.LastError();
            return 0;
        }

        const int patched = mapper.SpoofNdisMacs(ndis_off, mac_targets);
        std::string detail;
        mapper.CleanMapperTraces(&detail);
        mapper.Shutdown();
        return patched;
    }
}
