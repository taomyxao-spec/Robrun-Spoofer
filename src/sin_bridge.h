#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>
#include <Windows.h>
#include <winternl.h>
#include "sin_mapper.h"

namespace aegis::sin_bridge
{
    struct SmbiosSnapshot
    {
        std::string system_serial;
        std::string baseboard_serial;
        std::string chassis_serial;
        std::vector<std::string> dimm_serials;
    };

    struct StealthKernelResult
    {
        bool ok = false;
        bool updated_existing_disk_hook = false;
        bool smbios_ok = false;
        int ndis_macs_patched = 0;
        bool piddb_and_ci_cleaned = false;
        NTSTATUS master_status = 0;
        NTSTATUS hwid_status = 0;
        SmbiosSnapshot smbios;
        std::string trace_detail;
        std::string error;
    };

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
        const std::function<void(const std::string&)>& on_log = {});

    int patch_ndis_macs_only(
        const aegis::sin::KernelOffsets& k_off,
        const aegis::sin::NdisOffsets& ndis_off,
        const std::vector<aegis::sin::NdisAdapterTarget>& mac_targets,
        std::string& out_error);
}
