#pragma once

#include <Windows.h>
#include <winternl.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include "../vendor/fav/include/spoofer.h"
#include "smbios_table.hpp"

namespace aegis::sin
{
    using MapCallback = bool(*)(ULONG64* param1, ULONG64* param2,
        ULONG64 allocation_ptr, ULONG64 allocation_size);

    struct SmbiosSerials
    {
        std::string system_serial;
        std::string baseboard_serial;
        std::string chassis_serial;
        std::vector<std::string> dimm_serials;
    };

    // Complete firmware identity written into the physical SMBIOS table in one
    // pass. Defined in smbios_table.hpp so the rewrite can be tested without a
    // driver against a real table.
    using SmbiosIdentity = aegis::smbios::Identity;

    struct KernelOffsets
    {
        uint32_t smbios_phys_rva = 0;
        uint32_t smbios_len_rva = 0;
        uint32_t piddb_lock_rva = 0;
        uint32_t piddb_table_rva = 0;
        uint32_t mm_alloc_indep_rva = 0;
        uint32_t mm_free_indep_rva = 0;
        uint32_t mm_unloaded_drivers_rva = 0;
        uint32_t mm_last_unloaded_rva = 0;
        uint32_t ci_hash_bucket_rva = 0;
        uint32_t ci_hash_lock_rva = 0;
        uint32_t piddb_list_off = 0x00;
        uint32_t piddb_name_off = 0x10;
        uint32_t piddb_stamp_off = 0x20;
        uint32_t drv_dev_obj_off = 0x08;
        uint32_t dev_next_off = 0x10;
        uint32_t dev_ext_off = 0x40;
        uint32_t dev_type_off = 0x48;
        uint32_t common_drv_ext_off = 0x020;
        uint32_t common_part0_off = 0x018;
        uint32_t common_dispatch_off = 0x1C0;
        uint32_t fdo_dev_desc_off = 0x208;
        uint32_t class_major_off = 0x1B8;
    };

    struct NdisOffsets
    {
        uint32_t miniport_list_rva = 0;
        uint32_t next_global_off = 0xf08;
        uint32_t if_block_off = 0xfc8;
        uint32_t eth_db_off = 0x190;
        uint32_t gen_attr_off = 0xa98;
        uint32_t ctx_off = 0x018;
        uint32_t if_guid_off = 0x21c;
        uint32_t if_conn_off = 0x22c;
        uint32_t if_curr_mac_off = 0x464;
        uint32_t if_perm_mac_off = 0x486;
        uint32_t xfilter_addr_off = 0x150;
        uint32_t attr_perm_mac_off = 0x05e;
        uint32_t attr_curr_mac_off = 0x07e;
    };

    struct NdisAdapterTarget
    {
        GUID interface_guid{};
        uint8_t mac[6]{};
        uint8_t orig_perm_mac[6]{};
        bool has_orig_perm_mac = false;
    };

    class Mapper
    {
    public:
        Mapper();
        ~Mapper();
        Mapper(const Mapper&) = delete;
        Mapper& operator=(const Mapper&) = delete;

        bool Initialize();
        void Shutdown();
        void SetKernelOffsets(const KernelOffsets& offsets);
        const std::string& VulnerableKey() const;

        ULONG64 MapDriver(const BYTE* data, size_t data_size,
            ULONG64 param1 = 0, ULONG64 param2 = 0,
            bool free_after_call = false,
            bool pass_allocation_as_first_param = false,
            MapCallback callback = nullptr, NTSTATUS* exit_code = nullptr);

        ULONG64 AllocateArguments(const void* data, size_t size);
        void FreeArguments(ULONG64 address, size_t size);
        ULONG64 NtoskrnlBase() const;
        bool ReadKernelMemory(ULONG64 address, void* dst, size_t size);
        bool WriteKernelMemory(ULONG64 address, const void* src, size_t size);

        bool MapOrUpdateStealthDisk(const BYTE* pe, size_t pe_size,
            STEALTH_DISK_ARGS& args, NTSTATUS* exit_code, bool* out_updated_existing);

        bool SpoofSmbios(uint32_t smbios_phys_rva, uint32_t smbios_len_rva, SmbiosSerials* out_serials = nullptr,
            const SmbiosIdentity* identity = nullptr);
        int SpoofNdisMacs(const NdisOffsets& off, const std::vector<NdisAdapterTarget>& targets);
        bool CleanMapperTraces(std::string* out_detail = nullptr);

        const std::string& LastError() const;

    private:
        struct Impl;
        Impl* impl_;
    };
}
