#include "sin_mapper.h"
#include <random>
#include "obf.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <unordered_set>
#include <vector>

#include <bcrypt.h>
#include "vdm_ctx/vdm_ctx.hpp"
#include "drv_image/drv_image.hpp"

namespace
{
    ULONG RandomPoolTag()
    {
        static constexpr char kTagChars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        uint8_t rnd[4]{};
        BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        ULONG tag = 0;
        for (int i = 0; i < 4; ++i)
            tag |= (static_cast<ULONG>(kTagChars[rnd[i] % (sizeof(kTagChars) - 1)]) << (i * 8));
        return tag;
    }

    uint8_t CryptoRandByte()
    {
        uint8_t b = 0;
        BCryptGenRandom(nullptr, &b, 1, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        return b;
    }

    struct PageEntry
    {
        std::uintptr_t address;
        std::uint64_t original;
    };

    std::string HexStatus(NTSTATUS status)
    {
        char buffer[24]{};
        std::snprintf(buffer, sizeof(buffer), "0x%08lX",
            static_cast<unsigned long>(status));
        return buffer;
    }

    std::wstring ToWideAscii(const std::string& s)
    {
        std::wstring w;
        w.reserve(s.size());
        for (unsigned char c : s)
            w.push_back(static_cast<wchar_t>(c));
        return w;
    }

    bool ContainsInsensitiveW(const std::wstring& hay, const std::wstring& needle)
    {
        if (needle.empty() || hay.size() < needle.size())
            return false;
        for (size_t i = 0; i + needle.size() <= hay.size(); ++i)
        {
            bool match = true;
            for (size_t j = 0; j < needle.size(); ++j)
            {
                if (towlower(hay[i + j]) != towlower(needle[j]))
                {
                    match = false;
                    break;
                }
            }
            if (match)
                return true;
        }
        return false;
    }

    bool IsKernelPtr(std::uintptr_t p)
    {
        return p >= 0xFFFF800000000000ULL;
    }

    uint32_t RvaToRaw(const BYTE* pe, PIMAGE_NT_HEADERS64 nt, uint32_t rva)
    {
        (void)pe;
        const auto sections = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            const uint32_t va = sections[i].VirtualAddress;
            const uint32_t span = (std::max)(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
            if (rva >= va && rva < va + span)
                return sections[i].PointerToRawData + (rva - va);
        }
        return 0;
    }

    uint32_t FindPeExportRva(const BYTE* pe, size_t size, PIMAGE_NT_HEADERS64 nt, const char* target_name)
    {
        const auto& exp_dir_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!exp_dir_entry.VirtualAddress || !exp_dir_entry.Size)
            return 0;
        const uint32_t exp_raw = RvaToRaw(pe, nt, exp_dir_entry.VirtualAddress);
        if (!exp_raw || exp_raw + sizeof(IMAGE_EXPORT_DIRECTORY) > size)
            return 0;
        const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(pe + exp_raw);
        const uint32_t names_raw = RvaToRaw(pe, nt, exp->AddressOfNames);
        const uint32_t ords_raw = RvaToRaw(pe, nt, exp->AddressOfNameOrdinals);
        const uint32_t funcs_raw = RvaToRaw(pe, nt, exp->AddressOfFunctions);
        if (!names_raw || !ords_raw || !funcs_raw)
            return 0;
        if (names_raw + exp->NumberOfNames * sizeof(uint32_t) > size ||
            ords_raw + exp->NumberOfNames * sizeof(uint16_t) > size ||
            funcs_raw + exp->NumberOfFunctions * sizeof(uint32_t) > size)
            return 0;

        const auto* names = reinterpret_cast<const uint32_t*>(pe + names_raw);
        const auto* ords = reinterpret_cast<const uint16_t*>(pe + ords_raw);
        const auto* funcs = reinterpret_cast<const uint32_t*>(pe + funcs_raw);

        for (DWORD i = 0; i < exp->NumberOfNames; ++i)
        {
            const uint32_t name_raw = RvaToRaw(pe, nt, names[i]);
            if (!name_raw || name_raw >= size)
                continue;
            const char* fn_name = reinterpret_cast<const char*>(pe + name_raw);
            if (strncmp(fn_name, target_name, size - name_raw) == 0)
            {
                const uint16_t ord = ords[i];
                if (ord < exp->NumberOfFunctions)
                    return funcs[ord];
            }
        }
        return 0;
    }

    bool IsSmbiosPlaceholder(const char* s, size_t len)
    {
        std::string trimmed;
        for (size_t i = 0; i < len; ++i)
        {
            unsigned char c = static_cast<unsigned char>(s[i]);
            if (c != ' ' && c != '\t')
                trimmed.push_back(static_cast<char>(std::tolower(c)));
        }
        if (trimmed.empty())
            return true;

        bool all_same = true;
        for (size_t i = 1; i < trimmed.size(); ++i)
        {
            if (trimmed[i] != trimmed[0])
            {
                all_same = false;
                break;
            }
        }
        if (all_same && (trimmed[0] == '0' || trimmed[0] == 'f' || trimmed[0] == 'x' || trimmed[0] == '-'))
            return true;

        static const char* kPlaceholders[] = {
            "defaultstring",
            "tobefilledbyo.e.m.",
            "tobefilledbyoem",
            "unknown",
            "none",
            "n/a",
            "na",
            "notapplicable",
            "notspecified",
            "systemserialnumber",
            "chassisserialnumber",
            "baseboardserialnumber",
            "mbserialnumber",
            "[empty]",
            "undefined",
            "123456789",
            "nodimm"
        };
        for (const char* p : kPlaceholders)
        {
            if (trimmed == p)
                return true;
        }
        return false;
    }

    void MutateSmbiosStringPreservingFormat(uint8_t* p, size_t len)
    {
        size_t start_idx = 0;
        // Preserve leading vendor prefix up to first '-' or '_' if short (<= 5 chars),
        // or preserve first 2 alphanumeric characters if long and without separators.
        bool found_delim = false;
        for (size_t i = 0; i < len && i <= 5; ++i)
        {
            if (p[i] == '-' || p[i] == '_' || p[i] == ':' || p[i] == ' ')
            {
                start_idx = i + 1;
                found_delim = true;
                break;
            }
        }
        if (!found_delim && len >= 6)
            start_idx = 2;

        for (size_t i = start_idx; i < len; ++i)
        {
            const uint8_t c = p[i];
            if (c >= '0' && c <= '9')
                p[i] = static_cast<uint8_t>('0' + (CryptoRandByte() % 10));
            else if (c >= 'A' && c <= 'Z')
                p[i] = static_cast<uint8_t>('A' + (CryptoRandByte() % 26));
            else if (c >= 'a' && c <= 'z')
                p[i] = static_cast<uint8_t>('a' + (CryptoRandByte() % 26));
        }
    }

    int UuidHex(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    }

    bool ParseUuidString(const std::string& text, uint8_t out[16])
    {
        int high = -1;
        int count = 0;
        for (char c : text)
        {
            if (c == '-') continue;
            const int d = UuidHex(c);
            if (d < 0) return false;
            if (high < 0)
            {
                high = d;
                continue;
            }
            if (count >= 16) return false;
            out[count++] = static_cast<uint8_t>((high << 4) | d);
            high = -1;
        }
        return count == 16 && high < 0;
    }

    // SMBIOS stores the first three UUID fields little-endian.
    void WriteSmbiosUuidBytes(std::vector<uint8_t>& raw, const uint8_t b[16])
    {
        if (raw.size() < 0x18) return;
        raw[0x08] = b[3]; raw[0x09] = b[2]; raw[0x0A] = b[1]; raw[0x0B] = b[0];
        raw[0x0C] = b[5]; raw[0x0D] = b[4];
        raw[0x0E] = b[7]; raw[0x0F] = b[6];
        for (int i = 8; i < 16; ++i)
            raw[0x10 + (i - 8)] = b[i];
    }
}

struct aegis::sin::Mapper::Impl
{
    HANDLE vulnerable_handle = nullptr;
    std::string vulnerable_key;
    std::unique_ptr<vdm::vdm_ctx> kernel;
    KernelOffsets k_off;
    std::string error;

    bool Fail(const std::string& message)
    {
        error = message;
        return false;
    }

    bool ValidatePe(const BYTE* data, size_t size, PIMAGE_NT_HEADERS64& headers)
    {
        if (!data || size < sizeof(IMAGE_DOS_HEADER))
            return Fail(NYX_OBF("Bridge: empty or truncated image"));
        const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
            static_cast<size_t>(dos->e_lfanew) > size - sizeof(IMAGE_NT_HEADERS64))
            return Fail(NYX_OBF("Bridge: invalid DOS header"));
        headers = reinterpret_cast<PIMAGE_NT_HEADERS64>(const_cast<BYTE*>(data) + dos->e_lfanew);
        if (headers->Signature != IMAGE_NT_SIGNATURE ||
            headers->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            headers->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
            return Fail(NYX_OBF("Bridge: image must be valid x64 PE"));
        const auto image_size = headers->OptionalHeader.SizeOfImage;
        const auto header_size = headers->OptionalHeader.SizeOfHeaders;
        if (image_size < PAGE_4KB || image_size > 0x1000000 || header_size > image_size || header_size > size)
            return Fail(NYX_OBF("Bridge: invalid PE image or header size"));
        const auto sections = IMAGE_FIRST_SECTION(headers);
        const auto table_end = reinterpret_cast<const BYTE*>(sections) +
            headers->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
        if (table_end > data + size)
            return Fail(NYX_OBF("Bridge: truncated section table"));
        for (WORD i = 0; i < headers->FileHeader.NumberOfSections; ++i)
        {
            const auto& section = sections[i];
            const uint64_t raw_end = static_cast<uint64_t>(section.PointerToRawData) + section.SizeOfRawData;
            const uint64_t virtual_end = static_cast<uint64_t>(section.VirtualAddress) +
                (std::max)(section.Misc.VirtualSize, section.SizeOfRawData);
            if (raw_end > size || virtual_end > image_size)
                return Fail(NYX_OBF("Bridge: section lies outside image"));
        }
        return true;
    }

    bool UpdatePageRights(std::uintptr_t page, bool write, bool exec, std::vector<PageEntry>& changed, bool record_original, bool preserve_large_exec = false)
    {
        const auto get_pte = reinterpret_cast<std::uintptr_t>(util::memory::get_mi_pte_address_fn());
        const auto get_pde = reinterpret_cast<std::uintptr_t>(util::memory::get_mi_pde_address_fn());
        if (!IsKernelPtr(get_pte) || !IsKernelPtr(get_pde))
            return true;

        const auto pde_address = kernel->syscall<MiGetPteAddress>(reinterpret_cast<void*>(get_pde), page);
        if (!pde_address)
            return true;
        auto entry_address = pde_address;
        auto entry_value = kernel->rkm<std::uint64_t>(entry_address);
        if (!entry_value || (entry_value & 1ULL) == 0)
            return true;
        bool is_large_page = (entry_value & (1ULL << 7)) != 0;
        if (!is_large_page)
        {
            entry_address = kernel->syscall<MiGetPteAddress>(reinterpret_cast<void*>(get_pte), page);
            if (!entry_address)
                return true;
            entry_value = kernel->rkm<std::uint64_t>(entry_address);
            if (!entry_value || (entry_value & 1ULL) == 0)
                return true;
        }
        uint64_t updated = entry_value;
        if (write)
            updated |= 2ULL;
        else if (!(is_large_page && preserve_large_exec))
            updated &= ~2ULL;
        if (exec)
            updated &= ~(1ULL << 63);
        else if (!(is_large_page && preserve_large_exec && (entry_value & (1ULL << 63)) == 0))
            updated |= (1ULL << 63);

        if (updated != entry_value)
        {
            if (record_original)
            {
                bool seen = false;
                for (const auto& e : changed)
                {
                    if (e.address == entry_address) { seen = true; break; }
                }
                if (!seen)
                    changed.push_back({entry_address, entry_value});
            }
            if (!kernel->wkm<std::uint64_t>(entry_address, updated))
                return Fail(NYX_OBF("Bridge: unable to update page protections"));
        }
        return true;
    }

    bool SetExecutable(std::uintptr_t start, uint32_t size, std::vector<PageEntry>& changed)
    {
        for (std::uintptr_t page = start; page < start + size; page += PAGE_4KB)
        {
            if (!UpdatePageRights(page, true, true, changed, true))
                return false;
        }
        return true;
    }

    bool ApplySectionPermissions(std::uintptr_t mapped_base, PIMAGE_NT_HEADERS64 nt, std::vector<PageEntry>& changed)
    {
        const auto get_pte = reinterpret_cast<std::uintptr_t>(util::memory::get_mi_pte_address_fn());
        const auto get_pde = reinterpret_cast<std::uintptr_t>(util::memory::get_mi_pde_address_fn());
        if (!IsKernelPtr(get_pte) || !IsKernelPtr(get_pde))
            return true;

        const uint32_t image_size = nt->OptionalHeader.SizeOfImage;
        const auto sections = IMAGE_FIRST_SECTION(nt);

        for (uint32_t rva = 0; rva < image_size; rva += PAGE_4KB)
        {
            bool any_exec = false;
            bool any_write = false;
            const uint32_t page_end = rva + PAGE_4KB;

            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
            {
                const uint32_t sec_start = sections[i].VirtualAddress;
                const uint32_t sec_span = (std::max)(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
                const uint32_t sec_end = sec_start + sec_span;
                if (sec_end > rva && sec_start < page_end)
                {
                    if (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)
                        any_exec = true;
                    if (sections[i].Characteristics & IMAGE_SCN_MEM_WRITE)
                        any_write = true;
                }
            }

            // Enforce W^X for standard sections: .text -> RX, .data -> RW+NX, .rdata/headers -> R+NX.
            bool allow_write = any_write;
            bool allow_exec = any_exec;
            if (allow_exec && !any_write)
                allow_write = false;

            if (!UpdatePageRights(mapped_base + rva, allow_write, allow_exec, changed, true, true))
                return false;
        }
        return true;
    }

    void FlushTlb()
    {
        using KeFlushEntireTbFn = void(__stdcall*)(BOOLEAN, BOOLEAN);
        static const auto flush_tb = util::get_kernel_export("ntoskrnl.exe", "KeFlushEntireTb");
        if (flush_tb && kernel)
        {
            kernel->syscall<KeFlushEntireTbFn>(flush_tb, TRUE, TRUE);
        }
    }

    void RestorePages(std::vector<PageEntry>& entries)
    {
        if (entries.empty())
            return;
        for (auto it = entries.rbegin(); it != entries.rend(); ++it)
            kernel->wkm<std::uint64_t>(it->address, it->original);
        entries.clear();
        FlushTlb();
    }

    bool FixCookie(void* image, std::uintptr_t remote_base)
    {
        const auto nt = portable_executable::get_nt_headers(image);
        const auto directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
        if (!directory)
            return true;
        const auto config = reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY>(
            reinterpret_cast<std::uintptr_t>(image) + directory);
        if (!config->SecurityCookie)
            return true;
        std::uintptr_t cookie_rva = config->SecurityCookie - remote_base;
        if (cookie_rva + sizeof(std::uintptr_t) > nt->OptionalHeader.SizeOfImage)
        {
            cookie_rva = config->SecurityCookie - nt->OptionalHeader.ImageBase;
            if (cookie_rva + sizeof(std::uintptr_t) > nt->OptionalHeader.SizeOfImage)
                return true;
        }
        auto cookie = reinterpret_cast<std::uintptr_t*>(cookie_rva +
            reinterpret_cast<std::uintptr_t>(image));
        if (*cookie == 0x2B992DDFA232)
        {
            auto replacement = 0x2B992DDFA232 ^ GetCurrentProcessId() ^ GetCurrentThreadId();
            if (replacement == 0x2B992DDFA232)
                ++replacement;
            *cookie = replacement;
        }
        return true;
    }

    ULONG64 AllocPool(SIZE_T size)
    {
        if (!kernel)
        {
            Fail(NYX_OBF("Bridge: kernel provider not initialized"));
            return 0;
        }
        using AllocatePoolWithTag = void*(__stdcall*)(POOL_TYPE, SIZE_T, ULONG);
        using AllocatePool2Fn = void*(__stdcall*)(ULONG64, SIZE_T, ULONG);
        using AllocatePoolFn = void*(__stdcall*)(POOL_TYPE, SIZE_T);
        const ULONG tag = RandomPoolTag();

        const auto allocate = util::get_kernel_export("ntoskrnl.exe", "ExAllocatePoolWithTag");
        ULONG64 ret1 = 0;
        if (IsKernelPtr(reinterpret_cast<std::uintptr_t>(allocate)))
        {
            ret1 = reinterpret_cast<ULONG64>(kernel->syscall<AllocatePoolWithTag>(
                allocate, NonPagedPool, size, tag));
            if (IsKernelPtr(ret1))
                return ret1;
        }

        const auto allocate2 = util::get_kernel_export("ntoskrnl.exe", "ExAllocatePool2");
        ULONG64 ret2 = 0;
        if (IsKernelPtr(reinterpret_cast<std::uintptr_t>(allocate2)))
        {
            ret2 = reinterpret_cast<ULONG64>(kernel->syscall<AllocatePool2Fn>(
                allocate2, 0x0000000000000040ULL /*POOL_FLAG_NON_PAGED*/, size, tag));
            if (IsKernelPtr(ret2))
                return ret2;
        }

        const auto allocate0 = util::get_kernel_export("ntoskrnl.exe", "ExAllocatePool");
        ULONG64 ret0 = 0;
        if (IsKernelPtr(reinterpret_cast<std::uintptr_t>(allocate0)))
        {
            ret0 = reinterpret_cast<ULONG64>(kernel->syscall<AllocatePoolFn>(
                allocate0, NonPagedPool, size));
            if (IsKernelPtr(ret0))
                return ret0;
        }

        char diag[220]{};
        std::snprintf(diag, sizeof(diag),
            "Bridge: kernel pool alloc failed (sz=%zu, fn1=0x%llX->0x%llX, fn2=0x%llX->0x%llX, fn0=0x%llX->0x%llX, sys=0x%llX)",
            size,
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(allocate)),
            static_cast<unsigned long long>(ret1),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(allocate2)),
            static_cast<unsigned long long>(ret2),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(allocate0)),
            static_cast<unsigned long long>(ret0),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(vdm::syscall_address.load())));
        Fail(diag);
        return 0;
    }

    void FreePoolZero(ULONG64 addr, SIZE_T size)
    {
        if (!addr || !kernel)
            return;
        if (size)
        {
            std::vector<BYTE> zeros(size, 0);
            kernel->wkm(reinterpret_cast<void*>(addr), zeros.data(), size);
        }
        using FreePool = void(__stdcall*)(void*);
        const auto free_pool = util::get_kernel_export("ntoskrnl.exe", "ExFreePool");
        if (free_pool)
            kernel->syscall<FreePool>(free_pool, reinterpret_cast<void*>(addr));
    }

    ULONG64 AllocKernelUnicodeString(const std::wstring& str, ULONG64& out_str_buf, SIZE_T& out_total)
    {
        const SIZE_T str_bytes = (str.size() + 1) * sizeof(wchar_t);
        out_total = sizeof(UNICODE_STRING) + str_bytes;
        const ULONG64 mem = AllocPool(out_total);
        if (!mem)
            return 0;
        out_str_buf = mem + sizeof(UNICODE_STRING);
        UNICODE_STRING u{};
        u.Length = static_cast<USHORT>(str.size() * sizeof(wchar_t));
        u.MaximumLength = static_cast<USHORT>(str_bytes);
        u.Buffer = reinterpret_cast<PWSTR>(out_str_buf);
        if (!kernel->wkm(reinterpret_cast<void*>(mem), &u, sizeof(u)) ||
            !kernel->wkm(reinterpret_cast<void*>(out_str_buf), const_cast<wchar_t*>(str.c_str()), str_bytes))
        {
            FreePoolZero(mem, out_total);
            return 0;
        }
        return mem;
    }

    /* Looks for a previously mapped copy of the disk driver by walking the
     * PhysicalDrive0 device stack down to the port PDO.
     *
     * This used to open \Driver\Disk with ObReferenceObjectByName and a NULL
     * access state. On 22621+ nt answers that by building one from the subject
     * context, dereferences a NULL AUX_ACCESS_DATA and bugchecks 0x3B. Walking
     * the stack needs no object-namespace access check at all.  */
    std::uintptr_t FindLiveDiskHookBase(uint32_t hook_rva, uint32_t state_rva)
    {
        const auto fn_get_dev = util::get_kernel_export("ntoskrnl.exe", "IoGetDeviceObjectPointer");
        const auto fn_lower = util::get_kernel_export("ntoskrnl.exe", "IoGetLowerDeviceObject");
        const auto fn_ob_deref = util::get_kernel_export("ntoskrnl.exe", "ObDereferenceObject");
        if (!fn_get_dev || !fn_lower || !fn_ob_deref)
            return 0;

        using FnGetDev = NTSTATUS(__stdcall*)(PVOID, ACCESS_MASK, PVOID*, PVOID*);
        using FnLower = PVOID(__stdcall*)(PVOID);
        using FnObDeref = void(__stdcall*)(PVOID);

        std::uintptr_t found_base = 0;
        for (int drive_idx = 0; drive_idx < 8 && !found_base; ++drive_idx)
        {
            const std::wstring drive_path = L"\\??\\PhysicalDrive" + std::to_wstring(drive_idx);
            ULONG64 str_buf = 0;
            SIZE_T u_size = 0;
            const ULONG64 u_name = AllocKernelUnicodeString(drive_path, str_buf, u_size);
            if (!u_name)
                return 0;

            /* [0] = FILE_OBJECT*, [1] = DEVICE_OBJECT* */
            const ULONG64 out_slots = AllocPool(sizeof(PVOID) * 2);
            if (!out_slots)
            {
                FreePoolZero(u_name, u_size);
                return 0;
            }

            const NTSTATUS st = kernel->syscall<FnGetDev>(
                fn_get_dev,
                reinterpret_cast<PVOID>(u_name),
                0x80UL /*FILE_READ_ATTRIBUTES*/,
                reinterpret_cast<PVOID*>(out_slots),
                reinterpret_cast<PVOID*>(out_slots + sizeof(PVOID)));

            std::uintptr_t file_obj = 0;
            std::uintptr_t dev = 0;
            if (NT_SUCCESS(st))
            {
                file_obj = kernel->rkm<std::uintptr_t>(out_slots);
                dev = kernel->rkm<std::uintptr_t>(out_slots + sizeof(PVOID));
            }

            int guard = 0;
            while (IsKernelPtr(dev) && guard++ < 16)
            {
                const std::uintptr_t ext = kernel->rkm<std::uintptr_t>(dev + k_off.dev_ext_off);
                if (IsKernelPtr(ext))
                {
                    const std::uintptr_t dispatch_tbl = kernel->rkm<std::uintptr_t>(ext + k_off.common_dispatch_off);
                    if (IsKernelPtr(dispatch_tbl))
                    {
                        const std::uintptr_t hook_ptr = kernel->rkm<std::uintptr_t>(dispatch_tbl + 14 * sizeof(PVOID));
                        if (IsKernelPtr(hook_ptr) && hook_ptr > hook_rva)
                        {
                            const std::uintptr_t cand_base = hook_ptr - hook_rva;
                            const ULONGLONG magic = kernel->rkm<ULONGLONG>(cand_base + state_rva);
                            if (magic == STEALTH_DISK_MAGIC)
                            {
                                found_base = cand_base;
                                break;
                            }
                        }
                    }
                }

                const std::uintptr_t lower = reinterpret_cast<std::uintptr_t>(
                    kernel->syscall<FnLower>(fn_lower, reinterpret_cast<PVOID>(dev)));
                kernel->syscall<FnObDeref>(fn_ob_deref, reinterpret_cast<PVOID>(dev));
                dev = IsKernelPtr(lower) ? lower : 0;
            }

            if (IsKernelPtr(dev))
                kernel->syscall<FnObDeref>(fn_ob_deref, reinterpret_cast<PVOID>(dev));
            if (IsKernelPtr(file_obj))
                kernel->syscall<FnObDeref>(fn_ob_deref, reinterpret_cast<PVOID>(file_obj));

            FreePoolZero(out_slots, sizeof(PVOID) * 2);
            FreePoolZero(u_name, u_size);
        }
        return found_base;
    }
};

namespace aegis::sin
{
    Mapper::Mapper() : impl_(new Impl) {}
    Mapper::~Mapper() { Shutdown(); delete impl_; }
    const std::string& Mapper::LastError() const { return impl_->error; }
    const std::string& Mapper::VulnerableKey() const { return impl_->vulnerable_key; }

    void Mapper::SetKernelOffsets(const KernelOffsets& offsets)
    {
        impl_->k_off = offsets;
    }

    bool Mapper::Initialize()
    {
        impl_->error.clear();
        if (impl_->kernel)
            return true;

        {
            struct SCI { ULONG Length; ULONG CodeIntegrityOptions; } sci{ sizeof(SCI), 0 };
            if (NT_SUCCESS(NtQuerySystemInformation(
                    static_cast<SYSTEM_INFORMATION_CLASS>(103 /*SystemCodeIntegrityInformation*/),
                    &sci, sizeof(sci), nullptr)))
            {
                if (sci.CodeIntegrityOptions & (0x00000400UL | 0x00000800UL))
                {
                    return impl_->Fail(NYX_OBF("Bridge: Memory Integrity (HVCI) is enabled - disable Core Isolation / Memory Integrity first"));
                }
            }
            HKEY hvci_key = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                    L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                    0, KEY_READ | KEY_WOW64_64KEY, &hvci_key) == ERROR_SUCCESS)
            {
                DWORD enabled = 0, sz = sizeof(enabled), type = 0;
                if (RegQueryValueExW(hvci_key, L"Enabled", nullptr, &type,
                        reinterpret_cast<LPBYTE>(&enabled), &sz) == ERROR_SUCCESS &&
                    type == REG_DWORD && enabled == 1)
                {
                    RegCloseKey(hvci_key);
                    return impl_->Fail(NYX_OBF("Bridge: Memory Integrity (HVCI) is enabled - disable Core Isolation / Memory Integrity first"));
                }
                RegCloseKey(hvci_key);
            }
        }

        const auto [handle, key] = vdm::load_drv();
        if (!handle || handle == INVALID_HANDLE_VALUE)
        {
            if (vdm::last_ntstatus == static_cast<NTSTATUS>(0xC0000603L) ||
                vdm::last_ntstatus == static_cast<NTSTATUS>(0xC0000428L))
            {
                return impl_->Fail(NYX_OBF("Bridge: Windows Vulnerable Driver Blocklist/CI blocked physmem provider (") +
                    HexStatus(vdm::last_ntstatus) + NYX_OBF(") - disable Vulnerable Driver Blocklist / Memory Integrity"));
            }
            if (vdm::last_ntstatus == static_cast<NTSTATUS>(0xC0000022L))
            {
                const char* stage = (driver::last_load_stage && driver::last_load_stage[0])
                    ? driver::last_load_stage
                    : "unknown";
                return impl_->Fail(NYX_OBF("Bridge: physmem provider load failed (0xC0000022 at ") +
                    std::string(stage) + ", Win32=" + std::to_string(driver::last_win32_error) +
                    NYX_OBF(") - disable Defender/AV real-time protection, close active anti-cheats (Vanguard/FACEIT), and run as Administrator"));
            }
            if (vdm::last_ntstatus != 0)
            {
                return impl_->Fail(NYX_OBF("Bridge: physmem provider load failed (") + HexStatus(vdm::last_ntstatus) + ")");
            }
            return impl_->Fail(NYX_OBF("Bridge: unable to open physmem provider (Win32 ") +
                std::to_string(vdm::last_win32_error) + ")");
        }
        impl_->vulnerable_handle = handle;
        impl_->vulnerable_key = key;
        impl_->kernel = std::make_unique<vdm::vdm_ctx>();
        if (!vdm::syscall_address.load())
        {
            Shutdown();
            return impl_->Fail(NYX_OBF("Bridge: unable to locate syscall page"));
        }
        return true;
    }

    void Mapper::Shutdown()
    {
        impl_->kernel.reset();
        if (impl_->vulnerable_handle && impl_->vulnerable_handle != INVALID_HANDLE_VALUE)
        {
            vdm::unload_drv(impl_->vulnerable_handle, impl_->vulnerable_key);
            impl_->vulnerable_handle = nullptr;
            impl_->vulnerable_key.clear();
        }
    }

    ULONG64 Mapper::AllocateArguments(const void* data, size_t size)
    {
        const auto address = impl_->AllocPool(size);
        if (!address)
        {
            if (impl_->error.empty())
                impl_->Fail(NYX_OBF("Bridge: kernel pool allocation failed (size=") + std::to_string(size) + ")");
            return 0;
        }
        if (!impl_->kernel->wkm(reinterpret_cast<void*>(address),
            const_cast<void*>(data), size))
        {
            impl_->FreePoolZero(address, size);
            impl_->Fail(NYX_OBF("Bridge: kernel argument write failed (addr=") + HexStatus(static_cast<NTSTATUS>(address)) + ")");
            return 0;
        }
        return address;
    }

    void Mapper::FreeArguments(ULONG64 address, size_t size)
    {
        impl_->FreePoolZero(address, size);
    }

    ULONG64 Mapper::NtoskrnlBase() const
    {
        return static_cast<ULONG64>(util::get_module_base("ntoskrnl.exe"));
    }

    bool Mapper::ReadKernelMemory(ULONG64 address, void* dst, size_t size)
    {
        if (!impl_->kernel || !address || !dst || size == 0)
            return false;
        return impl_->kernel->rkm(dst, reinterpret_cast<void*>(address), size);
    }

    bool Mapper::WriteKernelMemory(ULONG64 address, const void* src, size_t size)
    {
        if (!impl_->kernel || !address || !src || size == 0)
            return false;
        return impl_->kernel->wkm(reinterpret_cast<void*>(address), const_cast<void*>(src), size);
    }

    ULONG64 Mapper::MapDriver(const BYTE* data, size_t data_size, ULONG64 param1, ULONG64 param2,
        bool free_after_call, bool pass_allocation_as_first_param, MapCallback callback, NTSTATUS* exit_code)
    {
        impl_->error.clear();
        if (exit_code)
            *exit_code = STATUS_UNSUCCESSFUL;
        if (!impl_->kernel)
        {
            impl_->Fail(NYX_OBF("Bridge: provider is not initialized"));
            return 0;
        }
        PIMAGE_NT_HEADERS64 nt = nullptr;
        if (!impl_->ValidatePe(data, data_size, nt))
            return 0;

        using AllocatePoolWithTag = void*(__stdcall*)(POOL_TYPE, SIZE_T, ULONG);
        using FreePoolWithTag = void(__stdcall*)(void*, ULONG);
        using FnAllocIndep = void*(__stdcall*)(SIZE_T, ULONG);
        using FnFreeIndep = void(__stdcall*)(void*, SIZE_T);

        const auto nt_base = util::get_module_base("ntoskrnl.exe");
        if (!IsKernelPtr(nt_base))
        {
            impl_->Fail(NYX_OBF("Bridge: ntoskrnl base not resolved"));
            return 0;
        }
        const auto allocate_pool = util::get_kernel_export("ntoskrnl.exe", "ExAllocatePoolWithTag");
        const auto free_pool = util::get_kernel_export("ntoskrnl.exe", "ExFreePoolWithTag");
        const auto fn_alloc_indep = (nt_base && impl_->k_off.mm_alloc_indep_rva)
            ? reinterpret_cast<void*>(nt_base + impl_->k_off.mm_alloc_indep_rva)
            : nullptr;
        const auto fn_free_indep = (nt_base && impl_->k_off.mm_free_indep_rva)
            ? reinterpret_cast<void*>(nt_base + impl_->k_off.mm_free_indep_rva)
            : nullptr;

        const auto image_size = nt->OptionalHeader.SizeOfImage;
        const SIZE_T indep_size = (static_cast<SIZE_T>(image_size) + PAGE_4KB - 1) & ~static_cast<SIZE_T>(PAGE_4KB - 1);
        const ULONG pool_tag = RandomPoolTag();
        const SIZE_T pool_alloc_size = static_cast<SIZE_T>(image_size) + PAGE_4KB;

        std::uintptr_t raw_alloc = 0;
        std::uintptr_t mapped_base = 0;
        bool used_indep = false;

        if (fn_alloc_indep && fn_free_indep)
        {
            raw_alloc = reinterpret_cast<std::uintptr_t>(
                impl_->kernel->syscall<FnAllocIndep>(fn_alloc_indep, indep_size, 0xFFFFFFFFUL));
            if (raw_alloc)
            {
                mapped_base = raw_alloc;
                used_indep = true;
            }
        }

        if (!raw_alloc)
        {
            if (!allocate_pool || !free_pool)
            {
                impl_->Fail(NYX_OBF("Bridge: ExAllocatePoolWithTag/ExFreePoolWithTag not found"));
                return 0;
            }
            raw_alloc = reinterpret_cast<std::uintptr_t>(
                impl_->kernel->syscall<AllocatePoolWithTag>(allocate_pool, NonPagedPool, pool_alloc_size, pool_tag));
            if (!raw_alloc)
            {
                impl_->Fail(NYX_OBF("Bridge: kernel memory allocation failed"));
                return 0;
            }
            mapped_base = (raw_alloc + (PAGE_4KB - 1)) & ~static_cast<std::uintptr_t>(PAGE_4KB - 1);
        }

        std::vector<BYTE> local(image_size, 0);
        std::vector<PageEntry> pages;
        bool wrote_image = false;
        auto cleanup = [&](bool release_mem) {
            if (release_mem)
            {
                impl_->RestorePages(pages);
                if (wrote_image)
                {
                    std::vector<BYTE> zeros(image_size, 0);
                    impl_->kernel->wkm(reinterpret_cast<void*>(mapped_base), zeros.data(), zeros.size());
                }
                if (used_indep)
                    impl_->kernel->syscall<FnFreeIndep>(fn_free_indep, reinterpret_cast<void*>(raw_alloc), indep_size);
                else
                    impl_->kernel->syscall<FreePoolWithTag>(free_pool, reinterpret_cast<void*>(raw_alloc), pool_tag);
            }
            SecureZeroMemory(local.data(), local.size());
        };

        if (!used_indep)
        {
            if (!impl_->SetExecutable(mapped_base, image_size, pages))
            {
                cleanup(true);
                return 0;
            }
            if (!pages.empty())
                impl_->FlushTlb();
        }

        std::memcpy(local.data(), data, nt->OptionalHeader.SizeOfHeaders);
        const auto sections = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            if (sections[i].SizeOfRawData)
                std::memcpy(local.data() + sections[i].VirtualAddress,
                    data + sections[i].PointerToRawData, sections[i].SizeOfRawData);
        }
        portable_executable::relocate_image_by_delta(portable_executable::get_relocations(local.data()),
            mapped_base - nt->OptionalHeader.ImageBase);
        if (!portable_executable::resolve_imports(portable_executable::get_imports(local.data())) ||
            !impl_->FixCookie(local.data(), mapped_base))
        {
            impl_->Fail(NYX_OBF("Bridge: import or security-cookie resolution failed"));
            cleanup(true);
            return 0;
        }
        {
            const auto& exp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (exp_dir.VirtualAddress && exp_dir.Size >= sizeof(IMAGE_EXPORT_DIRECTORY) &&
                static_cast<size_t>(exp_dir.VirtualAddress) + sizeof(IMAGE_EXPORT_DIRECTORY) <= local.size())
            {
                IMAGE_EXPORT_DIRECTORY ed{};
                std::memcpy(&ed, local.data() + exp_dir.VirtualAddress, sizeof(ed));
                auto wipe_zstr = [&](DWORD rva) {
                    if (rva && rva < local.size())
                    {
                        for (size_t p = rva; p < local.size() && p < static_cast<size_t>(rva) + 256; ++p)
                        {
                            const bool stop = (local[p] == 0);
                            local[p] = 0;
                            if (stop) break;
                        }
                    }
                };
                wipe_zstr(ed.Name);
                if (ed.AddressOfNames && ed.NumberOfNames && ed.NumberOfNames < 4096 &&
                    static_cast<size_t>(ed.AddressOfNames) + static_cast<size_t>(ed.NumberOfNames) * 4 <= local.size())
                {
                    const auto* name_rvas = reinterpret_cast<const uint32_t*>(local.data() + ed.AddressOfNames);
                    for (DWORD k = 0; k < ed.NumberOfNames; ++k)
                        wipe_zstr(name_rvas[k]);
                    SecureZeroMemory(local.data() + ed.AddressOfNames, static_cast<size_t>(ed.NumberOfNames) * 4);
                }
                if (ed.AddressOfFunctions && ed.NumberOfFunctions && ed.NumberOfFunctions < 4096 &&
                    static_cast<size_t>(ed.AddressOfFunctions) + static_cast<size_t>(ed.NumberOfFunctions) * 4 <= local.size())
                    SecureZeroMemory(local.data() + ed.AddressOfFunctions, static_cast<size_t>(ed.NumberOfFunctions) * 4);
                if (ed.AddressOfNameOrdinals && ed.NumberOfNames && ed.NumberOfNames < 4096 &&
                    static_cast<size_t>(ed.AddressOfNameOrdinals) + static_cast<size_t>(ed.NumberOfNames) * 2 <= local.size())
                    SecureZeroMemory(local.data() + ed.AddressOfNameOrdinals, static_cast<size_t>(ed.NumberOfNames) * 2);
                const size_t zero_end = (std::min)(local.size(), static_cast<size_t>(exp_dir.VirtualAddress) + exp_dir.Size);
                if (zero_end > exp_dir.VirtualAddress)
                    SecureZeroMemory(local.data() + exp_dir.VirtualAddress, zero_end - exp_dir.VirtualAddress);
            }
        }
        SecureZeroMemory(local.data(), nt->OptionalHeader.SizeOfHeaders);
        if (!impl_->kernel->wkm(reinterpret_cast<void*>(mapped_base), local.data(), local.size()))
        {
            impl_->Fail(NYX_OBF("Bridge: failed to write image"));
            cleanup(true);
            return 0;
        }
        wrote_image = true;
        if (callback && !callback(&param1, &param2, mapped_base, image_size))
        {
            impl_->Fail(NYX_OBF("Bridge: mapping callback rejected image"));
            cleanup(true);
            return 0;
        }

        if (used_indep)
        {
            if (!impl_->ApplySectionPermissions(mapped_base, nt, pages))
            {
                cleanup(true);
                return 0;
            }
            impl_->FlushTlb();
        }

        using DriverEntry = NTSTATUS(__stdcall*)(ULONG64, ULONG64);
        const auto entry = mapped_base + nt->OptionalHeader.AddressOfEntryPoint;
        const NTSTATUS status = impl_->kernel->syscall<DriverEntry>(reinterpret_cast<void*>(entry),
            pass_allocation_as_first_param ? mapped_base : param1, param2);
        if (exit_code)
            *exit_code = status;
        cleanup(free_after_call);
        return mapped_base;
    }

    bool Mapper::MapOrUpdateStealthDisk(const BYTE* pe, size_t pe_size,
        STEALTH_DISK_ARGS& args, NTSTATUS* exit_code, bool* out_updated_existing)
    {
        if (out_updated_existing)
            *out_updated_existing = false;
        if (exit_code)
            *exit_code = STATUS_UNSUCCESSFUL;
        if (!impl_->kernel)
        {
            impl_->Fail(NYX_OBF("Bridge: provider is not initialized"));
            return false;
        }

        PIMAGE_NT_HEADERS64 nt = nullptr;
        if (!impl_->ValidatePe(pe, pe_size, nt))
            return false;

        const uint32_t state_rva = FindPeExportRva(pe, pe_size, nt, "g_SpoofState");
        const uint32_t hook_rva = FindPeExportRva(pe, pe_size, nt, "DiskDeviceControlHook");
        const uint32_t prof_off_rva = FindPeExportRva(pe, pe_size, nt, "g_SpoofProfileOffset");
        const uint32_t fp_off_rva = FindPeExportRva(pe, pe_size, nt, "g_DiskIdFpOffset");
        const uint32_t fp_len_off_rva = FindPeExportRva(pe, pe_size, nt, "g_DiskIdFpLenOffset");
        const uint32_t orig_sn_off_rva = FindPeExportRva(pe, pe_size, nt, "g_DiskOrigSerialOffset");
        const uint32_t scrub_off_rva = FindPeExportRva(pe, pe_size, nt, "g_PendingUnloadedScrubOffset");
        const uint32_t drv_name_off_rva = FindPeExportRva(pe, pe_size, nt, "g_MapperDriverNameOffset");
        const uint32_t refresh_rva = FindPeExportRva(pe, pe_size, nt, "g_PendingRefresh");

        if (state_rva && hook_rva && prof_off_rva && refresh_rva)
        {
            const std::uintptr_t live_base = impl_->FindLiveDiskHookBase(hook_rva, state_rva);
            if (IsKernelPtr(live_base))
            {
                const ULONG prof_off = impl_->kernel->rkm<ULONG>(live_base + prof_off_rva);
                if (prof_off > 0 && prof_off < 0x4000)
                {
                    if (fp_off_rva && fp_len_off_rva)
                    {
                        const ULONG fp_off = impl_->kernel->rkm<ULONG>(live_base + fp_off_rva);
                        const ULONG fpl_off = impl_->kernel->rkm<ULONG>(live_base + fp_len_off_rva);
                        if (fp_off > 0 && fp_off < 0x4000)
                            impl_->kernel->wkm(reinterpret_cast<void*>(live_base + state_rva + fp_off),
                                args.DiskIdFp, sizeof(args.DiskIdFp));
                        if (fpl_off > 0 && fpl_off < 0x4000)
                            impl_->kernel->wkm(reinterpret_cast<void*>(live_base + state_rva + fpl_off),
                                args.DiskIdFpLen, sizeof(args.DiskIdFpLen));
                    }
                    if (orig_sn_off_rva)
                    {
                        const ULONG osn_off = impl_->kernel->rkm<ULONG>(live_base + orig_sn_off_rva);
                        if (osn_off > 0 && osn_off < 0x4000)
                            impl_->kernel->wkm(reinterpret_cast<void*>(live_base + state_rva + osn_off),
                                args.DiskOrigSerial, sizeof(args.DiskOrigSerial));
                    }
                    if (scrub_off_rva && drv_name_off_rva && !impl_->vulnerable_key.empty())
                    {
                        const ULONG scrub_off = impl_->kernel->rkm<ULONG>(live_base + scrub_off_rva);
                        const ULONG name_off = impl_->kernel->rkm<ULONG>(live_base + drv_name_off_rva);
                        if (scrub_off > 0 && scrub_off < 0x4000 && name_off > 0 && name_off < 0x4000)
                        {
                            WCHAR drv_name[64]{};
                            const std::wstring wkey = ToWideAscii(impl_->vulnerable_key);
                            const size_t copy_n = (std::min)(wkey.size(), size_t(63));
                            for (size_t i = 0; i < copy_n; ++i)
                                drv_name[i] = wkey[i];
                            impl_->kernel->wkm(reinterpret_cast<void*>(live_base + state_rva + name_off),
                                drv_name, sizeof(drv_name));
                            impl_->kernel->wkm<LONG>(live_base + state_rva + scrub_off, 1L);
                        }
                    }
                    SPOOF_PROFILE prof = args.Profile;
                    prof.Active = 1;
                    if (impl_->kernel->wkm(reinterpret_cast<void*>(live_base + state_rva + prof_off), &prof, sizeof(prof)))
                    {
                        impl_->kernel->wkm<LONG>(live_base + refresh_rva, 1L);
                        if (out_updated_existing)
                            *out_updated_existing = true;
                        if (exit_code)
                            *exit_code = STATUS_SUCCESS;
                        return true;
                    }
                }
            }
        }

        args.Magic = STEALTH_DISK_MAGIC;
        args.OffCommonDriverExt = impl_->k_off.common_drv_ext_off;
        args.OffCommonPartZeroExt = impl_->k_off.common_part0_off;
        args.OffCommonDispatchTable = impl_->k_off.common_dispatch_off;
        args.OffFdoDeviceDesc = impl_->k_off.fdo_dev_desc_off;
        args.OffClassDevMajorTable = impl_->k_off.class_major_off;

        const auto nt_base = util::get_module_base("ntoskrnl.exe");
        args.MmUnloadedDriversAddr = (nt_base && impl_->k_off.mm_unloaded_drivers_rva)
            ? (nt_base + impl_->k_off.mm_unloaded_drivers_rva) : 0ULL;
        args.MmLastUnloadedDriverAddr = (nt_base && impl_->k_off.mm_last_unloaded_rva)
            ? (nt_base + impl_->k_off.mm_last_unloaded_rva) : 0ULL;

        std::memset(args.MapperDriverName, 0, sizeof(args.MapperDriverName));
        const std::wstring wkey = ToWideAscii(impl_->vulnerable_key);
        const size_t copy_len = (std::min)(wkey.size(), size_t(63));
        for (size_t i = 0; i < copy_len; ++i)
            args.MapperDriverName[i] = wkey[i];
        args.Profile.Active = 1;

        const ULONG64 arg_addr = AllocateArguments(&args, sizeof(args));
        if (!arg_addr)
            return false;

        NTSTATUS st = STATUS_UNSUCCESSFUL;
        const ULONG64 mapped = MapDriver(pe, pe_size, arg_addr, 0, false, false, nullptr, &st);
        FreeArguments(arg_addr, sizeof(args));

        if (exit_code)
            *exit_code = st;
        if (!mapped || !NT_SUCCESS(st))
        {
            if (impl_->error.empty())
                impl_->Fail(NYX_OBF("Bridge: stealth disk module failed (") + HexStatus(st) + ")");
            return false;
        }
        return true;
    }

    bool Mapper::SpoofSmbios(uint32_t smbios_phys_rva, uint32_t smbios_len_rva, SmbiosSerials* out_serials,
        const SmbiosIdentity* identity)
    {
        if (!impl_->kernel || !smbios_phys_rva || !smbios_len_rva)
            return false;
        if (out_serials)
            *out_serials = {};

        const auto nt_base = util::get_module_base("ntoskrnl.exe");
        if (!nt_base)
            return false;

        using FnMmMapIoSpaceEx = void*(__stdcall*)(uint64_t, SIZE_T, ULONG);
        using FnMmMapIoSpace = void*(__stdcall*)(uint64_t, SIZE_T, ULONG);
        using FnMmUnmapIoSpace = void(__stdcall*)(void*, SIZE_T);
        using FnMmAllocContig = void*(__stdcall*)(SIZE_T, uint64_t);
        using FnMmFreeContig = void(__stdcall*)(void*);
        using FnMmGetPhys = uint64_t(__stdcall*)(void*);

        const auto fn_map_ex = util::get_kernel_export("ntoskrnl.exe", "MmMapIoSpaceEx");
        const auto fn_map_legacy = util::get_kernel_export("ntoskrnl.exe", "MmMapIoSpace");
        const auto fn_unmap = util::get_kernel_export("ntoskrnl.exe", "MmUnmapIoSpace");
        const auto fn_alloc = util::get_kernel_export("ntoskrnl.exe", "MmAllocateContiguousMemory");
        const auto fn_free = util::get_kernel_export("ntoskrnl.exe", "MmFreeContiguousMemory");
        const auto fn_phys = util::get_kernel_export("ntoskrnl.exe", "MmGetPhysicalAddress");
        if ((!fn_map_ex && !fn_map_legacy) || !fn_unmap || !fn_alloc || !fn_free || !fn_phys)
            return false;

        const uint64_t orig_phys = impl_->kernel->rkm<uint64_t>(nt_base + smbios_phys_rva);
        const uint32_t table_len = impl_->kernel->rkm<uint32_t>(nt_base + smbios_len_rva);
        if (!orig_phys || table_len < 32 || table_len > 0x20000)
            return false;

        std::vector<uint8_t> table(table_len, 0);
        bool read_ok = false;

        void* mapped_io = fn_map_ex
            ? impl_->kernel->syscall<FnMmMapIoSpaceEx>(fn_map_ex, orig_phys, static_cast<SIZE_T>(table_len), 4UL /*PAGE_READWRITE*/)
            : nullptr;
        if (!mapped_io && fn_map_legacy)
        {
            mapped_io = impl_->kernel->syscall<FnMmMapIoSpace>(
                fn_map_legacy, orig_phys, static_cast<SIZE_T>(table_len), 1UL /*MmCached*/);
        }
        if (mapped_io)
        {
            read_ok = impl_->kernel->rkm(table.data(), mapped_io, table_len);
            impl_->kernel->syscall<FnMmUnmapIoSpace>(fn_unmap, mapped_io, static_cast<SIZE_T>(table_len));
        }

        // Some Intel UEFI boards place SMBIOS in EfiRuntimeServicesData/ACPI memory where
        // MmMapIoSpaceEx rejects PAGE_READWRITE; usermode RSMB returns the identical payload.
        if (!read_ok)
        {
            const UINT rsmb_sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
            if (rsmb_sz > 8 && rsmb_sz <= 0x20008)
            {
                std::vector<uint8_t> rsmb(rsmb_sz);
                if (GetSystemFirmwareTable('RSMB', 0, rsmb.data(), rsmb_sz) == rsmb_sz)
                {
                    table.assign(rsmb.begin() + 8, rsmb.end());
                    read_ok = table.size() >= 32;
                }
            }
        }
        if (!read_ok)
            return false;

        // Identity rewrite and re-serialisation live in smbios_table.hpp: pure,
        // re-parse validated, and exercisable against a real table without a
        // driver. A replacement string rarely has the length of the original, so
        // the table is rebuilt rather than mutated in place.
        //
        // The RNG is seeded from the identity UUID. Type 4 processor strings and
        // Type 17 DIMM serials are not carried in the profile, so a fresh entropy
        // draw made them different on every boot - a new RAM/CPU fingerprint at
        // each session. The WMI mirror seeds from the same UUID, so both surfaces
        // now report the same secondary serials instead of two different tables.
        std::mt19937_64 rng = (identity && !identity->uuid.empty())
            ? aegis::smbios::IdentityRng(identity->uuid)
            : aegis::smbios::RandomRng();

        const aegis::smbios::Result rebuild = aegis::smbios::Rebuild(table, identity, rng, true);
        if (!rebuild.ok)
            return false;

        if (out_serials)
        {
            out_serials->system_serial = rebuild.system_serial;
            out_serials->baseboard_serial = rebuild.baseboard_serial;
            out_serials->chassis_serial = rebuild.chassis_serial;
            out_serials->dimm_serials = rebuild.dimm_serials;
        }

        std::vector<uint8_t>& rebuilt = table;
        const SIZE_T alloc_len = (std::max)(static_cast<SIZE_T>(table_len), rebuilt.size());

        void* contig = impl_->kernel->syscall<FnMmAllocContig>(
            fn_alloc, alloc_len, 0xFFFFFFFFFFFFFFFFULL);
        if (!contig)
            return false;

        if (!impl_->kernel->wkm(contig, rebuilt.data(), static_cast<uint32_t>(rebuilt.size())))
        {
            impl_->kernel->syscall<FnMmFreeContig>(fn_free, contig);
            return false;
        }

        const uint64_t new_phys = impl_->kernel->syscall<FnMmGetPhys>(fn_phys, contig);
        if (!new_phys || !impl_->kernel->wkm<uint64_t>(nt_base + smbios_phys_rva, new_phys))
        {
            impl_->kernel->syscall<FnMmFreeContig>(fn_free, contig);
            return false;
        }
        impl_->kernel->wkm<uint32_t>(nt_base + smbios_len_rva, static_cast<uint32_t>(rebuilt.size()));
        return true;
    }

    namespace
    {
        bool IsKernelPageValid(vdm::vdm_ctx* kernel, std::uintptr_t addr)
        {
            static const auto mm_is_valid = util::get_kmodule_export("ntoskrnl.exe", "MmIsAddressValid");
            if (!kernel || !mm_is_valid)
                return false;
            return kernel->syscall<BOOLEAN(*)(PVOID)>(mm_is_valid, reinterpret_cast<PVOID>(addr)) != FALSE;
        }

        bool IsKernelPageWritable(vdm::vdm_ctx* kernel, std::uintptr_t addr)
        {
            if (!IsKernelPageValid(kernel, addr))
                return false;
            static const auto get_pte = reinterpret_cast<std::uintptr_t>(util::memory::get_mi_pte_address_fn());
            static const auto get_pde = reinterpret_cast<std::uintptr_t>(util::memory::get_mi_pde_address_fn());
            if (!IsKernelPtr(get_pte) || !IsKernelPtr(get_pde))
                return true;
            using FnPte = std::uintptr_t(__stdcall*)(std::uintptr_t);
            const auto pde_addr = kernel->syscall<FnPte>(reinterpret_cast<void*>(get_pde), addr);
            if (!IsKernelPtr(pde_addr) || !IsKernelPageValid(kernel, pde_addr))
                return false;
            const uint64_t pde_val = kernel->rkm<uint64_t>(pde_addr);
            if ((pde_val & 1ULL) == 0)
                return false;
            if ((pde_val & (1ULL << 7)) != 0)
                return (pde_val & 2ULL) != 0;
            const auto pte_addr = kernel->syscall<FnPte>(reinterpret_cast<void*>(get_pte), addr);
            if (!IsKernelPtr(pte_addr) || !IsKernelPageValid(kernel, pte_addr))
                return false;
            const uint64_t pte_val = kernel->rkm<uint64_t>(pte_addr);
            return (pte_val & 1ULL) != 0 && (pte_val & 2ULL) != 0;
        }

        bool SafeRkm(vdm::vdm_ctx* kernel, void* dst, std::uintptr_t src, size_t size)
        {
            if (!kernel || !dst || !size || !IsKernelPtr(src) || !IsKernelPtr(src + size - 1))
                return false;
            const std::uintptr_t first_page = src & ~0xFFFULL;
            const std::uintptr_t last_page = (src + size - 1) & ~0xFFFULL;
            for (std::uintptr_t pg = first_page; pg <= last_page; pg += 0x1000)
            {
                if (!IsKernelPageValid(kernel, pg))
                    return false;
            }
            return kernel->rkm(dst, reinterpret_cast<void*>(src), size);
        }

        template <typename T>
        bool SafeRkmVal(vdm::vdm_ctx* kernel, std::uintptr_t src, T& out)
        {
            return SafeRkm(kernel, &out, src, sizeof(T));
        }

        size_t SafeRkmPartial(vdm::vdm_ctx* kernel, void* dst, std::uintptr_t src, size_t max_size)
        {
            if (!kernel || !dst || !max_size || !IsKernelPtr(src))
                return 0;
            size_t total = 0;
            uint8_t* out = static_cast<uint8_t*>(dst);
            while (total < max_size)
            {
                const std::uintptr_t cur_addr = src + total;
                if (!IsKernelPtr(cur_addr) || !IsKernelPageValid(kernel, cur_addr & ~0xFFFULL))
                    break;
                const size_t page_rem = 0x1000 - (cur_addr & 0xFFFULL);
                const size_t chunk = (std::min)(max_size - total, page_rem);
                if (!kernel->rkm(out + total, reinterpret_cast<void*>(cur_addr), chunk))
                    break;
                total += chunk;
            }
            return total;
        }

        bool MatchIfBlockGuid(
            vdm::vdm_ctx* kernel,
            std::uintptr_t if_block,
            const std::vector<NdisAdapterTarget>& targets,
            uint32_t& resolved_guid_off)
        {
            if (!IsKernelPtr(if_block))
                return false;
            uint8_t if_buf[0xA00]{};
            const size_t got = SafeRkmPartial(kernel, if_buf, if_block, sizeof(if_buf));
            if (got < 0x200)
                return false;
            if (resolved_guid_off + sizeof(GUID) <= got)
            {
                for (const auto& t : targets)
                {
                    if (std::memcmp(if_buf + resolved_guid_off, &t.interface_guid, sizeof(GUID)) == 0)
                        return true;
                }
            }
            for (uint32_t goff = 0; goff + sizeof(GUID) <= got; goff += 4)
            {
                for (const auto& t : targets)
                {
                    if (std::memcmp(if_buf + goff, &t.interface_guid, sizeof(GUID)) == 0)
                    {
                        resolved_guid_off = goff;
                        return true;
                    }
                }
            }
            return false;
        }

        uint32_t FindNdisMiniportListFromDisk(
            vdm::vdm_ctx* kernel,
            std::uintptr_t ndis_base,
            const NdisOffsets& off,
            const std::vector<NdisAdapterTarget>& targets,
            uint32_t& out_if_block_off,
            uint32_t& out_guid_off)
        {
            wchar_t sys_dir[MAX_PATH]{};
            if (!GetSystemDirectoryW(sys_dir, MAX_PATH))
                return 0;
            std::wstring path = std::wstring(sys_dir) + L"\\drivers\\ndis.sys";
            std::ifstream f(path, std::ios::binary | std::ios::ate);
            if (!f)
                return 0;
            const auto sz = f.tellg();
            if (sz <= 0 || sz > 32 * 1024 * 1024)
                return 0;
            std::vector<uint8_t> raw(static_cast<size_t>(sz));
            f.seekg(0);
            if (!f.read(reinterpret_cast<char*>(raw.data()), sz))
                return 0;

            if (raw.size() < sizeof(IMAGE_DOS_HEADER))
                return 0;
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
            if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > raw.size())
                return 0;
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE)
                return 0;

            const auto* secs = IMAGE_FIRST_SECTION(nt);
            const WORD nsec = nt->FileHeader.NumberOfSections;
            if (reinterpret_cast<const uint8_t*>(secs + nsec) > raw.data() + raw.size())
                return 0;

            std::vector<std::pair<uint32_t, uint32_t>> data_ranges;
            for (WORD s = 0; s < nsec; ++s)
            {
                const DWORD ch = secs[s].Characteristics;
                if ((ch & IMAGE_SCN_MEM_WRITE) && !(ch & IMAGE_SCN_MEM_DISCARDABLE) && !(ch & IMAGE_SCN_MEM_EXECUTE))
                {
                    const uint32_t vstart = secs[s].VirtualAddress;
                    const uint32_t vsize = (std::max)(secs[s].Misc.VirtualSize, secs[s].SizeOfRawData);
                    data_ranges.emplace_back(vstart, vstart + vsize);
                }
            }
            auto in_data = [&](uint32_t rva) {
                for (const auto& r : data_ranges)
                    if (rva >= r.first && rva + 8 <= r.second)
                        return true;
                return false;
            };

            std::unordered_set<uint32_t> tried;
            for (WORD s = 0; s < nsec; ++s)
            {
                const DWORD ch = secs[s].Characteristics;
                if (!(ch & IMAGE_SCN_MEM_EXECUTE) || (ch & IMAGE_SCN_MEM_DISCARDABLE))
                    continue;
                const uint32_t rstart = secs[s].PointerToRawData;
                const uint32_t rsize = secs[s].SizeOfRawData;
                if (rstart + rsize > raw.size() || rsize < 7)
                    continue;

                const uint8_t* code = raw.data() + rstart;
                for (uint32_t i = 0; i + 7 <= rsize; ++i)
                {
                    if ((code[i] == 0x48 || code[i] == 0x4C) &&
                        (code[i + 1] == 0x8B || code[i + 1] == 0x8D) &&
                        (code[i + 2] & 0xC7) == 0x05)
                    {
                        int32_t disp = 0;
                        std::memcpy(&disp, code + i + 3, 4);
                        const int64_t cand = static_cast<int64_t>(secs[s].VirtualAddress + i + 7) + disp;
                        if (cand <= 0 || cand > 0x7FFFFFFF)
                            continue;
                        const uint32_t cand_rva = static_cast<uint32_t>(cand);
                        if (!in_data(cand_rva) || !tried.insert(cand_rva).second)
                            continue;

                        std::uintptr_t cur = 0;
                        if (!SafeRkmVal(kernel, ndis_base + cand_rva, cur))
                            continue;
                        std::unordered_set<std::uintptr_t> seen;
                        for (int hop = 0; hop < 32 && IsKernelPtr(cur); ++hop)
                        {
                            if (!seen.insert(cur).second)
                                break;
                            std::uintptr_t if_block = 0;
                            if (SafeRkmVal(kernel, cur + off.if_block_off, if_block) &&
                                MatchIfBlockGuid(kernel, if_block, targets, out_guid_off))
                            {
                                out_if_block_off = off.if_block_off;
                                return cand_rva;
                            }
                            // Fallback probe if NDIS_MINIPORT_BLOCK::IfBlock offset shifted on newer builds
                            for (uint32_t probe_off = 0xE00; probe_off <= 0x1300; probe_off += sizeof(PVOID))
                            {
                                if (probe_off == off.if_block_off) continue;
                                if (SafeRkmVal(kernel, cur + probe_off, if_block) &&
                                    MatchIfBlockGuid(kernel, if_block, targets, out_guid_off))
                                {
                                    out_if_block_off = probe_off;
                                    return cand_rva;
                                }
                            }
                            if (!SafeRkmVal(kernel, cur + off.next_global_off, cur))
                                break;
                        }
                    }
                }
            }
            return 0;
        }
    }

    int Mapper::SpoofNdisMacs(const NdisOffsets& off, const std::vector<NdisAdapterTarget>& targets)
    {
        if (!impl_->kernel || targets.empty())
            return 0;

        const auto ndis_base = util::get_module_base("ndis.sys");
        if (!ndis_base)
            return 0;

        uint32_t resolved_if_block_off = off.if_block_off;
        uint32_t resolved_guid_off = off.if_guid_off;
        uint32_t resolved_gen_attr_off = off.gen_attr_off;
        uint32_t resolved_next_off = off.next_global_off;
        uint32_t list_rva = off.miniport_list_rva;
        if (!list_rva)
            list_rva = FindNdisMiniportListFromDisk(impl_->kernel.get(), ndis_base, off, targets, resolved_if_block_off, resolved_guid_off);

        if (!list_rva)
            return 0;

        int patched = 0;
        std::vector<bool> target_done(targets.size(), false);
        for (int pass = 0; pass < 3; ++pass)
        {
            if (pass > 0)
            {
                bool any_left = false;
                for (bool d : target_done) if (!d) { any_left = true; break; }
                if (!any_left)
                    break;
                Sleep(700);
            }

            std::unordered_set<std::uintptr_t> visited;
            std::uintptr_t cur = 0;
            SafeRkmVal(impl_->kernel.get(), ndis_base + list_rva, cur);

            for (int hop = 0; hop < 256 && IsKernelPtr(cur); ++hop)
            {
                if (!visited.insert(cur).second)
                    break;

                std::uintptr_t if_block = 0;
                if (!SafeRkmVal(impl_->kernel.get(), cur + resolved_if_block_off, if_block) || !IsKernelPtr(if_block))
                {
                    for (uint32_t probe_off = 0xE00; probe_off <= 0x1300; probe_off += sizeof(PVOID))
                    {
                        std::uintptr_t cand_if = 0;
                        if (SafeRkmVal(impl_->kernel.get(), cur + probe_off, cand_if) &&
                            MatchIfBlockGuid(impl_->kernel.get(), cand_if, targets, resolved_guid_off))
                        {
                            resolved_if_block_off = probe_off;
                            if_block = cand_if;
                            break;
                        }
                    }
                }
                if (IsKernelPtr(if_block))
                {
                    uint8_t if_buf[0xA00]{};
                    const size_t if_got = SafeRkmPartial(impl_->kernel.get(), if_buf, if_block, sizeof(if_buf));
                    if (if_got >= 0x200)
                    {
                        const NdisAdapterTarget* match = nullptr;
                        size_t match_idx = 0;
                        if (resolved_guid_off + sizeof(GUID) <= if_got)
                        {
                            for (size_t ti = 0; ti < targets.size(); ++ti)
                            {
                                if (std::memcmp(if_buf + resolved_guid_off, &targets[ti].interface_guid, sizeof(GUID)) == 0)
                                {
                                    match = &targets[ti];
                                    match_idx = ti;
                                    break;
                                }
                            }
                        }
                        if (!match)
                        {
                            for (uint32_t goff = 0; goff + sizeof(GUID) <= if_got && !match; goff += 2)
                            {
                                for (size_t ti = 0; ti < targets.size(); ++ti)
                                {
                                    if (std::memcmp(if_buf + goff, &targets[ti].interface_guid, sizeof(GUID)) == 0)
                                    {
                                        resolved_guid_off = goff;
                                        match = &targets[ti];
                                        match_idx = ti;
                                        break;
                                    }
                                }
                            }
                        }

                        if (match && !target_done[match_idx])
                        {
                            struct IfPhysAddrHead
                            {
                                USHORT Length;
                                UCHAR Address[32];
                            };

                            uint32_t curr_off = off.if_curr_mac_off;
                            uint32_t perm_off = off.if_perm_mac_off;
                            auto valid_mac_slot = [&](uint32_t o) -> bool {
                                if (o + sizeof(IfPhysAddrHead) > if_got)
                                    return false;
                                const auto* h = reinterpret_cast<const IfPhysAddrHead*>(if_buf + o);
                                if (h->Length != 6)
                                    return false;
                                static constexpr uint8_t kZ[6]{};
                                static constexpr uint8_t kF[6]{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
                                return std::memcmp(h->Address, kZ, 6) != 0 && std::memcmp(h->Address, kF, 6) != 0;
                            };

                            if (match->has_orig_perm_mac)
                            {
                                for (uint32_t o = 0x100; o + 8 <= if_got; o += 2)
                                {
                                    const USHORT len = *reinterpret_cast<const USHORT*>(if_buf + o);
                                    if (len == 6 && std::memcmp(if_buf + o + 2, match->orig_perm_mac, 6) == 0)
                                    {
                                        perm_off = o;
                                        if (o >= 0x22 && valid_mac_slot(o - 0x22))
                                            curr_off = o - 0x22;
                                        break;
                                    }
                                }
                            }
                            if (!valid_mac_slot(curr_off) || !valid_mac_slot(perm_off))
                            {
                                for (uint32_t o = 0x200; o + 0x22 + sizeof(IfPhysAddrHead) <= if_got; o += 2)
                                {
                                    if (valid_mac_slot(o) && valid_mac_slot(o + 0x22))
                                    {
                                        curr_off = o;
                                        perm_off = o + 0x22;
                                        break;
                                    }
                                }
                            }

                            IfPhysAddrHead perm_addr{};
                            IfPhysAddrHead curr_addr{};
                            uint8_t orig_perm[6]{};
                            uint8_t orig_curr[6]{};
                            bool has_orig_perm = false;
                            bool has_orig_curr = false;

                            if (SafeRkmVal(impl_->kernel.get(), if_block + perm_off, perm_addr) &&
                                perm_addr.Length == 6)
                            {
                                std::memcpy(orig_perm, perm_addr.Address, 6);
                                has_orig_perm = true;
                                if (IsKernelPageWritable(impl_->kernel.get(), if_block + perm_off + 2))
                                    impl_->kernel->wkm(reinterpret_cast<void*>(if_block + perm_off + 2),
                                        const_cast<uint8_t*>(match->mac), 6);
                            }
                            else if (match->has_orig_perm_mac)
                            {
                                std::memcpy(orig_perm, match->orig_perm_mac, 6);
                                has_orig_perm = true;
                            }

                            if (SafeRkmVal(impl_->kernel.get(), if_block + curr_off, curr_addr) &&
                                curr_addr.Length == 6)
                            {
                                std::memcpy(orig_curr, curr_addr.Address, 6);
                                has_orig_curr = true;
                                if (IsKernelPageWritable(impl_->kernel.get(), if_block + curr_off + 2))
                                    impl_->kernel->wkm(reinterpret_cast<void*>(if_block + curr_off + 2),
                                        const_cast<uint8_t*>(match->mac), 6);
                            }

                            std::uintptr_t gen_attr = 0;
                            auto looks_like_gen_attr = [&](std::uintptr_t cand) -> bool {
                                if (!IsKernelPtr(cand) || !IsKernelPageValid(impl_->kernel.get(), cand + off.attr_curr_mac_off))
                                    return false;
                                uint8_t hdr_t = 0;
                                if (!SafeRkmVal(impl_->kernel.get(), cand, hdr_t))
                                    return false;
                                uint8_t mac_buf[6]{};
                                if (has_orig_perm && SafeRkm(impl_->kernel.get(), mac_buf, cand + off.attr_perm_mac_off, 6) &&
                                    std::memcmp(mac_buf, orig_perm, 6) == 0)
                                    return true;
                                if (has_orig_curr && SafeRkm(impl_->kernel.get(), mac_buf, cand + off.attr_curr_mac_off, 6) &&
                                    std::memcmp(mac_buf, orig_curr, 6) == 0)
                                    return true;
                                return hdr_t == 0x9F || hdr_t == 0x9E;
                            };
                            if (!SafeRkmVal(impl_->kernel.get(), cur + resolved_gen_attr_off, gen_attr) ||
                                !looks_like_gen_attr(gen_attr))
                            {
                                gen_attr = 0;
                                for (uint32_t ga_off = 0x900; ga_off <= 0xC80; ga_off += sizeof(PVOID))
                                {
                                    std::uintptr_t cand_ga = 0;
                                    if (SafeRkmVal(impl_->kernel.get(), cur + ga_off, cand_ga) && looks_like_gen_attr(cand_ga))
                                    {
                                        resolved_gen_attr_off = ga_off;
                                        gen_attr = cand_ga;
                                        break;
                                    }
                                }
                            }
                            if (IsKernelPtr(gen_attr) &&
                                IsKernelPageWritable(impl_->kernel.get(), gen_attr + off.attr_perm_mac_off) &&
                                IsKernelPageWritable(impl_->kernel.get(), gen_attr + off.attr_curr_mac_off))
                            {
                                impl_->kernel->wkm(reinterpret_cast<void*>(gen_attr + off.attr_perm_mac_off),
                                    const_cast<uint8_t*>(match->mac), 6);
                                impl_->kernel->wkm(reinterpret_cast<void*>(gen_attr + off.attr_curr_mac_off),
                                    const_cast<uint8_t*>(match->mac), 6);
                            }

                            std::uintptr_t eth_db = 0;
                            if (SafeRkmVal(impl_->kernel.get(), cur + off.eth_db_off, eth_db) && IsKernelPtr(eth_db))
                            {
                                uint8_t eth_mac[6]{};
                                if (SafeRkm(impl_->kernel.get(), eth_mac, eth_db + off.xfilter_addr_off, 6))
                                {
                                    const uint8_t zero[6]{};
                                    if (std::memcmp(eth_mac, zero, 6) != 0 &&
                                        IsKernelPageWritable(impl_->kernel.get(), eth_db + off.xfilter_addr_off))
                                    {
                                        impl_->kernel->wkm(reinterpret_cast<void*>(eth_db + off.xfilter_addr_off),
                                            const_cast<uint8_t*>(match->mac), 6);
                                    }
                                }
                            }

                            std::uintptr_t adapter_ctx = 0;
                            if (SafeRkmVal(impl_->kernel.get(), cur + off.ctx_off, adapter_ctx) &&
                                IsKernelPtr(adapter_ctx) && (has_orig_perm || has_orig_curr))
                            {
                                static constexpr uint8_t kZero[6] = {0, 0, 0, 0, 0, 0};
                                static constexpr uint8_t kBcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
                                const bool valid_perm = has_orig_perm &&
                                    std::memcmp(orig_perm, kZero, 6) != 0 &&
                                    std::memcmp(orig_perm, kBcast, 6) != 0 &&
                                    std::memcmp(orig_perm, match->mac, 6) != 0;
                                const bool valid_curr = has_orig_curr &&
                                    std::memcmp(orig_curr, kZero, 6) != 0 &&
                                    std::memcmp(orig_curr, kBcast, 6) != 0 &&
                                    std::memcmp(orig_curr, match->mac, 6) != 0;

                                if (valid_perm || valid_curr)
                                {
                                    auto patch_mac_range = [&](std::uintptr_t base_addr, size_t max_pages) {
                                        uint8_t page_buf[0x1000]{};
                                        for (size_t pg = 0; pg < max_pages; ++pg)
                                        {
                                            const std::uintptr_t scan_addr = base_addr + pg * 0x1000;
                                            const size_t got = SafeRkmPartial(impl_->kernel.get(), page_buf, scan_addr, sizeof(page_buf));
                                            if (got < 6)
                                                break;
                                            for (size_t off_b = 0; off_b + 6 <= got; ++off_b)
                                            {
                                                if ((valid_perm && std::memcmp(page_buf + off_b, orig_perm, 6) == 0) ||
                                                    (valid_curr && std::memcmp(page_buf + off_b, orig_curr, 6) == 0))
                                                {
                                                    const std::uintptr_t dst_addr = scan_addr + off_b;
                                                    if (IsKernelPageWritable(impl_->kernel.get(), dst_addr) &&
                                                        IsKernelPageWritable(impl_->kernel.get(), dst_addr + 5))
                                                    {
                                                        impl_->kernel->wkm(reinterpret_cast<void*>(dst_addr),
                                                            const_cast<uint8_t*>(match->mac), 6);
                                                    }
                                                }
                                            }
                                            if (got < sizeof(page_buf))
                                                break;
                                        }
                                    };

                                    // Also scrub cached permanent/current MAC inside _NDIS_MINIPORT_BLOCK itself.
                                    patch_mac_range(cur, 2);
                                    if (IsKernelPtr(gen_attr))
                                        patch_mac_range(gen_attr, 1);

                                    // Intel e1d / e2f / Netwtw MiniportAdapterContext can span 4-8 pages
                                    // and store internal hw MAC structs 1-3 pointer hops deep (WDF/CAdapter).
                                    patch_mac_range(adapter_ctx, 8);

                                    uint8_t hdr_buf[0x800]{};
                                    const size_t hdr_got = SafeRkmPartial(impl_->kernel.get(), hdr_buf, adapter_ctx, sizeof(hdr_buf));
                                    if (hdr_got >= sizeof(std::uintptr_t))
                                    {
                                        std::unordered_set<std::uintptr_t> sub_seen;
                                        std::vector<std::uintptr_t> l1_ptrs, l2_ptrs;
                                        for (size_t po = 0; po + sizeof(std::uintptr_t) <= hdr_got && sub_seen.size() < 24; po += sizeof(std::uintptr_t))
                                        {
                                            std::uintptr_t sub_ptr = 0;
                                            std::memcpy(&sub_ptr, hdr_buf + po, sizeof(sub_ptr));
                                            if (IsKernelPtr(sub_ptr) && (sub_ptr & 0x7) == 0 && sub_seen.insert(sub_ptr).second)
                                            {
                                                patch_mac_range(sub_ptr, 2);
                                                l1_ptrs.push_back(sub_ptr);
                                            }
                                        }
                                        for (std::uintptr_t sp : l1_ptrs)
                                        {
                                            uint8_t l2_buf[0x400]{};
                                            const size_t l2_got = SafeRkmPartial(impl_->kernel.get(), l2_buf, sp, sizeof(l2_buf));
                                            for (size_t po = 0; po + sizeof(std::uintptr_t) <= l2_got && sub_seen.size() < 48; po += sizeof(std::uintptr_t))
                                            {
                                                std::uintptr_t p2 = 0;
                                                std::memcpy(&p2, l2_buf + po, sizeof(p2));
                                                if (IsKernelPtr(p2) && (p2 & 0x7) == 0 && sub_seen.insert(p2).second)
                                                {
                                                    patch_mac_range(p2, 2);
                                                    l2_ptrs.push_back(p2);
                                                }
                                            }
                                        }
                                        for (std::uintptr_t sp2 : l2_ptrs)
                                        {
                                            uint8_t l3_buf[0x200]{};
                                            const size_t l3_got = SafeRkmPartial(impl_->kernel.get(), l3_buf, sp2, sizeof(l3_buf));
                                            for (size_t po = 0; po + sizeof(std::uintptr_t) <= l3_got && sub_seen.size() < 72; po += sizeof(std::uintptr_t))
                                            {
                                                std::uintptr_t p3 = 0;
                                                std::memcpy(&p3, l3_buf + po, sizeof(p3));
                                                if (IsKernelPtr(p3) && (p3 & 0x7) == 0 && sub_seen.insert(p3).second)
                                                    patch_mac_range(p3, 1);
                                            }
                                        }
                                    }
                                }
                            }

                            target_done[match_idx] = true;
                            patched++;
                        }
                    }
                }
                std::uintptr_t next_mp = 0;
                if (!SafeRkmVal(impl_->kernel.get(), cur + resolved_next_off, next_mp) ||
                    (next_mp != 0 && !IsKernelPtr(next_mp)))
                {
                    next_mp = 0;
                    for (uint32_t probe_next = 0xE00; probe_next <= 0x1280; probe_next += sizeof(PVOID))
                    {
                        if (probe_next == resolved_if_block_off)
                            continue;
                        std::uintptr_t cand = 0;
                        std::uintptr_t cand_if = 0;
                        if (SafeRkmVal(impl_->kernel.get(), cur + probe_next, cand) &&
                            IsKernelPtr(cand) && cand != cur && cand != if_block &&
                            SafeRkmVal(impl_->kernel.get(), cand + resolved_if_block_off, cand_if) &&
                            MatchIfBlockGuid(impl_->kernel.get(), cand_if, targets, resolved_guid_off))
                        {
                            resolved_next_off = probe_next;
                            next_mp = cand;
                            break;
                        }
                    }
                }
                cur = next_mp;
            }
        }

        return patched;
    }

    bool Mapper::CleanMapperTraces(std::string* out_detail)
    {
        if (!impl_->kernel)
            return false;

        const std::wstring key_w = impl_->vulnerable_key.empty() ? L"" : ToWideAscii(impl_->vulnerable_key);
        const auto nt_base = util::get_module_base("ntoskrnl.exe");
        const auto ci_base = util::get_module_base("ci.dll");
        const auto fn_acq = util::get_kernel_export("ntoskrnl.exe", "ExAcquireResourceExclusiveLite");
        const auto fn_rel = util::get_kernel_export("ntoskrnl.exe", "ExReleaseResourceLite");
        const auto fn_free_tag = util::get_kernel_export("ntoskrnl.exe", "ExFreePoolWithTag");
        const auto fn_enum_avl = util::get_kernel_export("ntoskrnl.exe", "RtlEnumerateGenericTableWithoutSplayingAvl");
        const auto fn_del_avl = util::get_kernel_export("ntoskrnl.exe", "RtlDeleteElementGenericTableAvl");

        using FnAcqRes = BOOLEAN(__stdcall*)(PVOID, BOOLEAN);
        using FnRelRes = void(__stdcall*)(PVOID);
        using FnFreeTag = void(__stdcall*)(PVOID, ULONG);
        using FnEnumAvl = PVOID(__stdcall*)(PVOID, PVOID*);
        using FnDelAvl = BOOLEAN(__stdcall*)(PVOID, PVOID);

        uint32_t raw_ts = 0;
        if (sizeof(vdm::raw_driver) >= sizeof(IMAGE_DOS_HEADER))
        {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(vdm::raw_driver);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= sizeof(vdm::raw_driver))
            {
                const auto* nt_raw = reinterpret_cast<const IMAGE_NT_HEADERS64*>(vdm::raw_driver + dos->e_lfanew);
                if (nt_raw->Signature == IMAGE_NT_SIGNATURE)
                    raw_ts = nt_raw->FileHeader.TimeDateStamp;
            }
        }

        bool cleaned_piddb = false;
        bool cleaned_ci = false;

        // Note: NEVER call KeEnterCriticalRegion across individual vdm::syscall invocations;
        // returning to usermode with KernelApcDisable != 0 causes APC_INDEX_MISMATCH (0x1).

        // 1. Scrub PiDDBCacheTable entry for vulnerable physmem provider
        if (nt_base && impl_->k_off.piddb_lock_rva && impl_->k_off.piddb_table_rva &&
            fn_acq && fn_rel && fn_enum_avl && fn_del_avl && (!key_w.empty() || raw_ts != 0))
        {
            const std::uintptr_t piddb_lock = nt_base + impl_->k_off.piddb_lock_rva;
            const std::uintptr_t piddb_tbl = nt_base + impl_->k_off.piddb_table_rva;
            const ULONG64 restart_pool = impl_->AllocPool(sizeof(PVOID));
            if (restart_pool && IsKernelPageValid(impl_->kernel.get(), piddb_lock) &&
                IsKernelPageValid(impl_->kernel.get(), piddb_tbl))
            {
                impl_->kernel->wkm<PVOID>(restart_pool, nullptr);
                if (impl_->kernel->syscall<FnAcqRes>(fn_acq, reinterpret_cast<PVOID>(piddb_lock), TRUE))
                {
                    for (int guard = 0; guard < 2048; ++guard)
                    {
                        PVOID elem = impl_->kernel->syscall<FnEnumAvl>(
                            fn_enum_avl, reinterpret_cast<PVOID>(piddb_tbl), reinterpret_cast<PVOID*>(restart_pool));
                        const std::uintptr_t elem_addr = reinterpret_cast<std::uintptr_t>(elem);
                        if (!IsKernelPtr(elem_addr) || !IsKernelPageValid(impl_->kernel.get(), elem_addr))
                            break;

                        uint32_t stamp = 0;
                        USHORT len = 0;
                        std::uintptr_t buf = 0;
                        SafeRkmVal(impl_->kernel.get(), elem_addr + impl_->k_off.piddb_stamp_off, stamp);
                        SafeRkmVal(impl_->kernel.get(), elem_addr + impl_->k_off.piddb_name_off, len);
                        SafeRkmVal(impl_->kernel.get(), elem_addr + impl_->k_off.piddb_name_off + 8, buf);

                        bool name_match = false;
                        if (!key_w.empty() && len > 0 && len < 1024 && IsKernelPtr(buf) &&
                            IsKernelPageValid(impl_->kernel.get(), buf))
                        {
                            std::wstring wname(len / sizeof(wchar_t), L'\0');
                            if (SafeRkm(impl_->kernel.get(), wname.data(), buf, len))
                                name_match = ContainsInsensitiveW(wname, key_w);
                        }

                        if (name_match || (raw_ts && stamp == raw_ts))
                        {
                            if (len > 0 && len < 1024 && IsKernelPtr(buf) &&
                                IsKernelPageValid(impl_->kernel.get(), buf))
                            {
                                std::vector<BYTE> zeros(len, 0);
                                impl_->kernel->wkm(reinterpret_cast<void*>(buf), zeros.data(), len);
                            }
                            std::uintptr_t flink = 0, blink = 0;
                            SafeRkmVal(impl_->kernel.get(), elem_addr + impl_->k_off.piddb_list_off, flink);
                            SafeRkmVal(impl_->kernel.get(), elem_addr + impl_->k_off.piddb_list_off + 8, blink);
                            if (IsKernelPtr(flink) && IsKernelPtr(blink) &&
                                IsKernelPageValid(impl_->kernel.get(), flink + 8) &&
                                IsKernelPageValid(impl_->kernel.get(), blink))
                            {
                                impl_->kernel->wkm<std::uintptr_t>(flink + 8, blink);
                                impl_->kernel->wkm<std::uintptr_t>(blink, flink);
                            }
                            if (impl_->kernel->syscall<FnDelAvl>(fn_del_avl, reinterpret_cast<PVOID>(piddb_tbl), elem))
                            {
                                cleaned_piddb = true;
                                impl_->kernel->wkm<PVOID>(restart_pool, nullptr);
                            }
                            else
                            {
                                break;
                            }
                        }
                    }
                    impl_->kernel->syscall<FnRelRes>(fn_rel, reinterpret_cast<PVOID>(piddb_lock));
                }
                impl_->FreePoolZero(restart_pool, sizeof(PVOID));
            }
            else if (restart_pool)
            {
                impl_->FreePoolZero(restart_pool, sizeof(PVOID));
            }
        }

        // 2. Scrub ci.dll!g_KernelHashBucketList entry for vulnerable physmem provider
        if (!key_w.empty() && ci_base && impl_->k_off.ci_hash_bucket_rva && impl_->k_off.ci_hash_lock_rva &&
            fn_acq && fn_rel && fn_free_tag)
        {
            const std::uintptr_t ci_lock = ci_base + impl_->k_off.ci_hash_lock_rva;
            const std::uintptr_t ci_head = ci_base + impl_->k_off.ci_hash_bucket_rva;
            if (IsKernelPageValid(impl_->kernel.get(), ci_lock) &&
                IsKernelPageValid(impl_->kernel.get(), ci_head) &&
                impl_->kernel->syscall<FnAcqRes>(fn_acq, reinterpret_cast<PVOID>(ci_lock), TRUE))
            {
                std::uintptr_t prev_next = ci_head;
                std::uintptr_t cur = 0;
                SafeRkmVal(impl_->kernel.get(), prev_next, cur);
                for (int guard = 0; guard < 4096 && IsKernelPtr(cur) && IsKernelPageValid(impl_->kernel.get(), cur); ++guard)
                {
                    std::uintptr_t next = 0;
                    USHORT len = 0;
                    std::uintptr_t buf = 0;
                    if (!SafeRkmVal(impl_->kernel.get(), cur, next))
                        break;
                    SafeRkmVal(impl_->kernel.get(), cur + 0x08, len);
                    SafeRkmVal(impl_->kernel.get(), cur + 0x10, buf);
                    bool matched = false;
                    if (len > 0 && len < 1024 && IsKernelPtr(buf) &&
                        IsKernelPageValid(impl_->kernel.get(), buf))
                    {
                        std::wstring wname(len / sizeof(wchar_t), L'\0');
                        if (SafeRkm(impl_->kernel.get(), wname.data(), buf, len))
                            matched = ContainsInsensitiveW(wname, key_w);
                    }
                    if (matched)
                    {
                        std::vector<BYTE> zeros(len, 0);
                        impl_->kernel->wkm(reinterpret_cast<void*>(buf), zeros.data(), len);
                        if (IsKernelPageValid(impl_->kernel.get(), prev_next))
                            impl_->kernel->wkm<std::uintptr_t>(prev_next, next);
                        impl_->kernel->syscall<FnFreeTag>(fn_free_tag, reinterpret_cast<PVOID>(cur), 0UL);
                        cleaned_ci = true;
                        cur = next;
                        continue;
                    }
                    prev_next = cur;
                    cur = next;
                }
                impl_->kernel->syscall<FnRelRes>(fn_rel, reinterpret_cast<PVOID>(ci_lock));
            }
        }

        if (out_detail)
        {
            *out_detail = std::string("PiDDB:") + (cleaned_piddb ? "ok" : "miss") +
                          " CI:" + (cleaned_ci ? "ok" : "miss");
        }
        return cleaned_piddb || cleaned_ci;
    }
}
