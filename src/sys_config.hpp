// sys_config.hpp — EOS/EAC hardware config snapshot and drift baseline
//
// The client reports what it believes the box provides as a bitmask from
// EOS_AntiCheatClient_GetSystemConfig. That mask is an input to server-side
// scoring, not a verdict, but the *change* in it is the part worth tracking:
// a machine that has presented the same config for months and then presents a
// different one has told the backend something happened, and that is cheaper to
// detect than any single spoofed string.
//
// Bit names below follow the order the client's own flag-to-string helper
// reports them, which is ascending bit order. Confirm the indices against
// eos_anticheatclient_types.h, or empirically by toggling one firmware setting
// and reading which bit clears. The drift comparison in CompareAndUpdate does
// not depend on the naming: it diffs raw bits either way.
#pragma once

#include <Windows.h>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <string>

#include "profile_store.hpp"

namespace aegis::sysconfig
{
    constexpr uint64_t kBitCryptoProcessor = 1ull << 0;  // TPM 2.0 usable
    constexpr uint64_t kBitSecureBoot      = 1ull << 1;  // UEFI Secure Boot enforcing
    constexpr uint64_t kBitIommu           = 1ull << 2;  // VT-d / AMD-Vi
    constexpr uint64_t kBitStableOsVersion = 1ull << 3;
    constexpr uint64_t kBitUnnamedHigh     = 1ull << 31;

    struct Snapshot
    {
        uint64_t mask = 0;
        uint32_t build = 0;
        bool     valid = false;
    };

    inline const wchar_t* const* ModuleNames()
    {
        static const wchar_t* const names[] =
        {
            L"EOSSDK-Win64-Shipping.dll",
            L"EOSSDK-Win32-Shipping.dll",
        };
        return names;
    }

    inline std::string Describe(uint64_t mask)
    {
        struct Bit { uint64_t bit; const char* name; };
        static const Bit bits[] =
        {
            { kBitCryptoProcessor, "CryptoProcessor" },
            { kBitSecureBoot,      "SecureBoot" },
            { kBitIommu,           "Iommu" },
            { kBitStableOsVersion, "StableOSVersion" },
        };

        std::string out;
        uint64_t covered = 0;
        for (const Bit& b : bits)
        {
            if (!(mask & b.bit))
                continue;
            if (!out.empty())
                out += '|';
            out += b.name;
            covered |= b.bit;
        }
        if (out.empty())
            out = "(none)";

        const uint64_t unknown = mask & ~covered;
        if (unknown)
        {
            char buf[32]{};
            std::snprintf(buf, sizeof(buf), "%016llX", static_cast<unsigned long long>(unknown));
            out += " | unnamed 0x";
            out += buf;
        }
        return out;
    }

    inline std::string Tier(uint64_t mask)
    {
        const bool tpm = (mask & kBitCryptoProcessor) != 0;
        const bool sb = (mask & kBitSecureBoot) != 0;
        const bool iommu = (mask & kBitIommu) != 0;

        if (!sb)
            return "T1 (Secure Boot off - ladder capped)";
        int tier = 2;
        if (tpm)
            tier = 3;
        if (iommu)
            tier = 4;
        return "T" + std::to_string(tier);
    }

    // The two exports are resolved at runtime: they are not present in every
    // public EOS header, and the client module is what actually owns them.
    inline bool Read(Snapshot& out, std::string& detail)
    {
        out = {};
        HMODULE mod = nullptr;
        bool loaded_here = false;

        const wchar_t* const* names = ModuleNames();
        for (int i = 0; i < 2; ++i)
        {
            mod = GetModuleHandleW(names[i]);
            if (mod)
                break;
            mod = LoadLibraryW(names[i]);
            if (mod)
            {
                loaded_here = true;
                break;
            }
        }

        if (!mod)
        {
            detail = "EOSSDK not loaded and not resolvable from the executable directory";
            return false;
        }

        using FnBuildId = int32_t(__cdecl*)(void*, uint32_t*);
        using FnConfig = int32_t(__cdecl*)(void*, uint64_t*);

        auto get_build = reinterpret_cast<FnBuildId>(
            reinterpret_cast<void*>(GetProcAddress(mod, "EOS_AntiCheatClient_GetModuleBuildId")));
        auto get_config = reinterpret_cast<FnConfig>(
            reinterpret_cast<void*>(GetProcAddress(mod, "EOS_AntiCheatClient_GetSystemConfig")));

        if (!get_config)
        {
            if (loaded_here)
                FreeLibrary(mod);
            detail = "EOS_AntiCheatClient_GetSystemConfig is not exported by this client";
            return false;
        }

        uint64_t mask = 0;
        const int32_t rc = get_config(nullptr, &mask);
        if (rc != 0)
        {
            if (loaded_here)
                FreeLibrary(mod);
            char buf[96]{};
            std::snprintf(buf, sizeof(buf),
                "GetSystemConfig returned %d - a live AntiCheatClient handle is required", rc);
            detail = buf;
            return false;
        }

        out.mask = mask;
        out.valid = true;
        out.build = 0;

        if (get_build)
        {
            uint32_t build = 0;
            if (get_build(nullptr, &build) == 0)
                out.build = build;
        }

        if (loaded_here)
            FreeLibrary(mod);
        detail.clear();
        return true;
    }

    // Records the current config and reports what moved since the last run.
    // The baseline is updated after reporting, so the next run compares against
    // the state that is actually live now rather than against the first ever
    // observation.
    inline void CompareAndUpdate(const Snapshot& now, const std::function<void(const std::string&)>& log)
    {
        if (!log || !now.valid)
            return;

        std::string head = "[*] EOS config: " + Describe(now.mask) +
                           " | module build " + std::to_string(now.build) +
                           " | tier " + Tier(now.mask);
        log(head);

        uint32_t prev_build = 0;
        uint32_t changes = 0;
        uint64_t prev_mask = 0;
        const bool have = aegis::persist::load_config_baseline(prev_build, prev_mask, changes);

        if (!have)
        {
            aegis::persist::save_config_baseline(now.build, now.mask, 0);
            log("[+] Config baseline recorded (first run).");
            return;
        }

        const uint64_t lost = prev_mask & ~now.mask;
        const uint64_t gained = now.mask & ~prev_mask;

        if (!lost && !gained && prev_build == now.build)
        {
            log("[+] Hardware config matches baseline - stable across sessions.");
            return;
        }

        ++changes;

        if (lost)
            log("[!] Config bits lost: " + Describe(lost));
        if (gained)
            log("[!] Config bits gained: " + Describe(gained));
        if (prev_build != now.build)
            log("[!] EAC module build changed: " + std::to_string(prev_build) +
                " -> " + std::to_string(now.build));

        if (lost & kBitCryptoProcessor)
            log("[!] TPM no longer reported: identity now rests on disk, SMBIOS and derived GUIDs.");
        if (gained & kBitCryptoProcessor)
            log("[!] TPM reported again: the endorsement key is back in play and survives any string spoof.");

        aegis::persist::save_config_baseline(now.build, now.mask, changes);
    }
}
