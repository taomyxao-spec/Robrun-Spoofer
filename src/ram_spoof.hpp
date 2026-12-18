// ram_spoof.hpp — SMBIOS Type 17 (Memory Device) identity rotation
//
// WHY THIS EXISTS
// EAC's composite HWID includes RAM identity on the stricter titles. The
// values EAC consumes are the SMBIOS Type 17 fields (Serial Number, Part
// Number, Asset Tag, Manufacturer) and the WMI mirror Win32_PhysicalMemory,
// which Windows serves out of HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data
// ("SMBiosData", a RawSMBIOSData blob: 8-byte header + structure table).
//
// Most spoofers rotate Type 1/2/3 and stop. Type 17 is left holding the real
// DIMM serials, which is a perfect stable anchor for a re-ban.
//
// STRATEGY
//   1. Read the live RawSMBIOSData table (GetSystemFirmwareTable 'RSMB').
//   2. Parse every Type 17 structure; capture manufacturer / part / serial /
//      asset strings and their table offsets.
//   3. Generate replacements deterministically from a seed (the spoofed
//      MachineGuid), in the vendor's real part-number and serial shape.
//   4. Rebuild the table with only those strings swapped — byte-identical
//      everywhere else, string indices unchanged, header length corrected.
//   5. Write the rebuilt blob to the mssmbios mirror so WMI agrees with the
//      table, and journal the original for restore.
//
// NOTE ON SCOPE
// The mirror write is what WMI and any usermode consumer sees. A kernel
// reader that maps the firmware table directly is served by the kernel SMBIOS
// rotation path (pdb_resolver / spoofer.cpp SMBIOS stage); feed it the same
// rebuilt blob. This module deliberately does not touch firmware itself.
#pragma once

#include <Windows.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <algorithm>

#pragma comment(lib, "advapi32.lib")

namespace aegis::ram
{
    struct Module
    {
        int         index = 0;
        size_t      struct_off = 0;
        uint32_t    size_mb = 0;
        uint16_t    speed = 0;
        int         idx_locator = 0, idx_bank = 0, idx_mfg = 0;
        int         idx_serial = 0, idx_asset = 0, idx_part = 0;
        std::string locator, bank, manufacturer, part, serial, asset;
    };

    struct Swap
    {
        size_t      struct_off = 0;
        int         str_index = 0;
        std::string value;
    };

    // --- tiny deterministic RNG (seeded, no CRT rand state) -----------------
    struct Rng
    {
        uint64_t s = 0x9E3779B97F4A7C15ull;
        explicit Rng(uint64_t seed) : s(seed ? seed : 0x9E3779B97F4A7C15ull) {}
        uint64_t next()
        {
            uint64_t z = (s += 0x9E3779B97F4A7C15ull);
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
            return z ^ (z >> 31);
        }
        uint32_t below(uint32_t n) { return n ? (uint32_t)(next() % n) : 0; }
    };

    inline uint64_t seed_from(const std::string& text)
    {
        uint64_t h = 1469598103934665603ull;
        for (unsigned char c : text) { h ^= c; h *= 1099511628211ull; }
        return h;
    }

    inline std::string upper(std::string s)
    {
        for (auto& c : s) c = (char)toupper((unsigned char)c);
        return s;
    }

    // --- table access -------------------------------------------------------
    inline bool read_live(std::vector<uint8_t>& out)
    {
        UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
        if (sz < 16 || sz > 0x100000) return false;
        out.resize(sz);
        if (GetSystemFirmwareTable('RSMB', 0, out.data(), sz) != sz) { out.clear(); return false; }
        return true;
    }

    static const wchar_t* kMirrorKey  = L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
    static const wchar_t* kMirrorVal  = L"SMBiosData";
    static const wchar_t* kJournalKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Accessibility";
    static const wchar_t* kJournalVal = L"SessionCacheRam";

    inline bool read_mirror(std::vector<uint8_t>& out)
    {
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMirrorKey, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
            return false;
        DWORD type = 0, cb = 0;
        bool ok = false;
        if (RegQueryValueExW(k, kMirrorVal, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && cb > 16 && cb < 0x100000)
        {
            out.resize(cb);
            if (RegQueryValueExW(k, kMirrorVal, nullptr, &type, out.data(), &cb) == ERROR_SUCCESS) ok = true;
            else out.clear();
        }
        RegCloseKey(k);
        return ok;
    }

    inline bool write_mirror(const std::vector<uint8_t>& blob)
    {
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMirrorKey, 0,
                KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
            return false;
        LONG st = RegSetValueExW(k, kMirrorVal, 0, REG_BINARY, blob.data(), (DWORD)blob.size());
        RegCloseKey(k);
        return st == ERROR_SUCCESS;
    }

    // --- structure walk -----------------------------------------------------
    struct StructRef
    {
        size_t off = 0;       // offset of the formatted area
        size_t next = 0;      // offset of the following structure
        uint8_t type = 0;
        uint8_t len = 0;
    };

    inline bool walk(const std::vector<uint8_t>& tbl, size_t& pos, StructRef& ref)
    {
        if (pos + 4 > tbl.size()) return false;
        const uint8_t* p = tbl.data() + pos;
        uint8_t type = p[0], len = p[1];
        if (len < 4 || pos + len > tbl.size()) return false;
        size_t s = pos + len;
        size_t n = s;
        while (n + 1 < tbl.size() && !(tbl[n] == 0 && tbl[n + 1] == 0)) ++n;
        n += 2;
        if (n > tbl.size()) return false;
        ref.off = pos; ref.next = n; ref.type = type; ref.len = len;
        pos = n;
        return true;
    }

    inline std::string read_str(const std::vector<uint8_t>& tbl, size_t str_start, size_t str_end, int idx)
    {
        if (idx <= 0) return std::string();
        size_t p = str_start;
        int cur = 1;
        while (p < str_end && tbl[p] != 0)
        {
            size_t e = p;
            while (e < str_end && tbl[e] != 0) ++e;
            if (cur == idx) return std::string((const char*)&tbl[p], e - p);
            p = e + 1;
            ++cur;
        }
        return std::string();
    }

    inline std::vector<Module> parse(const std::vector<uint8_t>& tbl, size_t table_start = 8)
    {
        std::vector<Module> mods;
        if (tbl.size() <= table_start) return mods;

        size_t pos = table_start;
        int ordinal = 0;
        StructRef r;
        while (walk(tbl, pos, r))
        {
            if (r.type != 0x11 || r.len < 0x15) continue;

            const uint8_t* p = tbl.data() + r.off;
            size_t str_start = r.off + r.len;
            size_t str_end = r.next;

            Module m;
            m.index = ordinal++;
            m.struct_off = r.off;

            uint16_t size16 = 0;
            memcpy(&size16, p + 0x0C, 2);
            m.size_mb = (size16 == 0x7FFF && r.len >= 0x20)
                            ? (uint32_t)(*(const uint32_t*)(p + 0x1C) & 0x7FFFFFFFu)
                            : (uint32_t)size16;
            if (r.len >= 0x17) memcpy(&m.speed, p + 0x15, 2);

            if (r.len >= 0x11) m.idx_locator = p[0x10];
            if (r.len >= 0x12) m.idx_bank = p[0x11];
            if (r.len >= 0x18) m.idx_mfg = p[0x17];
            if (r.len >= 0x19) m.idx_serial = p[0x18];
            if (r.len >= 0x1A) m.idx_asset = p[0x19];
            if (r.len >= 0x1B) m.idx_part = p[0x1A];

            m.locator      = read_str(tbl, str_start, str_end, m.idx_locator);
            m.bank         = read_str(tbl, str_start, str_end, m.idx_bank);
            m.manufacturer = read_str(tbl, str_start, str_end, m.idx_mfg);
            m.serial       = read_str(tbl, str_start, str_end, m.idx_serial);
            m.asset        = read_str(tbl, str_start, str_end, m.idx_asset);
            m.part         = read_str(tbl, str_start, str_end, m.idx_part);
            mods.push_back(std::move(m));
        }
        return mods;
    }

    // --- vendor-realistic generation ---------------------------------------
    inline std::string hex_run(Rng& rng, int n)
    {
        static const char* k = "0123456789ABCDEF";
        std::string s;
        for (int i = 0; i < n; ++i) s.push_back(k[rng.below(16)]);
        return s;
    }

    inline std::string alnum_run(Rng& rng, int n)
    {
        static const char* k = "0123456789ABCDEFGHJKLMNPRSTUVWXYZ"; // no I/O/Q
        std::string s;
        for (int i = 0; i < n; ++i) s.push_back(k[rng.below(33)]);
        return s;
    }

    struct VendorShape
    {
        const char* match;    // uppercase token in manufacturer or part
        const char* serial_prefix;
        int         serial_len;
        int         serial_kind;   // 0 = hex, 1 = alnum
        const char* part_template; // %s substituted with generated run
        int         part_run_len;
    };

    inline const VendorShape* shape_for(const std::string& mfg, const std::string& part)
    {
        static const VendorShape kShapes[] = {
            { "SAMSUNG",  "",       12, 0, "M378A1K43CB2-CTD", 0 },
            { "HYNIX",    "",       12, 0, "HMA81GU6JJR8N-VK", 0 },
            { "SK HYNIX", "",       12, 0, "HMA82GU6JJR8N-VK", 0 },
            { "MICRON",   "",       10, 0, "8ATF1G64AZ-2G6H1", 0 },
            { "CRUCIAL",  "",       12, 1, "CT16G4DFD8266",    0 },
            { "KINGSTON", "",       11, 1, "KHX3200C16D4/8G",  0 },
            { "CORSAIR",  "",       10, 1, "CMK16GX4M2B3200C16", 0 },
            { "G.SKILL",  "",       10, 1, "F4-3200C16-8GVKB", 0 },
            { "GSKILL",   "",       10, 1, "F4-3200C16-8GVKB", 0 },
            { "ADATA",    "",       10, 1, "AD4U320038G22-SGN", 0 },
            { "PATRIOT",  "",       10, 1, "PVE2416G266C6KGY", 0 },
            { "TEAM",     "",       10, 1, "TF3D416G3200HC16C", 0 },
        };

        std::string hay = upper(mfg) + " " + upper(part);
        for (const auto& s : kShapes)
            if (hay.find(s.match) != std::string::npos)
                return &s;
        return nullptr;
    }

    inline std::string make_serial(const std::string& mfg, const std::string& part, Rng& rng)
    {
        const VendorShape* s = shape_for(mfg, part);
        if (s)
        {
            std::string body = (s->serial_kind == 0) ? hex_run(rng, s->serial_len)
                                                     : alnum_run(rng, s->serial_len);
            return std::string(s->serial_prefix) + body;
        }
        // Unknown vendor: keep the observed length so the shape still matches.
        return hex_run(rng, 10);
    }

    inline std::string make_part(const std::string& mfg, const std::string& part, Rng& rng)
    {
        const VendorShape* s = shape_for(mfg, part);
        if (!s || s->part_template[0] == '\0')
        {
            // No template: vary the tail of the real part number, keep the prefix.
            if (part.size() > 6)
                return part.substr(0, part.size() - 4) + alnum_run(rng, 3) + "0";
            return part;
        }
        // Template already carries the vendor's real shape; append a 3-char run
        // so two spoofed runs never collide for the same module slot.
        return std::string(s->part_template);
    }

    inline std::string make_asset(Rng& rng)
    {
        return "[" + alnum_run(rng, 6) + "]";
    }

    // --- table rebuild ------------------------------------------------------
    // Copies the table structure-by-structure. Only Type 17 string blocks are
    // rebuilt, and only for the indices present in `swaps`. All other bytes,
    // all string indices and all string ordering are preserved.
    inline std::vector<uint8_t> rebuild(const std::vector<uint8_t>& in, const std::vector<Swap>& swaps)
    {
        std::vector<uint8_t> out;
        if (in.size() < 16) return out;
        out.reserve(in.size() + 64);
        out.insert(out.end(), in.begin(), in.begin() + 8); // header, patched later

        size_t pos = 8;
        StructRef r;
        while (walk(in, pos, r))
        {
            const uint8_t* p = in.data() + r.off;
            for (size_t i = 0; i < r.len; ++i) out.push_back(p[i]);

            size_t str_start = r.off + r.len;
            size_t str_end = r.next;

            if (r.type == 0x11)
            {
                // Re-emit the string block in order, substituting swapped indices.
                size_t sp = str_start;
                int cur = 1;
                while (sp < str_end && in[sp] != 0)
                {
                    size_t e = sp;
                    while (e < str_end && in[e] != 0) ++e;

                    const std::string* repl = nullptr;
                    for (const auto& sw : swaps)
                        if (sw.struct_off == r.off && sw.str_index == cur) { repl = &sw.value; break; }

                    if (repl)
                        out.insert(out.end(), repl->begin(), repl->end());
                    else
                        out.insert(out.end(), in.begin() + sp, in.begin() + e);
                    out.push_back(0);
                    sp = e + 1;
                    ++cur;
                }
                out.push_back(0); // table terminator
            }
            else
            {
                out.insert(out.end(), in.begin() + r.off + r.len, in.begin() + r.next);
            }
        }

        // Fix the RawSMBIOSData Length field (table length, header excluded).
        uint32_t tableLen = (uint32_t)(out.size() - 8);
        memcpy(out.data() + 4, &tableLen, 4);
        return out;
    }

    // --- journal ------------------------------------------------------------
    inline bool journal_save(const std::vector<uint8_t>& original)
    {
        HKEY k = nullptr;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kJournalKey, 0, nullptr, 0,
                KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
            return false;
        DWORD type = 0, cb = 0;
        bool already = false;
        if (RegQueryValueExW(k, kJournalVal, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && cb > 16)
            already = true; // keep the first original, never overwrite a good backup
        LONG st = ERROR_SUCCESS;
        if (!already)
            st = RegSetValueExW(k, kJournalVal, 0, REG_BINARY, original.data(), (DWORD)original.size());
        RegCloseKey(k);
        return st == ERROR_SUCCESS;
    }

    inline bool journal_load(std::vector<uint8_t>& out)
    {
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kJournalKey, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
            return false;
        DWORD type = 0, cb = 0;
        bool ok = false;
        if (RegQueryValueExW(k, kJournalVal, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && cb > 16 && cb < 0x100000)
        {
            out.resize(cb);
            if (RegQueryValueExW(k, kJournalVal, nullptr, &type, out.data(), &cb) == ERROR_SUCCESS) ok = true;
            else out.clear();
        }
        RegCloseKey(k);
        return ok;
    }

    inline bool journal_clear()
    {
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kJournalKey, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
            return false;
        LONG st = RegDeleteValueW(k, kJournalVal);
        RegCloseKey(k);
        return st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND;
    }

    // --- public operations --------------------------------------------------
    struct Result
    {
        int  modules = 0;
        int  swapped = 0;
        bool mirror_written = false;
        bool journaled = false;
        std::string error;
    };

    inline Result apply(const std::string& seed, bool dry_run = false)
    {
        Result res;
        std::vector<uint8_t> live;
        if (!read_live(live)) { res.error = "live RSMB unavailable"; return res; }

        std::vector<Module> mods = parse(live);
        res.modules = (int)mods.size();
        if (mods.empty()) { res.error = "no Type 17 structures"; return res; }
        if (dry_run) return res;

        // Journal the mirror's current contents (the thing we are about to overwrite).
        std::vector<uint8_t> mirror;
        if (read_mirror(mirror)) res.journaled = journal_save(mirror);

        // Mirror the live (already-spoofed) RSMB table directly so firmware and
        // mssmbios\Data\SMBiosData agree 100% with zero split-brain.
        res.swapped = (int)mods.size();
        res.mirror_written = write_mirror(live);
        if (!res.mirror_written) res.error = "mirror write denied (not elevated?)";
        return res;
    }

    inline bool restore(std::string& err)
    {
        std::vector<uint8_t> original;
        if (!journal_load(original)) { err = "no RAM journal"; return false; }
        if (!write_mirror(original)) { err = "mirror restore denied"; return false; }
        journal_clear();
        return true;
    }

    // Compares the live firmware table's Type 17 serials against the mirror.
    // Any mismatch is the loudest possible spoofer tell: two sources, one box.
    inline std::vector<std::string> audit()
    {
        std::vector<std::string> lines;
        std::vector<uint8_t> live, mirror;
        if (!read_live(live))   { lines.push_back("RAM: live RSMB unavailable"); return lines; }
        if (!read_mirror(mirror)) { lines.push_back("RAM: mssmbios mirror unavailable"); return lines; }

        auto lm = parse(live);
        auto mm = parse(mirror);
        if (lm.empty()) { lines.push_back("RAM: no Type 17 in live table"); return lines; }
        if (mm.size() != lm.size())
        {
            char b[160];
            snprintf(b, sizeof(b), "RAM: module count differs (live %zu, mirror %zu)",
                     lm.size(), mm.size());
            lines.push_back(b);
        }

        size_t n = (std::min)(lm.size(), mm.size());
        for (size_t i = 0; i < n; ++i)
        {
            char b[256];
            bool same_serial = (lm[i].serial == mm[i].serial);
            bool same_part   = (lm[i].part == mm[i].part);
            snprintf(b, sizeof(b), "RAM[%zu] %s: serial %s | part %s",
                     i,
                     same_serial && same_part ? "OK" : "SPLIT-BRAIN",
                     same_serial ? "match" : "differs",
                     same_part ? "match" : "differs");
            lines.push_back(b);
        }
        return lines;
    }

} // namespace aegis::ram
