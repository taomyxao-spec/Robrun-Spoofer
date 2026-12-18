// smbios_table.hpp — pure SMBIOS table parse / identity rewrite / re-serialise
//
// This is the piece that touches the physical firmware table, so it is kept free
// of kernel and registry dependencies and can be exercised against a real table
// without a driver. Everything here operates on a byte vector in memory:
//
//   Parse     -> structures + string sets, in table order
//   rewrite   -> identity strings substituted, UUID written little-endian
//   Serialize -> rebuilt table, trimmed to fit, never past the budget
//   Validate  -> re-parse proof: lengths, string indices, terminator
//
// A table that fails Validate is never handed back to the caller.
#pragma once

#include <cstdint>
#include <cstdio>
#include <random>
#include <string>
#include <vector>

namespace aegis::smbios
{
    struct Identity
    {
        std::string bios_vendor;
        std::string bios_version;
        std::string bios_date;
        std::string sys_mfg;
        std::string sys_product;
        std::string sys_version;
        std::string sys_family;
        std::string sys_sku;
        std::string board_mfg;
        std::string board_product;
        std::string board_version;
        std::string board_asset;
        std::string sys_serial;
        std::string board_serial;
        std::string chassis_serial;
        std::string chassis_asset;
        std::string uuid;

        // Boards whose firmware reports no memory subsystem at all still have
        // DIMMs. Without a Type 17 there is no serial to rotate and WMI shows an
        // empty Win32_PhysicalMemory, so the structures are synthesised. The
        // count is zero unless the caller asked for them.
        std::string dimm_manufacturer;
        std::string dimm_part;
        int         dimm_count = 0;
        bool        dimm_is_ddr4 = false;
    };

    struct Result
    {
        bool        ok = false;
        size_t      structures = 0;
        size_t      dimm_count = 0;
        std::string system_serial;
        std::string baseboard_serial;
        std::string chassis_serial;
        std::vector<std::string> dimm_serials;
        std::string error;
    };

    // Secondary structures (Type 4 processor strings, Type 17 DIMM serials) are
    // not named in the profile, so they are derived from its UUID instead of a
    // per-call entropy source. The same identity must produce the same RAM and
    // CPU serials on every re-application - kernel table and WMI mirror alike -
    // or the machine's fingerprint changes between boots and sessions.
    inline uint64_t IdentitySeed(const std::string& uuid)
    {
        uint64_t h = 1469598103934665603ull; // FNV-1a offset basis
        static const char kSalt[] = "ofx|smbios|secondary|v1";
        for (const char* p = kSalt; *p; ++p)
        {
            h ^= static_cast<uint8_t>(*p);
            h *= 1099511628211ull;
        }
        for (unsigned char c : uuid)
        {
            h ^= c;
            h *= 1099511628211ull;
        }
        return h;
    }

    inline std::mt19937_64 IdentityRng(const std::string& uuid)
    {
        const uint64_t h = IdentitySeed(uuid);
        std::seed_seq seq{
            static_cast<uint32_t>(h),
            static_cast<uint32_t>(h >> 32),
            0x9E3779B9u,
            0x85EBCA6Bu
        };
        return std::mt19937_64(seq);
    }

    inline std::mt19937_64 RandomRng()
    {
        std::random_device rd;
        std::seed_seq seq{ rd(), rd(), rd(), rd() };
        return std::mt19937_64(seq);
    }

    namespace detail
    {
        struct Entry
        {
            std::vector<uint8_t> raw;   // type, length, formatted area
            std::vector<std::string> strs;
        };

        inline std::string Lower(const std::string& s)
        {
            std::string out = s;
            for (char& c : out)
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            return out;
        }

        inline bool IsPlaceholder(const char* s, size_t len)
        {
            std::string trimmed;
            for (size_t i = 0; i < len; ++i)
            {
                const unsigned char c = static_cast<unsigned char>(s[i]);
                if (c != ' ' && c != '\t')
                    trimmed.push_back(static_cast<char>(c));
            }
            if (trimmed.empty())
                return true;

            const std::string low = Lower(trimmed);
            static const char* const kPlaceholders[] =
            {
                "defaultstring", "tobefilledbyo.e.m.", "tobefilledbyoem", "unknown",
                "none", "n/a", "na", "notapplicable", "notspecified",
                "systemserialnumber", "chassisserialnumber", "baseboardserialnumber",
                "mbserialnumber", "[empty]", "undefined", "123456789", "nodimm",
                "systemproductname", "systemversion", "sku"
            };
            for (const char* p : kPlaceholders)
                if (low == p)
                    return true;

            return false;
        }

        inline void ShuffleInPlace(std::string& value, std::mt19937_64& rng)
        {
            for (char& c : value)
            {
                if (c >= '0' && c <= '9')
                    c = static_cast<char>('0' + (rng() % 10));
                else if (c >= 'A' && c <= 'Z')
                    c = static_cast<char>('A' + (rng() % 26));
                else if (c >= 'a' && c <= 'z')
                    c = static_cast<char>('a' + (rng() % 26));
            }
        }

        inline bool Parse(const std::vector<uint8_t>& table, std::vector<Entry>& out)
        {
            out.clear();
            size_t cursor = 0;
            while (cursor + 4 <= table.size())
            {
                const uint8_t type = table[cursor];
                const uint8_t len = table[cursor + 1];
                if (len < 4 || cursor + len + 2 > table.size())
                    break;

                Entry e;
                e.raw.assign(table.begin() + cursor, table.begin() + cursor + len);

                // The string set ends with a double NUL. Locate that terminator
                // first, then split the strings inside it: splitting as we go and
                // looking for a double NUL from the *next* string start misses the
                // terminator, because the previous string already consumed the
                // first NUL - which swallowed the rest of the table.
                const size_t strings_start = cursor + len;
                size_t next = strings_start;
                while (next + 1 < table.size() && !(table[next] == 0 && table[next + 1] == 0))
                    ++next;
                if (next + 1 >= table.size())
                    return false;

                for (size_t p = strings_start; p < next; )
                {
                    size_t end = p;
                    while (end < next && table[end] != 0)
                        ++end;
                    if (end > p)
                        e.strs.emplace_back(reinterpret_cast<const char*>(table.data() + p), end - p);
                    p = end + 1;
                }

                cursor = next + 2;
                out.push_back(std::move(e));
                if (type == 127)
                    break;
            }
            return !out.empty();
        }

        inline void SetStr(Entry& e, size_t off, const std::string& value)
        {
            if (off >= e.raw.size() || value.empty())
                return;
            const uint8_t idx = e.raw[off];
            if (idx == 0 || idx > e.strs.size())
            {
                // Absent, or a stale index left by the firmware itself. Either
                // way the value becomes a fresh string rather than being dropped.
                if (e.strs.size() >= 0xFE)
                {
                    e.raw[off] = 0;
                    return;
                }
                e.strs.push_back(value);
                e.raw[off] = static_cast<uint8_t>(e.strs.size());
                return;
            }
            e.strs[idx - 1] = value;
        }

        // Offsets the SMBIOS spec defines as string references, per structure
        // type. Anything else in a structure is a bitfield, word or UUID byte.
        inline const size_t* StringOffsets(uint8_t type, size_t& count)
        {
            static const size_t kType0[]  = { 0x04, 0x05, 0x08 };
            static const size_t kType1[]  = { 0x04, 0x05, 0x06, 0x07, 0x19, 0x1A };
            static const size_t kType2[]  = { 0x04, 0x05, 0x06, 0x07, 0x08 };
            static const size_t kType3[]  = { 0x04, 0x06, 0x07, 0x08 };
            static const size_t kType4[]  = { 0x04, 0x07, 0x10, 0x20, 0x21, 0x22 };
            static const size_t kType17[] = { 0x10, 0x11, 0x17, 0x18, 0x19, 0x1A };

            count = 0;
            switch (type)
            {
            case 0:  count = sizeof(kType0) / sizeof(kType0[0]);  return kType0;
            case 1:  count = sizeof(kType1) / sizeof(kType1[0]);  return kType1;
            case 2:  count = sizeof(kType2) / sizeof(kType2[0]);  return kType2;
            case 3:  count = sizeof(kType3) / sizeof(kType3[0]);  return kType3;
            case 4:  count = sizeof(kType4) / sizeof(kType4[0]);  return kType4;
            case 17: count = sizeof(kType17) / sizeof(kType17[0]); return kType17;
            default: return nullptr;
            }
        }

        inline std::string GetStr(const Entry& e, size_t off)
        {
            if (off >= e.raw.size())
                return std::string();
            const uint8_t idx = e.raw[off];
            if (idx == 0 || idx > e.strs.size())
                return std::string();
            return e.strs[idx - 1];
        }

        inline int HexVal(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        }

        inline bool ParseUuid(const std::string& text, uint8_t out[16])
        {
            int high = -1;
            int count = 0;
            for (char c : text)
            {
                if (c == '-') continue;
                const int d = HexVal(c);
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
        inline void WriteUuid(std::vector<uint8_t>& raw, const uint8_t b[16])
        {
            if (raw.size() < 0x18) return;
            raw[0x08] = b[3]; raw[0x09] = b[2]; raw[0x0A] = b[1]; raw[0x0B] = b[0];
            raw[0x0C] = b[5]; raw[0x0D] = b[4];
            raw[0x0E] = b[7]; raw[0x0F] = b[6];
            for (int i = 8; i < 16; ++i)
                raw[0x10 + (i - 8)] = b[i];
        }

        inline std::string RandomHex(std::mt19937_64& rng, size_t len)
        {
            std::string s;
            s.reserve(len);
            for (size_t i = 0; i < len; ++i)
                s.push_back("0123456789ABCDEF"[rng() % 16]);
            return s;
        }

        // Type 16 (Physical Memory Array). A Type 17 must point at one, and most
        // consumer boards omit both together.
        inline Entry MakeArray(uint16_t handle, uint16_t devices)
        {
            Entry e;
            e.raw.assign(0x17, 0);
            e.raw[0] = 16;
            e.raw[1] = 0x17;
            e.raw[2] = static_cast<uint8_t>(handle & 0xFF);
            e.raw[3] = static_cast<uint8_t>(handle >> 8);
            e.raw[0x04] = 0x03;                     // system board
            e.raw[0x05] = 0x03;                     // system memory
            e.raw[0x06] = 0x03;                     // no error correction
            const uint32_t max_kb = 134217728u;     // 128 GB
            for (int i = 0; i < 4; ++i)
                e.raw[0x07 + i] = static_cast<uint8_t>(max_kb >> (8 * i));
            e.raw[0x0B] = 0xFE;                     // no error information
            e.raw[0x0C] = 0xFF;
            e.raw[0x0D] = static_cast<uint8_t>(devices & 0xFF);
            e.raw[0x0E] = static_cast<uint8_t>(devices >> 8);
            const uint64_t ext = 137438953472ull;   // 128 GB in bytes
            for (int i = 0; i < 8; ++i)
                e.raw[0x0F + i] = static_cast<uint8_t>(ext >> (8 * i));
            return e;
        }

        // Type 17, SMBIOS 3.0 layout (0x28). 16 GB DDR4/DDR5 modules: the size fits
        // the word field, so no extended-size override is needed.
        inline Entry MakeDimm(uint16_t handle, uint16_t array_handle, uint16_t speed,
                              const std::string& locator, const std::string& bank,
                              const std::string& mfg, const std::string& part,
                              bool is_ddr4 = false)
        {
            Entry e;
            e.raw.assign(0x28, 0);
            e.raw[0] = 17;
            e.raw[1] = 0x28;
            e.raw[2] = static_cast<uint8_t>(handle & 0xFF);
            e.raw[3] = static_cast<uint8_t>(handle >> 8);
            e.raw[0x04] = static_cast<uint8_t>(array_handle & 0xFF);
            e.raw[0x05] = static_cast<uint8_t>(array_handle >> 8);
            e.raw[0x06] = 0xFF;                     // no error information
            e.raw[0x07] = 0xFF;
            e.raw[0x08] = 64;                       // total width
            e.raw[0x0A] = 64;                       // data width
            const uint16_t size_mb = 16384;         // 16 GB
            e.raw[0x0C] = static_cast<uint8_t>(size_mb & 0xFF);
            e.raw[0x0D] = static_cast<uint8_t>(size_mb >> 8);
            e.raw[0x0E] = 0x09;                     // form factor: DIMM
            e.raw[0x12] = is_ddr4 ? 0x1A : 0x22;    // DDR4 (0x1A) vs DDR5 (0x22)
            e.raw[0x13] = 0x80;                     // type detail: synchronous
            e.raw[0x15] = static_cast<uint8_t>(speed & 0xFF);
            e.raw[0x16] = static_cast<uint8_t>(speed >> 8);
            e.raw[0x1B] = 0x02;                     // two ranks
            e.raw[0x20] = static_cast<uint8_t>(speed & 0xFF);   // configured speed
            e.raw[0x21] = static_cast<uint8_t>(speed >> 8);
            const uint16_t volts[3] = {
                static_cast<uint16_t>(is_ddr4 ? 1200 : 1100),
                static_cast<uint16_t>(is_ddr4 ? 1350 : 1200),
                static_cast<uint16_t>(is_ddr4 ? 1200 : 1100)
            };
            for (int i = 0; i < 3; ++i)
            {
                const size_t off = 0x22 + static_cast<size_t>(i) * 2;
                e.raw[off] = static_cast<uint8_t>(volts[i] & 0xFF);
                e.raw[off + 1] = static_cast<uint8_t>(volts[i] >> 8);
            }

            // 1 locator, 2 bank, 3 manufacturer, 4 serial, 5 part. The serial is
            // replaced by the rewrite pass, which is why it is a real string here
            // instead of an empty one that would collapse the index mapping.
            e.strs = { locator, bank, mfg, "00000000", part };
            e.raw[0x10] = 1;
            e.raw[0x11] = 2;
            e.raw[0x17] = 3;
            e.raw[0x18] = 4;
            e.raw[0x1A] = 5;
            return e;
        }

        inline bool Serialize(std::vector<Entry>& entries, size_t budget, std::vector<uint8_t>& out, bool allow_grow = false)
        {
            auto measure = [&]() -> size_t
            {
                size_t n = 0;
                for (const Entry& e : entries)
                {
                    n += e.raw.size() + 1;
                    if (e.strs.empty())
                        ++n;
                    for (const std::string& s : e.strs)
                        n += s.size() + 1;
                }
                return n;
            };

            size_t needed = measure();
            while (!allow_grow && needed > budget)
            {
                std::string* longest = nullptr;
                for (Entry& e : entries)
                    for (std::string& s : e.strs)
                        if (s.size() > 4 && (!longest || s.size() > longest->size()))
                            longest = &s;
                if (!longest)
                    return false;
                longest->pop_back();
                --needed;
            }

            const size_t target_size = allow_grow ? (std::max)(budget, needed) : budget;
            out.clear();
            out.reserve(target_size);
            for (const Entry& e : entries)
            {
                out.insert(out.end(), e.raw.begin(), e.raw.end());
                for (const std::string& s : e.strs)
                {
                    out.insert(out.end(), s.begin(), s.end());
                    out.push_back(0);
                }

                // An empty string set is itself a double NUL. Emitting one NUL
                // left the next structure's header looking like string data, so
                // everything after it disappeared on re-parse.
                out.push_back(0);
                if (e.strs.empty())
                    out.push_back(0);
            }
            if (!allow_grow && out.size() > budget)
                return false;
            if (out.size() < target_size)
                out.resize(target_size, 0);
            return true;
        }
    } // namespace detail

    // Re-parse proof. Any failure here means the rebuilt table is not something a
    // consumer can walk, and it must not be installed.
    inline bool Validate(const std::vector<uint8_t>& table, std::string& why)
    {
        std::vector<detail::Entry> entries;
        why.clear();
        if (!detail::Parse(table, entries))
        {
            why = "table did not parse";
            return false;
        }
        for (const detail::Entry& e : entries)
        {
            if (e.raw.size() < 4)
            {
                why = "structure shorter than its header";
                return false;
            }
            if (e.raw[1] != e.raw.size())
            {
                why = "length byte does not match structure size";
                return false;
            }

            // Only the offsets the SMBIOS spec defines as string references are
            // checked. Most other bytes in a structure are bitfields, words or
            // UUID bytes, and treating them as indices reported valid tables as
            // corrupt.
            size_t count = 0;
            const size_t* offsets = detail::StringOffsets(e.raw[0], count);

            for (size_t i = 0; i < count; ++i)
            {
                const size_t off = offsets[i];
                if (off >= e.raw.size())
                    continue;
                const uint8_t idx = e.raw[off];
                if (idx > e.strs.size())
                {
                    why = "string reference out of range (type " +
                          std::to_string(static_cast<int>(e.raw[0])) +
                          " offset " + std::to_string(off) + ")";
                    return false;
                }
            }
            for (const std::string& s : e.strs)
            {
                if (s.find('\0') != std::string::npos)
                {
                    why = "string contains an embedded NUL";
                    return false;
                }
            }
        }
        return true;
    }

    // Rewrites the table in place. With an identity the strings are substituted
    // from the sampled machine; without one the old format-preserving shuffle is
    // used, so the no-identity path still works.
    inline Result Rebuild(std::vector<uint8_t>& table, const Identity* id, std::mt19937_64& rng, bool allow_grow = false)
    {
        Result r;
        std::vector<detail::Entry> entries;
        if (!detail::Parse(table, entries))
        {
            r.error = "SMBIOS table did not parse";
            return r;
        }

        // Give the table a memory subsystem when the firmware reports none, so
        // the DIMM serials have somewhere to live and WMI is not empty.
        if (id && id->dimm_count > 0)
        {
            size_t have_dimm = 0, have_array = 0;
            for (const detail::Entry& e : entries)
            {
                if (e.raw[0] == 17) ++have_dimm;
                if (e.raw[0] == 16) ++have_array;
            }

            if (have_dimm == 0)
            {
                const uint16_t array_handle = 0x2000;
                std::vector<detail::Entry> add;
                if (have_array == 0)
                    add.push_back(detail::MakeArray(array_handle,
                        static_cast<uint16_t>(id->dimm_count)));

                for (int i = 0; i < id->dimm_count; ++i)
                {
                    char loc[16];
                    snprintf(loc, sizeof(loc), "DIMM_%c%d", 'A' + (i % 2), (i / 2) + 1);
                    const std::string bank = (i % 2 == 0) ? "BANK 0" : "BANK 1";
                    const uint16_t dimm_speed = id->dimm_is_ddr4 ? 3200 : 6000;
                    const std::string def_part = id->dimm_is_ddr4 ? "M378A2K43CB1-CTD" : "M323R2GA3BB0-CQK";
                    add.push_back(detail::MakeDimm(
                        static_cast<uint16_t>(0x2001 + i), array_handle, dimm_speed, loc, bank,
                        id->dimm_manufacturer.empty() ? "Samsung" : id->dimm_manufacturer,
                        id->dimm_part.empty() ? def_part : id->dimm_part,
                        id->dimm_is_ddr4));
                }

                // Must precede the end-of-table marker, or nothing walks them.
                auto at = entries.end();
                for (auto it = entries.begin(); it != entries.end(); ++it)
                    if (it->raw[0] == 127) { at = it; break; }
                entries.insert(at, add.begin(), add.end());
            }
        }

        uint8_t uuid_bytes[16]{};
        const bool have_uuid = id && detail::ParseUuid(id->uuid, uuid_bytes);
        if (id && !have_uuid && !id->uuid.empty())
        {
            r.error = "identity UUID is not a parseable UUID";
            return r;
        }

        for (detail::Entry& e : entries)
        {
            const uint8_t type = e.raw[0];

            // Guards are the spec minimum for the fields being written, not the
            // length this firmware happens to use: a short structure is legal and
            // skipping it silently left real fields untouched.
            if (type == 0 && e.raw.size() >= 0x09)
            {
                if (id)
                {
                    detail::SetStr(e, 0x04, id->bios_vendor);
                    detail::SetStr(e, 0x05, id->bios_version);
                    detail::SetStr(e, 0x08, id->bios_date);
                }
                else
                {
                    const size_t offs[] = { 0x04, 0x05, 0x08 };
                    for (size_t off : offs)
                    {
                        std::string v = detail::GetStr(e, off);
                        if (v.size() >= 2 && !detail::IsPlaceholder(v.c_str(), v.size()))
                        {
                            detail::ShuffleInPlace(v, rng);
                            detail::SetStr(e, off, v);
                        }
                    }
                }
            }
            else if (type == 1 && e.raw.size() >= 0x08)
            {
                if (id)
                {
                    detail::SetStr(e, 0x04, id->sys_mfg);
                    detail::SetStr(e, 0x05, id->sys_product);
                    detail::SetStr(e, 0x06, id->sys_version);
                    detail::SetStr(e, 0x07, id->sys_serial);
                    if (e.raw.size() >= 0x1B)
                    {
                        detail::SetStr(e, 0x19, id->sys_sku);
                        detail::SetStr(e, 0x1A, id->sys_family);
                    }
                    if (have_uuid)
                        detail::WriteUuid(e.raw, uuid_bytes);
                }
                else
                {
                    const size_t offs[] = { 0x04, 0x05, 0x06, 0x07 };
                    for (size_t off : offs)
                    {
                        std::string v = detail::GetStr(e, off);
                        if (v.size() >= 2 && !detail::IsPlaceholder(v.c_str(), v.size()))
                        {
                            detail::ShuffleInPlace(v, rng);
                            detail::SetStr(e, off, v);
                        }
                    }
                    for (int i = 0; i < 16; ++i)
                        e.raw[0x08 + i] = static_cast<uint8_t>(rng() & 0xFF);
                    e.raw[0x08 + 7] = static_cast<uint8_t>((e.raw[0x08 + 7] & 0x0F) | 0x40);
                    e.raw[0x08 + 8] = static_cast<uint8_t>((e.raw[0x08 + 8] & 0x3F) | 0x80);
                }
                r.system_serial = detail::GetStr(e, 0x07);
            }
            else if (type == 2 && e.raw.size() >= 0x08)
            {
                if (id)
                {
                    detail::SetStr(e, 0x04, id->board_mfg);
                    detail::SetStr(e, 0x05, id->board_product);
                    detail::SetStr(e, 0x06, id->board_version);
                    detail::SetStr(e, 0x07, id->board_serial);
                    detail::SetStr(e, 0x08, id->board_asset);
                }
                else
                {
                    const size_t offs[] = { 0x04, 0x05, 0x06, 0x07, 0x08 };
                    for (size_t off : offs)
                    {
                        std::string v = detail::GetStr(e, off);
                        if (v.size() >= 2 && !detail::IsPlaceholder(v.c_str(), v.size()))
                        {
                            detail::ShuffleInPlace(v, rng);
                            detail::SetStr(e, off, v);
                        }
                    }
                }
                r.baseboard_serial = detail::GetStr(e, 0x07);
            }
            else if (type == 3 && e.raw.size() >= 0x08)
            {
                if (id)
                {
                    detail::SetStr(e, 0x04, id->board_mfg);
                    detail::SetStr(e, 0x07, id->chassis_serial);
                    detail::SetStr(e, 0x08, id->chassis_asset);
                }
                else
                {
                    const size_t offs[] = { 0x04, 0x07, 0x08 };
                    for (size_t off : offs)
                    {
                        std::string v = detail::GetStr(e, off);
                        if (v.size() >= 2 && !detail::IsPlaceholder(v.c_str(), v.size()))
                        {
                            detail::ShuffleInPlace(v, rng);
                            detail::SetStr(e, off, v);
                        }
                    }
                }
                r.chassis_serial = detail::GetStr(e, 0x07);
            }
            else if (type == 4 && e.raw.size() >= 0x23)
            {
                const size_t offs[] = { 0x20, 0x21, 0x22 };
                for (size_t off : offs)
                {
                    std::string v = detail::GetStr(e, off);
                    if (v.size() >= 2 && !detail::IsPlaceholder(v.c_str(), v.size()))
                    {
                        detail::ShuffleInPlace(v, rng);
                        detail::SetStr(e, off, v);
                    }
                }
            }
            else if (type == 17 && e.raw.size() >= 0x19)
            {
                const uint16_t dimm_size = static_cast<uint16_t>(e.raw[0x0C]) |
                    (static_cast<uint16_t>(e.raw[0x0D]) << 8);
                if (dimm_size == 0)
                    continue;
                // A DIMM whose serial is a placeholder is itself a fingerprint, so
                // it is replaced unconditionally and every structure is counted.
                detail::SetStr(e, 0x18, detail::RandomHex(rng, 8));
                ++r.dimm_count;
                const std::string dimm = detail::GetStr(e, 0x18);
                if (!dimm.empty())
                    r.dimm_serials.push_back(dimm);
            }
        }

        // A field whose index points past its own string set is firmware debris.
        // Left alone it makes the table unparseable, so it is cleared to "absent".
        for (detail::Entry& e : entries)
        {
            size_t count = 0;
            const size_t* offsets = detail::StringOffsets(e.raw[0], count);
            for (size_t i = 0; i < count; ++i)
            {
                if (offsets[i] < e.raw.size() && e.raw[offsets[i]] > e.strs.size())
                    e.raw[offsets[i]] = 0;
            }
        }

        std::vector<uint8_t> rebuilt;
        if (!detail::Serialize(entries, table.size(), rebuilt, allow_grow))
        {
            r.error = "rebuilt table does not fit the original allocation";
            return r;
        }

        std::string why;
        if (!Validate(rebuilt, why))
        {
            r.error = "rebuilt table failed validation: " + why;
            return r;
        }

        table.swap(rebuilt);
        r.structures = entries.size();
        r.ok = true;
        return r;
    }
}
