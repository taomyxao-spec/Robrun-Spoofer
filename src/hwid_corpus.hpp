// hwid_corpus.hpp — coherent hardware identity sampling
//
// A spoofer fails on plausibility, not on randomness. Shuffling the letters of
// "American Megatrends International, LLC." keeps the shape of the string (same
// spaces, same case pattern) and destroys the only part that matters: the
// vendor is not in the set of vendors that exist. The same holds for board
// models, SKUs, BIOS version styles and serial formats.
//
// This header samples one complete, self-consistent machine instead:
//
//   - a real board family (vendor + model + family + SKU + BIOS vendor),
//   - a BIOS version and release date in that vendor's own numbering style,
//   - serials in that vendor's own format (ASUS 15-digit, Gigabyte SN+12, ...),
//   - a UUID that is a valid RFC 4122 v4,
//   - a MAC whose OUI belongs to a real NIC vendor and whose group bits are
//     clear (bit 0 clear = unicast, bit 1 clear = globally administered).
//
// Every field drawn here comes from the same family, so the registry mirror,
// the physical SMBIOS table and the WMI view can all be written from one draw
// and still describe one machine.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <intrin.h>
#include <random>
#include <string>
#include <vector>

namespace hwid_corpus
{
    struct Identity
    {
        std::string bios_vendor;
        std::string bios_version;
        std::string bios_date;      // MM/DD/YYYY
        std::string sys_mfg;
        std::string sys_product;
        std::string sys_version;
        std::string sys_family;
        std::string sys_sku;
        std::string board_mfg;
        std::string board_product;
        std::string sys_serial;
        std::string board_serial;
        std::string chassis_serial;
        std::string chassis_asset;
        std::string uuid;
        unsigned char mac[6] = { 0, 0, 0, 0, 0, 0 };
    };

    // BIOS version numbering styles actually used by the four consumer vendors.
    enum class BiosStyle
    {
        Digits4,        // ASUS: 2802
        DigitDotAlnum,  // MSI:  1.A0
        LetterDigits,   // Gigabyte: F5a
        DigitDotDigit,  // ASRock: 3.20
        OemDotted,      // Dell: 2.19.0
        OemTag          // Lenovo: M2UKT25A
    };

    // Serial formats. A WD drive serial starting with WD- and a Gigabyte board
    // serial starting with SN are not interchangeable evidence.
    enum class SerialStyle
    {
        Asus15,      // 15 digits, YYMM prefix
        MsiAlnum,    // 12 upper alphanumeric
        GigabyteSn,  // SN + 12 digits
        AsrockAlnum, // 12 upper alphanumeric
        DellTag,     // 7 upper alphanumeric service tag
        LenovoTag    // 8 upper alphanumeric
    };

    enum class CpuPlatform
    {
        Any,
        Amd,
        Intel
    };

    enum class IntelTier
    {
        Any,
        Legacy1151,   // 6th-9th Gen (Skylake/Kaby Lake/Coffee Lake)
        Lga1200,      // 10th-11th Gen (Comet Lake/Rocket Lake)
        Lga1700,      // 12th-14th Gen (Alder Lake/Raptor Lake)
        Lga1851,      // Core Ultra Series 2 (Arrow Lake)
        Mobile        // Intel laptop (-H/-HX/-HK/-U/-P/-G4/-G7/Core Ultra H/U)
    };

    struct Family
    {
        const char* bios_vendor;
        const char* sys_mfg;
        const char* sys_product;
        const char* sys_version;
        const char* sys_family;
        const char* sys_sku;
        const char* board_product;
        const char* sys_serial;      // placeholder text real boards ship with
        const char* chassis_asset;
        BiosStyle   bios_style;
        SerialStyle serial_style;
        CpuPlatform platform;
        IntelTier   intel_tier = IntelTier::Any;
    };

    // Consumer desktop boards in production 2023-2025. Placeholder serial text
    // is deliberate: DIY boards genuinely ship "System Serial Number" and
    // "Default string", so those are the values a real machine presents.
    inline const Family kFamilies[] =
    {
        // AMD AM5 boards
        { "American Megatrends International, LLC.", "ASUSTeK COMPUTER INC.",
          "System Product Name", "System Version", "PRIME", "SKU",
          "PRIME B650-PLUS", "System Serial Number", "Default string",
          BiosStyle::Digits4, SerialStyle::Asus15, CpuPlatform::Amd },

        { "American Megatrends International, LLC.", "ASUSTeK COMPUTER INC.",
          "System Product Name", "System Version", "ROG STRIX", "SKU",
          "ROG STRIX X670E-E GAMING WIFI", "System Serial Number", "Default string",
          BiosStyle::Digits4, SerialStyle::Asus15, CpuPlatform::Amd },

        { "American Megatrends International, LLC.", "Micro-Star International Co., Ltd.",
          "MS-7D75", "1.0", "MAG", "To be filled by O.E.M.",
          "MAG B650 TOMAHAWK WIFI (MS-7D75)", "To be filled by O.E.M.", "To be filled by O.E.M.",
          BiosStyle::DigitDotAlnum, SerialStyle::MsiAlnum, CpuPlatform::Amd },

        { "American Megatrends International, LLC.", "Micro-Star International Co., Ltd.",
          "MS-7D70", "1.0", "MPG", "To be filled by O.E.M.",
          "MPG X670E CARBON WIFI (MS-7D70)", "To be filled by O.E.M.", "To be filled by O.E.M.",
          BiosStyle::DigitDotAlnum, SerialStyle::MsiAlnum, CpuPlatform::Amd },

        { "American Megatrends International, LLC.", "Gigabyte Technology Co., Ltd.",
          "B650 AORUS ELITE AX", "Default string", "AORUS", "Default string",
          "B650 AORUS ELITE AX", "Default string", "Default string",
          BiosStyle::LetterDigits, SerialStyle::GigabyteSn, CpuPlatform::Amd },

        { "American Megatrends International, LLC.", "Gigabyte Technology Co., Ltd.",
          "X670 GAMING X AX", "Default string", "X670", "Default string",
          "X670 GAMING X AX", "Default string", "Default string",
          BiosStyle::LetterDigits, SerialStyle::GigabyteSn, CpuPlatform::Amd },

        { "American Megatrends International, LLC.", "ASRock",
          "B650 Steel Legend WiFi", "Default string", "Steel Legend", "Default string",
          "B650 Steel Legend WiFi", "Default string", "To be filled by O.E.M.",
          BiosStyle::DigitDotDigit, SerialStyle::AsrockAlnum, CpuPlatform::Amd },

        { "American Megatrends International, LLC.", "ASRock",
          "X670E Taichi", "Default string", "Taichi", "Default string",
          "X670E Taichi", "Default string", "To be filled by O.E.M.",
          BiosStyle::DigitDotDigit, SerialStyle::AsrockAlnum, CpuPlatform::Amd },

        // Intel LGA1151 (8th/9th Gen) boards
        { "American Megatrends Inc.", "ASUSTeK COMPUTER INC.",
          "System Product Name", "System Version", "ROG STRIX", "SKU",
          "ROG STRIX Z390-E GAMING", "System Serial Number", "Default string",
          BiosStyle::Digits4, SerialStyle::Asus15, CpuPlatform::Intel, IntelTier::Legacy1151 },

        { "American Megatrends Inc.", "Micro-Star International Co., Ltd.",
          "MS-7B17", "1.0", "MPG", "To be filled by O.E.M.",
          "MPG Z390 GAMING PRO CARBON (MS-7B17)", "To be filled by O.E.M.", "To be filled by O.E.M.",
          BiosStyle::DigitDotAlnum, SerialStyle::MsiAlnum, CpuPlatform::Intel, IntelTier::Legacy1151 },

        { "American Megatrends Inc.", "Gigabyte Technology Co., Ltd.",
          "Z390 AORUS PRO WIFI", "Default string", "AORUS", "Default string",
          "Z390 AORUS PRO WIFI-CF", "Default string", "Default string",
          BiosStyle::LetterDigits, SerialStyle::GigabyteSn, CpuPlatform::Intel, IntelTier::Legacy1151 },

        { "American Megatrends Inc.", "ASRock",
          "Z390 Phantom Gaming 4", "Default string", "Phantom Gaming", "Default string",
          "Z390 Phantom Gaming 4", "Default string", "To be filled by O.E.M.",
          BiosStyle::DigitDotDigit, SerialStyle::AsrockAlnum, CpuPlatform::Intel, IntelTier::Legacy1151 },

        // Intel LGA1200 (10th/11th Gen) boards
        { "American Megatrends International, LLC.", "ASUSTeK COMPUTER INC.",
          "System Product Name", "System Version", "ROG STRIX", "SKU",
          "ROG STRIX Z590-E GAMING WIFI", "System Serial Number", "Default string",
          BiosStyle::Digits4, SerialStyle::Asus15, CpuPlatform::Intel, IntelTier::Lga1200 },

        { "American Megatrends International, LLC.", "Micro-Star International Co., Ltd.",
          "MS-7D08", "1.0", "MAG", "To be filled by O.E.M.",
          "MAG Z590 TOMAHAWK WIFI (MS-7D08)", "To be filled by O.E.M.", "To be filled by O.E.M.",
          BiosStyle::DigitDotAlnum, SerialStyle::MsiAlnum, CpuPlatform::Intel, IntelTier::Lga1200 },

        { "American Megatrends International, LLC.", "Gigabyte Technology Co., Ltd.",
          "Z590 AORUS ELITE AX", "Default string", "AORUS", "Default string",
          "Z590 AORUS ELITE AX", "Default string", "Default string",
          BiosStyle::LetterDigits, SerialStyle::GigabyteSn, CpuPlatform::Intel, IntelTier::Lga1200 },

        { "American Megatrends International, LLC.", "ASRock",
          "B560 Steel Legend", "Default string", "Steel Legend", "Default string",
          "B560 Steel Legend", "Default string", "To be filled by O.E.M.",
          BiosStyle::DigitDotDigit, SerialStyle::AsrockAlnum, CpuPlatform::Intel, IntelTier::Lga1200 },

        // Intel LGA1700 / Z790 / B760 (12th-14th Gen) boards
        { "American Megatrends International, LLC.", "ASUSTeK COMPUTER INC.",
          "System Product Name", "System Version", "TUF Gaming", "SKU",
          "TUF GAMING Z790-PLUS WIFI", "System Serial Number", "Default string",
          BiosStyle::Digits4, SerialStyle::Asus15, CpuPlatform::Intel, IntelTier::Lga1700 },

        { "American Megatrends International, LLC.", "ASUSTeK COMPUTER INC.",
          "System Product Name", "System Version", "ROG STRIX", "SKU",
          "ROG STRIX Z790-E GAMING WIFI", "System Serial Number", "Default string",
          BiosStyle::Digits4, SerialStyle::Asus15, CpuPlatform::Intel, IntelTier::Lga1700 },

        { "American Megatrends International, LLC.", "Micro-Star International Co., Ltd.",
          "MS-7D98", "1.0", "PRO", "To be filled by O.E.M.",
          "PRO B760-P WIFI DDR4 (MS-7D98)", "To be filled by O.E.M.", "To be filled by O.E.M.",
          BiosStyle::DigitDotAlnum, SerialStyle::MsiAlnum, CpuPlatform::Intel, IntelTier::Lga1700 },

        { "American Megatrends International, LLC.", "Micro-Star International Co., Ltd.",
          "MS-7D91", "1.0", "MAG", "To be filled by O.E.M.",
          "MAG Z790 TOMAHAWK WIFI (MS-7D91)", "To be filled by O.E.M.", "To be filled by O.E.M.",
          BiosStyle::DigitDotAlnum, SerialStyle::MsiAlnum, CpuPlatform::Intel, IntelTier::Lga1700 },

        { "American Megatrends International, LLC.", "Gigabyte Technology Co., Ltd.",
          "Z790 AORUS ELITE AX", "Default string", "AORUS", "Default string",
          "Z790 AORUS ELITE AX", "Default string", "Default string",
          BiosStyle::LetterDigits, SerialStyle::GigabyteSn, CpuPlatform::Intel, IntelTier::Lga1700 },

        { "American Megatrends International, LLC.", "ASRock",
          "Z790 Steel Legend WiFi", "Default string", "Steel Legend", "Default string",
          "Z790 Steel Legend WiFi", "Default string", "To be filled by O.E.M.",
          BiosStyle::DigitDotDigit, SerialStyle::AsrockAlnum, CpuPlatform::Intel, IntelTier::Lga1700 },

        // Intel LGA1851 / Z890 (Core Ultra 200) boards
        { "American Megatrends International, LLC.", "ASUSTeK COMPUTER INC.",
          "System Product Name", "System Version", "ROG STRIX", "SKU",
          "ROG STRIX Z890-E GAMING WIFI", "System Serial Number", "Default string",
          BiosStyle::Digits4, SerialStyle::Asus15, CpuPlatform::Intel, IntelTier::Lga1851 },

        { "American Megatrends International, LLC.", "Micro-Star International Co., Ltd.",
          "MS-7E32", "1.0", "MAG", "To be filled by O.E.M.",
          "MAG Z890 TOMAHAWK WIFI (MS-7E32)", "To be filled by O.E.M.", "To be filled by O.E.M.",
          BiosStyle::DigitDotAlnum, SerialStyle::MsiAlnum, CpuPlatform::Intel, IntelTier::Lga1851 },

        { "American Megatrends International, LLC.", "Gigabyte Technology Co., Ltd.",
          "Z890 AORUS ELITE WIFI7", "Default string", "AORUS", "Default string",
          "Z890 AORUS ELITE WIFI7", "Default string", "Default string",
          BiosStyle::LetterDigits, SerialStyle::GigabyteSn, CpuPlatform::Intel, IntelTier::Lga1851 },

        // Intel Mobile / Laptop systems
        { "American Megatrends International, LLC.", "ASUSTeK COMPUTER INC.",
          "ROG Strix G614JV", "1.0", "ROG Strix", "SKU",
          "G614JV", "System Serial Number", "Default string",
          BiosStyle::Digits4, SerialStyle::Asus15, CpuPlatform::Intel, IntelTier::Mobile },

        { "American Megatrends International, LLC.", "Micro-Star International Co., Ltd.",
          "Katana 15 B13VFK", "REV:1.0", "Katana", "To be filled by O.E.M.",
          "MS-1585", "To be filled by O.E.M.", "To be filled by O.E.M.",
          BiosStyle::DigitDotAlnum, SerialStyle::MsiAlnum, CpuPlatform::Intel, IntelTier::Mobile },

        { "LENOVO", "LENOVO", "82YA", "Legion Pro 5 16IRX8", "Legion", "LENOVO_MT_82YA",
          "LNVNB161216", "Default string", "Default string",
          BiosStyle::OemTag, SerialStyle::LenovoTag, CpuPlatform::Intel, IntelTier::Mobile },

        { "Dell Inc.", "Dell Inc.", "XPS 15 9530", "1.0.0", "XPS", "0C2A1B",
          "0P7R8M", "Service Tag", "Default string",
          BiosStyle::OemDotted, SerialStyle::DellTag, CpuPlatform::Intel, IntelTier::Mobile },

        // Prebuilt OEM machines (Intel/AMD agnostic).
        { "Dell Inc.", "Dell Inc.", "XPS 8960", "1.0.0", "XPS", "0C1F3G",
          "0K3P4X", "Service Tag", "Default string",
          BiosStyle::OemDotted, SerialStyle::DellTag, CpuPlatform::Any },

        { "Dell Inc.", "Dell Inc.", "OptiPlex 7010", "1.0.0", "OptiPlex", "0A1B2C",
          "0M5W6H", "Service Tag", "Default string",
          BiosStyle::OemDotted, SerialStyle::DellTag, CpuPlatform::Any },

        { "LENOVO", "LENOVO", "90T1000XUS", "IdeaCentre 5", "IdeaCentre", "LENOVO_MT_90T1",
          "90T1000XUS", "Default string", "Default string",
          BiosStyle::OemTag, SerialStyle::LenovoTag, CpuPlatform::Any },

        { "LENOVO", "LENOVO", "12N1000XUS", "ThinkCentre M90t", "ThinkCentre", "LENOVO_MT_12N1",
          "12N1000XUS", "Default string", "Default string",
          BiosStyle::OemTag, SerialStyle::LenovoTag, CpuPlatform::Any },
    };

    inline unsigned Uniform(std::mt19937_64& rng, unsigned lo, unsigned hi)
    {
        std::uniform_int_distribution<unsigned> d(lo, hi);
        return d(rng);
    }

    inline char Digit(std::mt19937_64& rng) { return static_cast<char>('0' + Uniform(rng, 0, 9)); }
    inline char Upper(std::mt19937_64& rng) { return static_cast<char>('A' + Uniform(rng, 0, 25)); }

    inline std::string Digits(std::mt19937_64& rng, size_t n)
    {
        std::string s;
        s.reserve(n);
        for (size_t i = 0; i < n; ++i) s.push_back(Digit(rng));
        return s;
    }

    inline std::string UpperAlnum(std::mt19937_64& rng, size_t n)
    {
        std::string s;
        s.reserve(n);
        for (size_t i = 0; i < n; ++i)
            s.push_back(Uniform(rng, 0, 1) ? Digit(rng) : Upper(rng));
        return s;
    }

    inline std::string BiosVersion(std::mt19937_64& rng, BiosStyle style)
    {
        char buf[16]{};
        switch (style)
        {
        case BiosStyle::Digits4:
            // Vendors ship four-digit increments in the 1000-3200 range.
            std::snprintf(buf, sizeof(buf), "%04u", Uniform(rng, 1000, 3200));
            break;
        case BiosStyle::DigitDotAlnum:
            std::snprintf(buf, sizeof(buf), "%u.%c%u", Uniform(rng, 1, 1),
                          static_cast<char>('A' + Uniform(rng, 0, 12)), Uniform(rng, 0, 9));
            break;
        case BiosStyle::LetterDigits:
        {
            // Gigabyte ships F2 / F5a / F8b - never F3E.
            const unsigned major = Uniform(rng, 2, 9);
            if (Uniform(rng, 0, 3) == 0)
                std::snprintf(buf, sizeof(buf), "F%u", major);
            else
                std::snprintf(buf, sizeof(buf), "F%u%c", major,
                              static_cast<char>('a' + Uniform(rng, 0, 2)));
            break;
        }
        case BiosStyle::DigitDotDigit:
            std::snprintf(buf, sizeof(buf), "%u.%02u", Uniform(rng, 2, 4), Uniform(rng, 0, 99));
            break;
        case BiosStyle::OemDotted:
            // Dell ships three-part increments such as 2.19.0.
            std::snprintf(buf, sizeof(buf), "%u.%02u.%u", Uniform(rng, 1, 3),
                          Uniform(rng, 0, 30), Uniform(rng, 0, 9));
            break;
        case BiosStyle::OemTag:
            // Lenovo ships an eight-character tag, e.g. M2UKT25A.
            std::snprintf(buf, sizeof(buf), "%c%u%c%c%c%02u%c",
                          Upper(rng), Uniform(rng, 1, 9), Upper(rng), Upper(rng), Upper(rng),
                          Uniform(rng, 10, 99), Upper(rng));
            break;
        }
        return buf;
    }

    inline std::string BiosDate(std::mt19937_64& rng)
    {
        static const unsigned days[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
        const unsigned month = Uniform(rng, 1, 12);
        const unsigned day = Uniform(rng, 1, days[month - 1]);
        const unsigned year = Uniform(rng, 2023, 2025);
        char buf[16]{};
        std::snprintf(buf, sizeof(buf), "%02u/%02u/%04u", month, day, year);
        return buf;
    }

    inline std::string BoardSerial(std::mt19937_64& rng, SerialStyle style)
    {
        switch (style)
        {
        case SerialStyle::Asus15:
        {
            // YYMM + 11 digits, which is what an ASUS board label carries.
            char head[8]{};
            std::snprintf(head, sizeof(head), "%02u%02u", Uniform(rng, 23, 25), Uniform(rng, 1, 12));
            return std::string(head) + Digits(rng, 11);
        }
        case SerialStyle::MsiAlnum:
            return UpperAlnum(rng, 12);
        case SerialStyle::GigabyteSn:
            return "SN" + Digits(rng, 12);
        case SerialStyle::DellTag:
            return UpperAlnum(rng, 7);
        case SerialStyle::LenovoTag:
            return UpperAlnum(rng, 8);
        case SerialStyle::AsrockAlnum:
        default:
            return UpperAlnum(rng, 12);
        }
    }

    inline std::string UuidV4(std::mt19937_64& rng)
    {
        char buf[40]{};
        std::snprintf(buf, sizeof(buf),
            "%08X-%04X-4%03X-%c%03X-%012llX",
            static_cast<unsigned>(rng() & 0xFFFFFFFFu),
            static_cast<unsigned>(rng() & 0xFFFFu),
            static_cast<unsigned>(rng() & 0x0FFFu),
            "89AB"[Uniform(rng, 0, 3)],
            static_cast<unsigned>(rng() & 0x0FFFu),
            static_cast<unsigned long long>(rng() & 0xFFFFFFFFFFFFULL));
        return buf;
    }

    // Real NIC vendor OUIs. The first octet of every entry below has bit 0
    // (multicast) and bit 1 (locally administered) clear, so the result cannot
    // be identified as a software-assigned address.
    inline void Mac(std::mt19937_64& rng, unsigned char out[6])
    {
        static const unsigned char kOui[][3] =
        {
            { 0x00, 0x1B, 0x21 }, // Intel
            { 0x3C, 0x97, 0x0E }, // Intel
            { 0xA4, 0xBB, 0x6D }, // Intel
            { 0x00, 0xE0, 0x4C }, // Realtek
            { 0x2C, 0xFD, 0xA1 }, // ASUSTek
            { 0x1C, 0x1B, 0x0D }, // Gigabyte
            { 0x00, 0xD8, 0x61 }, // Micro-Star
        };
        const size_t count = sizeof(kOui) / sizeof(kOui[0]);

        // Reject any prefix carrying the multicast or locally-administered bit:
        // those are virtual or software-assigned addresses, not burned-in ones.
        const unsigned char* oui = kOui[0];
        for (int attempt = 0; attempt < 8; ++attempt)
        {
            const unsigned char* candidate = kOui[Uniform(rng, 0, static_cast<unsigned>(count) - 1)];
            if ((candidate[0] & 0x03) == 0)
            {
                oui = candidate;
                break;
            }
        }
        out[0] = oui[0];
        out[1] = oui[1];
        out[2] = oui[2];
        out[3] = static_cast<unsigned char>(Uniform(rng, 0, 255));
        out[4] = static_cast<unsigned char>(Uniform(rng, 0, 255));
        out[5] = static_cast<unsigned char>(Uniform(rng, 0, 255));
    }

    inline CpuPlatform DetectHostCpuPlatform()
    {
        int regs[4]{};
        __cpuid(regs, 0);
        char vendor[13]{};
        std::memcpy(vendor + 0, &regs[1], 4);
        std::memcpy(vendor + 4, &regs[3], 4);
        std::memcpy(vendor + 8, &regs[2], 4);
        if (std::strcmp(vendor, "GenuineIntel") == 0) return CpuPlatform::Intel;
        if (std::strcmp(vendor, "AuthenticAMD") == 0) return CpuPlatform::Amd;
        return CpuPlatform::Any;
    }

    inline IntelTier DetectIntelTier()
    {
        int regs[4]{};
        __cpuid(regs, static_cast<int>(0x80000000u));
        std::string brand;
        if (static_cast<unsigned>(regs[0]) >= 0x80000004u)
        {
            char raw[49]{};
            __cpuid(reinterpret_cast<int*>(raw + 0), static_cast<int>(0x80000002u));
            __cpuid(reinterpret_cast<int*>(raw + 16), static_cast<int>(0x80000003u));
            __cpuid(reinterpret_cast<int*>(raw + 32), static_cast<int>(0x80000004u));
            brand = raw;
        }

        auto contains_ci = [&](const char* needle) -> bool {
            const size_t nl = std::strlen(needle);
            if (brand.size() < nl) return false;
            for (size_t i = 0; i + nl <= brand.size(); ++i)
            {
                bool eq = true;
                for (size_t j = 0; j < nl; ++j)
                {
                    char a = brand[i + j], b = needle[j];
                    if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
                    if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
                    if (a != b) { eq = false; break; }
                }
                if (eq) return true;
            }
            return false;
        };

        // Check for Core i3/i5/i7/i9 or Core Ultra model number in brand string
        // e.g. "i7-10700K", "i5-13600H", "i9-9900K", "Ultra 7 265K"
        int core_gen = 0;
        bool is_mobile = false;
        for (size_t i = 0; i + 2 < brand.size(); ++i)
        {
            if ((brand[i] == 'i' || brand[i] == 'I') &&
                (brand[i + 1] == '3' || brand[i + 1] == '5' || brand[i + 1] == '7' || brand[i + 1] == '9') &&
                brand[i + 2] == '-')
            {
                size_t p = i + 3;
                std::string num;
                while (p < brand.size() && brand[p] >= '0' && brand[p] <= '9')
                    num.push_back(brand[p++]);
                std::string sfx;
                while (p < brand.size() && ((brand[p] >= 'A' && brand[p] <= 'Z') || (brand[p] >= 'a' && brand[p] <= 'z') || (brand[p] >= '0' && brand[p] <= '9')))
                {
                    char ch = brand[p++];
                    if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 'a' + 'A');
                    sfx.push_back(ch);
                }
                if (sfx.find('H') != std::string::npos || sfx.find('U') != std::string::npos ||
                    sfx.find('P') != std::string::npos || sfx.find('G') != std::string::npos ||
                    sfx.find('M') != std::string::npos)
                {
                    is_mobile = true;
                }
                if (num.size() == 5)
                    core_gen = (num[0] - '0') * 10 + (num[1] - '0');
                else if (num.size() == 4)
                    core_gen = (num[0] - '0');
                break;
            }
        }

        if (contains_ci("Ultra"))
        {
            if (contains_ci("125H") || contains_ci("135H") || contains_ci("155H") ||
                contains_ci("165H") || contains_ci("185H") || contains_ci("125U") ||
                contains_ci("155U") || contains_ci("258V") || contains_ci("288V") ||
                contains_ci("255H") || contains_ci("275HX") || contains_ci("285HX"))
                return IntelTier::Mobile;
            if (contains_ci(" 2") && (contains_ci("K") || contains_ci("F") || contains_ci("T")))
                return IntelTier::Lga1851;
        }
        if (is_mobile || contains_ci("Mobile"))
            return IntelTier::Mobile;
        if (core_gen >= 15) return IntelTier::Lga1851;
        if (core_gen >= 12) return IntelTier::Lga1700;
        if (core_gen == 10 || core_gen == 11) return IntelTier::Lga1200;
        if (core_gen >= 6 && core_gen <= 9) return IntelTier::Legacy1151;

        // Fallback via CPUID(1).EAX family/model
        __cpuid(regs, 1);
        const unsigned eax = static_cast<unsigned>(regs[0]);
        const unsigned base_fam = (eax >> 8) & 0xF;
        const unsigned ext_fam  = (eax >> 20) & 0xFF;
        const unsigned fam = (base_fam == 0xF) ? (base_fam + ext_fam) : base_fam;
        const unsigned base_mod = (eax >> 4) & 0xF;
        const unsigned ext_mod  = (eax >> 16) & 0xF;
        const unsigned model = (base_fam == 6 || base_fam == 0xF) ? ((ext_mod << 4) | base_mod) : base_mod;

        if (fam == 6)
        {
            if (model == 0xC6 || model == 0xC5 || model == 0xB5) return IntelTier::Lga1851; // Arrow Lake
            if (model == 0xB7 || model == 0xBA || model == 0xBF || model == 0x97 || model == 0x9A) return IntelTier::Lga1700; // Alder/Raptor Lake
            if (model == 0xA5 || model == 0xA7) return IntelTier::Lga1200; // Comet/Rocket Lake
            if (model == 0x9E || model == 0x8E || model == 0x5E) return IntelTier::Legacy1151; // Skylake/Kaby/Coffee Lake
        }
        return IntelTier::Lga1700;
    }

    inline bool IsDdr4BoardName(const std::string& board_product)
    {
        std::string u = board_product;
        for (char& c : u)
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        return u.find("DDR4") != std::string::npos ||
               u.find("Z390") != std::string::npos ||
               u.find("B365") != std::string::npos ||
               u.find("Z490") != std::string::npos ||
               u.find("Z590") != std::string::npos ||
               u.find("B560") != std::string::npos ||
               u.find("H510") != std::string::npos ||
               u.find("MS-7B17") != std::string::npos ||
               u.find("MS-7D08") != std::string::npos ||
               u.find("OPTIPLEX") != std::string::npos;
    }

    inline Identity draw(std::mt19937_64& rng)
    {
        constexpr size_t kCount = sizeof(kFamilies) / sizeof(kFamilies[0]);
        const CpuPlatform host_cpu = DetectHostCpuPlatform();
        const IntelTier intel_tier = (host_cpu == CpuPlatform::Intel) ? DetectIntelTier() : IntelTier::Any;

        std::vector<size_t> eligible;
        eligible.reserve(kCount);
        for (size_t i = 0; i < kCount; ++i)
        {
            if (host_cpu == CpuPlatform::Intel)
            {
                if (kFamilies[i].platform == CpuPlatform::Intel && kFamilies[i].intel_tier == intel_tier)
                    eligible.push_back(i);
            }
            else if (host_cpu == CpuPlatform::Amd)
            {
                if (kFamilies[i].platform == CpuPlatform::Amd || kFamilies[i].platform == CpuPlatform::Any)
                    eligible.push_back(i);
            }
            else
            {
                eligible.push_back(i);
            }
        }
        if (eligible.empty())
        {
            for (size_t i = 0; i < kCount; ++i)
            {
                if (host_cpu == CpuPlatform::Any ||
                    kFamilies[i].platform == CpuPlatform::Any ||
                    kFamilies[i].platform == host_cpu)
                {
                    eligible.push_back(i);
                }
            }
        }
        const size_t picked = eligible.empty()
            ? Uniform(rng, 0, static_cast<unsigned>(kCount) - 1)
            : eligible[Uniform(rng, 0, static_cast<unsigned>(eligible.size()) - 1)];
        const Family& f = kFamilies[picked];

        Identity id;
        id.bios_vendor = f.bios_vendor;
        id.bios_version = BiosVersion(rng, f.bios_style);
        id.bios_date = BiosDate(rng);
        id.sys_mfg = f.sys_mfg;
        id.sys_product = f.sys_product;
        id.sys_version = f.sys_version;
        id.sys_family = f.sys_family;
        id.sys_sku = f.sys_sku;
        id.board_mfg = f.sys_mfg;
        id.board_product = f.board_product;
        id.board_serial = BoardSerial(rng, f.serial_style);
        {
            const bool is_placeholder =
                std::strcmp(f.sys_serial, "Service Tag") == 0 ||
                std::strcmp(f.sys_serial, "System Serial Number") == 0 ||
                std::strcmp(f.sys_serial, "Default string") == 0 ||
                std::strcmp(f.sys_serial, "To be filled by O.E.M.") == 0;
            id.sys_serial = !is_placeholder
                ? std::string(f.sys_serial)
                : (f.serial_style == SerialStyle::DellTag ? id.board_serial : BoardSerial(rng, f.serial_style));
        }
        id.chassis_serial = id.board_serial;
        id.chassis_asset = f.chassis_asset;
        id.uuid = UuidV4(rng);
        Mac(rng, id.mac);
        return id;
    }
}
