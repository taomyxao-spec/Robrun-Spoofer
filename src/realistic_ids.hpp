// realistic_ids.hpp — vendor-format serial / OUI-matched MAC generators
// Fills Spofniger gap "Random serial format detectable" (guide §7.2 / §7.3)
#pragma once
#include <Windows.h>
#include <bcrypt.h>
#include <string>
#include <random>
#include <array>
#include <cstdint>

namespace realistic {

inline std::mt19937_64& rng() {
    static std::mt19937_64 g = []() {
        std::array<uint32_t, 8> s{};
        if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(s.data()),
                static_cast<ULONG>(s.size() * sizeof(uint32_t)),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            std::random_device rd;
            for (auto& w : s) w = rd();
        }
        std::seed_seq seq(s.begin(), s.end());
        return std::mt19937_64(seq);
    }();
    return g;
}
inline char hex(int n) { return "0123456789ABCDEF"[n & 0xF]; }
inline std::string hexs(int n) {
    std::string s; std::uniform_int_distribution<int> d(0,15);
    for (int i=0;i<n;++i) s.push_back(hex(d(rng())));
    return s;
}
inline std::string digits(int n) {
    std::string s; std::uniform_int_distribution<int> d(0,9);
    for (int i=0;i<n;++i) s.push_back('0'+d(rng()));
    return s;
}

// --- Disk serials by vendor ---
inline std::string wd_serial()        { return "WD-WX" + hexs(10); }         // Western Digital
inline std::string seagate_serial()   { return std::string(1,'Z')+ std::string(1,'A') + hexs(6); }
inline std::string samsung_serial()   { return "S" + hexs(3) + "NF0M" + digits(9) + "K"; }
inline std::string nvme_serial()      { return "PHAB" + digits(16); }        // Intel/Phison style
inline std::string kingston_serial()  { return "50026B7" + hexs(9); }

inline std::string disk_serial_for(const std::string& model) {
    std::string m = model;
    for (auto& c: m) c = (char)toupper((unsigned char)c);
    if (m.find("WD") != std::string::npos || m.find("WESTERN") != std::string::npos) return wd_serial();
    if (m.find("SEAGATE") != std::string::npos || m.find("ST") == 0)                 return seagate_serial();
    if (m.find("SAMSUNG") != std::string::npos)                                       return samsung_serial();
    if (m.find("KINGSTON") != std::string::npos)                                      return kingston_serial();
    if (m.find("NVME") != std::string::npos || m.find("SSD") != std::string::npos)    return nvme_serial();
    return wd_serial();
}

// --- SMBIOS UUID (standard v4) ---
inline std::string smbios_uuid() {
    std::uniform_int_distribution<int> d(0,15);
    auto g = [&](int n){ std::string s; for(int i=0;i<n;++i) s.push_back(hex(d(rng()))); return s; };
    std::string u = g(8) + "-" + g(4) + "-4" + g(3) + "-" + std::string(1, "89AB"[d(rng())&3]) + g(3) + "-" + g(12);
    return u;
}

// --- MAC with vendor OUI match ---
// Known OUIs per vendor family
inline std::array<uint8_t,3> oui_for(const std::string& desc) {
    std::string d = desc;
    for (auto& c: d) c = (char)tolower((unsigned char)c);
    std::uniform_int_distribution<int> pick(0,0);

    if (d.find("intel") != std::string::npos) {
        static const uint8_t ouis[][3] = {{0x00,0x1B,0x21},{0x3C,0x97,0x0E},{0xA4,0xBB,0x6D},{0x9C,0xB6,0xD0}};
        auto& o = ouis[std::uniform_int_distribution<int>(0,3)(rng())];
        return {o[0],o[1],o[2]};
    }
    if (d.find("realtek") != std::string::npos) {
        static const uint8_t ouis[][3] = {{0x00,0xE0,0x4C},{0xD8,0xBB,0xC1},{0xBC,0x5F,0xF4}};
        auto& o = ouis[std::uniform_int_distribution<int>(0,2)(rng())];
        return {o[0],o[1],o[2]};
    }
    if (d.find("broadcom") != std::string::npos) {
        static const uint8_t ouis[][3] = {{0x00,0x10,0x18},{0xC8,0xB5,0xB7},{0xD0,0x37,0x45}};
        auto& o = ouis[std::uniform_int_distribution<int>(0,2)(rng())];
        return {o[0],o[1],o[2]};
    }
    if (d.find("atheros") != std::string::npos || d.find("qualcomm") != std::string::npos) {
        static const uint8_t ouis[][3] = {{0x00,0x03,0x7F},{0x9C,0xB6,0xD0}};
        auto& o = ouis[std::uniform_int_distribution<int>(0,1)(rng())];
        return {o[0],o[1],o[2]};
    }
    // Default: Dell/HP-style OUI so MAC still looks real
    static const uint8_t def[][3] = {{0xB0,0x7D,0x64},{0x70,0x4D,0x7B},{0x50,0x9A,0x4C}};
    auto& o = def[std::uniform_int_distribution<int>(0,2)(rng())];
    return {o[0],o[1],o[2]};
}

inline std::string mac_for(const std::string& nicDesc) {
    auto oui = oui_for(nicDesc);
    std::uniform_int_distribution<int> b(0,255);
    char buf[18];
    wsprintfA(buf, "%02X%02X%02X%02X%02X%02X",
        oui[0], oui[1], oui[2], b(rng()), b(rng()), b(rng()));
    return buf;
}

} // namespace realistic
