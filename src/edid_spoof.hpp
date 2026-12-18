// edid_spoof.hpp — Monitor EDID serial rewriter (fills Spofniger gap #9)
// Patches EDID bytes 12-15 (serial) + descriptor-block serial ASCII,
// recomputes byte-127 checksum so Windows still parses the block.
#pragma once
#include <Windows.h>
#include <bcrypt.h>
#include <string>
#include <vector>

namespace edid_spoof {

inline uint32_t rnd32() {
    uint32_t v = 0;
    BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&v), sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return v;
}

inline uint64_t hash_seed(const std::wstring& s) {
    uint64_t h = 14695981039346656037ULL;
    for (wchar_t c : s) {
        h ^= static_cast<uint64_t>(static_cast<uint16_t>(c));
        h *= 1099511628211ULL;
    }
    return h ? h : 0x9E3779B97F4A7C15ULL;
}

inline uint32_t next_u32(uint64_t& state, bool seeded) {
    if (!seeded)
        return rnd32();
    state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    return static_cast<uint32_t>(z ^ (z >> 32));
}

inline void fix_checksum(uint8_t* edid, size_t len) {
    if (len < 128) return;
    uint8_t sum = 0;
    for (size_t i = 0; i < 127; ++i) sum += edid[i];
    edid[127] = (uint8_t)(256 - sum);
    // extension block (if any) has its own checksum at [128..255]@+127
    if (len >= 256) {
        sum = 0;
        for (size_t i = 128; i < 255; ++i) sum += edid[i];
        edid[255] = (uint8_t)(256 - sum);
    }
}

// Overwrite descriptor-block ASCII serials (tag 0xFF) with deterministic or random digits.
inline void patch_descriptor_serials(uint8_t* edid, size_t len, uint64_t& state, bool seeded) {
    if (len < 128) return;
    for (int off = 54; off <= 108; off += 18) {
        if (edid[off] == 0 && edid[off+1] == 0 && edid[off+2] == 0 && edid[off+3] == 0xFF) {
            uint32_t r = next_u32(state, seeded);
            char buf[14]; wsprintfA(buf, "SN%010u", r);
            for (int i = 0; i < 13; ++i) edid[off + 5 + i] = (uint8_t)buf[i];
            edid[off + 5 + 12] = 0x0A; // terminator
        }
    }
}

inline bool patch_one_monitor(HKEY hRoot, const std::wstring& path, const std::wstring& seed = L"") {
    HKEY h; if (RegOpenKeyExW(hRoot, (path + L"\\Device Parameters").c_str(),
                              0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return false;
    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(h, L"EDID", nullptr, &type, nullptr, &sz) != ERROR_SUCCESS ||
        type != REG_BINARY || sz < 128 || sz > 4096) {
        RegCloseKey(h); return false;
    }
    std::vector<uint8_t> edid(sz);
    if (RegQueryValueExW(h, L"EDID", nullptr, &type, edid.data(), &sz) != ERROR_SUCCESS || sz < 128) {
        RegCloseKey(h); return false;
    }
    if (edid[0] != 0x00 || edid[1] != 0xFF || edid[2] != 0xFF || edid[3] != 0xFF ||
        edid[4] != 0xFF || edid[5] != 0xFF || edid[6] != 0xFF || edid[7] != 0x00) {
        RegCloseKey(h); return false;
    }

    const bool seeded = !seed.empty();
    uint64_t state = seeded ? hash_seed(seed + L"|" + path) : 0ULL;
    uint32_t r = next_u32(state, seeded);
    edid[12] = (uint8_t)(r);
    edid[13] = (uint8_t)(r >> 8);
    edid[14] = (uint8_t)(r >> 16);
    edid[15] = (uint8_t)(r >> 24);
    patch_descriptor_serials(edid.data(), edid.size(), state, seeded);
    fix_checksum(edid.data(), edid.size());

    LONG ok = RegSetValueExW(h, L"EDID", 0, REG_BINARY, edid.data(), (DWORD)edid.size());
    RegCloseKey(h);
    return ok == ERROR_SUCCESS;
}

inline int patch_all(const std::wstring& seed = L"") {
    int patched = 0;
    HKEY hRoot;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY", 0, KEY_READ | KEY_WOW64_64KEY, &hRoot) != ERROR_SUCCESS) return 0;

    wchar_t mon[256]; DWORD idx = 0, mlen = 256;
    while (RegEnumKeyExW(hRoot, idx++, mon, &mlen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        HKEY hMon;
        if (RegOpenKeyExW(hRoot, mon, 0, KEY_READ | KEY_WOW64_64KEY, &hMon) == ERROR_SUCCESS) {
            wchar_t inst[256]; DWORD jdx = 0, ilen = 256;
            while (RegEnumKeyExW(hMon, jdx++, inst, &ilen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                std::wstring full = std::wstring(mon) + L"\\" + inst;
                if (patch_one_monitor(hRoot, full, seed)) ++patched;
                ilen = 256;
            }
            RegCloseKey(hMon);
        }
        mlen = 256;
    }
    RegCloseKey(hRoot);
    return patched;
}

} // namespace edid_spoof
