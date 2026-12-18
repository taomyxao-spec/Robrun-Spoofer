// volume_vbr.hpp — rewrite NTFS VBR serial (bytes 72..79 of boot sector)
// Fills Spofniger gap "No volume serial (VBR) spoofing"
#pragma once
#include <Windows.h>
#include <bcrypt.h>
#include <array>
#include <string>
#include <random>

namespace volume_vbr {

inline bool rewrite_serial(wchar_t drive) {
    wchar_t path[8] = L"\\\\.\\C:";
    path[4] = drive;
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    DWORD junk = 0;
    DeviceIoControl(h, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &junk, nullptr);

    uint8_t sect[512]{};
    DWORD got = 0;
    SetFilePointer(h, 0, nullptr, FILE_BEGIN);
    if (!ReadFile(h, sect, 512, &got, nullptr) || got != 512) {
        DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr,0,nullptr,0,&junk,nullptr);
        CloseHandle(h); return false;
    }

    // NTFS magic "NTFS    " at offset 3
    bool isNTFS = memcmp(sect+3, "NTFS    ", 8) == 0;
    bool isFAT  = memcmp(sect+54, "FAT32   ", 8) == 0 || memcmp(sect+54, "FAT16   ", 8) == 0;

    uint64_t rnd = 0;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&rnd), sizeof(rnd),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        std::random_device rd;
        std::mt19937_64 g(rd());
        rnd = g();
    }

    if (isNTFS) {
        // NTFS 64-bit serial at offset 0x48 (72)
        memcpy(sect+72, &rnd, 8);
    } else if (isFAT) {
        // FAT32 4-byte at 67, FAT16 4-byte at 39
        if (memcmp(sect+54,"FAT32   ",8)==0) memcpy(sect+67, &rnd, 4);
        else                                  memcpy(sect+39, &rnd, 4);
    } else {
        DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr,0,nullptr,0,&junk,nullptr);
        CloseHandle(h); return false;
    }

    SetFilePointer(h, 0, nullptr, FILE_BEGIN);
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, sect, 512, &wrote, nullptr);
    DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, nullptr,0,nullptr,0,&junk,nullptr);
    DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr,0,nullptr,0,&junk,nullptr);
    CloseHandle(h);
    return ok && wrote == 512;
}

} // namespace volume_vbr
