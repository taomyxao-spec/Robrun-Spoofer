#include "usermode.h"
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

constexpr DWORD kSectorSize = 512;

bool LockVolume(HANDLE h, bool allow_dismount, DWORD &err)
{
    DWORD bytes = 0;

    if (DeviceIoControl(h, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr))
        return true;

    const DWORD lockErr = GetLastError();
    if (!allow_dismount) {
        err = lockErr;
        return false;
    }

    // Dismount drops the filesystem so the raw handle gets through even when
    // other processes hold files open. Only used on non-system volumes.
    if (!DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr)) {
        err = GetLastError();
        return false;
    }

    // A dismount is not ownership: without the lock the raw write is accepted
    // and reports zero bytes written, which looked like success and changed
    // nothing. The lock has to actually be held.
    if (DeviceIoControl(h, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr))
        return true;

    err = GetLastError();
    return false;
}

void WriteLe32(BYTE *p, uint32_t v)
{
    p[0] = static_cast<BYTE>(v);
    p[1] = static_cast<BYTE>(v >> 8);
    p[2] = static_cast<BYTE>(v >> 16);
    p[3] = static_cast<BYTE>(v >> 24);
}

struct Layout {
    const char *name;
    DWORD       offset;
    DWORD       width;
    DWORD       probeOffset;
    const char *probe;
};

// Boot sector serial offsets, per filesystem. NTFS keeps a 64-bit serial at 0x48,
// GetVolumeInformation reports its low dword.
const Layout kLayouts[] = {
    { "NTFS",  0x48, 8, 0x03, "NTFS    " },
    { "exFAT", 0x64, 4, 0x03, "EXFAT   " },
    { "FAT32", 0x43, 4, 0x52, "FAT32   " },
    { "FAT16", 0x27, 4, 0x36, "FAT"     },
};

const Layout *Detect(const BYTE *sector)
{
    for (const Layout &l : kLayouts) {
        if (memcmp(sector + l.probeOffset, l.probe, strlen(l.probe)) == 0)
            return &l;
    }
    return nullptr;
}

// Writes the serial into an in-memory boot sector. Split out so the volume
// path and the raw-partition path share one serializer and one checksum rule.
bool PatchBootSector(BYTE *sector, uint32_t serial, const Layout *&layout, std::wstring &err)
{
    layout = Detect(sector);
    if (!layout) {
        err = L"unrecognised filesystem on that volume";
        return false;
    }
    WriteLe32(sector + layout->offset, serial);
    if (layout->width == 8)
        WriteLe32(sector + layout->offset + 4, (serial ^ 0xA55A3C19u) | 0x01000000u);
    return true;
}

bool SerialMatches(const BYTE *sector, const Layout *layout, uint32_t serial)
{
    uint32_t onDisk = (uint32_t)sector[layout->offset] |
                      ((uint32_t)sector[layout->offset + 1] << 8) |
                      ((uint32_t)sector[layout->offset + 2] << 16) |
                      ((uint32_t)sector[layout->offset + 3] << 24);
    return onDisk == serial;
}

struct DiskExtent {
    DWORD     disk = 0;
    ULONGLONG offset = 0;
    bool      valid = false;
};

// Maps \\.\X: to the physical disk + byte offset where its boot sector lives.
// The volume device protects sector 0 while the filesystem is mounted; the
// disk device does not. This is the path that can rotate the system volume on
// a machine where FSCTL_LOCK_VOLUME can never succeed.
bool ResolveDiskExtent(HANDLE hVolume, DiskExtent &out)
{
    alignas(8) BYTE buf[sizeof(VOLUME_DISK_EXTENTS) + sizeof(DISK_EXTENT) * 8]{};
    DWORD got = 0;
    if (!DeviceIoControl(hVolume, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                         nullptr, 0, buf, sizeof(buf), &got, nullptr))
        return false;

    const auto *ext = reinterpret_cast<const VOLUME_DISK_EXTENTS *>(buf);
    if (ext->NumberOfDiskExtents < 1 || ext->NumberOfDiskExtents > 8)
        return false;

    out.disk = ext->Extents[0].DiskNumber;
    out.offset = static_cast<ULONGLONG>(ext->Extents[0].StartingOffset.QuadPart);
    out.valid = true;
    return true;
}

// Raw-partition write. Works on every fixed volume including the running
// system volume, where the FS holds sector 0 for itself. The value lands on
// disk and is picked up by the filesystem on its next mount (reboot for C:).
bool WriteBootSectorRaw(const DiskExtent &extent, uint32_t serial, std::wstring &err)
{
    wchar_t path[32];
    swprintf_s(path, L"\\\\.\\PhysicalDrive%u", extent.disk);

    const DWORD flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_NO_BUFFERING;
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = L"raw disk open failed: " + std::to_wstring(GetLastError());
        return false;
    }

    DWORD sector = kSectorSize;
    DWORD bytes = 0;
    alignas(4096) DISK_GEOMETRY_EX geo{};
    if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0,
                        &geo, sizeof(geo), &bytes, nullptr))
    {
        const DWORD bps = geo.Geometry.BytesPerSector;
        if (bps >= kSectorSize && bps <= 4096 && (bps % kSectorSize) == 0)
            sector = bps;
    }

    alignas(4096) BYTE buffer[4096]{};
    const Layout *layout = nullptr;
    LARGE_INTEGER off{};
    off.QuadPart = static_cast<LONGLONG>(extent.offset);

    auto read_sector = [&]() -> bool {
        SetFilePointerEx(h, off, nullptr, FILE_BEGIN);
        DWORD got = 0;
        return ReadFile(h, buffer, sector, &got, nullptr) && got == sector;
    };

    if (!read_sector()) {
        err = L"raw disk read failed: " + std::to_wstring(GetLastError());
        CloseHandle(h);
        return false;
    }
    if (!PatchBootSector(buffer, serial, layout, err)) {
        CloseHandle(h);
        return false;
    }

    SetFilePointerEx(h, off, nullptr, FILE_BEGIN);
    DWORD wrote = 0;
    if (!WriteFile(h, buffer, sector, &wrote, nullptr) || wrote != sector) {
        err = L"raw disk write failed: " + std::to_wstring(GetLastError());
        CloseHandle(h);
        return false;
    }
    FlushFileBuffers(h);

    if (!read_sector() || !SerialMatches(buffer, layout, serial)) {
        err = L"raw boot sector write did not stick";
        CloseHandle(h);
        return false;
    }

    CloseHandle(h);
    err.clear();
    return true;
}

} // namespace

bool WriteVolumeSerial(wchar_t drive, uint32_t serial, bool dryRun, std::wstring &err)
{
    wchar_t path[16];
    swprintf_s(path, L"\\\\.\\%c:", drive);

    // Exclusive open works on data volumes; the system volume usually needs
    // the shared fallback because something always holds a handle to it.
    // Unbuffered so the sector write reaches the volume instead of sitting in
    // the cache, and so a partial write is reported rather than hidden.
    const DWORD flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_NO_BUFFERING;
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        OPEN_EXISTING, flags, nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) {
        err = L"volume in use - could not open for raw write";
        return false;
    }

    alignas(kSectorSize) BYTE sector[kSectorSize]{};
    alignas(kSectorSize) BYTE verify[kSectorSize]{};
    DWORD bytes = 0;

    // Extended DASD IO turns off the "partial-sector" guard the fsvolsnap / CI
    // stack puts on the first sector. It is legal on any volume handle and must
    // be in place before either the read or the write, or a locked volume still
    // reports success while writing nothing.
    DeviceIoControl(h, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &bytes, nullptr);

    auto read_sector = [&](BYTE* dst) -> bool
    {
        DWORD got = 0;
        SetFilePointer(h, 0, nullptr, FILE_BEGIN);
        return ReadFile(h, dst, kSectorSize, &got, nullptr) && got == kSectorSize;
    };

    if (!read_sector(sector)) {
        err = L"read boot sector failed: " + std::to_wstring(GetLastError());
        CloseHandle(h);
        return false;
    }

    const Layout *layout = nullptr;
    if (!PatchBootSector(sector, serial, layout, err)) {
        CloseHandle(h);
        return false;
    }

    if (dryRun) {
        wchar_t off[16];
        wchar_t name[16];
        swprintf_s(off, L"%X", layout->offset);
        swprintf_s(name, L"%hs", layout->name);
        err = L"dry run: would write ";
        err += std::to_wstring(serial);
        err += L" at 0x";
        err += off;
        err += L" (";
        err += name;
        err += L")";
        CloseHandle(h);
        return true;
    }

    wchar_t winDir[MAX_PATH]{};
    GetWindowsDirectoryW(winDir, MAX_PATH);
    bool isSystemDrive = (winDir[0] && towupper(winDir[0]) == towupper(drive));

    // Remember where this volume lives on the physical disk before touching
    // the filesystem; the raw fallback below needs it.
    DiskExtent extent{};
    ResolveDiskExtent(h, extent);

    // A mounted filesystem silently discards writes to sector 0 even when the
    // lock is reported as held - that was the "write accepted as a no-op" the
    // log used to show. Lock is the first attempt; on a data volume that fails
    // because a file is open, the volume is dismounted and the lock retried
    // against the raw device. The system volume is never dismounted.
    DWORD lockErr = 0;
    bool locked = LockVolume(h, false, lockErr);
    if (!locked && !isSystemDrive) {
        DWORD io = 0;
        DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &io, nullptr);
        DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &io, nullptr);
        locked = LockVolume(h, false, lockErr);
    }

    bool ok = false;
    if (locked)
    {
        auto write_and_verify = [&](DWORD& out_err) -> bool
        {
            DWORD io = 0;
            DWORD wrote = 0;
            DeviceIoControl(h, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &io, nullptr);
            SetFilePointer(h, 0, nullptr, FILE_BEGIN);
            if (!WriteFile(h, sector, kSectorSize, &wrote, nullptr)) {
                out_err = GetLastError();
                return false;
            }
            if (wrote != kSectorSize) {
                out_err = ERROR_GEN_FAILURE;
                return false;
            }
            FlushFileBuffers(h);

            // Read the sector back before reporting success. A write that
            // returned TRUE with zero bytes, and a write the cache swallowed,
            // both look identical from the outside without this check.
            if (!read_sector(verify) || !SerialMatches(verify, layout, serial)) {
                out_err = ERROR_RETRY;
                return false;
            }
            return true;
        };

        DWORD writeErr = ERROR_SUCCESS;
        ok = write_and_verify(writeErr);

        // Data volume still holding the old sector: dismount, re-lock, write
        // once more against the raw device.
        if (!ok && !isSystemDrive)
        {
            DWORD io = 0;
            DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &io, nullptr);
            DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &io, nullptr);
            if (LockVolume(h, false, io))
                ok = write_and_verify(writeErr);
        }
        if (!ok)
            err = (writeErr == ERROR_ACCESS_DENIED)
                      ? L"volume is busy - boot sector write denied"
                      : (writeErr == ERROR_RETRY)
                            ? L"boot sector write did not stick"
                            : L"write boot sector failed: " + std::to_wstring(writeErr);
    }
    else
    {
        err = (lockErr == ERROR_ACCESS_DENIED)
                  ? L"volume lock denied"
                  : L"lock volume failed: " + std::to_wstring(lockErr);
    }

    DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr);
    CloseHandle(h);

    if (ok)
        return true;

    // Final vector: write the boot sector through the physical disk at the
    // volume's extent. This is the only path that can rotate a mounted system
    // volume, where FSCTL_LOCK_VOLUME never succeeds.
    if (extent.valid) {
        std::wstring raw_err;
        if (WriteBootSectorRaw(extent, serial, raw_err)) {
            err.clear();
            return true;
        }
        if (!raw_err.empty())
            err += L"; " + raw_err;
    }
    return false;
}

bool RestoreVolumeSerialFromDisk(wchar_t drive, std::wstring &err)
{
    UNREFERENCED_PARAMETER(drive);
    err = L"volume serial is stored in the boot sector; restore it by writing the original value";
    return false;
}
