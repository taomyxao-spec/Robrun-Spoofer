#pragma warning(disable: 4996)
#include <ntddk.h>
#include <ntddstor.h>
#include <storduid.h>
#include <ntdddisk.h>
#include <ntddscsi.h>
#include "../../vendor/fav/include/spoofer.h"

#define POOL_TAG 'NtF0'   /* matches a real ntfs.sys tag; a custom tag is visible in SystemBigPoolInformation */
#define IOCTL_ATA_PASS_THROUGH_CODE        CTL_CODE(IOCTL_SCSI_BASE, 0x040b, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_ATA_PASS_THROUGH_DIRECT_CODE CTL_CODE(IOCTL_SCSI_BASE, 0x040c, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SCSI_PASS_THROUGH_CODE       CTL_CODE(IOCTL_SCSI_BASE, 0x0401, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_SCSI_PASS_THROUGH_DIRECT_CODE CTL_CODE(IOCTL_SCSI_BASE, 0x0405, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define NVME_PASS_THROUGH_SRB_IO_CODE      0xE0002000UL

/* Deliberately no ObReferenceObjectByName here. Called with a NULL access
 * state (the only way to call it without already owning one) nt 22621 walks
 * into SepCreateAccessStateFromSubjectContext with a NULL AUX_ACCESS_DATA and
 * bugchecks 0x3B. The disk FDO is found by walking the device stack instead. */
NTKERNELAPI
PDEVICE_OBJECT
NTAPI
IoGetLowerDeviceObject(
    _In_ PDEVICE_OBJECT DeviceObject
);

typedef struct _UNLOADED_DRIVER_ENTRY {
    UNICODE_STRING Name;
    PVOID StartAddress;
    PVOID EndAddress;
    LARGE_INTEGER CurrentTime;
} UNLOADED_DRIVER_ENTRY, *PUNLOADED_DRIVER_ENTRY;

typedef struct _STEALTH_DISK_STATE {
    ULONGLONG Magic;
    PDRIVER_DISPATCH OrigDispatch;
    PVOID DispatchSlot;
    ULONG OffCommonDriverExt;
    ULONG OffCommonPartZeroExt;
    ULONG OffCommonDispatchTable;
    ULONG OffFdoDeviceDesc;
    ULONG OffClassDevMajorTable;
    ULONGLONG MmUnloadedDriversAddr;
    ULONGLONG MmLastUnloadedDriverAddr;
    volatile LONG PendingUnloadedScrub;
    WCHAR MapperDriverName[64];
    PDEVICE_OBJECT DiskFdos[SPOOF_MAX_DISK];
    SPOOF_PROFILE Profile;
    UCHAR DiskIdFp[SPOOF_MAX_DISK][16];
    UCHAR DiskIdFpLen[SPOOF_MAX_DISK];
    CHAR  DiskOrigSerial[SPOOF_MAX_DISK][SPOOF_STR_LEN];
} STEALTH_DISK_STATE, *PSTEALTH_DISK_STATE;

typedef struct _REQ_CTX {
    ULONG Ioctl;
    ULONG PropertyId;
    ULONG OutBufLen;
    ULONG DataOffset;
    ULONG SubType; /* 0 = VPD 0x80 / default, 1 = SAT ATA IDENTIFY, 2 = Intel/NVMe miniport Identify */
    PMDL  DirectMdl;
    PVOID DirectBuf;
    ULONG DirectLen;
    PIO_COMPLETION_ROUTINE OrigCompletion;
    PVOID OrigContext;
    UCHAR OrigControl;
    CHAR  Serial[SPOOF_STR_LEN];
} REQ_CTX, *PREQ_CTX;

__declspec(dllexport) STEALTH_DISK_STATE g_SpoofState = { 0 };
__declspec(dllexport) ULONG g_SpoofProfileOffset = FIELD_OFFSET(STEALTH_DISK_STATE, Profile);
__declspec(dllexport) ULONG g_DiskIdFpOffset = FIELD_OFFSET(STEALTH_DISK_STATE, DiskIdFp);
__declspec(dllexport) ULONG g_DiskIdFpLenOffset = FIELD_OFFSET(STEALTH_DISK_STATE, DiskIdFpLen);
__declspec(dllexport) ULONG g_DiskOrigSerialOffset = FIELD_OFFSET(STEALTH_DISK_STATE, DiskOrigSerial);
__declspec(dllexport) ULONG g_PendingUnloadedScrubOffset = FIELD_OFFSET(STEALTH_DISK_STATE, PendingUnloadedScrub);
__declspec(dllexport) ULONG g_MapperDriverNameOffset = FIELD_OFFSET(STEALTH_DISK_STATE, MapperDriverName);
__declspec(dllexport) volatile LONG g_PendingRefresh = 0;
static KSPIN_LOCK g_StateLock;
static BOOLEAN g_LockInitialized = FALSE;

static size_t SafeStrLen(const char* s, size_t maxLen)
{
    size_t n = 0;
    if (!s) return 0;
    while (n < maxLen && s[n] != '\0') n++;
    return n;
}

static size_t SafeWcsLen(const WCHAR* s, size_t maxLen)
{
    size_t n = 0;
    if (!s) return 0;
    while (n < maxLen && s[n] != L'\0') n++;
    return n;
}

static WCHAR ToLowerW(WCHAR c)
{
    return (c >= L'A' && c <= L'Z') ? (WCHAR)(c - L'A' + L'a') : c;
}

static BOOLEAN ContainsIcaseW(const WCHAR* hay, size_t hayChars, const WCHAR* needle)
{
    size_t nLen = SafeWcsLen(needle, 64);
    if (!hay || !needle || nLen == 0 || hayChars < nLen)
        return FALSE;
    for (size_t i = 0; i + nLen <= hayChars; ++i) {
        BOOLEAN match = TRUE;
        for (size_t j = 0; j < nLen; ++j) {
            if (ToLowerW(hay[i + j]) != ToLowerW(needle[j])) {
                match = FALSE;
                break;
            }
        }
        if (match) return TRUE;
    }
    return FALSE;
}

static ULONG ParseHexU32(const WCHAR* s)
{
    ULONG v = 0;
    int any = 0;
    for (int i = 0; i < 16 && s[i] != L'\0'; ++i) {
        WCHAR c = s[i];
        ULONG d = 0;
        if (c >= L'0' && c <= L'9') d = (ULONG)(c - L'0');
        else if (c >= L'A' && c <= L'F') d = (ULONG)(c - L'A' + 10);
        else if (c >= L'a' && c <= L'f') d = (ULONG)(c - L'a' + 10);
        else continue;
        v = (v << 4) | d;
        any = 1;
    }
    return any ? v : 0;
}

static ULONG HashSerial32(const char* s)
{
    ULONG h = 0x811C9DC5u;
    if (!s) return h;
    for (size_t i = 0; i < SPOOF_STR_LEN && s[i] != '\0'; ++i) {
        h ^= (UCHAR)s[i];
        h *= 0x01000193u;
    }
    return h;
}

static VOID PatchAsciiSlot(_Inout_updates_(slotCap) char* dst, size_t slotCap, const char* src, int spacePad)
{
    size_t srcLen = SafeStrLen(src, SPOOF_STR_LEN);
    size_t copyLen = (srcLen < slotCap) ? srcLen : slotCap;
    for (size_t i = 0; i < copyLen; ++i)
        dst[i] = src[i];
    if (spacePad) {
        for (size_t i = copyLen; i < slotCap; ++i)
            dst[i] = ' ';
    } else if (copyLen < slotCap) {
        dst[copyLen] = '\0';
    } else if (slotCap > 0) {
        dst[slotCap - 1] = '\0';
    }
}

#ifndef IOCTL_SCSI_MINIPORT_IDENTIFY
#define IOCTL_SCSI_MINIPORT_IDENTIFY ((ULONG)((FILE_DEVICE_SCSI << 16) + 0x0501))
#endif

/* WWN lives at ATA IDENTIFY words 108-111 => bytes 216..223. Derive it from
 * the serial so every path reports the same fabricated unit. */
static VOID PatchAtaWwn(_Inout_updates_(8) UCHAR* wwn, const char* src)
{
    ULONG h = 2166136261u;
    for (size_t i = 0; i < SPOOF_STR_LEN && src[i] != '\0'; ++i)
    {
        h ^= (UCHAR)src[i];
        h *= 16777619u;
    }
    for (int i = 0; i < 8; ++i)
    {
        wwn[i] = (UCHAR)(h >> ((i & 3) * 8));
        if ((i & 3) == 3) h = h * 1103515245u + 12345u;
    }
    wwn[0] = (UCHAR)(0x50 | (wwn[0] & 0x0F)); /* NAAs prefix for a real drive WWN */
}

/* ATA IDENTIFY stores 20-byte serial word-swapped (pair of bytes flipped). */
static VOID PatchAtaIdentifySerial(_Inout_updates_(20) UCHAR* snField, const char* src)
{
    char padded[20];
    size_t srcLen = SafeStrLen(src, SPOOF_STR_LEN);
    for (size_t i = 0; i < 20; ++i)
        padded[i] = (i < srcLen) ? src[i] : ' ';
    for (size_t i = 0; i < 20; i += 2) {
        snField[i]     = (UCHAR)padded[i + 1];
        snField[i + 1] = (UCHAR)padded[i];
    }
}

static VOID PatchDeviceDescriptorBuffer(PSTORAGE_DEVICE_DESCRIPTOR desc, ULONG bufLen, const char* serial)
{
    ULONG snOff;
    ULONG limit;
    ULONG slotBytes;
    char* dst;
    size_t curLen, newLen, writeMax;

    if (!desc || bufLen < sizeof(STORAGE_DEVICE_DESCRIPTOR) || !serial || serial[0] == '\0')
        return;
    /* The caller can hand us an IRP output length that is far larger than the
     * descriptor itself. Cap it before any offset arithmetic so a garbage Size
     * cannot turn the string walk below into a multi-megabyte scan. */
    if (bufLen > 0x1000u)
        bufLen = 0x1000u;

    snOff = desc->SerialNumberOffset;
    if (snOff == 0 || snOff >= bufLen)
        return;

    limit = bufLen;
    if (desc->VendorIdOffset > snOff && desc->VendorIdOffset < limit) limit = desc->VendorIdOffset;
    if (desc->ProductIdOffset > snOff && desc->ProductIdOffset < limit) limit = desc->ProductIdOffset;
    if (desc->ProductRevisionOffset > snOff && desc->ProductRevisionOffset < limit) limit = desc->ProductRevisionOffset;

    slotBytes = limit - snOff;
    if (slotBytes < 2)
        return;

    dst = (char*)((PUCHAR)desc + snOff);
    curLen = SafeStrLen(dst, slotBytes - 1);
    newLen = SafeStrLen(serial, SPOOF_STR_LEN - 1);
    writeMax = ((slotBytes - 1) < newLen) ? (slotBytes - 1) : newLen;
    for (size_t i = 0; i < writeMax; ++i)
        dst[i] = serial[i];
    dst[writeMax] = '\0';
    for (size_t i = writeMax + 1; i < curLen; ++i)
        dst[i] = '\0';
}

/* Deterministically mutate STORAGE_DEVICE_ID_DESCRIPTOR identifiers (StorageDeviceIdProperty)
   so Disk0.IOCTL.DeviceId.SHA256 changes cleanly while keeping EUI-64/NGUID/ASCII structure valid. */
static VOID PatchDeviceIdDescriptorBuffer(PSTORAGE_DEVICE_ID_DESCRIPTOR idDesc, ULONG bufLen, const char* serial)
{
    ULONG count;
    ULONG offset;
    ULONG seed;

    if (!idDesc || bufLen < sizeof(STORAGE_DEVICE_ID_DESCRIPTOR) || !serial || serial[0] == '\0')
        return;

    count = idDesc->NumberOfIdentifiers;
    if (count == 0 || count > 32)
        return;

    seed = HashSerial32(serial);
    offset = FIELD_OFFSET(STORAGE_DEVICE_ID_DESCRIPTOR, Identifiers);

    for (ULONG i = 0; i < count; ++i) {
        PSTORAGE_IDENTIFIER ident;
        ULONG nextOff;

        if (offset + FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) > bufLen)
            break;
        ident = (PSTORAGE_IDENTIFIER)((PUCHAR)idDesc + offset);

        if (ident->IdentifierSize > 0 &&
            offset + FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) + ident->IdentifierSize <= bufLen) {
            USHORT idLen = ident->IdentifierSize;
            ULONG h = seed ^ (i * 0x9E3779B9u);

            if (ident->CodeSet == StorageIdCodeSetAscii || ident->CodeSet == StorageIdCodeSetUtf8) {
                /* Mutate trailing half of ASCII/UTF-8 identifier while keeping vendor prefix intact. */
                USHORT start = idLen / 2;
                USHORT changed = 0;
                for (USHORT k = start; k < idLen; ++k) {
                    UCHAR c = ident->Identifier[k];
                    h = h * 1664525u + 1013904223u;
                    if (c >= '0' && c <= '9') {
                        ident->Identifier[k] = (UCHAR)('0' + (h % 10u));
                        changed++;
                    } else if (c >= 'A' && c <= 'F') {
                        ident->Identifier[k] = (UCHAR)('A' + (h % 6u));
                        changed++;
                    } else if (c >= 'a' && c <= 'f') {
                        ident->Identifier[k] = (UCHAR)('a' + (h % 6u));
                        changed++;
                    } else if (c >= 'G' && c <= 'Z') {
                        ident->Identifier[k] = (UCHAR)('A' + (h % 26u));
                        changed++;
                    } else if (c >= 'g' && c <= 'z') {
                        ident->Identifier[k] = (UCHAR)('a' + (h % 26u));
                        changed++;
                    }
                }
                if (changed == 0 && idLen > 0) {
                    for (USHORT k = start; k < idLen; ++k) {
                        h = h * 1664525u + 1013904223u;
                        ident->Identifier[k] ^= (UCHAR)(((h >> 16) & 0x3Eu) | 0x01u);
                    }
                }
            } else {
                /* Binary NAA/EUI-64/NGUID: preserve top 3 OUI bytes, randomize trailing bytes. */
                USHORT start = (idLen >= 8) ? 3 : 0;
                for (USHORT k = start; k < idLen; ++k) {
                    h = h * 1664525u + 1013904223u;
                    UCHAR delta = (UCHAR)((h >> 16) & 0xFFu);
                    if (delta == 0) delta = (UCHAR)((k + 1) * 0x17u);
                    ident->Identifier[k] ^= delta;
                }
            }
        }

        if (ident->NextOffset == 0)
            break;
        nextOff = offset + ident->NextOffset;
        if (nextOff <= offset || nextOff > bufLen)
            break;
        offset = nextOff;
    }
}

static VOID PatchUniqueIdBuffer(PSTORAGE_DEVICE_UNIQUE_IDENTIFIER uid, ULONG bufLen, const char* serial)
{
    if (!uid || bufLen < sizeof(STORAGE_DEVICE_UNIQUE_IDENTIFIER) || !serial || serial[0] == '\0')
        return;

    if (uid->StorageDeviceIdOffset >= sizeof(STORAGE_DEVICE_UNIQUE_IDENTIFIER) &&
        uid->StorageDeviceIdOffset + sizeof(STORAGE_DEVICE_ID_DESCRIPTOR) <= bufLen) {
        PatchDeviceIdDescriptorBuffer(
            (PSTORAGE_DEVICE_ID_DESCRIPTOR)((PUCHAR)uid + uid->StorageDeviceIdOffset),
            bufLen - uid->StorageDeviceIdOffset,
            serial);
    }

    if (uid->StorageDeviceOffset >= sizeof(STORAGE_DEVICE_UNIQUE_IDENTIFIER) &&
        uid->StorageDeviceOffset + sizeof(STORAGE_DEVICE_DESCRIPTOR) <= bufLen) {
        PatchDeviceDescriptorBuffer(
            (PSTORAGE_DEVICE_DESCRIPTOR)((PUCHAR)uid + uid->StorageDeviceOffset),
            bufLen - uid->StorageDeviceOffset,
            serial);
    }
}

static VOID PatchAdapterSerialNumberBuffer(PSTORAGE_ADAPTER_SERIAL_NUMBER asn, ULONG bufLen, const char* serial)
{
    size_t i = 0;
    if (!asn || bufLen < sizeof(STORAGE_ADAPTER_SERIAL_NUMBER) || !serial || serial[0] == '\0')
        return;
    if (asn->SerialNumber[0] == L'\0')
        return;

    while (i + 1 < RTL_NUMBER_OF(asn->SerialNumber) && i < (SPOOF_STR_LEN - 1) && serial[i] != '\0') {
        asn->SerialNumber[i] = (WCHAR)(UCHAR)serial[i];
        ++i;
    }
    while (i < RTL_NUMBER_OF(asn->SerialNumber)) {
        asn->SerialNumber[i] = L'\0';
        ++i;
    }
}

static VOID ApplySingleVpbSerial(WCHAR driveLetter, ULONG newSerial)
{
    int pass;
    if (newSerial == 0)
        return;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return;

    /* Try raw volume path (\??\X:) first so fileObj->Vpb always resolves to the mounted
     * filesystem VPB even when the volume is busy; fall back to root directory (\??\X:\). */
    for (pass = 0; pass < 2; ++pass) {
        WCHAR pathBuf[16];
        UNICODE_STRING uPath;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;
        HANDLE hFile = NULL;
        PFILE_OBJECT fileObj = NULL;
        NTSTATUS st;
        BOOLEAN patched = FALSE;

        pathBuf[0] = L'\\'; pathBuf[1] = L'?'; pathBuf[2] = L'?'; pathBuf[3] = L'\\';
        pathBuf[4] = driveLetter; pathBuf[5] = L':';
        if (pass == 0) {
            pathBuf[6] = L'\0';
        } else {
            pathBuf[6] = L'\\'; pathBuf[7] = L'\0';
        }
        RtlInitUnicodeString(&uPath, pathBuf);

        InitializeObjectAttributes(&oa, &uPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        st = ZwOpenFile(&hFile, SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &iosb,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_SYNCHRONOUS_IO_NONALERT);
        if (!NT_SUCCESS(st) || !hFile)
            continue;

        st = ObReferenceObjectByHandle(hFile, 0, *IoFileObjectType, KernelMode, (PVOID*)&fileObj, NULL);
        if (NT_SUCCESS(st) && fileObj) {
            PVPB vpb = fileObj->Vpb;
            if (!vpb && fileObj->DeviceObject)
                vpb = fileObj->DeviceObject->Vpb;
            if (vpb && MmIsAddressValid(vpb)) {
                vpb->SerialNumber = newSerial;
                patched = TRUE;
            }
            ObDereferenceObject(fileObj);
        }
        ZwClose(hFile);
        if (patched)
            break;
    }
}

static VOID ApplyAllVolumeSerials(const SPOOF_PROFILE* prof)
{
    ULONG legacyC;
    if (!prof) return;
    legacyC = ParseHexU32(prof->VolumeSerial);
    for (ULONG i = 0; i < 26; ++i) {
        ULONG s = prof->DriveVolumeSerials[i];
        if (s == 0 && i == (ULONG)(L'C' - L'A'))
            s = legacyC;
        if (s != 0)
            ApplySingleVpbSerial((WCHAR)(L'A' + i), s);
    }
}

static VOID CopySerialForDrive(ULONG driveIndex, _Out_writes_(SPOOF_STR_LEN) char* outSerial)
{
    KIRQL oldIrql;
    if (g_LockInitialized)
        KeAcquireSpinLock(&g_StateLock, &oldIrql);

    RtlZeroMemory(outSerial, SPOOF_STR_LEN);
    if (g_SpoofState.Profile.Active && driveIndex < SPOOF_MAX_DISK) {
        if (!g_SpoofState.Profile.SkipDisk[driveIndex]) {
            if (g_SpoofState.Profile.DiskSerials[driveIndex][0] != '\0') {
                RtlCopyMemory(outSerial, g_SpoofState.Profile.DiskSerials[driveIndex], SPOOF_STR_LEN);
            } else if (g_SpoofState.Profile.DiskSerial[0] != '\0') {
                RtlCopyMemory(outSerial, g_SpoofState.Profile.DiskSerial, SPOOF_STR_LEN);
            }
        }
    }

    if (g_LockInitialized)
        KeReleaseSpinLock(&g_StateLock, oldIrql);
    outSerial[SPOOF_STR_LEN - 1] = '\0';
}

static BOOLEAN IsKernelAddrValid(_In_ PVOID ptr, _In_ SIZE_T len)
{
    ULONG_PTR start = (ULONG_PTR)ptr;
    ULONG_PTR end;
    ULONG_PTR pg;
    if (!ptr || len == 0 || start < 0xFFFF800000000000ULL)
        return FALSE;
    end = start + len - 1;
    if (end < start)
        return FALSE;
    for (pg = start & ~(ULONG_PTR)0xFFFULL; pg <= (end & ~(ULONG_PTR)0xFFFULL); pg += 0x1000ULL) {
        if (!MmIsAddressValid((PVOID)pg))
            return FALSE;
    }
    return TRUE;
}

static SIZE_T ValidSpanUpTo(_In_ PVOID ptr, _In_ SIZE_T maxLen)
{
    ULONG_PTR start = (ULONG_PTR)ptr;
    SIZE_T got = 0;
    if (!ptr || start < 0xFFFF800000000000ULL)
        return 0;
    while (got < maxLen) {
        ULONG_PTR cur = start + got;
        SIZE_T pageRem = 0x1000ULL - (SIZE_T)(cur & 0xFFFULL);
        SIZE_T chunk = (maxLen - got < pageRem) ? (maxLen - got) : pageRem;
        if (!MmIsAddressValid((PVOID)cur))
            break;
        got += chunk;
    }
    return got;
}

static BOOLEAN LooksLikeDeviceIdDescriptor(_In_ PVOID ptr)
{
    PSTORAGE_DEVICE_ID_DESCRIPTOR d = (PSTORAGE_DEVICE_ID_DESCRIPTOR)ptr;
    ULONG cnt, off, i;
    if (!IsKernelAddrValid(ptr, sizeof(STORAGE_DEVICE_ID_DESCRIPTOR)))
        return FALSE;
    if (d->Version != sizeof(STORAGE_DEVICE_ID_DESCRIPTOR) && d->Version != 12u && d->Version != 1u)
        return FALSE;
    if (d->Size < 28u || d->Size > 4096u)
        return FALSE;
    cnt = d->NumberOfIdentifiers;
    if (cnt == 0 || cnt > 16u)
        return FALSE;
    if (!IsKernelAddrValid(ptr, d->Size))
        return FALSE;
    off = FIELD_OFFSET(STORAGE_DEVICE_ID_DESCRIPTOR, Identifiers);
    for (i = 0; i < cnt; ++i) {
        PSTORAGE_IDENTIFIER ident;
        if (off + FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) > d->Size)
            return FALSE;
        ident = (PSTORAGE_IDENTIFIER)((PUCHAR)d + off);
        if (ident->CodeSet > 4u || ident->Type > 16u || ident->Association > 2u)
            return FALSE;
        if (ident->IdentifierSize < 4u || ident->IdentifierSize > 256u)
            return FALSE;
        if (off + FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) + ident->IdentifierSize > d->Size)
            return FALSE;
        if (ident->NextOffset == 0)
            return (i + 1 == cnt) ? TRUE : FALSE;
        if (ident->NextOffset < FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) + ident->IdentifierSize ||
            off + ident->NextOffset > d->Size)
            return FALSE;
        off += ident->NextOffset;
    }
    return TRUE;
}

static BOOLEAN TryPatchVpd83At(_In_ PUCHAR p, _In_ SIZE_T avail, _In_z_ const char* serial)
{
    ULONG pageLen, off, seed, idx = 0;
    if (avail < 12 || (p[0] & 0x1Fu) != 0x00 || p[1] != 0x83)
        return FALSE;
    pageLen = ((ULONG)p[2] << 8) | (ULONG)p[3];
    if (pageLen < 8u || (SIZE_T)(4u + pageLen) > avail || pageLen > 1024u)
        return FALSE;

    off = 4u;
    while (off + 4u <= 4u + pageLen) {
        UCHAR cs = p[off] & 0x0Fu;
        UCHAR idLen = p[off + 3];
        if (cs == 0 || cs > 3u || idLen == 0 || off + 4u + idLen > 4u + pageLen)
            return FALSE;
        off += 4u + idLen;
    }
    if (off != 4u + pageLen)
        return FALSE;

    seed = HashSerial32(serial);
    off = 4u;
    while (off + 4u <= 4u + pageLen) {
        UCHAR cs = p[off] & 0x0Fu;
        UCHAR idLen = p[off + 3];
        PUCHAR data = p + off + 4u;
        ULONG h = seed ^ (idx * 0x9E3779B9u);
        USHORT start = (cs == 2u || cs == 3u) ? (USHORT)(idLen / 2) : (USHORT)((idLen >= 8u) ? 3u : 0u);
        USHORT k;
        for (k = start; k < idLen; ++k) {
            h = h * 1664525u + 1013904223u;
            if (cs == 2u || cs == 3u) {
                UCHAR c = data[k];
                if (c >= '0' && c <= '9') data[k] = (UCHAR)('0' + (h % 10u));
                else if (c >= 'A' && c <= 'F') data[k] = (UCHAR)('A' + (h % 6u));
                else if (c >= 'a' && c <= 'f') data[k] = (UCHAR)('a' + (h % 6u));
                else if (c >= 'G' && c <= 'Z') data[k] = (UCHAR)('A' + (h % 26u));
                else if (c >= 'g' && c <= 'z') data[k] = (UCHAR)('a' + (h % 26u));
            } else {
                UCHAR delta = (UCHAR)((h >> 16) & 0xFFu);
                if (delta == 0) delta = (UCHAR)((k + 1u) * 0x17u);
                data[k] ^= delta;
            }
        }
        off += 4u + idLen;
        idx++;
    }
    return TRUE;
}

static VOID MutateFingerprintInPlace(_Inout_updates_(fpLen) PUCHAR dst, _In_ UCHAR fpLen, _In_z_ const char* serial)
{
    BOOLEAN allAscii = TRUE;
    ULONG h = HashSerial32(serial);
    UCHAR k, start;
    for (k = 0; k < fpLen; ++k) {
        if (dst[k] < 0x20 || dst[k] > 0x7E) {
            allAscii = FALSE;
            break;
        }
    }
    if (allAscii) {
        start = fpLen / 2;
        for (k = start; k < fpLen; ++k) {
            UCHAR c = dst[k];
            h = h * 1664525u + 1013904223u;
            if (c >= '0' && c <= '9') dst[k] = (UCHAR)('0' + (h % 10u));
            else if (c >= 'A' && c <= 'F') dst[k] = (UCHAR)('A' + (h % 6u));
            else if (c >= 'a' && c <= 'f') dst[k] = (UCHAR)('a' + (h % 6u));
            else if (c >= 'G' && c <= 'Z') dst[k] = (UCHAR)('A' + (h % 26u));
            else if (c >= 'g' && c <= 'z') dst[k] = (UCHAR)('a' + (h % 26u));
        }
    } else {
        start = (fpLen >= 8u) ? 3u : 0u;
        for (k = start; k < fpLen; ++k) {
            UCHAR delta;
            h = h * 1664525u + 1013904223u;
            delta = (UCHAR)((h >> 16) & 0xFFu);
            if (delta == 0) delta = (UCHAR)((k + 1u) * 0x17u);
            dst[k] ^= delta;
        }
    }
}

static VOID ScanBlockForDeviceIds(
    _In_ PUCHAR block,
    _In_ SIZE_T maxBytes,
    _In_z_ const char* serial,
    _In_reads_opt_(fpLen) const UCHAR* fp,
    _In_ UCHAR fpLen,
    _In_opt_z_ const char* origSer)
{
    SIZE_T avail = ValidSpanUpTo(block, maxBytes);
    SIZE_T off;
    SIZE_T origLen = (origSer && origSer[0] != '\0') ? SafeStrLen(origSer, SPOOF_STR_LEN - 1) : 0;
    if (avail < 16)
        return;
    if (block >= (PUCHAR)&g_SpoofState && block < (PUCHAR)&g_SpoofState + sizeof(g_SpoofState))
        return;

    __try {
        if (LooksLikeDeviceIdDescriptor(block)) {
            PSTORAGE_DEVICE_ID_DESCRIPTOR idDesc = (PSTORAGE_DEVICE_ID_DESCRIPTOR)block;
            PatchDeviceIdDescriptorBuffer(idDesc, idDesc->Size, serial);
        }
        for (off = 0; off + 12 <= avail; ++off) {
            PUCHAR p = block + off;
            if ((off & 3u) == 0 && off + 28 <= avail && LooksLikeDeviceIdDescriptor(p)) {
                PSTORAGE_DEVICE_ID_DESCRIPTOR idDesc = (PSTORAGE_DEVICE_ID_DESCRIPTOR)p;
                PatchDeviceIdDescriptorBuffer(idDesc, idDesc->Size, serial);
            } else if ((p[0] & 0x1Fu) == 0x00 && p[1] == 0x83) {
                TryPatchVpd83At(p, avail - off, serial);
            }
        }
        if (fp && fpLen >= 8 && avail >= fpLen) {
            for (off = 0; off + fpLen <= avail; ++off) {
                if (RtlEqualMemory(block + off, fp, fpLen)) {
                    MutateFingerprintInPlace(block + off, fpLen, serial);
                    off += fpLen - 1;
                }
            }
        }
        if (origLen >= 6 && avail >= origLen) {
            for (off = 0; off + origLen <= avail; ++off) {
                if (RtlEqualMemory(block + off, origSer, origLen)) {
                    PatchAsciiSlot((char*)(block + off), origLen, serial, 1);
                    off += origLen - 1;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static VOID PatchDeviceStackDeviceIds(
    _In_ PDEVICE_OBJECT dev,
    _In_z_ const char* serial,
    _In_reads_opt_(fpLen) const UCHAR* fp,
    _In_ UCHAR fpLen,
    _In_opt_z_ const char* origSer)
{
    PUCHAR seen[320];
    ULONG seenCnt = 0;
    PUCHAR l1[96];
    ULONG l1Cnt = 0;
    PUCHAR l2[128];
    ULONG l2Cnt = 0;
    SIZE_T extAvail, off;

    if (!dev || !IsKernelAddrValid(dev, sizeof(DEVICE_OBJECT)) ||
        !dev->DeviceExtension || !IsKernelAddrValid(dev->DeviceExtension, sizeof(PVOID)))
        return;

    __try {
        PUCHAR devExt = (PUCHAR)dev->DeviceExtension;
        seen[seenCnt++] = devExt;
        ScanBlockForDeviceIds(devExt, 0x2000u, serial, fp, fpLen, origSer);

        extAvail = ValidSpanUpTo(devExt, 0x1800u);
        for (off = 0; off + sizeof(PVOID) <= extAvail && l1Cnt < 96; off += sizeof(PVOID)) {
            PUCHAR child = *(PUCHAR*)(devExt + off);
            ULONG s;
            BOOLEAN dup = FALSE;
            USHORT objType;
            if (!IsKernelAddrValid(child, 32))
                continue;
            objType = *(USHORT*)child;
            if (objType == 3 /*IO_TYPE_DEVICE*/ || objType == 4 /*IO_TYPE_DRIVER*/)
                continue;
            for (s = 0; s < seenCnt; ++s) {
                if (seen[s] == child) { dup = TRUE; break; }
            }
            if (dup) continue;
            if (seenCnt < 320) seen[seenCnt++] = child;
            l1[l1Cnt++] = child;
            ScanBlockForDeviceIds(child, 0x2000u, serial, fp, fpLen, origSer);
        }

        for (ULONG idx = 0; idx < l1Cnt; ++idx) {
            SIZE_T cAvail = ValidSpanUpTo(l1[idx], 0x1000u);
            for (off = 0; off + sizeof(PVOID) <= cAvail && l2Cnt < 128 && seenCnt < 320; off += sizeof(PVOID)) {
                PUCHAR grand = *(PUCHAR*)(l1[idx] + off);
                ULONG s;
                BOOLEAN dup = FALSE;
                USHORT objType;
                if (!IsKernelAddrValid(grand, 32))
                    continue;
                objType = *(USHORT*)grand;
                if (objType == 3 || objType == 4)
                    continue;
                for (s = 0; s < seenCnt; ++s) {
                    if (seen[s] == grand) { dup = TRUE; break; }
                }
                if (dup) continue;
                seen[seenCnt++] = grand;
                l2[l2Cnt++] = grand;
                ScanBlockForDeviceIds(grand, 0x2000u, serial, fp, fpLen, origSer);
            }
        }

        for (ULONG idx = 0; idx < l2Cnt; ++idx) {
            SIZE_T gAvail = ValidSpanUpTo(l2[idx], 0x800u);
            for (off = 0; off + sizeof(PVOID) <= gAvail && seenCnt < 320; off += sizeof(PVOID)) {
                PUCHAR great = *(PUCHAR*)(l2[idx] + off);
                ULONG s;
                BOOLEAN dup = FALSE;
                USHORT objType;
                if (!IsKernelAddrValid(great, 32))
                    continue;
                objType = *(USHORT*)great;
                if (objType == 3 || objType == 4)
                    continue;
                for (s = 0; s < seenCnt; ++s) {
                    if (seen[s] == great) { dup = TRUE; break; }
                }
                if (dup) continue;
                seen[seenCnt++] = great;
                ScanBlockForDeviceIds(great, 0x1000u, serial, fp, fpLen, origSer);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static VOID PatchCachedDescriptors(VOID)
{
    ULONG offDesc = g_SpoofState.OffFdoDeviceDesc ? g_SpoofState.OffFdoDeviceDesc : 0x208u;

    /* Only the descriptor object classpnp actually stores in the FDO extension
     * is touched. The previous implementation walked every pointer-shaped value
     * in every device extension on the stack and pattern-matched 8 KB blocks.
     * That was the cause of both the boot-time stall (hundreds of megabytes of
     * kernel memory scanned per refresh, inside DriverEntry) and the machine
     * slowdown afterwards: a false-positive block match writes into whatever
     * structure happened to look like a STORAGE_DEVICE_ID_DESCRIPTOR. Device
     * control responses are patched on the way back through the dispatch hook,
     * which is the surface every checker actually reads. */
    for (ULONG i = 0; i < SPOOF_MAX_DISK; ++i) {
        PDEVICE_OBJECT fdo = g_SpoofState.DiskFdos[i];
        char serial[SPOOF_STR_LEN];

        if (!fdo || !MmIsAddressValid(fdo) || fdo->DeviceType != FILE_DEVICE_DISK ||
            !fdo->DeviceExtension || !MmIsAddressValid(fdo->DeviceExtension))
            continue;

        CopySerialForDrive(i, serial);
        if (serial[0] == '\0')
            continue;

        __try {
            PSTORAGE_DEVICE_DESCRIPTOR desc = NULL;
            if (IsKernelAddrValid((PUCHAR)fdo->DeviceExtension + offDesc, sizeof(PVOID))) {
                desc = *(PSTORAGE_DEVICE_DESCRIPTOR*)((PUCHAR)fdo->DeviceExtension + offDesc);
                if (desc &&
                    IsKernelAddrValid(desc, sizeof(STORAGE_DEVICE_DESCRIPTOR)) &&
                    desc->Size >= sizeof(STORAGE_DEVICE_DESCRIPTOR) &&
                    desc->Size <= 0x1000u &&
                    IsKernelAddrValid(desc, desc->Size)) {
                    PatchDeviceDescriptorBuffer(desc, desc->Size, serial);
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
}

static BOOLEAN ScrubMmUnloadedDrivers(VOID)
{
    PUNLOADED_DRIVER_ENTRY arr;
    PULONG pLast;
    ULONG count;
    BOOLEAN found = FALSE;

    if (!g_SpoofState.MmUnloadedDriversAddr || !g_SpoofState.MapperDriverName[0])
        return FALSE;
    if (!MmIsAddressValid((PVOID)g_SpoofState.MmUnloadedDriversAddr))
        return FALSE;

    __try {
        arr = *(PUNLOADED_DRIVER_ENTRY*)g_SpoofState.MmUnloadedDriversAddr;
        if (!arr || !MmIsAddressValid(arr))
            return FALSE;

        pLast = g_SpoofState.MmLastUnloadedDriverAddr && MmIsAddressValid((PVOID)g_SpoofState.MmLastUnloadedDriverAddr)
            ? (PULONG)g_SpoofState.MmLastUnloadedDriverAddr
            : NULL;
        count = (pLast && *pLast <= 50) ? *pLast : 50;

        for (ULONG i = 0; i < 50; ++i) {
            if (!MmIsAddressValid(&arr[i]))
                break;
            if (arr[i].Name.Buffer && arr[i].Name.Length > 0 && MmIsAddressValid(arr[i].Name.Buffer)) {
                size_t chars = arr[i].Name.Length / sizeof(WCHAR);
                if (ContainsIcaseW(arr[i].Name.Buffer, chars, g_SpoofState.MapperDriverName)) {
                    found = TRUE;
                    RtlZeroMemory(arr[i].Name.Buffer, arr[i].Name.Length);
                    arr[i].Name.Length = 0;
                    arr[i].Name.MaximumLength = 0;
                    arr[i].Name.Buffer = NULL;
                    arr[i].StartAddress = NULL;
                    arr[i].EndAddress = NULL;
                    arr[i].CurrentTime.QuadPart = 0;

                    if (pLast && i < count && count > 0) {
                        for (ULONG j = i; j + 1 < count; ++j)
                            arr[j] = arr[j + 1];
                        RtlZeroMemory(&arr[count - 1], sizeof(UNLOADED_DRIVER_ENTRY));
                        *pLast = count - 1;
                        count--;
                        i--;
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }

    if (found)
        RtlZeroMemory(g_SpoofState.MapperDriverName, sizeof(g_SpoofState.MapperDriverName));
    return found;
}

static ULONG ResolveDriveIndex(PDEVICE_OBJECT DeviceObject)
{
    ULONG offPartZero = g_SpoofState.OffCommonPartZeroExt ? g_SpoofState.OffCommonPartZeroExt : 0x18u;
    PDEVICE_OBJECT target = DeviceObject;

    if (!DeviceObject || !MmIsAddressValid(DeviceObject) || DeviceObject->DeviceType != FILE_DEVICE_DISK)
        return SPOOF_MAX_DISK;

    for (ULONG i = 0; i < SPOOF_MAX_DISK; ++i) {
        if (g_SpoofState.DiskFdos[i] == target)
            return i;
    }

    if (DeviceObject->DeviceExtension &&
        IsKernelAddrValid((PUCHAR)DeviceObject->DeviceExtension + offPartZero, sizeof(PVOID))) {
        __try {
            PVOID partZero = *(PVOID*)((PUCHAR)DeviceObject->DeviceExtension + offPartZero);
            if (partZero && IsKernelAddrValid((PUCHAR)partZero + sizeof(PVOID), sizeof(PVOID))) {
                PDEVICE_OBJECT fdo = *(PDEVICE_OBJECT*)((PUCHAR)partZero + sizeof(PVOID));
                if (fdo && MmIsAddressValid(fdo) && fdo->DeviceType == FILE_DEVICE_DISK) {
                    for (ULONG i = 0; i < SPOOF_MAX_DISK; ++i) {
                        if (g_SpoofState.DiskFdos[i] == fdo)
                            return i;
                    }
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }

    return SPOOF_MAX_DISK;
}

static VOID PatchSystemBufferByCtx(
    _In_ ULONG ioctl,
    _In_ ULONG propId,
    _In_ ULONG subType,
    _In_ ULONG dataOffset,
    _In_reads_bytes_(bufLen) PUCHAR buf,
    _In_ ULONG bufLen,
    _In_z_ const char* serial)
{
    if (!buf || !serial || serial[0] == '\0')
        return;

    if (ioctl == IOCTL_STORAGE_QUERY_PROPERTY) {
        if (propId == StorageDeviceProperty && bufLen >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            PatchDeviceDescriptorBuffer((PSTORAGE_DEVICE_DESCRIPTOR)buf, bufLen, serial);
        } else if (propId == StorageDeviceIdProperty && bufLen >= sizeof(STORAGE_DEVICE_ID_DESCRIPTOR)) {
            PatchDeviceIdDescriptorBuffer((PSTORAGE_DEVICE_ID_DESCRIPTOR)buf, bufLen, serial);
        } else if (propId == StorageDeviceUniqueIdProperty && bufLen >= sizeof(STORAGE_DEVICE_UNIQUE_IDENTIFIER)) {
            PatchUniqueIdBuffer((PSTORAGE_DEVICE_UNIQUE_IDENTIFIER)buf, bufLen, serial);
        } else if (propId == StorageAdapterSerialNumberProperty && bufLen >= sizeof(STORAGE_ADAPTER_SERIAL_NUMBER)) {
            PatchAdapterSerialNumberBuffer((PSTORAGE_ADAPTER_SERIAL_NUMBER)buf, bufLen, serial);
        } else if ((subType == 3 || subType == 4) &&
                   bufLen >= sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR) + 512) {
            PSTORAGE_PROTOCOL_DATA_DESCRIPTOR pdd = (PSTORAGE_PROTOCOL_DATA_DESCRIPTOR)buf;
            ULONG baseOff = FIELD_OFFSET(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
            ULONG relOff = pdd->ProtocolSpecificData.ProtocolDataOffset;
            ULONG pLen = pdd->ProtocolSpecificData.ProtocolDataLength;
            if (relOff >= sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) &&
                pLen >= 512 &&
                (ULONG64)baseOff + (ULONG64)relOff + 512 <= (ULONG64)bufLen) {
                PUCHAR pdata = buf + baseOff + relOff;
                if (subType == 3) {
                    PatchAsciiSlot((char*)(pdata + 4), 20, serial, 1);
                } else {
                    PatchAtaIdentifySerial(pdata + 20, serial);
                    PatchAtaWwn(pdata + 216, serial);
                }
            }
        }
    } else if (ioctl == SMART_RCV_DRIVE_DATA) {
        ULONG minLen = FIELD_OFFSET(SENDCMDOUTPARAMS, bBuffer) + 512;
        if (bufLen >= minLen) {
            PSENDCMDOUTPARAMS outp = (PSENDCMDOUTPARAMS)buf;
            PatchAtaIdentifySerial(outp->bBuffer + 20, serial);
            PatchAtaWwn(outp->bBuffer + 216, serial);
        }
    } else if (ioctl == IOCTL_ATA_PASS_THROUGH_CODE) {
        if (dataOffset >= sizeof(ATA_PASS_THROUGH_EX) && (ULONG64)dataOffset + 512 <= (ULONG64)bufLen) {
            PatchAtaIdentifySerial(buf + dataOffset + 20, serial);
            PatchAtaWwn(buf + dataOffset + 216, serial);
        }
    } else if (ioctl == IOCTL_SCSI_MINIPORT) {
        if (subType == 2) {
            if (dataOffset > sizeof(SRB_IO_CONTROL) && (ULONG64)dataOffset + 512 <= (ULONG64)bufLen)
                PatchAsciiSlot((char*)(buf + dataOffset + 4), 20, serial, 1);
        } else {
            /* SRB_IO_CONTROL followed by SENDCMDOUTPARAMS (IOCTL_SCSI_MINIPORT_IDENTIFY). */
            ULONG minLen = sizeof(SRB_IO_CONTROL) + FIELD_OFFSET(SENDCMDOUTPARAMS, bBuffer) + 512;
            if (bufLen >= minLen) {
                PSENDCMDOUTPARAMS outp = (PSENDCMDOUTPARAMS)(buf + sizeof(SRB_IO_CONTROL));
                PatchAtaIdentifySerial(outp->bBuffer + 20, serial);
                PatchAtaWwn(outp->bBuffer + 216, serial);
            }
        }
    } else if (ioctl == IOCTL_STORAGE_PROTOCOL_COMMAND) {
        if (dataOffset >= sizeof(STORAGE_PROTOCOL_COMMAND) && (ULONG64)dataOffset + 512 <= (ULONG64)bufLen)
            PatchAsciiSlot((char*)(buf + dataOffset + 4), 20, serial, 1);
    } else if (ioctl == IOCTL_SCSI_PASS_THROUGH) {
        if (subType == 1) {
            if (dataOffset >= sizeof(SCSI_PASS_THROUGH) && (ULONG64)dataOffset + 512 <= (ULONG64)bufLen) {
                PatchAtaIdentifySerial(buf + dataOffset + 20, serial);
                PatchAtaWwn(buf + dataOffset + 216, serial);
            }
        } else if (dataOffset >= sizeof(SCSI_PASS_THROUGH) && (ULONG64)dataOffset + 8 <= (ULONG64)bufLen) {
            PUCHAR vpd = buf + dataOffset;
            UCHAR pageLen = vpd[3];
            if (vpd[1] == 0x80 && pageLen > 0 && (ULONG64)dataOffset + 4 + pageLen <= (ULONG64)bufLen)
                PatchAsciiSlot((char*)(vpd + 4), pageLen, serial, 1);
        }
    }
}

static NTSTATUS SyncIrpCompletion(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);
    if (Context)
        KeSetEvent((PKEVENT)Context, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

/* Cached descriptors and volume VPBs are refreshed on a system worker thread,
 * never inline. Running the refresh inside the disk device-control dispatch
 * holds the storage path while it walks device objects and opens volume
 * handles: the first IOCTL after a profile update stalled for minutes and the
 * whole machine crawled. A DelayedWorkQueue item runs at PASSIVE, holds no IO
 * locks, and lets DriverEntry return immediately so the map call completes. */
static WORK_QUEUE_ITEM g_RefreshWorkItem;
static volatile LONG g_RefreshQueued = 0;
static volatile LONG g_RefreshBusy = 0;

static VOID RefreshWorker(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    if (InterlockedCompareExchange(&g_RefreshBusy, 1, 0) == 0) {
        PatchCachedDescriptors();
        ApplyAllVolumeSerials(&g_SpoofState.Profile);
        InterlockedExchange(&g_RefreshBusy, 0);
    }
    InterlockedExchange(&g_RefreshQueued, 0);
}

static VOID QueueRefresh(VOID)
{
    if (InterlockedCompareExchange(&g_RefreshQueued, 1, 0) == 0) {
        ExInitializeWorkItem(&g_RefreshWorkItem, RefreshWorker, NULL);
        ExQueueWorkItem(&g_RefreshWorkItem, DelayedWorkQueue);
    }
}

static NTSTATUS DiskIoctlCompletion(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    PREQ_CTX ctx = (PREQ_CTX)Context;
    PIO_COMPLETION_ROUTINE origComp = NULL;
    PVOID origCtx = NULL;
    UCHAR origCtrl = 0;

    if (ctx) {
        origComp = ctx->OrigCompletion;
        origCtx = ctx->OrigContext;
        origCtrl = ctx->OrigControl;

        if (NT_SUCCESS(Irp->IoStatus.Status) && ctx->Serial[0] != '\0') {
            if ((ctx->Ioctl == IOCTL_ATA_PASS_THROUGH_DIRECT_CODE || ctx->Ioctl == IOCTL_SCSI_PASS_THROUGH_DIRECT_CODE) &&
                ctx->DirectMdl) {
                PUCHAR mapped = (PUCHAR)MmGetSystemAddressForMdlSafe(ctx->DirectMdl, NormalPagePriority);
                if (mapped) {
                    if (ctx->Ioctl == IOCTL_ATA_PASS_THROUGH_DIRECT_CODE || ctx->SubType == 1) {
                        if (ctx->DirectLen >= 512) {
                            PatchAtaIdentifySerial(mapped + 20, ctx->Serial);
                            PatchAtaWwn(mapped + 216, ctx->Serial);
                        }
                    } else if (ctx->DirectLen >= 8 && mapped[1] == 0x80) {
                        UCHAR pageLen = mapped[3];
                        if (pageLen > 0 && (ULONG)(4 + pageLen) <= ctx->DirectLen)
                            PatchAsciiSlot((char*)(mapped + 4), pageLen, ctx->Serial, 1);
                    }
                }
            } else if (Irp->AssociatedIrp.SystemBuffer) {
                PUCHAR buf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
                ULONG_PTR info = Irp->IoStatus.Information;
                ULONG bufLen = (info < (ULONG_PTR)ctx->OutBufLen) ? (ULONG)info : ctx->OutBufLen;
                PatchSystemBufferByCtx(ctx->Ioctl, ctx->PropertyId, ctx->SubType, ctx->DataOffset,
                                       buf, bufLen, ctx->Serial);
            }
        }

        if (ctx->DirectMdl) {
            MmUnlockPages(ctx->DirectMdl);
            IoFreeMdl(ctx->DirectMdl);
            ctx->DirectMdl = NULL;
        }
        RtlZeroMemory(ctx, sizeof(REQ_CTX));
        ExFreePoolWithTag(ctx, POOL_TAG);
    }

    if (origComp) {
        BOOLEAN invoke = FALSE;
        if (Irp->Cancel && (origCtrl & SL_INVOKE_ON_CANCEL)) invoke = TRUE;
        else if (NT_SUCCESS(Irp->IoStatus.Status) && (origCtrl & SL_INVOKE_ON_SUCCESS)) invoke = TRUE;
        else if (!NT_SUCCESS(Irp->IoStatus.Status) && (origCtrl & SL_INVOKE_ON_ERROR)) invoke = TRUE;
        if (invoke)
            return origComp(DeviceObject, Irp, origCtx);
    }

    if (Irp->PendingReturned && Irp->CurrentLocation <= Irp->StackCount)
        IoMarkIrpPending(Irp);
    return STATUS_CONTINUE_COMPLETION;
}

__declspec(dllexport) NTSTATUS DiskDeviceControlHook(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION irpSp;
    ULONG driveIdx;
    PDRIVER_DISPATCH orig = g_SpoofState.OrigDispatch;

    if (g_SpoofState.PendingUnloadedScrub > 0 && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        LONG curScrub = InterlockedCompareExchange(&g_SpoofState.PendingUnloadedScrub, 0, 0);
        if (curScrub > 0 && curScrub < 64) {
            if (InterlockedCompareExchange(&g_SpoofState.PendingUnloadedScrub, curScrub + 1, curScrub) == curScrub) {
                if (ScrubMmUnloadedDrivers()) {
                    InterlockedExchange(&g_SpoofState.PendingUnloadedScrub, 0);
                } else if (curScrub + 1 >= 64) {
                    InterlockedExchange(&g_SpoofState.PendingUnloadedScrub, 0);
                    RtlZeroMemory(g_SpoofState.MapperDriverName, sizeof(g_SpoofState.MapperDriverName));
                }
            }
        }
    }

    if (g_PendingRefresh && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        if (InterlockedCompareExchange(&g_PendingRefresh, 0, 1) == 1) {
            QueueRefresh();
        }
    }

    if (!orig) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    irpSp = IoGetCurrentIrpStackLocation(Irp);
    driveIdx = ResolveDriveIndex(DeviceObject);

    if (driveIdx < SPOOF_MAX_DISK && Irp->AssociatedIrp.SystemBuffer) {
        ULONG code = irpSp->Parameters.DeviceIoControl.IoControlCode;
        ULONG inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
        ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
        PVOID sysBuf = Irp->AssociatedIrp.SystemBuffer;
        int match = 0;
        ULONG propId = 0;
        ULONG dataOff = 0;
        ULONG subType = 0;
        PVOID directBuf = NULL;
        ULONG directLen = 0;

        if (code == IOCTL_STORAGE_QUERY_PROPERTY &&
            inLen >= sizeof(STORAGE_PROPERTY_QUERY)) {
            PSTORAGE_PROPERTY_QUERY q = (PSTORAGE_PROPERTY_QUERY)sysBuf;
            if (q->QueryType == PropertyStandardQuery) {
                if ((q->PropertyId == StorageDeviceProperty && outLen >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) ||
                    (q->PropertyId == StorageDeviceIdProperty && outLen >= sizeof(STORAGE_DEVICE_ID_DESCRIPTOR)) ||
                    (q->PropertyId == StorageDeviceUniqueIdProperty && outLen >= sizeof(STORAGE_DEVICE_UNIQUE_IDENTIFIER)) ||
                    (q->PropertyId == StorageAdapterSerialNumberProperty && outLen >= sizeof(STORAGE_ADAPTER_SERIAL_NUMBER))) {
                    match = 1;
                    propId = (ULONG)q->PropertyId;
                } else if ((q->PropertyId == StorageAdapterProtocolSpecificProperty ||
                            q->PropertyId == StorageDeviceProtocolSpecificProperty) &&
                           inLen >= FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters) + sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) &&
                           outLen >= sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR) + 512) {
                    PSTORAGE_PROTOCOL_SPECIFIC_DATA psd = (PSTORAGE_PROTOCOL_SPECIFIC_DATA)q->AdditionalParameters;
                    if (psd->ProtocolType == ProtocolTypeNvme &&
                        psd->DataType == 1 /*NVMeDataTypeIdentify*/ &&
                        (psd->ProtocolDataRequestValue & 0xFFu) == 1 /*CNS=1 Controller*/) {
                        match = 1;
                        propId = (ULONG)q->PropertyId;
                        subType = 3;
                    } else if (psd->ProtocolType == ProtocolTypeAta &&
                               psd->DataType == 1 /*AtaDataTypeIdentify*/) {
                        match = 1;
                        propId = (ULONG)q->PropertyId;
                        subType = 4;
                    }
                }
            }
        } else if (code == SMART_RCV_DRIVE_DATA &&
            inLen >= (sizeof(SENDCMDINPARAMS) - 1) &&
            outLen >= (FIELD_OFFSET(SENDCMDOUTPARAMS, bBuffer) + 512)) {
            PSENDCMDINPARAMS sc = (PSENDCMDINPARAMS)sysBuf;
            if (sc->irDriveRegs.bCommandReg == 0xEC || sc->irDriveRegs.bCommandReg == 0xA1)
                match = 1;
        } else if (code == IOCTL_ATA_PASS_THROUGH_CODE &&
            inLen >= sizeof(ATA_PASS_THROUGH_EX) &&
            outLen >= sizeof(ATA_PASS_THROUGH_EX) + 512) {
            PATA_PASS_THROUGH_EX ata = (PATA_PASS_THROUGH_EX)sysBuf;
            if ((ata->AtaFlags & ATA_FLAGS_DATA_IN) &&
                ata->CurrentTaskFile[6] == 0xEC &&
                ata->DataTransferLength >= 512 &&
                ata->DataBufferOffset >= sizeof(ATA_PASS_THROUGH_EX) &&
                (ULONG64)ata->DataBufferOffset + 512 <= (ULONG64)outLen) {
                match = 1;
                dataOff = (ULONG)ata->DataBufferOffset;
            }
        } else if (code == IOCTL_ATA_PASS_THROUGH_DIRECT_CODE &&
            inLen >= sizeof(ATA_PASS_THROUGH_DIRECT) &&
            outLen >= sizeof(ATA_PASS_THROUGH_DIRECT)) {
            PATA_PASS_THROUGH_DIRECT atad = (PATA_PASS_THROUGH_DIRECT)sysBuf;
            if ((atad->AtaFlags & ATA_FLAGS_DATA_IN) &&
                atad->CurrentTaskFile[6] == 0xEC &&
                atad->DataTransferLength >= 512 &&
                atad->DataBuffer != NULL) {
                match = 1;
                directBuf = atad->DataBuffer;
                directLen = atad->DataTransferLength;
            }
        } else if (code == IOCTL_SCSI_MINIPORT &&
            inLen >= sizeof(SRB_IO_CONTROL) &&
            outLen >= sizeof(SRB_IO_CONTROL) + FIELD_OFFSET(SENDCMDOUTPARAMS, bBuffer) + 512) {
            PSRB_IO_CONTROL srb = (PSRB_IO_CONTROL)sysBuf;
            if (srb->ControlCode == IOCTL_SCSI_MINIPORT_IDENTIFY) {
                match = 1;
            } else if (srb->ControlCode == NVME_PASS_THROUGH_SRB_IO_CODE &&
                       inLen >= sizeof(SRB_IO_CONTROL) + 92 &&
                       outLen >= sizeof(SRB_IO_CONTROL) + 92 + 512) {
                /* Support both Intel VMD/RST & OFA NVME_PASS_THROUGH_IOCTL layouts:
                 * Layout A: Direction/QueueId/MetaDataLen/DataBufferLen/ReturnCode(20) + NVMeCmd[16](64) [+ CplEntry]
                 * Layout B: VendorSpecific[6](24) + NVMeCmd[16](64) + CplEntry[4](16) + Dir/Qid/DataLen/MetaLen(16) */
                PUCHAR nvmeHdr = (PUCHAR)sysBuf + sizeof(SRB_IO_CONTROL);
                if (inLen >= sizeof(SRB_IO_CONTROL) + 120 && outLen >= sizeof(SRB_IO_CONTROL) + 120 + 512) {
                    ULONG opcB = *(ULONG*)(nvmeHdr + 24) & 0xFFu;
                    ULONG cdw10B = *(ULONG*)(nvmeHdr + 64);
                    ULONG dataBufLenB = *(ULONG*)(nvmeHdr + 112);
                    if (opcB == 0x06 && (cdw10B & 0xFFu) == 0x01 && dataBufLenB >= 512) {
                        match = 1;
                        subType = 2;
                        dataOff = sizeof(SRB_IO_CONTROL) + 120;
                    }
                }
                if (!match) {
                    ULONG opcA = *(ULONG*)(nvmeHdr + 20) & 0xFFu;
                    ULONG cdw10A = *(ULONG*)(nvmeHdr + 60);
                    ULONG dataBufLenA = *(ULONG*)(nvmeHdr + 12);
                    if (opcA == 0x06 && (cdw10A & 0xFFu) == 0x01 && dataBufLenA >= 512) {
                        ULONG off100 = sizeof(SRB_IO_CONTROL) + 100;
                        ULONG off92  = sizeof(SRB_IO_CONTROL) + 92;
                        if (srb->Length >= 100 + dataBufLenA && (ULONG64)off100 + 512 <= (ULONG64)outLen) {
                            match = 1;
                            subType = 2;
                            dataOff = off100;
                        } else if ((ULONG64)off92 + 512 <= (ULONG64)outLen) {
                            match = 1;
                            subType = 2;
                            dataOff = off92;
                        }
                    }
                }
            }
        } else if (code == IOCTL_STORAGE_PROTOCOL_COMMAND &&
            inLen >= sizeof(STORAGE_PROTOCOL_COMMAND) &&
            outLen >= sizeof(STORAGE_PROTOCOL_COMMAND) + 512) {
            PSTORAGE_PROTOCOL_COMMAND spc = (PSTORAGE_PROTOCOL_COMMAND)sysBuf;
            if (spc->ProtocolType == ProtocolTypeNvme &&
                spc->CommandLength >= 44 &&
                spc->DataFromDeviceTransferLength >= 512 &&
                spc->DataFromDeviceBufferOffset >= sizeof(STORAGE_PROTOCOL_COMMAND) &&
                (ULONG64)spc->DataFromDeviceBufferOffset + 512 <= (ULONG64)outLen) {
                UCHAR opc = spc->Command[0];
                UCHAR cns = spc->Command[40];
                if (opc == 0x06 && cns == 0x01) {
                    match = 1;
                    dataOff = spc->DataFromDeviceBufferOffset;
                }
            }
        } else if (code == IOCTL_SCSI_PASS_THROUGH &&
            inLen >= sizeof(SCSI_PASS_THROUGH) &&
            outLen >= sizeof(SCSI_PASS_THROUGH) + 8) {
            PSCSI_PASS_THROUGH spt = (PSCSI_PASS_THROUGH)sysBuf;
            if (spt->DataIn == SCSI_IOCTL_DATA_IN &&
                spt->DataBufferOffset >= sizeof(SCSI_PASS_THROUGH)) {
                if (spt->CdbLength >= 6 &&
                    spt->Cdb[0] == 0x12 && (spt->Cdb[1] & 1) && spt->Cdb[2] == 0x80 &&
                    (ULONG64)spt->DataBufferOffset + 8 <= (ULONG64)outLen) {
                    match = 1;
                    dataOff = (ULONG)spt->DataBufferOffset;
                } else if (((spt->CdbLength >= 12 && spt->Cdb[0] == 0xA1 && spt->Cdb[9] == 0xEC) ||
                            (spt->CdbLength >= 16 && spt->Cdb[0] == 0x85 && spt->Cdb[14] == 0xEC)) &&
                           (ULONG64)spt->DataBufferOffset + 512 <= (ULONG64)outLen) {
                    match = 1;
                    subType = 1;
                    dataOff = (ULONG)spt->DataBufferOffset;
                }
            }
        } else if (code == IOCTL_SCSI_PASS_THROUGH_DIRECT_CODE &&
            inLen >= sizeof(SCSI_PASS_THROUGH_DIRECT) &&
            outLen >= sizeof(SCSI_PASS_THROUGH_DIRECT)) {
            PSCSI_PASS_THROUGH_DIRECT sptd = (PSCSI_PASS_THROUGH_DIRECT)sysBuf;
            if (sptd->DataIn == SCSI_IOCTL_DATA_IN && sptd->DataBuffer != NULL) {
                if (sptd->CdbLength >= 6 &&
                    sptd->Cdb[0] == 0x12 && (sptd->Cdb[1] & 1) && sptd->Cdb[2] == 0x80 &&
                    sptd->DataTransferLength >= 8) {
                    match = 1;
                    directBuf = sptd->DataBuffer;
                    directLen = sptd->DataTransferLength;
                } else if (((sptd->CdbLength >= 12 && sptd->Cdb[0] == 0xA1 && sptd->Cdb[9] == 0xEC) ||
                            (sptd->CdbLength >= 16 && sptd->Cdb[0] == 0x85 && sptd->Cdb[14] == 0xEC)) &&
                           sptd->DataTransferLength >= 512) {
                    match = 1;
                    subType = 1;
                    directBuf = sptd->DataBuffer;
                    directLen = sptd->DataTransferLength;
                }
            }
        }

        if (match) {
            char serialBuf[SPOOF_STR_LEN];
            CopySerialForDrive(driveIdx, serialBuf);
            if (serialBuf[0] != '\0') {
                /* disk.sys completes StorageDeviceIdProperty & IoForwardIrpSynchronously requests
                 * directly on CurrentStackLocation, which skips a CompletionRoutine on irpSp.
                 * Clone the buffered IRP with StackSize+1 at PASSIVE_LEVEL so SyncIrpCompletion
                 * captures every completed descriptor before Irp completes to the caller. */
                ULONG allocSize = (inLen > outLen) ? inLen : outLen;
                if (directBuf == NULL &&
                    KeGetCurrentIrql() == PASSIVE_LEVEL &&
                    DeviceObject->StackSize >= 1 &&
                    DeviceObject->StackSize < 32 &&
                    allocSize > 0 &&
                    allocSize <= 1024u * 1024u) {
                    PUCHAR sysCopy = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, allocSize, POOL_TAG);
                    PIRP cloneIrp = sysCopy ? IoAllocateIrp((CCHAR)(DeviceObject->StackSize + 1), FALSE) : NULL;
                    if (sysCopy && cloneIrp) {
                        KEVENT evt;
                        PIO_STACK_LOCATION subSp;
                        NTSTATUS st, finalSt;
                        ULONG_PTR info;

                        RtlZeroMemory(sysCopy, allocSize);
                        if (inLen > 0)
                            RtlCopyMemory(sysCopy, sysBuf, inLen);

                        KeInitializeEvent(&evt, NotificationEvent, FALSE);
                        cloneIrp->AssociatedIrp.SystemBuffer = sysCopy;
                        cloneIrp->Flags = 0;
                        cloneIrp->RequestorMode = KernelMode;
                        cloneIrp->Tail.Overlay.Thread = PsGetCurrentThread();
                        cloneIrp->Tail.Overlay.OriginalFileObject = irpSp->FileObject;
                        cloneIrp->IoStatus.Status = STATUS_NOT_SUPPORTED;
                        cloneIrp->IoStatus.Information = 0;

                        IoSetCompletionRoutine(cloneIrp, SyncIrpCompletion, &evt, TRUE, TRUE, TRUE);
                        IoSetNextIrpStackLocation(cloneIrp);

                        subSp = IoGetNextIrpStackLocation(cloneIrp);
                        RtlZeroMemory(subSp, sizeof(IO_STACK_LOCATION));
                        subSp->MajorFunction = irpSp->MajorFunction;
                        subSp->MinorFunction = irpSp->MinorFunction;
                        subSp->Flags = irpSp->Flags;
                        subSp->Control = 0;
                        subSp->Parameters = irpSp->Parameters;
                        subSp->DeviceObject = DeviceObject;
                        subSp->FileObject = irpSp->FileObject;
                        IoSetNextIrpStackLocation(cloneIrp);

                        st = orig(DeviceObject, cloneIrp);
                        if (st == STATUS_PENDING) {
                            KeWaitForSingleObject(&evt, Executive, KernelMode, FALSE, NULL);
                        }

                        finalSt = cloneIrp->IoStatus.Status;
                        info = cloneIrp->IoStatus.Information;
                        if (finalSt != STATUS_PENDING) {
                            ULONG copyLen = (info < (ULONG_PTR)outLen) ? (ULONG)info : outLen;
                            if (NT_SUCCESS(finalSt) && copyLen > 0)
                                PatchSystemBufferByCtx(code, propId, subType, dataOff, sysCopy, copyLen, serialBuf);
                            if (copyLen > 0)
                                RtlCopyMemory(sysBuf, sysCopy, copyLen);
                        }

                        IoFreeIrp(cloneIrp);
                        ExFreePoolWithTag(sysCopy, POOL_TAG);
                        RtlZeroMemory(serialBuf, sizeof(serialBuf));

                        Irp->IoStatus.Status = finalSt;
                        Irp->IoStatus.Information = info;
                        IoCompleteRequest(Irp, IO_DISK_INCREMENT);
                        return finalSt;
                    }
                    if (cloneIrp) IoFreeIrp(cloneIrp);
                    if (sysCopy) ExFreePoolWithTag(sysCopy, POOL_TAG);
                }

                PREQ_CTX ctx = (PREQ_CTX)ExAllocatePoolWithTag(NonPagedPool, sizeof(REQ_CTX), POOL_TAG);
                if (ctx) {
                    PMDL mdl = NULL;
                    if (directBuf && directLen >= 8 && KeGetCurrentIrql() <= APC_LEVEL) {
                        mdl = IoAllocateMdl(directBuf, directLen, FALSE, FALSE, NULL);
                        if (mdl) {
                            __try {
                                MmProbeAndLockPages(mdl, Irp->RequestorMode, IoModifyAccess);
                            } __except (EXCEPTION_EXECUTE_HANDLER) {
                                IoFreeMdl(mdl);
                                mdl = NULL;
                            }
                        }
                    }

                    ctx->Ioctl = code;
                    ctx->PropertyId = propId;
                    ctx->OutBufLen = outLen;
                    ctx->DataOffset = dataOff;
                    ctx->SubType = subType;
                    ctx->DirectMdl = mdl;
                    ctx->DirectBuf = directBuf;
                    ctx->DirectLen = directLen;
                    ctx->OrigCompletion = irpSp->CompletionRoutine;
                    ctx->OrigContext = irpSp->Context;
                    ctx->OrigControl = irpSp->Control;
                    RtlCopyMemory(ctx->Serial, serialBuf, SPOOF_STR_LEN);
                    RtlZeroMemory(serialBuf, sizeof(serialBuf));

                    irpSp->CompletionRoutine = DiskIoctlCompletion;
                    irpSp->Context = ctx;
                    irpSp->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
                    return orig(DeviceObject, Irp);
                }
            }
            RtlZeroMemory(serialBuf, sizeof(serialBuf));
        }
    }

    return orig(DeviceObject, Irp);
}

/* The disk class FDO is the lowest device in the stack that is a disk object
 * but not bus-enumerated (that one is the PDO created by storport/stornvme).
 * No \Driver\Disk lookup, so no object-namespace access check is involved. */
static PDEVICE_OBJECT FindDiskFdoOnStack(PDEVICE_OBJECT targetDev)
{
    PDEVICE_OBJECT cur = targetDev;
    PDEVICE_OBJECT fdo = NULL;

    if (!cur)
        return NULL;

    ObReferenceObject(cur);

    for (int hop = 0; hop < 16 && cur; ++hop) {
        if (cur->DeviceType == FILE_DEVICE_DISK &&
            !(cur->Flags & DO_BUS_ENUMERATED_DEVICE)) {
            if (fdo)
                ObDereferenceObject(fdo);
            ObReferenceObject(cur);
            fdo = cur;
        }
        PDEVICE_OBJECT lower = IoGetLowerDeviceObject(cur);
        ObDereferenceObject(cur);
        cur = lower;
    }

    if (cur)
        ObDereferenceObject(cur);

    return fdo; /* returns a referenced object; caller dereferences */
}

/* A real class dispatch table always carries live major-function routines.
 * Requiring three of them keeps a wrong offset from turning into a wild write
 * into disk.sys' driver extension. */
static BOOLEAN IsCanonicalRoutine(PVOID p)
{
    ULONG_PTR v = (ULONG_PTR)p;
    if (v < 0xFFFF800000000000ULL)
        return FALSE;
    return MmIsAddressValid(p) ? TRUE : FALSE;
}

static BOOLEAN LooksLikeDispatchTable(PVOID* tbl)
{
    if (!tbl || !MmIsAddressValid(tbl))
        return FALSE;
    if (!MmIsAddressValid(&tbl[IRP_MJ_DEVICE_CONTROL]))
        return FALSE;
    return IsCanonicalRoutine(tbl[IRP_MJ_CREATE]) &&
           IsCanonicalRoutine(tbl[IRP_MJ_CLOSE]) &&
           IsCanonicalRoutine(tbl[IRP_MJ_DEVICE_CONTROL]);
}

NTSTATUS DriverEntry(_In_opt_ PVOID Param1, _In_opt_ PVOID Param2)
{
    PSTEALTH_DISK_ARGS args = (PSTEALTH_DISK_ARGS)Param1;
    NTSTATUS st;
    ULONG offDriverExt;
    ULONG offDispatchTable;
    ULONG offClassMajor;
    PVOID* dispatchTable = NULL;
    ULONG attached = 0;

    UNREFERENCED_PARAMETER(Param2);

    if (!args || args->Magic != STEALTH_DISK_MAGIC)
        return STATUS_INVALID_PARAMETER;

    if (!g_LockInitialized) {
        KeInitializeSpinLock(&g_StateLock);
        g_LockInitialized = TRUE;
    }

    g_SpoofState.Magic = STEALTH_DISK_MAGIC;
    g_SpoofState.OffCommonDriverExt = args->OffCommonDriverExt ? args->OffCommonDriverExt : 0x020u;
    g_SpoofState.OffCommonPartZeroExt = args->OffCommonPartZeroExt ? args->OffCommonPartZeroExt : 0x018u;
    g_SpoofState.OffCommonDispatchTable = args->OffCommonDispatchTable ? args->OffCommonDispatchTable : 0x1C0u;
    g_SpoofState.OffFdoDeviceDesc = args->OffFdoDeviceDesc ? args->OffFdoDeviceDesc : 0x208u;
    g_SpoofState.OffClassDevMajorTable = args->OffClassDevMajorTable ? args->OffClassDevMajorTable : 0x1B8u;
    g_SpoofState.MmUnloadedDriversAddr = args->MmUnloadedDriversAddr;
    g_SpoofState.MmLastUnloadedDriverAddr = args->MmLastUnloadedDriverAddr;
    RtlCopyMemory(g_SpoofState.MapperDriverName, args->MapperDriverName, sizeof(g_SpoofState.MapperDriverName));
    g_SpoofState.PendingUnloadedScrub = (args->MmUnloadedDriversAddr && args->MapperDriverName[0]) ? 1 : 0;

    RtlCopyMemory(&g_SpoofState.Profile, &args->Profile, sizeof(SPOOF_PROFILE));
    RtlCopyMemory(g_SpoofState.DiskIdFp, args->DiskIdFp, sizeof(g_SpoofState.DiskIdFp));
    RtlCopyMemory(g_SpoofState.DiskIdFpLen, args->DiskIdFpLen, sizeof(g_SpoofState.DiskIdFpLen));
    RtlCopyMemory(g_SpoofState.DiskOrigSerial, args->DiskOrigSerial, sizeof(g_SpoofState.DiskOrigSerial));
    g_SpoofState.Profile.Active = 1;

    offDriverExt = g_SpoofState.OffCommonDriverExt;
    offDispatchTable = g_SpoofState.OffCommonDispatchTable;
    offClassMajor = g_SpoofState.OffClassDevMajorTable;

    for (ULONG i = 0; i < SPOOF_MAX_DISK; ++i) {
        WCHAR buf[40];
        UNICODE_STRING uTarget;
        PFILE_OBJECT fileObj = NULL;
        PDEVICE_OBJECT targetDev = NULL;
        PDEVICE_OBJECT diskFdo = NULL;
        const WCHAR pfx[] = L"\\??\\PhysicalDrive";
        ULONG pos = 0;

        for (; pfx[pos] != L'\0'; ++pos) buf[pos] = pfx[pos];
        if (i >= 10) {
            buf[pos++] = (WCHAR)(L'0' + (i / 10));
            buf[pos++] = (WCHAR)(L'0' + (i % 10));
        } else {
            buf[pos++] = (WCHAR)(L'0' + i);
        }
        buf[pos] = L'\0';

        RtlInitUnicodeString(&uTarget, buf);
        st = IoGetDeviceObjectPointer(&uTarget, FILE_READ_ATTRIBUTES, &fileObj, &targetDev);
        if (!NT_SUCCESS(st) || !targetDev)
            continue;

        if (!(targetDev->Characteristics & FILE_REMOVABLE_MEDIA)) {
            diskFdo = FindDiskFdoOnStack(targetDev);
            if (diskFdo) {
                /* Keep the reference FindDiskFdoOnStack handed back: the cached
                 * pointer is used by the refresh worker long after DriverEntry
                 * returns, and a removed device must not leave a stale pointer. */
                g_SpoofState.DiskFdos[i] = diskFdo;
                attached++;

                if (!dispatchTable && diskFdo->DeviceExtension && MmIsAddressValid(diskFdo->DeviceExtension)) {
                    PUCHAR ext = (PUCHAR)diskFdo->DeviceExtension;
                    if (IsKernelAddrValid(ext + offDriverExt, sizeof(PVOID)) &&
                        IsKernelAddrValid(ext + offDispatchTable, sizeof(PVOID))) {
                        __try {
                            PVOID drvExt = *(PVOID*)(ext + offDriverExt);
                            PVOID* tbl = *(PVOID**)(ext + offDispatchTable);
                            if (tbl && MmIsAddressValid(tbl) && drvExt && MmIsAddressValid(drvExt)) {
                                PVOID expectedTbl = (PVOID)((PUCHAR)drvExt + offClassMajor);
                                if (tbl == expectedTbl || LooksLikeDispatchTable(tbl))
                                    dispatchTable = tbl;
                            }
                        } __except (EXCEPTION_EXECUTE_HANDLER) {
                        }
                    }
                }
            }
        }
        ObDereferenceObject(fileObj);
    }

    if (attached == 0 || !dispatchTable) {
        for (ULONG i = 0; i < SPOOF_MAX_DISK; ++i) {
            if (g_SpoofState.DiskFdos[i]) {
                ObDereferenceObject(g_SpoofState.DiskFdos[i]);
                g_SpoofState.DiskFdos[i] = NULL;
            }
        }
        return STATUS_NO_SUCH_DEVICE;
    }

    if (dispatchTable[IRP_MJ_DEVICE_CONTROL] != (PVOID)DiskDeviceControlHook) {
        g_SpoofState.DispatchSlot = &dispatchTable[IRP_MJ_DEVICE_CONTROL];
        g_SpoofState.OrigDispatch = (PDRIVER_DISPATCH)InterlockedExchangePointer(
            &dispatchTable[IRP_MJ_DEVICE_CONTROL],
            (PVOID)DiskDeviceControlHook
        );
    }

    /* Install first, refresh later. The cached descriptor and VPB pass can be
     * slow on a machine with many storage stacks; doing it here held the
     * mapped DriverEntry until the scan finished and looked like a hang. */
    QueueRefresh();

    return STATUS_SUCCESS;
}
