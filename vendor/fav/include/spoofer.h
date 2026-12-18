#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

#define SPOOFER_DEVICE_NAME  L"\\Device\\StorFilterCtl"
#define SPOOFER_DOS_NAME     L"\\DosDevices\\StorFilterCtl"
#define SPOOFER_WIN32_NAME   L"\\\\.\\StorFilterCtl"
#define SPOOFER_SERVICE_NAME L"StorFilterCtl"
#define SPOOFER_DEVICE_TYPE  0x8A21

#ifdef _KERNEL_MODE
#define SPOOFER_IOCTL_T ULONG
#else
#define SPOOFER_IOCTL_T DWORD
#endif

#define IOCTL_SPOOF_APPLY  ((SPOOFER_IOCTL_T)CTL_CODE(SPOOFER_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS))
#define IOCTL_SPOOF_CLEAR  ((SPOOFER_IOCTL_T)CTL_CODE(SPOOFER_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS))
#define IOCTL_SPOOF_STATE  ((SPOOFER_IOCTL_T)CTL_CODE(SPOOFER_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define SPOOF_TAG      'FgtS'
#define SPOOF_STR_LEN  64
#define SPOOF_MAX_DISK 16

typedef struct _SPOOF_PROFILE {
    CHAR  DiskSerial[SPOOF_STR_LEN];
    CHAR  SmbiosSystemSerial[SPOOF_STR_LEN];
    CHAR  SmbiosBaseboardSerial[SPOOF_STR_LEN];
    CHAR  SmbiosChassisSerial[SPOOF_STR_LEN];
    WCHAR MachineGuid[40];
    WCHAR ProductId[40];
    WCHAR VolumeSerial[16];
    UCHAR Mac[6];
    UCHAR MacValid;
    UCHAR Active;
    UCHAR Reserved[3];
    CHAR  DiskSerials[SPOOF_MAX_DISK][SPOOF_STR_LEN];
    UCHAR SkipDisk[SPOOF_MAX_DISK];
    ULONG DriveVolumeSerials[26];

    /* Coherent firmware identity. One draw fills all of these, and both the
     * physical SMBIOS table and the registry mirror are written from it, so
     * every view of the machine describes the same board. */
    CHAR  BiosVendor[SPOOF_STR_LEN];
    CHAR  BiosVersion[SPOOF_STR_LEN];
    CHAR  BiosDate[16];
    CHAR  SysMfg[SPOOF_STR_LEN];
    CHAR  SysProduct[SPOOF_STR_LEN];
    CHAR  SysVersion[SPOOF_STR_LEN];
    CHAR  SysFamily[SPOOF_STR_LEN];
    CHAR  SysSku[SPOOF_STR_LEN];
    CHAR  BoardMfg[SPOOF_STR_LEN];
    CHAR  BoardProduct[SPOOF_STR_LEN];
    CHAR  Uuid[40];
    CHAR  ChassisAsset[SPOOF_STR_LEN];
    UCHAR IdentityValid;
    UCHAR IdentityPad[3];
} SPOOF_PROFILE, *PSPOOF_PROFILE;

#define STEALTH_DISK_MAGIC 0x5354444B32303236ULL

typedef struct _STEALTH_DISK_ARGS {
    ULONGLONG Magic;
    ULONG OffCommonDriverExt;
    ULONG OffCommonPartZeroExt;
    ULONG OffCommonDispatchTable;
    ULONG OffFdoDeviceDesc;
    ULONG OffClassDevMajorTable;
    ULONGLONG MmUnloadedDriversAddr;
    ULONGLONG MmLastUnloadedDriverAddr;
    WCHAR MapperDriverName[64];
    SPOOF_PROFILE Profile;
    UCHAR DiskIdFp[SPOOF_MAX_DISK][16];
    UCHAR DiskIdFpLen[SPOOF_MAX_DISK];
    CHAR  DiskOrigSerial[SPOOF_MAX_DISK][SPOOF_STR_LEN];
} STEALTH_DISK_ARGS, *PSTEALTH_DISK_ARGS;
