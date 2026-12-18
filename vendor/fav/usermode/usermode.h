#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>
#include "../include/spoofer.h"

bool IsElevated();
bool EnsureDriver(void);
bool InstallDriver(DWORD &code, std::wstring &msg);
bool EnableTestSigning(void);
bool IsTestSigningOn(void);
bool DisableTestSigning(void);
bool RemoveDriverService(void);
bool CleanupDriverTraces(void);
bool SetDriverAutoStart(bool autoStart);
bool WriteIdentityRegistry(const SPOOF_PROFILE &p);
bool RunCommandCapture(const wchar_t *exe, const wchar_t *args, std::wstring &out);
bool AddFolderExclusion(void);
bool OpenSpoofer(HANDLE &out, DWORD &err);
bool OpenSpooferDeviceOnly(HANDLE &out, DWORD &err);
void GetEmbeddedDriverBytes(const unsigned char *&outPtr, size_t &outSize);
bool SendProfile(HANDLE dev, const SPOOF_PROFILE &p);
bool QueryProfile(HANDLE dev, SPOOF_PROFILE &p);
bool ClearProfile(HANDLE dev);

void MakeProfile(SPOOF_PROFILE &p);
std::string ReadLiveUuid();
void MakeFirmwareIds(std::wstring &uuid, std::wstring &cpuSerial);
std::wstring GuidToString(const GUID &g);

bool WriteVolumeSerial(wchar_t drive, uint32_t serial, bool dryRun, std::wstring &err);

struct AppliedMacEntry {
    GUID adapter_guid{};
    BYTE mac[6]{};
    std::string desc;
};

bool ApplyMacOverride(const std::vector<BYTE> &mac, std::wstring &err,
                      std::vector<AppliedMacEntry> *out_applied = nullptr);
bool ClearMacOverride(std::wstring &err);
bool RestartNetworkAdapters(void);

// Windows identity: MachineGuid, ProductId, SQM MachineId, install stamps.
bool WinIdJournalExists(void);
bool WinIdApply(const SPOOF_PROFILE &p, std::wstring &err);
bool WinIdRestore(std::wstring &err);

// Deterministic derivation off one machine identity, so every surface that is
// derived (Sentry ids, hardware GUIDs, TPM hashes) moves together.
uint64_t IdentityMix(const std::wstring &text, uint64_t salt);
void IdentityGuidBytes(const wchar_t *tag, const std::wstring &seed, BYTE out[16]);
std::wstring IdentityGuid(const wchar_t *tag, const std::wstring &seed);

// WMI hardware identity: BIOS strings, Control\SystemInformation, hardware GUIDs.
bool WmiIdentityApply(const SPOOF_PROFILE &p, std::wstring &detail);
bool WmiIdentityRestoreLive(std::wstring &detail);
bool WmiIdentityRestore(std::wstring &err);

// TPM identity cache: quote keys, EK cert store, AIK keys, clear history.
bool TpmIdentityApply(const std::wstring &seed, std::wstring &detail);
bool TpmIdentityRestore(std::wstring &err);

// The EAC quote key as a persistent TPM object, not just its registry copy.
bool TpmEacKeyPresent(void);
bool TpmEvictEacKey(std::wstring &detail);

// CPU, GPU, machine name, BuildGUID and the EAC error reporter.
bool SurfacesApply(const SPOOF_PROFILE &p, std::wstring &detail);
bool SurfacesRestore(std::wstring &err);
void SurfacesAudit(std::vector<std::wstring> &lines);

// Seeded Sentry installation ids so a cleaned install reads a known value.
bool SentrySeedIdentity(const SPOOF_PROFILE &p, const std::wstring &gameInstall,
                       std::wstring &detail);
bool SentryRestoreIdentity(std::wstring &detail);

struct TraceReport {
    int removed = 0;
    int missing = 0;
    int failed  = 0;
    int ac_removed  = 0;   // EAC / Kefir / Sentry / EOS traces (ban-critical)
    int sys_removed = 0;   // Prefetch / %TEMP% / WER (Windows noise)
    std::vector<std::wstring> lines;
    std::vector<std::wstring> ac_labels; // which AC-critical labels hit this pass
};

// Journal surface. Every vector that overwrites a real value writes the
// original here first; restore reads it back instead of guessing.
std::wstring JournalRoot(void);
bool JournalWrite(const wchar_t *name, const void *data, size_t len);
bool JournalRead(const wchar_t *name, std::vector<BYTE> &out);
bool JournalExists(const wchar_t *name);
bool JournalRemove(const wchar_t *name);
bool JournalSaveRegistry(HKEY root, const wchar_t *sub, const wchar_t *name, std::wstring &err);
bool JournalRestoreRegistry(HKEY root, const wchar_t *name, std::wstring &err);

enum TraceKind {
    TRACE_PATH  = 0,   // delete a file or directory tree
    TRACE_PURGE = 1,   // empty a directory, keep the directory itself
    TRACE_REG   = 2,   // delete an HKCU tree (journaled)
    TRACE_STEAM = 3,   // per-user Steam cloud cache for the game appid
    TRACE_REGLM = 4,   // delete an HKLM tree (journaled)
};

struct TraceTarget {
    const wchar_t *label;
    const wchar_t *detail;
    TraceKind      kind;
    const wchar_t *arg;    // path template / registry subkey
    const wchar_t *mask;   // file mask for TRACE_PURGE, nullptr for everything
    bool           defaultOn;
};

const std::vector<TraceTarget> &TraceTargets(void);
TraceReport CleanSelectedTraces(const std::vector<uint32_t> &enabled, bool dryRun);
bool RestoreTraceRegistryJournals(std::wstring &err);
TraceReport CleanRobRunTraces(bool dryRun);
std::wstring FindRobRunInstall(void);
std::wstring LoadGamePath(void);
void SaveGamePath(const std::wstring &path);
std::vector<std::wstring> SteamRoots(void);
std::vector<std::wstring> SteamLibraries(void);
