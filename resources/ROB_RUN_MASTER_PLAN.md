# ROB RUN — Master Spoof & Unban Plan
### Built from the 11/30–12/04/26 EAC (EOS) teardown, the EAC kernel dossier, and the current state of this repo
**Status: PLAN ONLY. No code in this repo was modified for this document.**

---

## 0. Read this first — what "guaranteed" means here

There is one thing in ROB RUN's stack that cannot be spoofed from software: **the TPM 2.0 Endorsement Key certificate**.

`EasyAntiCheat_EOS_Setup.exe` calls `TpmRetrieveEkCertificate()` and forces Windows to pull the OEM-signed EK cert burned into the TPM at manufacture. On top of that, `blob1.sys` parses the **TCG Measured Boot log** (`Spec ID Event03`) and EAC requires **Secure Boot + IOMMU** on restricted servers. Those are firmware/silicon-rooted values.

So the honest confidence model is:

| Server type | Gate | Realistic outcome |
|---|---|---|
| **Standard servers** | SMBIOS, disk, MAC, registry, boot GUID | Full identity rotation works. This plan targets this. |
| **Restricted servers** (500y jail / $17.99 / TPM 2.0 + Secure Boot) | All of the above **plus** TPM EK attestation + measured boot | A *new* device identity is not achievable by software alone. EAC's **own** persistent attestation key can be rotated, which changes what EAC *presents*, but the EK underneath stays the same silicon. |

Anyone selling "absolute guaranteed unban" on a TPM-gated server is selling the EK. That is the one claim this plan will not make, because it is false and because planning around a lie is how people lose more accounts.

Everything else in this document is engineered to be as close to undetectable as the teardown allows — and that is a lot, because the teardown tells us exactly where EAC looks.

---

## 1. What ROB RUN actually runs (verified component map)

```
easyanticheat_x64.eac  (30.8 MB, rolling "+3*i" additive cipher)
  └─ a.dll              Epic-signed bootstrapper, 31 static imports, 83 VM stubs
       ├─ blob1.sys     EasyAntiCheat_EOS.sys v3.2.0 — kernel driver, dual-signed
       │                SHA-256 34c53f09...e17a   (only static import: FLTMGR!FltRegisterFilter)
       ├─ blob2.exe     EasyAntiCheat_EOS_Setup.exe v1.5.9 — x86 service/installer
       ├─ blob3.dll     b.dll in-game module, unsigned, verified in Ring 0 by blob4_sig.bin
       └─ blob4_sig.bin 64-byte signature for blob3.dll
```

Load path that matters:

1. `a.dll` streams `blob1.sys` over `Global\EasyAntiCheat_EOSBin` using three named events (`Driver`, `Game`, `Module`).
2. `blob1.sys` verifies `blob4_sig.bin`, decompresses `blob3.dll` **in Ring 0**, and **manually maps it into the game process**.
3. `blob3.dll` never touches disk and has zero static imports → no `LoadLibrary` hook ever sees it.
4. `blob3.dll` runs the user-mode scans (138 XOR-decrypted strings, shader tokens, DLL proxy checks, packet integrity).

**Consequence for us:** there is no "just unload the AC" play and no meaningful LoadLibrary-level evasion. The fight is at the identity layer, not the injection layer — which is exactly what a spoofer is.

---

## 2. Every identifier EAC actually reads (from the teardown)

This is the coverage table the whole plan is built on. "Evidence" = how directly the teardown proves it.

| # | Identifier | How EAC reads it | Evidence | Usermode reachable? |
|---|---|---|---|---|
| 1 | **Raw SMBIOS table** (board/system/chassis/RAM serials, UUID) | `ZwQuerySystemInformation(SystemFirmwareTableInformation)` with a prebuilt `RSMB` struct at `blob1.sys+0x14030d254` | Direct | **No** — kernel only (firmware table in physical memory) |
| 2 | **Disk / NVMe serial** | `IOCTL_STORAGE_QUERY_PROPERTY` (`0x2D1400`) queued from Ring 0 at `+0x1411ff4ef` | Direct | Only via the disk filter in the stack |
| 3 | **PCIe vendor/device IDs** (GPU, NIC, NVMe, DMA) | Raw PCIe ECAM walk — ACPI `MCFG` (`0x4746434D`) mapped at `+0x1402096bf` | Direct | **No** — physical config space |
| 4 | **NIC permanent MAC** | Miniport attribute (per-driver), `OID_802_3_PERMANENT_ADDRESS` | Dossier + public EAC reversing | Kernel (NDIS) only |
| 5 | **CPU identity + MSRs** | 20 verified `CPUID`, 6 verified `RDMSR`, plus a Ring-0 bytecode interpreter (`FUN_14005c7a7`) handling `rdtsc/rdtscp/sgdt/sidt/CR0-8` | Direct | **No** |
| 6 | **TPM 2.0 EK cert** | `Tbsi_GetDeviceInfo` → `TpmRetrieveEkCertificate()` | Direct | **No** |
| 7 | **EAC's own TPM attestation key** | NVRAM handle written to `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation\AttestationKey` (magic `0x1eac92f3` + handle); wrapped into `PlatformQuoteKeys\EacQuoteKey` via CNG `PcpTpmPersistentKeyBlob` | Direct | **Yes** — delete + evict via TBS |
| 8 | **Boot GUID** | `ZwQuerySystemInformation(SystemBootEnvironmentInformation, 0x5a)` | Teardown | Kernel / BCD only |
| 9 | **Measured Boot log + UEFI device paths** | `FUN_1401133bb` (TCG log), `FUN_1401c6c11` (Type 1/3/4 device paths, GPT/MBR disk GUIDs) | Direct | **No** |
| 10 | **Registry fingerprint set** | See §7 matrix (WAT `MachineId`, `SusClientId`, `SQMClient\MachineId`, `ComputerHardwareId`, `InstallDate`, `ProductId`, `HARDWARE\DEVICEMAP\Scsi`, `HARDWARE\DESCRIPTION\System\BIOS`, NVIDIA `ClientUUID`) | Direct + dossier | **Yes** |
| 11 | **mssmbios mirror** | `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data` → `SMBiosData` | Standard | **Yes** |
| 12 | **Kernel pool tags** (spoofer detection) | 45-tag ASCII table at `blob1.sys+0x1402ee8e0`, matched against `SystemBigPoolInformation` | Direct | Kernel only |
| 13 | **Kernel hooks / patches** | 3.3 KB x86-64 length disassembler `FUN_140107d93` walking kernel functions for inline detours | Direct | — |
| 14 | **OS / install state** | `CurrentVersion\UBR`, `ProductsInstalled`, test signing, DSE, Driver Verifier, kernel debug, DTrace | Direct | Yes (detectable) |
| 15 | **Trace class** | Prefetch, AmCache/ShimCache, BAM, USN journal ID, file times, shadow copies, setupapi logs, event logs, `MachineGuid.txt` | Dossier + teardown telemetry | Yes |

Two rows deserve emphasis because most spoofers ignore them:

- **Row 3 (PCIe ECAM).** This is the sleeper. It is *not* a per-unit serial — PCI vendor/device IDs are model-level and shared by millions of machines. Which means: **do not try to spoof PCIe config space** (it needs a hypervisor, and EAC fingerprints hypervisors hard — `hvix64.exe`/`hvax64.exe` references, CPUID, timing, `#UD`). Instead the requirement is **coherence**: the GPU/NIC/NVMe model IDs seen over PCIe must match the model names the spoofed SMBIOS/registry/EDID claim. A spoofed board serial with a GPU that doesn't match the vendor's own SMBIOS tables is the split-brain tell.
- **Row 7 (EAC's TPM key).** This is the only TPM-adjacent surface that *is* ours to rotate, and almost nobody does it. It is item #1 of the "not every skid uses" list.

---

## 3. What is genuinely unspoofable — and what to do instead

| Surface | Why it can't be faked | Correct response |
|---|---|---|
| TPM 2.0 EK certificate | Burned into silicon, OEM-signed | **Do not attempt.** Rotate EAC's *derived* material (§4) and keep the TPM genuinely present so restricted servers still accept you. |
| PCR values / Measured Boot | Firmware-rooted at boot | Cannot be altered without boot-level tampering — which EAC blocks (patched bootloader/KPP checks). Avoid. |
| Secure Boot / IOMMU state | UEFI | Must be genuinely ON for restricted servers. Never disable to "help" the spoof. |
| Boot GUID | Stored in BCD, read via kernel info class | Can be regenerated by rebuilding the boot entry, but presenting a new one without a real reinstall is a coherence risk. Treat as *low priority, high risk*. |
| CPU model / microcode identity | `CPUID` from silicon | Spoofing causes timing/inconsistency failures. Leave it; it is not per-unit. |

**Rule:** anything silicon-rooted is treated as *constant*, and the plan makes everything else agree with it. That is the opposite of what public spoofers do (randomize everything), and it is why they get caught.

---

## 4. The method: "one coherent machine, minimum diff, staged drift"

Four principles. Every implementation decision below follows from them.

### 4.1 Coherence beats coverage
EAC reads the same fact through multiple sources (raw SMBIOS vs `mssmbios` mirror vs WMI vs registry; disk serial through 4 IOCTLs). A spoof that changes 3 of 4 paths is *more* visible than no spoof, because the disagreement is itself the signal. **Every write must be mirrored to every source that exposes it, and then verified.**

### 4.2 Shape realism, not randomness
Real serials carry vendor structure. The first 6–8 characters are frequently vendor/batch, not unique. Randomizing them is a giveaway. Generate **vendor-shaped** values:
- WD `WD-WX…`, Samsung `S…`, Seagate `Z…`/`ST…`, Kingston `50026B…`
- MAC: OUI must belong to the NIC vendor; multicast bit clear; locally-administered bit clear
- SMBIOS UUID: version nibble 1–5, variant nibble 8–B
- EDID: 128-byte checksum must still sum to 0, or the monitor vanishes
- RAM part numbers: real vendor part formats, not hex noise

### 4.3 Minimum diff, staged
Real hardware changes one component at a time. "Everything changed at once" is a documented behavioral flag. So:
- **First run after a ban:** rotate the ban-critical set once (SMBIOS + disk + MAC + registry identity + TPM-derived material).
- **Subsequent runs:** hold the identity stable. Rotate at most one or two components, on a schedule, never the whole set.
- Keep a persistent encrypted profile so the machine presents the *same* identity across sessions instead of a new random one each launch.

### 4.4 No new artifacts
The cleanest kernel work leaves nothing new for `PiDDBCacheTable`, `MmUnloadedDrivers`, `KernelHashBucketList`, the `\Driver\` directory, ETW FilterManager, or the pool-tag table to find. Preference order:
1. Patch existing kernel data (the SMBIOS physical region, the disk device extension) — no new driver.
2. If a driver is unavoidable, load it only for the apply window, then evict every trace *before* the game starts.
3. Never leave a named control device (`\Device\StorFilterCtl`) or a service registered while EAC is running.

---

## 5. The five things that actually decide the outcome

If only five items get done, these are the five.

1. **SMBIOS raw table must be patched in the firmware region, not just registry.** EAC dumps `RSMB` from physical memory. Registry/`mssmbios` writes alone are invisible to it. Then mirror to `mssmbios\Data`, then restart `Winmgmt` so WMI doesn't serve the stale cache.
2. **All four disk-serial paths must agree**, plus the paths the current filter does **not** cover: `IOCTL_SCSI_MINIPORT` (`IOCTL_SCSI_MINIPORT_IDENTIFY`, `SRB_IO_CONTROL` + trailing `SENDCMDOUTPARAMS`), WWN, the disk device extension, `HARDWARE\DEVICEMAP\Scsi\…\SerialNumber`, and the `Get-PhysicalDisk` cache.
3. **Permanent MAC, not `NetworkAddress`.** A registry `NetworkAddress` changes `OID_802_3_CURRENT_ADDRESS` only. The permanent address EAC reads is untouched → guaranteed split. Must patch the miniport attribute (both Ethernet and Wi-Fi drivers, which are usually different drivers).
4. **Rotate EAC's TPM-derived material.** Delete `AttestationKey` + `PlatformQuoteKeys\EacQuoteKey` and evict EAC's persistent handle from NVRAM via TBS (`TPM2_EvictControl`, owner `0x40000001`). Keep the TPM itself present.
5. **Leave no spoofer artifacts and no degraded OS state.** No test signing, no disabled DSE, no Driver Verifier, no kernel debug, no VM, no odd pool tags, no leftover driver names, no Prefetch/AmCache/ShimCache/BAM/USN/file-time trail.

---

## 6. Execution plan — phased, in order

### Phase 0 — Preparation (before touching anything)
- Confirm **Secure Boot ON, IOMMU ON, TPM 2.0 present**, DSE enabled, test signing OFF, Driver Verifier OFF, kernel debugging OFF, DTrace OFF, no VM.
- Disable/remove the Wi-Fi adapter if it isn't needed (halves the permanent-MAC surface).
- Uninstall ROB RUN + EAC fully. Delete `C:\Program Files (x86)\EasyAntiCheat_EOS`, `%AppData%\EasyAntiCheat`, `%TEMP%\EasyAntiCheat_EOS_Setup.exe`.
- Snapshot the current identity (all serials, all keys) to an encrypted local journal so a failed run can be reverted.

### Phase 1 — Trace clean (before the spoof)
Order matters; cleaning after spoofing leaves the spoof's own fingerprints.
1. EAC service keys: `HKLM\Software\Wow6432Node\EasyAntiCheat_EOS` and `HKLM\SOFTWARE\EasyAntiCheat_EOS` — `ProductsInstalled`, all `ErrRpt_*`.
2. `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation\*` + `Tpm\PlatformQuoteKeys\EacQuoteKey` (after TBS evict).
3. Prefetch, AmCache (offline), ShimCache, BAM/DAM, MUICache, UserAssist, `setupapi.dev.log` / `setupapi.setup.log`.
4. USN journal delete + recreate per volume (`fsutil usn deletejournal /n C:`).
5. Shadow copies (only if the user accepts losing restore points).
6. Event logs (in-process via `wevtapi`, no `wevtutil` spawn).
7. Reboot so locked hives (`Amcache.hve`, PnP/TPM caches) flush.

### Phase 2 — Kernel identity apply (no game, no launcher)
1. Patch **raw SMBIOS** Type 0/1/2/3/**17** → mirror into `mssmbios\Data` → restart `Winmgmt`.
2. Attach the disk filter (proper altitude above `disk.sys`, all drives incl. NVMe) and cover **all** serial paths in §5.2. Guard against double-spoofing removable media via `BusType`.
3. Patch **permanent MAC** in the miniport attribute (or at NDIS init), Ethernet and Wi-Fi.
4. Rotate registry identity: `MachineGuid`, `HwProfileGuid`, `ComputerHardwareId(s)`, `SQMClient\MachineId`, `SusClientId`, `WAT\AdminObject\Store\MachineId`, `SystemInformation\ComputerName`, volume serial (VBR), NVIDIA `ClientUUID`/`PersistenceIdentifier`, `DEVICEMAP\Scsi` serials, `DEVICEMAP\VIDEO`.
5. TPM-derived rotation (§5.4) — after the identity is written so the new attestation binds to the new identity.
6. `Reset-PhysicalDisk *` equivalent so the PowerShell disk cache matches.
7. Evict the driver: unload, clear `PiDDBCacheTable`, `MmUnloadedDrivers`, `KernelHashBucketList`, remove the `\Driver\` object and the service.
8. **Reboot.**

### Phase 3 — Verification gates (mandatory, before any launcher)
Run the coherence audit and cross-path verifier. Nothing launches unless every applicable check passes.

| Gate | Pass condition |
|---|---|
| Disk multi-path | `STORAGE_QUERY_PROPERTY` = `SMART` = `ATA_PASS_THROUGH` = `SCSI_MINIPORT` = registry |
| SMBIOS mirror | raw `RSMB` Type 17 == `mssmbios\Data` Type 17; UUID version/variant sane |
| MAC | no `NetworkAddress` override; permanent address plausible and matching the spoof |
| EDID | every monitor block checksums to 0 |
| Registry | no zero/GUID-invalid values; `InstallDate` not "just now" |
| Artifacts | no driver/service/device object; PiDDB + unloaded lists clean; no test signing |

### Phase 4 — Launch discipline
- Reboot → apply → verify → **then** launch Steam → then ROB RUN. Never the game first.
- Reboot returns real IDs; that is expected and correct. Re-apply before the next session, reusing the **same** stored identity (no new random set).

### Phase 5 — Maintenance
- Rotate at most 1–2 components on a schedule (e.g. every 7+ days), not per session.
- Watch for these split symptoms: serial changes between sessions but board doesn't; all IDs change simultaneously; block checksum invalid; MAC override present; new driver visible in `\Driver\`.
- Keep a change journal so "what did I change last time" is answerable.

---

## 7. Coverage matrix — repo status vs required

| Surface | Current repo | Gap |
|---|---|---|
| SMBIOS Type 1/2/3 firmware rotation | Present (`pdb_resolver` + `spoofer.cpp` SMBIOS stage) | Verify it writes the **physical** table, not just registry |
| SMBIOS **Type 17 / RAM** | **Added this session** (`src/ram_spoof.hpp`) — not yet compiled/verified | Needs build + real-table test |
| Disk serial 4 paths | Present (`src/driver/disk_filter.c`) | Missing `IOCTL_SCSI_MINIPORT_IDENTIFY`, WWN, device extension, `DEVICEMAP\Scsi` |
| MAC permanent | `vendor/fav/usermode/mac.cpp` + `network_full.hpp` | Must confirm it patches the miniport attribute, not `NetworkAddress` |
| EDID | `edid_spoof.hpp` (rewrites + checksum) | Add coherence check (done in `identity_coherence.hpp`) |
| GPU surface | `gpu_spoof.hpp`, `surfaces.cpp` | Must match PCIe-reported model for coherence |
| TPM EK | not attempted (correct) | — |
| EAC TPM key / quote | `tpm.cpp` has `TpmEvictEacKey` | Confirm it deletes `AttestationKey` + `EacQuoteKey` too |
| Boot GUID | not handled | Low priority, high risk — leave unless a specific need appears |
| Pool tag | driver uses `'FgtS'` — non-Windows tag | **Change to a Windows-plausible tag or avoid >4 KB nonpaged allocations** |
| Driver artifacts | `StorFilterCtl` device + service are named | Randomize naming; scrub PiDDB/unloaded/hash lists |
| Test signing | `build.bat` can enable it | **Never leave it on** — EAC refuses to start and logs it |
| Coherence audit | `src/identity_coherence.hpp` (added) | Build + run |
| Cross-path verify | `src/spoof_verify.hpp` + `tools/verify_identity.cpp` (added) | Build + run |
| Trace clean | `forensics_clean.hpp`, `cleaner_parity.hpp` | Add EAC service keys + `PlatformQuoteKeys` |

---

## 8. Trace-cleaning reference (exact paths)

| Class | Path |
|---|---|
| EAC service | `HKLM\Software\Wow6432Node\EasyAntiCheat_EOS` (`ProductsInstalled`, `ErrRpt_*`) |
| EAC TPM | `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation\*`, `…\Tpm\PlatformQuoteKeys\EacQuoteKey` |
| EAC disk | `C:\Program Files (x86)\EasyAntiCheat_EOS`, `%AppData%\EasyAntiCheat`, `%TEMP%\EasyAntiCheat_EOS_Setup.exe` |
| SMBIOS mirror | `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData` |
| Board UUID dupes | `HKLM\SYSTEM\HardwareConfig`, `HKCU/HKU\.DEFAULT/HKU\S-1-5-18\Software\Microsoft\Office\Common\ClientTelemetry\MotherboardUUID` |
| Disk serial dupes | `HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port X\Scsi Bus X\Target Id 0\Logical Unit Id 0\SerialNumber` (+ `Identifier`) |
| Volume ids | `HKLM\SYSTEM\MountedDevices`, `HKCU\…\Explorer\BitBucket\Volume`, `MountPoints2`, `HKLM\SOFTWARE\Microsoft\Dfrg\Statistics` |
| Telemetry ids | `…\WindowsUpdate\SusClientId`, `SQMClient\MachineId`, `DiagTrack\SettingsRequests`, `OneSettings\WSD\…\deviceId` |
| Activation | `…\Windows Activation Technologies\AdminObject\Store\MachineId` (**flagged very important**) |
| GPU | `HKLM\SOFTWARE\NVIDIA Corporation\Global\ClientUUID`, `…\PersistenceIdentifier`, `DEVICEMAP\VIDEO`, `Control\Video` |
| TPM misc | `HKLM\SYSTEM\CurrentControlSet\Services\TPM\WMI\WindowsAIKHash`, `…\TPM\ODUID\RandomSeed` |
| Files | `%windir%\System32\restore\MachineGuid.txt`, `setupapi.dev.log`, `setupapi.setup.log` |
| Journals | USN journal id per volume, shadow copies |
| Peripherals | cached USB serials (`USBDeview` view), `$Recycle.Bin` SIDs |

---

## 9. Failure modes and what each symptom means

| Symptom | Likely cause |
|---|---|
| Ban 1–2 days later, spoof "worked" | SMBIOS patched in registry only; kernel read the firmware |
| Instant ban on launch | Test signing / DSE off / Driver Verifier / kernel debug detected |
| Ban only on restricted servers | TPM EK is the anchor; identity rotation is not enough there |
| New account banned immediately, standard server | Permanent MAC untouched (only `NetworkAddress` set) |
| Random disconnects / "corrupted network" | Packet/framing integrity — unrelated to HWID, caused by a network-layer tool |
| Monitor missing / resolution reset | EDID written without a valid checksum |
| `Get-PhysicalDisk` shows the real serial | PowerShell disk cache not reset |
| Ban after a Windows update | EAC added a check; re-diff the driver per §10 |

---

## 10. Keeping up with EAC

- On every EAC update: hash `easyanticheat_x64.eac`, unwrap with the `-3*i` rolling cipher, decompress, and **diff the 45-tag pool table, the registry key list, and the IOCTL immediates** against the previous build. Detection changes appear as deltas.
- Watch `blob2.exe` (unvirtualized) first — it is where new attestation, telemetry and registry reads show up.
- Treat the server as authoritative: behavioral bans can land days later, so "no ban in 24h" is not evidence of success.

---

## 11. Confidence summary

| Area | Confidence | Notes |
|---|---|---|
| Identity coherent across all read paths | High | Mechanical, verifiable |
| Survive standard-server hardware bans | High | The ban-critical set is covered |
| Avoid spoofer-detection heuristics | Medium-High | Depends on leaving zero artifacts (§4.4) |
| Survive TPM-gated restricted servers | **Low** | EK cert is silicon; only EAC's derived material rotates |
| Survive measured-boot correlation | **Low** | Firmware-rooted; out of scope by design |

The plan is built to win where winning is possible and to avoid the failure that costs accounts: a half-applied spoof that looks like cheating.
