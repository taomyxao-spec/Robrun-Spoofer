#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <d3d11.h>
#include <dxgi.h>
#include <tchar.h>

#include <atomic>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#include "spoofer.h"
#include "usermode.h"
#include "cleaner_parity.hpp"
#include "enhancements.hpp"
#include "profile_store.hpp"

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace {

ID3D11Device*           g_pd3dDevice = nullptr;
ID3D11DeviceContext*    g_pd3dDeviceContext = nullptr;
IDXGISwapChain*         g_pSwapChain = nullptr;
ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;
UINT                    g_ResizeWidth = 0;
UINT                    g_ResizeHeight = 0;

void CreateRenderTarget() {
    ID3D11Texture2D* pBackBuffer = nullptr;
    if (SUCCEEDED(g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer))) && pBackBuffer) {
        g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView);
        pBackBuffer->Release();
    }
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) {
        g_mainRenderTargetView->Release();
        g_mainRenderTargetView = nullptr;
    }
}

bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT createDeviceFlags = 0;
    D3D_FEATURE_LEVEL featureLevel{};
    const D3D_FEATURE_LEVEL featureLevelArray[2] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    HRESULT res = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, createDeviceFlags,
        featureLevelArray, 2, D3D11_SDK_VERSION, &sd,
        &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (FAILED(res)) {
        res = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, createDeviceFlags,
            featureLevelArray, 2, D3D11_SDK_VERSION, &sd,
            &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    }
    if (res != S_OK) return false;
    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
        return true;

    switch (msg) {
    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED) return 0;
        g_ResizeWidth = LOWORD(lParam);
        g_ResizeHeight = HIWORD(lParam);
        return 0;
    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

std::string Narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(static_cast<size_t>(sz), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

struct AppState {
    int active_tab = 0; // 0: Dashboard, 1: Spoofer, 2: Cleaner, 3: Activity Log, 4: Leak Scanner
    bool elevated = false;
    std::atomic<bool> busy{false};
    std::mutex mtx;
    std::string status_banner = "Ready";
    bool last_ok = true;
    std::vector<aegis::spoofer::HwidCheckEntry> hwids;
    std::vector<aegis::spoofer::BanAuditEntry> audit_entries;
    std::vector<std::string> logs;
    std::vector<std::string> surface_report;

    static std::wstring DebugLogPath() {
        wchar_t la[MAX_PATH]{};
        DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
        std::wstring dir = (len > 0 && len < MAX_PATH) ? std::wstring(la) : L".";
        dir += L"\\Nyxoria";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir + L"\\spoof_debug.log";
    }

    void AddLog(const std::string& line, bool reset_file = false) {
        SYSTEMTIME st{};
        GetLocalTime(&st);
        char ts[32]{};
        std::snprintf(ts, sizeof(ts), "[%02u:%02u:%02u.%03u] ",
                      st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        const std::string stamped = std::string(ts) + line;
        {
            std::lock_guard<std::mutex> lock(mtx);
            if (reset_file) logs.clear();
            if (logs.size() >= 4000) {
                logs.erase(logs.begin(), logs.begin() + 500);
            }
            logs.push_back(stamped);
        }
        HANDLE h = CreateFileW(
            DebugLogPath().c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            nullptr,
            reset_file ? CREATE_ALWAYS : OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            if (!reset_file) SetFilePointer(h, 0, nullptr, FILE_END);
            std::string disk_line = stamped + "\r\n";
            DWORD written = 0;
            WriteFile(h, disk_line.data(), static_cast<DWORD>(disk_line.size()), &written, nullptr);
            FlushFileBuffers(h);
            CloseHandle(h);
        }
    }

    void LoadPreviousDebugLog() {
        std::ifstream in(DebugLogPath(), std::ios::in);
        if (!in.is_open()) return;
        std::vector<std::string> prev;
        std::string line;
        bool finished = false;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) {
                prev.push_back(line);
                if (line.find("Starting full spoof") != std::string::npos ||
                    line.find("Stopping EAC/Steam/EOS") != std::string::npos ||
                    line.find("Starting trace cleanup") != std::string::npos) {
                    finished = false;
                }
                if (line.find("Spoof completed") != std::string::npos ||
                    line.find("Spoof failed") != std::string::npos ||
                    line.find("Spoofer successful") != std::string::npos ||
                    line.find("Spoofer failure") != std::string::npos ||
                    line.find("Deep Clean completed") != std::string::npos ||
                    line.find("Deep Clean failed") != std::string::npos ||
                    line.find("Trace cleanup completed") != std::string::npos ||
                    line.find("Trace cleanup failed") != std::string::npos) {
                    finished = true;
                }
            }
        }
        if (!prev.empty()) {
            std::lock_guard<std::mutex> lock(mtx);
            logs.push_back("--- Previous session log (spoof_debug.log) ---");
            for (const auto& l : prev) logs.push_back(l);
            if (!finished) {
                active_tab = 3; // Activity Log
                last_ok = false;
                status_banner = "Previous run crashed mid-spoof - see Activity Log";
            }
        }
    }
};

void ApplyTheme() {
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 0.0f;
    style.ChildRounding = 10.0f;
    style.FrameRounding = 7.0f;
    style.PopupRounding = 10.0f;
    style.ScrollbarRounding = 8.0f;
    style.GrabRounding = 6.0f;
    style.TabRounding = 6.0f;
    style.ChildBorderSize = 1.0f;
    style.FrameBorderSize = 0.0f;
    style.PopupBorderSize = 1.0f;
    style.WindowPadding = ImVec2(16.0f, 14.0f);
    style.FramePadding = ImVec2(12.0f, 8.0f);
    style.ItemSpacing = ImVec2(10.0f, 9.0f);
    style.CellPadding = ImVec2(10.0f, 6.0f);

    ImVec4* c = style.Colors;
    c[ImGuiCol_WindowBg]           = ImVec4(0.045f, 0.055f, 0.085f, 1.00f);
    c[ImGuiCol_ChildBg]            = ImVec4(0.075f, 0.092f, 0.138f, 1.00f);
    c[ImGuiCol_PopupBg]            = ImVec4(0.068f, 0.082f, 0.125f, 0.99f);
    c[ImGuiCol_Border]             = ImVec4(0.180f, 0.220f, 0.320f, 0.85f);
    c[ImGuiCol_Text]               = ImVec4(0.93f, 0.95f, 0.99f, 1.00f);
    c[ImGuiCol_TextDisabled]       = ImVec4(0.50f, 0.56f, 0.68f, 1.00f);
    c[ImGuiCol_FrameBg]            = ImVec4(0.115f, 0.140f, 0.210f, 1.00f);
    c[ImGuiCol_FrameBgHovered]     = ImVec4(0.155f, 0.190f, 0.285f, 1.00f);
    c[ImGuiCol_FrameBgActive]      = ImVec4(0.195f, 0.235f, 0.350f, 1.00f);
    c[ImGuiCol_CheckMark]          = ImVec4(0.24f, 0.86f, 0.80f, 1.00f);
    c[ImGuiCol_Button]             = ImVec4(0.34f, 0.29f, 0.78f, 1.00f);
    c[ImGuiCol_ButtonHovered]      = ImVec4(0.42f, 0.36f, 0.89f, 1.00f);
    c[ImGuiCol_ButtonActive]       = ImVec4(0.27f, 0.22f, 0.68f, 1.00f);
    c[ImGuiCol_Header]             = ImVec4(0.15f, 0.19f, 0.29f, 1.00f);
    c[ImGuiCol_HeaderHovered]      = ImVec4(0.20f, 0.25f, 0.38f, 1.00f);
    c[ImGuiCol_HeaderActive]       = ImVec4(0.34f, 0.29f, 0.78f, 1.00f);
    c[ImGuiCol_Separator]          = ImVec4(0.18f, 0.22f, 0.33f, 0.80f);
    c[ImGuiCol_ScrollbarBg]        = ImVec4(0.05f, 0.06f, 0.09f, 1.00f);
    c[ImGuiCol_ScrollbarGrab]      = ImVec4(0.22f, 0.26f, 0.38f, 1.00f);
    c[ImGuiCol_ScrollbarGrabHovered]= ImVec4(0.30f, 0.36f, 0.52f, 1.00f);
    c[ImGuiCol_TableHeaderBg]      = ImVec4(0.105f, 0.130f, 0.195f, 1.00f);
    c[ImGuiCol_TableBorderStrong]  = ImVec4(0.18f, 0.22f, 0.32f, 1.00f);
    c[ImGuiCol_TableBorderLight]   = ImVec4(0.13f, 0.16f, 0.24f, 0.85f);
    c[ImGuiCol_TableRowBg]         = ImVec4(0.070f, 0.086f, 0.130f, 1.00f);
    c[ImGuiCol_TableRowBgAlt]      = ImVec4(0.090f, 0.110f, 0.162f, 1.00f);
    c[ImGuiCol_ModalWindowDimBg]   = ImVec4(0.02f, 0.025f, 0.045f, 0.82f);
}

void StartRefreshHwids(AppState& state) {
    if (state.busy.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = "Scanning hardware identifiers...";
    }
    std::thread([&state]() {
        auto snap = aegis::spoofer::snapshot_current_hwids();
        std::vector<std::wstring> wlines;
        SurfacesAudit(wlines);
        std::vector<std::string> lines;
        lines.reserve(wlines.size());
        for (const auto& wl : wlines) {
            lines.push_back(Narrow(wl));
        }
        {
            std::lock_guard<std::mutex> lock(state.mtx);
            state.hwids = std::move(snap);
            state.surface_report = std::move(lines);
            state.status_banner = "Hardware snapshot updated";
            state.last_ok = true;
        }
        state.busy = false;
    }).detach();
}

void StartAuditScan(AppState& state) {
    if (state.busy.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = "Scanning ROB RUN / EAC probes and leftover tracks...";
    }
    std::thread([&state]() {
        auto entries = aegis::spoofer::audit_ban_vectors();
        int leaks = 0;
        for (const auto& e : entries) {
            if (e.status == "LEAK" || e.status == "WARN") ++leaks;
        }
        {
            std::lock_guard<std::mutex> lock(state.mtx);
            state.audit_entries = std::move(entries);
            state.status_banner = leaks == 0
                ? "Leak Scan: All checks clean (0 leaks/mismatches)"
                : ("Leak Scan: Found " + std::to_string(leaks) + " leak/mismatch item(s)");
            state.last_ok = (leaks == 0);
        }
        state.busy = false;
    }).detach();
}

void StartFullSpoof(AppState& state, const aegis::spoofer::SpoofOptions& opts) {
    if (state.busy.exchange(true)) return;
    state.AddLog("[*] Starting full spoof...", true);
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = "Running full spoof...";
        state.last_ok = true;
    }
    std::thread([&state, opts]() {
        try {
            auto res = aegis::spoofer::run_full_spoof(opts, [&state](const std::string& msg) {
                state.AddLog(msg);
            });
            std::vector<std::wstring> extra_stems;
            if (!aegis::persist::persist_exe_override().empty()) {
                std::filesystem::path op(aegis::persist::persist_exe_override());
                std::wstring stem = op.stem().wstring();
                if (!stem.empty()) extra_stems.push_back(stem);
            }
            if (opts.spoof_gpu_edid || opts.clean_forensics_net || res.ok) {
                state.AddLog("--- v2 enhancements ---");
                enhancements::run_all(
                    [&state](const std::string& m){ state.AddLog(m); },
                    /*run_edid=*/false,
                    opts.clean_forensics_net,
                    opts.clean_forensics_net,
                    /*run_ram=*/false,
                    /*run_verify=*/true,
                    /*run_diskreg=*/false,
                    extra_stems);
            }
            if (res.ok && opts.clean_forensics_net) {
                std::error_code ec;
                std::filesystem::path p(AppState::DebugLogPath());
                std::filesystem::remove(p, ec);
                std::filesystem::remove(p.parent_path(), ec);
            }
            auto audit = aegis::spoofer::audit_ban_vectors();
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                if (!res.checks.empty()) {
                    state.hwids = std::move(res.checks);
                }
                state.audit_entries = std::move(audit);
                state.last_ok = res.ok;
                state.status_banner = res.summary.empty() ? (res.ok ? "Spoof completed" : "Spoof failed") : res.summary;
            }
            if (!res.error_detail.empty()) {
                state.AddLog("[!] Detail: " + res.error_detail);
            }
        } catch (const std::exception& e) {
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.last_ok = false;
                state.status_banner = "Spoof failed with exception";
            }
            state.AddLog(std::string("[!] Exception: ") + e.what());
        } catch (...) {
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.last_ok = false;
                state.status_banner = "Spoof failed with unknown exception";
            }
            state.AddLog("[!] Unknown exception during spoof");
        }
        state.busy = false;
    }).detach();
}

void RotateProfileWinId(SPOOF_PROFILE& profile) {
    GUID g{};
    if (CoCreateGuid(&g) == S_OK) {
        wchar_t gbuf[64]{};
        swprintf_s(gbuf, L"%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                   g.Data1, g.Data2, g.Data3,
                   g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                   g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
        wcsncpy_s(profile.MachineGuid, gbuf, _TRUNCATE);
    }
    uint32_t rnd[4]{};
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(rnd), sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        rnd[0] = static_cast<uint32_t>(GetTickCount64());
        rnd[1] = rnd[0] ^ 0x9E3779B9u;
        rnd[2] = rnd[1] ^ 0x85EBCA6Bu;
        rnd[3] = rnd[2] ^ 0xC2B2AE35u;
    }
    wchar_t pid[40]{};
    swprintf_s(pid, L"%05u-%05u-%05u-AA%03u",
               rnd[0] % 100000u, rnd[1] % 100000u, rnd[2] % 100000u, rnd[3] % 1000u);
    wcsncpy_s(profile.ProductId, pid, _TRUNCATE);
}

bool ApplyCleanerProfileOptions(AppState& state, bool clean_tpm, bool clean_winid, bool clean_wmi, bool evict_eac_tpm) {
    if (!clean_tpm && !clean_winid && !clean_wmi && !evict_eac_tpm)
        return true;

    bool all_ok = true;
    SPOOF_PROFILE profile{};
    bool have_profile = aegis::persist::load_profile(profile) && profile.IdentityValid;
    if (!have_profile) {
        MakeProfile(profile);
        have_profile = profile.IdentityValid != 0;
        if (have_profile && aegis::persist::save_profile(profile))
            state.AddLog("[Identity] No stored profile; one drawn and saved for the next full run.");
    } else if (clean_winid) {
        // Explicit MachineGuid rotation requested in Cleaner tab: rotate only
        // Windows Cryptography/ProductId while keeping SMBIOS/board fields intact.
        RotateProfileWinId(profile);
        aegis::persist::save_profile(profile);
    }

    if (clean_winid && have_profile) {
        std::wstring d;
        bool ok = WinIdApply(profile, d);
        aegis::spoofer::parity::spoof_os_and_telemetry_ids(profile.MachineGuid);
        if (!ok) all_ok = false;
        const std::string detail = d.empty()
            ? ("MachineGuid rotated to " + Narrow(profile.MachineGuid))
            : Narrow(d);
        state.AddLog(std::string("[Windows ID] ") + (ok ? "OK: " : "Warn: ") + detail);
    }
    if (clean_wmi && have_profile) {
        const std::string live_uuid = ReadLiveUuid();
        const std::string prof_uuid(profile.Uuid,
            strnlen(profile.Uuid, sizeof(profile.Uuid)));
        const bool table_matches =
            !live_uuid.empty() && _stricmp(live_uuid.c_str(), prof_uuid.c_str()) == 0;

        std::wstring d;
        bool ok = table_matches ? WmiIdentityApply(profile, d)
                                : WmiIdentityRestoreLive(d);
        if (!ok) all_ok = false;
        state.AddLog(std::string("[WMI] ") + (ok ? "OK: " : "Warn: ") + Narrow(d) +
            (table_matches ? " (mirror on active profile)"
                           : " (physical table not patched - mirror kept on live values)"));
    }
    if (clean_tpm) {
        std::wstring d;
        std::wstring seed(profile.MachineGuid);
        bool ok = TpmIdentityApply(seed, d);
        state.AddLog(std::string("[TPM] ") + (ok ? "OK: " : "Info: ") + Narrow(d));
    }
    if (evict_eac_tpm) {
        std::wstring d;
        bool ok = TpmEvictEacKey(d);
        state.AddLog(std::string("[TPM Quote Key] ") + (ok ? "OK: " : "Info: ") + Narrow(d));
    }
    return all_ok;
}

void StartDeepClean(AppState& state, bool clean_tpm, bool clean_winid, bool clean_wmi, bool evict_eac_tpm) {
    if (state.busy.exchange(true)) return;
    if (!state.elevated) {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = "Deep Clean failed: Run as Administrator";
        state.last_ok = false;
        state.logs.push_back("[-] Deep Clean requires Administrator privileges.");
        state.busy = false;
        return;
    }
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = "Running Deep Clean...";
        state.last_ok = true;
    }
    state.AddLog("----------------------------------------");
    state.AddLog("[Deep Clean] Stopping EAC/Steam/EOS services & clearing game traces...");
    std::thread([&state, clean_tpm, clean_winid, clean_wmi, evict_eac_tpm]() {
        const HRESULT com_hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        bool all_ok = true;
        try {
            aegis::spoofer::parity::enable_all_cleaner_privileges();
            aegis::spoofer::parity::kill_anticheat_processes();
            aegis::spoofer::parity::stop_anticheat_services();

            TraceReport rep = CleanRobRunTraces(false);
            state.AddLog("[Deep Clean] Game/AC traces removed: " + std::to_string(rep.removed) +
                         " (AC-critical: " + std::to_string(rep.ac_removed) +
                         ", Failed: " + std::to_string(rep.failed) + ")");

            state.AddLog("[Deep Clean] Running deep system, Steam, EAC, Kefir, and registry cleanup...");
            auto steam_roots = SteamRoots();
            aegis::spoofer::parity::DeepCleanReport deep_rep{};
            aegis::spoofer::parity::run_deep_cleaner_parity(steam_roots, &deep_rep);
            aegis::spoofer::parity::clean_steam_auth_traces(steam_roots, &deep_rep);
            state.AddLog("[Deep Clean] Parity: Killed=" + std::to_string(deep_rep.processes_killed) +
                         ", ServicesStopped=" + std::to_string(deep_rep.services_stopped) +
                         ", Files=" + std::to_string(deep_rep.files_removed) +
                         ", Reg=" + std::to_string(deep_rep.reg_deleted) +
                         ", RebootQueued=" + std::to_string(deep_rep.files_scheduled_reboot) +
                         ", Failed=" + std::to_string(deep_rep.files_failed + deep_rep.reg_failed));
            for (const auto& w : deep_rep.warnings) {
                state.AddLog("  [!] " + w);
            }
            if (deep_rep.reg_failed > 0)
                all_ok = false;

            state.AddLog("[Deep Clean] Running forensic, network, and event log wipe...");
            std::vector<std::wstring> extra_stems;
            if (!aegis::persist::persist_exe_override().empty()) {
                std::filesystem::path op(aegis::persist::persist_exe_override());
                std::wstring stem = op.stem().wstring();
                if (!stem.empty()) extra_stems.push_back(stem);
            }
            auto er = enhancements::run_all(
                [&state](const std::string& m) { state.AddLog(m); },
                /*run_edid=*/false,
                /*run_forensics=*/true,
                /*run_network=*/true,
                /*run_ram=*/false,
                /*run_verify=*/false,
                /*run_diskreg=*/false,
                extra_stems);
            state.AddLog("[Deep Clean] Summary: Prefetch=" + std::to_string(er.prefetch_wiped) +
                         ", BAM/DAM=" + std::to_string(er.bam_cleared) +
                         ", MUI=" + std::to_string(er.mui_cleared) +
                         ", ShimCache=" + std::string(er.shimcache_cleared ? "OK" : "Skip") +
                         ", Amcache=" + std::string(er.amcache_rotated ? "Rotated" : "Skip"));

            if (!ApplyCleanerProfileOptions(state, clean_tpm, clean_winid, clean_wmi, evict_eac_tpm))
                all_ok = false;

            if (deep_rep.files_scheduled_reboot > 0 || er.amcache_rotated) {
                state.AddLog("[Deep Clean] completed (reboot required to finish locked file/Amcache cleanup).");
            } else {
                state.AddLog("[Deep Clean] Deep Clean completed.");
            }
            if (all_ok) {
                std::error_code ec;
                std::filesystem::remove(AppState::DebugLogPath(), ec);
            }
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                if (!all_ok)
                    state.status_banner = "Deep Clean completed with warnings (check Activity Log)";
                else if (deep_rep.files_scheduled_reboot > 0 || er.amcache_rotated)
                    state.status_banner = "Deep Clean completed (restart PC before spoofing)";
                else
                    state.status_banner = "Deep Clean completed";
                state.last_ok = all_ok;
            }
        } catch (const std::exception& e) {
            state.AddLog(std::string("[!] Deep Clean failed exception: ") + e.what());
            std::lock_guard<std::mutex> lock(state.mtx);
            state.status_banner = "Deep Clean failed with exception";
            state.last_ok = false;
        } catch (...) {
            state.AddLog("[!] Deep Clean failed with unknown exception.");
            std::lock_guard<std::mutex> lock(state.mtx);
            state.status_banner = "Deep Clean failed with unknown exception";
            state.last_ok = false;
        }
        if (SUCCEEDED(com_hr)) CoUninitialize();
        state.busy = false;
    }).detach();
}

void StartTraceClean(AppState& state, bool clean_tpm, bool clean_winid, bool clean_wmi, bool evict_eac_tpm) {
    if (state.busy.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = "Cleaning traces and caches...";
        state.last_ok = true;
    }
    state.AddLog("----------------------------------------");
    state.AddLog("[Traces] Starting trace cleanup...");
    std::thread([&state, clean_tpm, clean_winid, clean_wmi, evict_eac_tpm]() {
        const HRESULT com_hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        bool all_ok = true;
        try {
            if (state.elevated) {
                aegis::spoofer::parity::enable_all_cleaner_privileges();
                aegis::spoofer::parity::kill_anticheat_processes();
                aegis::spoofer::parity::stop_anticheat_services();
            }

            TraceReport rep = CleanRobRunTraces(false);
            state.AddLog("[Traces] Removed: " + std::to_string(rep.removed) +
                         " (AC-critical: " + std::to_string(rep.ac_removed) +
                         ", system noise: " + std::to_string(rep.sys_removed) + ")" +
                         ", Missing: " + std::to_string(rep.missing) +
                         ", Failed: " + std::to_string(rep.failed));
            if (rep.ac_removed == 0) {
                state.AddLog("[Traces] AC-critical surfaces are clean. Repeat hits = Windows temp/prefetch (benign).");
            } else {
                for (const auto &lbl : rep.ac_labels) {
                    state.AddLog("  [AC] " + Narrow(lbl));
                }
            }
            for (const auto& l : rep.lines) {
                state.AddLog("  " + Narrow(l));
            }

            if (!state.elevated && (clean_tpm || clean_winid || clean_wmi || evict_eac_tpm)) {
                state.AddLog("[!] Not running as Administrator: HKLM identity/TPM/Prefetch steps skipped.");
                all_ok = false;
            } else {
                if (!ApplyCleanerProfileOptions(state, clean_tpm, clean_winid, clean_wmi, evict_eac_tpm))
                    all_ok = false;
            }
            state.AddLog(all_ok ? "[Traces] Trace cleanup completed."
                                : "[Traces] Trace cleanup completed (partial).");
            if (all_ok) {
                std::error_code ec;
                std::filesystem::remove(AppState::DebugLogPath(), ec);
            }
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.status_banner = all_ok
                    ? "Trace cleanup completed"
                    : "Trace cleanup partial (Run as Administrator for full clean)";
                state.last_ok = all_ok;
            }
        } catch (const std::exception& e) {
            state.AddLog(std::string("[!] Trace cleanup failed exception: ") + e.what());
            std::lock_guard<std::mutex> lock(state.mtx);
            state.status_banner = "Trace cleanup failed with exception";
            state.last_ok = false;
        } catch (...) {
            state.AddLog("[!] Trace cleanup failed with unknown exception.");
            std::lock_guard<std::mutex> lock(state.mtx);
            state.status_banner = "Trace cleanup failed with unknown exception";
            state.last_ok = false;
        }
        if (SUCCEEDED(com_hr)) CoUninitialize();
        state.busy = false;
    }).detach();
}

} // namespace

LONG WINAPI CrashLogFilter(EXCEPTION_POINTERS* ep) {
    if (ep && ep->ExceptionRecord) {
        wchar_t path[MAX_PATH]{};
        GetEnvironmentVariableW(L"ProgramData", path, MAX_PATH);
        std::wstring dir = std::wstring(path[0] ? path : L"C:\\ProgramData") + L"\\SysIntegrityBackup";
        CreateDirectoryW(dir.c_str(), nullptr);
        std::ofstream os(dir + L"\\crash.log", std::ios::app);
        if (os) {
            HMODULE mod = nullptr;
            GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(ep->ExceptionRecord->ExceptionAddress), &mod);
            uintptr_t base = reinterpret_cast<uintptr_t>(mod);
            uintptr_t addr = reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
            char msg[256]{};
            std::snprintf(msg, sizeof(msg),
                "[!] UNHANDLED EXCEPTION 0x%08lX at 0x%llX (offset 0x%llX)\r\n",
                static_cast<unsigned long>(ep->ExceptionRecord->ExceptionCode),
                static_cast<unsigned long long>(addr),
                static_cast<unsigned long long>(mod ? (addr - base) : 0ULL));
            os << msg;

            HANDLE hd = CreateFileW(AppState::DebugLogPath().c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hd != INVALID_HANDLE_VALUE) {
                SetFilePointer(hd, 0, nullptr, FILE_END);
                DWORD w = 0;
                WriteFile(hd, msg, static_cast<DWORD>(std::strlen(msg)), &w, nullptr);
                FlushFileBuffers(hd);
                CloseHandle(hd);
            }
        }
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR lpCmdLine, int) {
    SetUnhandledExceptionFilter(CrashLogFilter);
    if (lpCmdLine && wcsstr(lpCmdLine, L"--boot-apply") != nullptr) {
        if (aegis::spoofer::has_incomplete_spoof_recovery()) {
            aegis::spoofer::restore_all_backups();
            return 0;
        }
        aegis::spoofer::apply_boot_persistence_profile();
        forensics::clear_eventlogs();
        return 0;
    }

    auto make_rand_w = [](size_t len) -> std::wstring {
        static constexpr wchar_t kAlnum[] = L"abcdefghijklmnopqrstuvwxyz0123456789";
        std::vector<uint8_t> b(len);
        BCryptGenRandom(nullptr, b.data(), static_cast<ULONG>(b.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        std::wstring out(len, L'a');
        for (size_t i = 0; i < len; ++i)
            out[i] = kAlnum[b[i] % (sizeof(kAlnum) / sizeof(wchar_t) - 1)];
        return out;
    };

    const bool is_child_run = (lpCmdLine && wcsstr(lpCmdLine, L"--child-run") != nullptr);
    if (!is_child_run) {
        wchar_t self_path[MAX_PATH]{};
        wchar_t temp_dir[MAX_PATH]{};
        if (GetModuleFileNameW(nullptr, self_path, MAX_PATH) && GetTempPathW(MAX_PATH, temp_dir)) {
            std::wstring rand_exe = std::wstring(temp_dir) + make_rand_w(12) + L".exe";
            if (CopyFileW(self_path, rand_exe.c_str(), FALSE)) {
                std::wstring cmd = L"\"" + rand_exe + L"\" --child-run --orig-exe \"" + self_path + L"\"";
                STARTUPINFOW si{};
                si.cb = sizeof(si);
                PROCESS_INFORMATION pi{};
                if (CreateProcessW(rand_exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    return 0;
                }
                DeleteFileW(rand_exe.c_str());
            }
        }
    } else if (lpCmdLine) {
        const wchar_t* tag = wcsstr(lpCmdLine, L"--orig-exe \"");
        if (tag) {
            tag += 12;
            const wchar_t* endq = wcschr(tag, L'"');
            if (endq && endq > tag)
                aegis::persist::persist_exe_override().assign(tag, static_cast<size_t>(endq - tag));
        }
    }

    const int killed_on_launch = aegis::spoofer::parity::kill_anticheat_processes();

    const std::wstring wnd_cls = make_rand_w(12);
    const std::wstring wnd_title = make_rand_w(10);

    WNDCLASSEXW wc{
        sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L, hInstance, nullptr,
        LoadCursorW(nullptr, IDC_ARROW), nullptr, nullptr, wnd_cls.c_str(), nullptr
    };
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowW(
        wc.lpszClassName, wnd_title.c_str(),
        WS_OVERLAPPEDWINDOW, 120, 120, 1020, 680,
        nullptr, nullptr, wc.hInstance, nullptr);

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    ApplyTheme();

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    AppState state;
    state.LoadPreviousDebugLog();
    if (killed_on_launch > 0) {
        state.AddLog("[+] Launch terminator: closed " + std::to_string(killed_on_launch) +
                     " Steam / EAC / ROB RUN process(es).");
    }
    state.elevated = aegis::spoofer::is_elevated();
    if (state.elevated && aegis::spoofer::has_incomplete_spoof_recovery()) {
        bool recovered = aegis::spoofer::restore_all_backups();
        state.status_banner = recovered
            ? "Recovered from incomplete spoof shutdown (restored backup)"
            : "Detected incomplete spoof; attempted backup recovery";
        state.logs.push_back(recovered
            ? "[Recovery] Incomplete spoof detected from previous crash/reboot — restored pre-spoof backup."
            : "[Recovery] Incomplete spoof detected — partial backup restore completed.");
    }
    StartRefreshHwids(state);
    state.audit_entries = aegis::spoofer::audit_ban_vectors();

    bool opt_clean_tpm = false;
    bool opt_clean_winid = true;
    bool opt_clean_wmi = true;
    bool opt_clean_journal = false;
    bool discord_gate_passed = false;
    aegis::spoofer::SpoofOptions spoof_opts;

    bool done = false;
    while (!done) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;

        if (!g_pd3dDevice) {
            if (CreateDeviceD3D(hwnd)) {
                ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);
            } else {
                Sleep(250);
                continue;
            }
        }

        if (g_ResizeWidth != 0 && g_ResizeHeight != 0) {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_ResizeWidth = g_ResizeHeight = 0;
            CreateRenderTarget();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        const ImGuiViewport* vp = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(vp->Pos);
        ImGui::SetNextWindowSize(vp->Size);
        ImGui::Begin("NyxoriaRoot", nullptr,
                     ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoBringToFrontOnFocus);

        if (!discord_gate_passed) {
            ImGui::OpenPopup("Welcome to Nyxoria");
        }
        ImGui::SetNextWindowPos(vp->GetCenter(), ImGuiCond_Always, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSize(ImVec2(480, 0), ImGuiCond_Always);
        if (ImGui::BeginPopupModal("Welcome to Nyxoria", nullptr,
                ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse)) {
            ImGui::Spacing();
            ImGui::TextColored(ImVec4(0.24f, 0.86f, 0.80f, 1.0f), "NYXORIA SPOOFER");
            ImGui::Separator();
            ImGui::Spacing();
            ImGui::TextWrapped("Join our Discord community to unlock and continue to the Nyxoria interface.");
            ImGui::Spacing();
            ImGui::TextColored(ImVec4(0.56f, 0.62f, 0.96f, 1.0f), "https://discord.gg/sJKxwBSDuQ");
            ImGui::Spacing();
            ImGui::Spacing();
            if (ImGui::Button("Open Discord & Enter Nyxoria", ImVec2(-1.0f, 40.0f))) {
                ShellExecuteW(nullptr, L"open", L"https://discord.gg/sJKxwBSDuQ", nullptr, nullptr, SW_SHOWNORMAL);
                discord_gate_passed = true;
                ImGui::CloseCurrentPopup();
            }
            ImGui::Spacing();
            ImGui::EndPopup();
        }

        if (!discord_gate_passed) ImGui::BeginDisabled();

        // Top Navigation Bar
        ImGui::BeginChild("TopBar", ImVec2(0, 60), true);
        ImGui::SetCursorPosY(16.0f);
        ImGui::TextColored(ImVec4(0.24f, 0.86f, 0.80f, 1.0f), "NYXORIA");
        ImGui::SameLine(0, 22);

        auto NavButton = [&](const char* label, int tab) {
            bool active = (state.active_tab == tab);
            if (!active) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.11f, 0.14f, 0.21f, 1.0f));
            if (ImGui::Button(label, ImVec2(108, 32))) state.active_tab = tab;
            if (!active) ImGui::PopStyleColor();
            ImGui::SameLine();
        };
        NavButton("Dashboard", 0);
        NavButton("Spoofer", 1);
        NavButton("Cleaner", 2);
        NavButton("Leak Scanner", 4);
        NavButton("Activity Log", 3);

        const float admin_x = (std::max)(ImGui::GetCursorPosX() + 12.0f, ImGui::GetWindowWidth() - 165.0f);
        ImGui::SetCursorPosX(admin_x);
        ImGui::TextColored(
            state.elevated ? ImVec4(0.24f, 0.88f, 0.58f, 1.0f) : ImVec4(0.95f, 0.40f, 0.42f, 1.0f),
            state.elevated ? "ADMIN: ELEVATED" : "ADMIN: REQUIRED");
        ImGui::EndChild();

        // Status Banner Card
        ImGui::BeginChild("StatusBar", ImVec2(0, 38), true);
        ImGui::SetCursorPosY(9.0f);
        {
            std::lock_guard<std::mutex> lock(state.mtx);
            ImGui::TextColored(
                state.last_ok ? ImVec4(0.68f, 0.84f, 0.96f, 1.0f) : ImVec4(0.96f, 0.44f, 0.46f, 1.0f),
                "Status: %s", state.status_banner.c_str());
        }
        ImGui::EndChild();

        ImGui::BeginChild("MainBody", ImVec2(0, 0), true);
        const bool is_busy = state.busy.load();

        if (state.active_tab == 0) {
            if (is_busy) ImGui::BeginDisabled();
            if (ImGui::Button("Refresh Hardware Snapshot", ImVec2(220, 34))) {
                StartRefreshHwids(state);
    state.audit_entries = aegis::spoofer::audit_ban_vectors();
            }
            if (is_busy) ImGui::EndDisabled();

            ImGui::Spacing();
            std::lock_guard<std::mutex> lock(state.mtx);
            if (ImGui::BeginTable("HwidTable", 4,
                                  ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY,
                                  ImVec2(0, ImGui::GetContentRegionAvail().y * 0.65f))) {
                ImGui::TableSetupColumn("Identifier", ImGuiTableColumnFlags_WidthFixed, 190.0f);
                ImGui::TableSetupColumn("Before / Current", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("After", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 90.0f);
                ImGui::TableHeadersRow();

                for (const auto& row : state.hwids) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(row.name.c_str());
                    ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(row.before.c_str());
                    ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(row.after.empty() ? "-" : row.after.c_str());
                    ImGui::TableSetColumnIndex(3);
                    if (row.after.empty()) {
                        ImGui::TextDisabled("Scanned");
                    } else if (row.changed) {
                        ImGui::TextColored(ImVec4(0.25f, 0.88f, 0.55f, 1.0f), "Spoofed");
                    } else {
                        ImGui::TextColored(ImVec4(0.90f, 0.72f, 0.30f, 1.0f), "Unchanged");
                    }
                }
                ImGui::EndTable();
            }

            ImGui::Spacing();
            ImGui::TextColored(ImVec4(0.18f, 0.84f, 0.78f, 1.0f), "Surface Integrity Check");
            ImGui::BeginChild("SurfaceBox", ImVec2(0, 0), true);
            for (const auto& s : state.surface_report) {
                ImGui::TextUnformatted(s.c_str());
            }
            ImGui::EndChild();
        } else if (state.active_tab == 1) {
            ImGui::TextWrapped(
                "Runs the granular kernel + usermode spoof & cleaner pipeline: Disk filter, synced SMBIOS/Registry, "
                "Volume serials, MAC override, multi-GPU VideoID/VBIOS/EDID, OS/32-bit telemetry parity, PnP/HardwareConfig, "
                "ROB RUN + EAC/EOS trace wipe, Steam login/ssfn clean, and forensic/network flush. TPM stays untouched by default.");
            ImGui::Spacing();
            ImGui::Checkbox("Permanent Mode (Auto-Apply Boot SSD & SMBIOS on Startup)", &spoof_opts.permanent_mode);
            ImGui::SameLine(0, 20);
            ImGui::Checkbox("Rotate identity (new HWID)", &spoof_opts.rotate_identity);
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Off: reuse the stored hardware identity so the machine keeps one\n"
                                 "fingerprint across runs and reboots. On: draw a brand-new identity\n"
                                 "for this run (this is the only way the profile changes).");
            ImGui::SameLine(0, 20);
            if (ImGui::Button("Select All Safe")) {
                spoof_opts.spoof_disk = true;
                spoof_opts.spoof_smbios = true;
                spoof_opts.spoof_volume = true;
                spoof_opts.spoof_mac = true;
                spoof_opts.spoof_gpu_edid = true;
                spoof_opts.spoof_os_wmi = true;
                spoof_opts.spoof_pnp_parity = true;
                spoof_opts.clean_game_traces = true;
                spoof_opts.clean_steam_auth = true;
                spoof_opts.clean_forensics_net = true;
                spoof_opts.touch_tpm = false;
            }
            ImGui::SameLine();
            if (ImGui::Button("Reset Defaults")) {
                spoof_opts = aegis::spoofer::SpoofOptions{};
            }
            ImGui::Spacing();

            if (ImGui::BeginTable("SpoofOptsTable", 2, ImGuiTableFlags_SizingStretchSame)) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::Checkbox("Spoof Disk Serials (WDM Filter)", &spoof_opts.spoof_disk);
                ImGui::Checkbox("Spoof SMBIOS + Sync BIOS Registry", &spoof_opts.spoof_smbios);
                ImGui::Checkbox("Spoof Volume Serials (Fixed Drives)", &spoof_opts.spoof_volume);
                ImGui::Checkbox("Randomize Physical MAC Addresses", &spoof_opts.spoof_mac);
                ImGui::Checkbox("Spoof GPU VideoID / VBIOS / EDID", &spoof_opts.spoof_gpu_edid);
                ImGui::Checkbox("Spoof OS / WMI / WOW6432 / SQM / AdID", &spoof_opts.spoof_os_wmi);

                ImGui::TableSetColumnIndex(1);
                ImGui::Checkbox("Clean HardwareConfig / PnP / Mounted", &spoof_opts.spoof_pnp_parity);
                ImGui::Checkbox("Clean ROB RUN / EAC / EOS / Kefir / Sentry", &spoof_opts.clean_game_traces);
                ImGui::Checkbox("Clean Steam Auth (loginusers / ssfn / logs)", &spoof_opts.clean_steam_auth);
                ImGui::Checkbox("Clean Forensics / Net / USN / EventLogs", &spoof_opts.clean_forensics_net);
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.95f, 0.55f, 0.35f, 1.0f));
                ImGui::Checkbox("Touch TPM WMI & EAC Key (OFF = Safe if TPM Off)", &spoof_opts.touch_tpm);
                ImGui::PopStyleColor();
                ImGui::EndTable();
            }

            ImGui::Spacing();
            if (is_busy) ImGui::BeginDisabled();
            if (ImGui::Button("Run Full Spoof", ImVec2(220, 40))) {
                StartFullSpoof(state, spoof_opts);
            }
            ImGui::SameLine();
            if (ImGui::Button("Disable Boot Persistence", ImVec2(200, 40))) {
                bool ok = aegis::spoofer::disable_boot_persistence();
                std::lock_guard<std::mutex> lock(state.mtx);
                state.status_banner = ok ? "Boot persistence disabled" : "No active boot persistence task found";
                state.last_ok = true;
                state.logs.push_back(ok ? "[+] Boot persistence task removed; stored identity kept for future runs."
                                        : "[*] No boot persistence task was active.");
            }
            ImGui::SameLine();
            if (ImGui::Button("Restore Backup (Revert All)", ImVec2(220, 40))) {
                bool ok = aegis::spoofer::restore_all_backups();
                std::lock_guard<std::mutex> lock(state.mtx);
                state.status_banner = ok ? "Pre-spoof backup restored" : "Restore attempted (no full backup file found)";
                state.last_ok = ok;
                state.logs.push_back(ok ? "[+] All backed-up registry keys, MAC, GPU, EDID & boot persistence reverted."
                                        : "[!] Journaled values reverted; binary backup file was not found.");
            }
            if (is_busy) ImGui::EndDisabled();
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            std::lock_guard<std::mutex> lock(state.mtx);
            ImGui::BeginChild("SpoofLogs", ImVec2(0, 0), true);
            for (const auto& line : state.logs) {
                ImGui::TextUnformatted(line.c_str());
            }
            if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f)
                ImGui::SetScrollHereY(1.0f);
            ImGui::EndChild();
        } else if (state.active_tab == 2) {
            ImGui::TextWrapped("Run standalone trace, cache, and Windows telemetry/identity cleanup without full driver mapping.");
            ImGui::Spacing();
            ImGui::Checkbox("Clean TPM Endorsement Registry", &opt_clean_tpm);
            ImGui::Checkbox("Rotate Windows Cryptography / MachineGuid", &opt_clean_winid);
            ImGui::Checkbox("Rotate WMI Hardware Identity", &opt_clean_wmi);
            ImGui::Checkbox("Evict Persistent EAC TPM Quote Key", &opt_clean_journal);
            ImGui::Spacing();
            if (is_busy) ImGui::BeginDisabled();
            if (ImGui::Button("Clean Selected Traces", ImVec2(220, 38))) {
                StartTraceClean(state, opt_clean_tpm, opt_clean_winid, opt_clean_wmi, opt_clean_journal);
            }
            ImGui::SameLine();
            if (ImGui::Button("Run Deep Cleaner", ImVec2(240, 38))) {
                StartDeepClean(state, opt_clean_tpm, opt_clean_winid, opt_clean_wmi, opt_clean_journal);
            }
            if (is_busy) ImGui::EndDisabled();
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            std::lock_guard<std::mutex> lock(state.mtx);
            ImGui::BeginChild("CleanerLogs", ImVec2(0, 0), true);
            for (const auto& line : state.logs) {
                ImGui::TextUnformatted(line.c_str());
            }
            if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f)
                ImGui::SetScrollHereY(1.0f);
            ImGui::EndChild();
        } else if (state.active_tab == 4) {
            ImGui::TextWrapped(
                "Audits every live surface ROB RUN (WindowsHardwareApi / UnityPlayer / DevToDev / Sentry), "
                "EOSSDK, and EasyAntiCheat_EOS read to identify banned machines: CPUID vs Registry, SMBIOS vs BIOS, "
                "Disk multi-IOCTL & USBSTOR, TPM WMI safety, MAC / Bluetooth PAN, 32-bit telemetry parity, leftovers, "
                "and legacy kernel devices.");
            ImGui::Spacing();
            if (is_busy) ImGui::BeginDisabled();
            if (ImGui::Button("Scan Ban Vectors & Probes", ImVec2(240, 36))) {
                StartAuditScan(state);
            }
            if (is_busy) ImGui::EndDisabled();
            ImGui::Spacing();

            std::lock_guard<std::mutex> lock(state.mtx);
            if (ImGui::BeginTable("LeakTable", 5,
                                  ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
                                  ImVec2(0, 0))) {
                ImGui::TableSetupColumn("Category", ImGuiTableColumnFlags_WidthFixed, 145.0f);
                ImGui::TableSetupColumn("What Game / EAC Grabs", ImGuiTableColumnFlags_WidthFixed, 230.0f);
                ImGui::TableSetupColumn("Live Observed Value", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 70.0f);
                ImGui::TableSetupColumn("Fix / Action", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();

                for (const auto& row : state.audit_entries) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(row.category.c_str());
                    ImGui::TableSetColumnIndex(1); ImGui::TextWrapped("%s", row.probe.c_str());
                    ImGui::TableSetColumnIndex(2); ImGui::TextWrapped("%s", row.value.c_str());
                    ImGui::TableSetColumnIndex(3);
                    if (row.status == "OK") {
                        ImGui::TextColored(ImVec4(0.25f, 0.88f, 0.55f, 1.0f), "OK");
                    } else if (row.status == "WARN") {
                        ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.25f, 1.0f), "WARN");
                    } else {
                        ImGui::TextColored(ImVec4(0.95f, 0.35f, 0.35f, 1.0f), "LEAK");
                    }
                    ImGui::TableSetColumnIndex(4); ImGui::TextWrapped("%s", row.remediation.c_str());
                }
                ImGui::EndTable();
            }
        } else if (state.active_tab == 3) {
            static bool errors_only = false;
            static bool auto_scroll = true;
            if (ImGui::Button("Copy Logs")) {
                std::lock_guard<std::mutex> lock(state.mtx);
                std::string all;
                for (const auto& l : state.logs) { all += l; all += "\n"; }
                ImGui::SetClipboardText(all.c_str());
            }
            ImGui::SameLine();
            if (ImGui::Button("Clear Logs")) {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.logs.clear();
            }
            ImGui::SameLine();
            if (ImGui::Button("Open Log File")) {
                ShellExecuteW(nullptr, L"open", AppState::DebugLogPath().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            ImGui::SameLine();
            ImGui::Checkbox("Errors / Warnings Only", &errors_only);
            ImGui::SameLine();
            ImGui::Checkbox("Auto-scroll", &auto_scroll);
            ImGui::Spacing();
            std::lock_guard<std::mutex> lock(state.mtx);
            ImGui::BeginChild("AllLogs", ImVec2(0, 0), true);
            for (const auto& line : state.logs) {
                const bool is_err = (line.find("[!]") != std::string::npos ||
                                     line.find("[-]") != std::string::npos ||
                                     line.find("Exception") != std::string::npos ||
                                     line.find("Failed") != std::string::npos ||
                                     line.find("failed") != std::string::npos ||
                                     line.find("error") != std::string::npos);
                if (errors_only && !is_err) continue;
                const bool is_ok = (line.find("[+]") != std::string::npos);
                ImVec4 col = is_err ? ImVec4(0.95f, 0.35f, 0.35f, 1.0f)
                                    : (is_ok ? ImVec4(0.28f, 0.88f, 0.56f, 1.0f)
                                             : ImVec4(0.82f, 0.86f, 0.94f, 1.0f));
                ImGui::PushStyleColor(ImGuiCol_Text, col);
                ImGui::TextWrapped("%s", line.c_str());
                ImGui::PopStyleColor();
            }
            if (auto_scroll && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f) {
                ImGui::SetScrollHereY(1.0f);
            }
            ImGui::EndChild();
        }

        ImGui::EndChild();
        if (!discord_gate_passed) ImGui::EndDisabled();
        ImGui::End();

        ImGui::Render();
        const float clear_color[4] = {0.06f, 0.08f, 0.11f, 1.00f};
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        HRESULT hr = g_pSwapChain->Present(1, 0);
        if (hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET) {
            ImGui_ImplDX11_Shutdown();
            CleanupDeviceD3D();
            bool recreated = false;
            for (int attempt = 0; attempt < 24 && !recreated; ++attempt) {
                Sleep(250);
                if (CreateDeviceD3D(hwnd)) {
                    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);
                    recreated = true;
                }
            }
            if (!recreated) {
                Sleep(100);
            }
        }
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupDeviceD3D();
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    if (is_child_run) {
        wchar_t self_path[MAX_PATH]{};
        if (GetModuleFileNameW(nullptr, self_path, MAX_PATH)) {
            MoveFileExW(self_path, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
            std::wstring cmd = L"cmd.exe /C ping 127.0.0.1 -n 2 > nul & del /f /q \"" + std::wstring(self_path) + L"\"";
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
    return 0;
}
