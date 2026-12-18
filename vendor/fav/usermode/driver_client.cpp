#include "usermode.h"
#include "driver_blob_gen.h"
#include <shellapi.h>
#include <cstdio>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

static std::wstring g_ActiveServiceName = SPOOFER_SERVICE_NAME;

bool IsElevated()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return false;

    TOKEN_ELEVATION el{};
    DWORD cb = sizeof(el);
    BOOL ok = GetTokenInformation(tok, TokenElevation, &el, cb, &cb);
    CloseHandle(tok);
    return ok && el.TokenIsElevated;
}

bool EnsureDriver(void)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return false;

    SC_HANDLE svc = OpenServiceW(scm, SPOOFER_SERVICE_NAME, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    bool ok = false;
    if (StartServiceW(svc, 0, nullptr))
        ok = true;
    else if (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING)
        ok = true;

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if (ok) {
        for (int i = 0; i < 40; i++) {
            Sleep(50);
            HANDLE h = CreateFileW(SPOOFER_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                   OPEN_EXISTING, 0, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                CloseHandle(h);
                break;
            }
        }
    }
    return ok;
}

static std::wstring ExeDirectory()
{
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);

    std::wstring p(buf);
    size_t slash = p.find_last_of(L"\\/");
    if (slash != std::wstring::npos)
        p.resize(slash);
    return p;
}

bool InstallDriver(DWORD &code, std::wstring &msg)
{
    code = 0;

    std::wstring dir = ExeDirectory();
    std::wstring candidates[] = {
        dir + L"\\StorFilter.sys",
        dir + L"\\drivers\\StorFilter.sys",
    };

    wchar_t sysDir[MAX_PATH]{};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring dst = std::wstring(sysDir) + L"\\drivers\\StorFilter.sys";

    // A loose .sys wins when present; otherwise write out the copy embedded
    // in this exe so the whole tool stays a single file.
    bool written = false;
    std::wstring src;
    for (const std::wstring &c : candidates) {
        if (GetFileAttributesW(c.c_str()) != INVALID_FILE_ATTRIBUTES) {
            src = c;
            break;
        }
    }

    if (!src.empty()) {
        written = CopyFileW(src.c_str(), dst.c_str(), FALSE) != FALSE;
        code = written ? 0 : GetLastError();
    } else if (g_driverSysSize > 0) {
        HANDLE f = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD wrote = 0;
            written = WriteFile(f, g_driverSys, static_cast<DWORD>(g_driverSysSize),
                                &wrote, nullptr) != FALSE && wrote == g_driverSysSize;
            code = written ? 0 : GetLastError();
            CloseHandle(f);
        } else {
            code = GetLastError();
        }
    } else {
        msg = L"driver binary is missing from this build";
        return false;
    }

    if (!written) {
        msg = L"could not write the driver into system32\\drivers";
        return false;
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        code = GetLastError();
        msg = L"open service manager failed";
        return false;
    }

    std::wstring svcName = SPOOFER_SERVICE_NAME;
    SC_HANDLE svc = CreateServiceW(scm, svcName.c_str(), svcName.c_str(),
                                   SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                   SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                   dst.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);

    if (!svc) {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, svcName.c_str(), SERVICE_ALL_ACCESS);
        } else if (e == ERROR_SERVICE_MARKED_FOR_DELETE) {
            svcName = std::wstring(SPOOFER_SERVICE_NAME) + L"_" + std::to_wstring(GetTickCount64() & 0xFFFF);
            svc = CreateServiceW(scm, svcName.c_str(), svcName.c_str(),
                                 SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                 SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                 dst.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        } else {
            code = e;
            msg = L"create service failed";
            CloseServiceHandle(scm);
            return false;
        }
    }

    if (!svc) {
        code = GetLastError();
        msg = L"open existing service failed";
        CloseServiceHandle(scm);
        return false;
    }

    g_ActiveServiceName = svcName;

    BOOL started = StartServiceW(svc, 0, nullptr);
    DWORD e = GetLastError();

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if (!started && e != ERROR_SERVICE_ALREADY_RUNNING) {
        code = e;
        msg = (e == 577)
                  ? L"Windows blocked the unsigned driver (577)"
                  : L"start service failed";
        return false;
    }

    msg = L"driver installed and running";
    return true;
}

bool EnableTestSigning(void)
{
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = L"bcdedit.exe";
    sei.lpParameters = L"/set testsigning on";
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei))
        return false;

    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 15000);
        CloseHandle(sei.hProcess);
    }

    // Secure Boot silently blocks this. Verify instead of claiming success.
    std::wstring bcd;
    if (!RunCommandCapture(L"bcdedit.exe", L"/v", bcd))
        return false;

    size_t p = bcd.find(L"testsigning");
    if (p == std::wstring::npos)
        return false;
    size_t e = bcd.find(L"\n", p);
    if (e == std::wstring::npos)
        e = bcd.size();
    return bcd.substr(p, e - p).find(L"Yes") != std::wstring::npos;
}

bool IsTestSigningOn(void)
{
    struct SCI {
        ULONG Length;
        ULONG CodeIntegrityOptions;
    } sci{ sizeof(SCI), 0 };

    using NtQuerySysInfoFn = LONG(NTAPI *)(ULONG, PVOID, ULONG, PULONG);
    auto pNtQuery = reinterpret_cast<NtQuerySysInfoFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (pNtQuery && pNtQuery(103 /*SystemCodeIntegrityInformation*/, &sci, sizeof(sci), nullptr) == 0)
        return (sci.CodeIntegrityOptions & 0x02 /*CODEINTEGRITY_OPTION_TESTSIGN*/) != 0;

    std::wstring out;
    if (!RunCommandCapture(L"bcdedit.exe", L"/v", out))
        return false;
    size_t p = out.find(L"testsigning");
    if (p == std::wstring::npos)
        return false;
    size_t e = out.find(L"\n", p);
    if (e == std::wstring::npos)
        e = out.size();
    return out.substr(p, e - p).find(L"Yes") != std::wstring::npos;
}

static bool RunBcdEdit(const wchar_t *args)
{
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = L"bcdedit.exe";
    sei.lpParameters = args;
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei))
        return false;
    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 15000);
        CloseHandle(sei.hProcess);
    }
    return true;
}

bool DisableTestSigning(void)
{
    bool ok = RunBcdEdit(L"/set testsigning off");
    ok &= RunBcdEdit(L"/set nointegritychecks off");
    return ok && !IsTestSigningOn();
}

bool RemoveDriverService(void)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return false;

    SC_HANDLE svc = OpenServiceW(scm, SPOOFER_SERVICE_NAME,
                                 SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (svc) {
        SERVICE_STATUS st{};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);

    wchar_t sysDir[MAX_PATH]{};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring path = std::wstring(sysDir) + L"\\drivers\\StorFilter.sys";
    DeleteFileW(path.c_str());
    return true;
}

bool CleanupDriverTraces(void)
{
    // Mark the service for deletion without stopping it so the in-memory
    // disk/volume filter stays active until reboot, then remove or schedule
    // removal of the .sys file on disk.
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, g_ActiveServiceName.c_str(), DELETE);
        if (svc) {
            DeleteService(svc);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }

    wchar_t sysDir[MAX_PATH]{};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring path = std::wstring(sysDir) + L"\\drivers\\StorFilter.sys";
    if (!DeleteFileW(path.c_str()))
        MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    return true;
}

bool SetDriverAutoStart(bool autoStart)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return false;

    SC_HANDLE svc = OpenServiceW(scm, SPOOFER_SERVICE_NAME, SERVICE_CHANGE_CONFIG);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    BOOL ok = ChangeServiceConfigW(
        svc, SERVICE_NO_CHANGE,
        autoStart ? SERVICE_AUTO_START : SERVICE_DEMAND_START,
        SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

static bool RegSetTextW(HKEY root, const wchar_t *sub, const wchar_t *name, const wchar_t *value)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS)
        return false;

    LSTATUS st = RegSetValueExW(key, name, 0, REG_SZ,
                                reinterpret_cast<const BYTE *>(value),
                                static_cast<DWORD>((wcslen(value) + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return st == ERROR_SUCCESS;
}

bool WriteIdentityRegistry(const SPOOF_PROFILE &p)
{
    wchar_t buf[SPOOF_STR_LEN + 1];
    bool ok = true;
    int written = 0;

    const wchar_t *bios = L"HARDWARE\\DESCRIPTION\\System\\BIOS";

    if (p.SmbiosSystemSerial[0]) {
        for (size_t i = 0; i < SPOOF_STR_LEN; i++)
            buf[i] = static_cast<wchar_t>(static_cast<unsigned char>(p.SmbiosSystemSerial[i]));
        buf[SPOOF_STR_LEN] = 0;
        if (RegSetTextW(HKEY_LOCAL_MACHINE, bios, L"SystemSerialNumber", buf))
            written++;
    }
    if (p.SmbiosBaseboardSerial[0]) {
        for (size_t i = 0; i < SPOOF_STR_LEN; i++)
            buf[i] = static_cast<wchar_t>(static_cast<unsigned char>(p.SmbiosBaseboardSerial[i]));
        buf[SPOOF_STR_LEN] = 0;
        if (RegSetTextW(HKEY_LOCAL_MACHINE, bios, L"BaseBoardSerialNumber", buf))
            written++;
    }
    if (p.SmbiosChassisSerial[0]) {
        for (size_t i = 0; i < SPOOF_STR_LEN; i++)
            buf[i] = static_cast<wchar_t>(static_cast<unsigned char>(p.SmbiosChassisSerial[i]));
        buf[SPOOF_STR_LEN] = 0;
        if (RegSetTextW(HKEY_LOCAL_MACHINE, bios, L"ChassisSerialNumber", buf))
            written++;
    }
    if (p.MachineGuid[0]) {
        ok &= RegSetTextW(HKEY_LOCAL_MACHINE,
                          L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", p.MachineGuid);
        written++;
    }
    if (p.ProductId[0]) {
        ok &= RegSetTextW(HKEY_LOCAL_MACHINE,
                          L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId", p.ProductId);
        written++;
    }
    return ok && written > 0;
}

bool RunCommandCapture(const wchar_t *exe, const wchar_t *args, std::wstring &out)
{
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0))
        return false;

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    PROCESS_INFORMATION pi{};
    std::wstring cmd = std::wstring(exe) + L" " + args;
    std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back(0);

    BOOL started = CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(hWrite);
    if (!started) {
        CloseHandle(hRead);
        return false;
    }

    std::string bytes;
    char chunk[1024];
    DWORD got = 0;
    while (ReadFile(hRead, chunk, sizeof(chunk), &got, nullptr) && got > 0)
        bytes.append(chunk, got);
    CloseHandle(hRead);
    WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    out.clear();
    for (unsigned char c : bytes)
        out.push_back(static_cast<wchar_t>(c));
    return true;
}

bool AddFolderExclusion(void)
{
    std::wstring dir = ExeDirectory();
    std::wstring cmd = L"-NoProfile -Command Add-MpPreference -ExclusionPath '" +
                       dir + L"'";
    std::wstring out;
    return RunCommandCapture(L"powershell.exe", cmd.c_str(), out);
}

bool OpenSpooferDeviceOnly(HANDLE &out, DWORD &err)
{
    err = 0;
    out = CreateFileW(SPOOFER_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                      OPEN_EXISTING, 0, nullptr);
    if (out == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        return false;
    }
    return true;
}

void GetEmbeddedDriverBytes(const unsigned char *&outPtr, size_t &outSize)
{
    outPtr = g_driverSys;
    outSize = g_driverSysSize;
}

bool OpenSpoofer(HANDLE &out, DWORD &err)
{
    auto tryOpen = []() -> HANDLE {
        return CreateFileW(SPOOFER_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    };

    HANDLE h = tryOpen();
    if (h == INVALID_HANDLE_VALUE) {
        EnsureDriver();
        h = tryOpen();
    }
    if (h == INVALID_HANDLE_VALUE) {
        // First run on a fresh machine: register the service ourselves.
        DWORD code = 0;
        std::wstring msg;
        InstallDriver(code, msg);
        h = tryOpen();
    }
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        return false;
    }
    out = h;
    return true;
}

bool SendProfile(HANDLE dev, const SPOOF_PROFILE &p)
{
    DWORD bytes = 0;
    return DeviceIoControl(dev, IOCTL_SPOOF_APPLY,
                           const_cast<PSPOOF_PROFILE>(&p), sizeof(p),
                           nullptr, 0u, &bytes, nullptr) != FALSE;
}

bool QueryProfile(HANDLE dev, SPOOF_PROFILE &p)
{
    DWORD bytes = 0;
    memset(&p, 0, sizeof(p));
    return DeviceIoControl(dev, IOCTL_SPOOF_STATE,
                           nullptr, 0u, &p, sizeof(p), &bytes, nullptr) != FALSE;
}

bool ClearProfile(HANDLE dev)
{
    DWORD bytes = 0;
    return DeviceIoControl(dev, IOCTL_SPOOF_CLEAR,
                           nullptr, 0u, nullptr, 0u, &bytes, nullptr) != FALSE;
}
