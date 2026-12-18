@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0"

:: ---------------------------------------------------------------------------
:: Toolchain detection (vcvars64.bat is broken on some BuildTools installs,
:: so paths are resolved directly and used for both user and kernel builds).
:: ---------------------------------------------------------------------------
set "PFX86=%ProgramFiles(x86)%"
set "MSVC_ROOT=%PFX86%\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC"
set "MSVC_DIR="
for /f "delims=" %%V in ('dir /b /ad /o-n "%MSVC_ROOT%" 2^>nul') do (
    if not defined MSVC_DIR if exist "%MSVC_ROOT%\%%V\bin\Hostx64\x64\cl.exe" set "MSVC_DIR=%MSVC_ROOT%\%%V"
)
if not defined MSVC_DIR set "MSVC_DIR=%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC"

set "WINSDK_DIR=%PFX86%\Windows Kits\10"
set "WINSDK_VER="
for /f "delims=" %%K in ('dir /b /ad /o-n "%WINSDK_DIR%\Include\10.*" 2^>nul') do (
    if not defined WINSDK_VER if exist "%WINSDK_DIR%\Include\%%K\um\Windows.h" set "WINSDK_VER=%%K"
)

if not exist "%MSVC_DIR%\bin\Hostx64\x64\cl.exe" (
    echo [ERROR] MSVC x64 toolset not found. Install VS 2022 Build Tools with "Desktop development with C++".
    exit /b 1
)
if not defined WINSDK_VER (
    echo [ERROR] Windows SDK not found.
    exit /b 1
)

set "PATH=%MSVC_DIR%\bin\Hostx64\x64;%WINSDK_DIR%\bin\%WINSDK_VER%\x64;%PATH%"
set "INCLUDE=%MSVC_DIR%\include;%WINSDK_DIR%\Include\%WINSDK_VER%\ucrt;%WINSDK_DIR%\Include\%WINSDK_VER%\um;%WINSDK_DIR%\Include\%WINSDK_VER%\shared;%WINSDK_DIR%\Include\%WINSDK_VER%\winrt"
set "LIB=%MSVC_DIR%\lib\x64;%WINSDK_DIR%\Lib\%WINSDK_VER%\ucrt\x64;%WINSDK_DIR%\Lib\%WINSDK_VER%\um\x64"
set "VCToolsInstallDir=%MSVC_DIR%\"

where cl.exe >nul 2>&1
if errorlevel 1 (
    echo [ERROR] cl.exe not on PATH after toolchain setup.
    exit /b 1
)

if not exist "build\obj" mkdir "build\obj"
if not exist "build\mapper" mkdir "build\mapper"
if not exist "build\verify" mkdir "build\verify"

:: ---------------------------------------------------------------------------
:: Resources
:: ---------------------------------------------------------------------------
echo [*] Compiling resources...
if exist "vmx86.sys" (
    rc.exe /nologo /fo "build\resources.res" "resources\resources.rc"
    if errorlevel 1 exit /b 1
) else (
    if not exist "build\resources.res" (
        echo [ERROR] Missing vmx86.sys and build\resources.res.
        exit /b 1
    )
    echo [!] vmx86.sys not in root; reusing existing build\resources.res
)

:: ---------------------------------------------------------------------------
:: Kernel driver
:: ---------------------------------------------------------------------------
echo [*] Building kernel StorFilter.sys and embedding blob...
if not exist "%WINSDK_DIR%\Include\%WINSDK_VER%\km\ntddk.h" (
    echo [ERROR] Kernel headers not found.
    exit /b 1
)

cl.exe /nologo /c /kernel /O2 /GS- /W3 /D_AMD64_ /D_WIN64 ^
    /I"%WINSDK_DIR%\Include\%WINSDK_VER%\km" ^
    /I"%WINSDK_DIR%\Include\%WINSDK_VER%\km\crt" ^
    /I"%WINSDK_DIR%\Include\%WINSDK_VER%\shared" ^
    /I"%MSVC_DIR%\include" ^
    /Fo"build\disk_filter.obj" "src\driver\disk_filter.c"
if errorlevel 1 exit /b 1

link.exe /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /DEBUG:NONE ^
    /OUT:"build\StorFilter.sys" "build\disk_filter.obj" "%WINSDK_DIR%\Lib\%WINSDK_VER%\km\x64\ntoskrnl.lib"
if errorlevel 1 exit /b 1

cl.exe /nologo /O2 /EHsc /MT /Fe"build\bin2h.exe" /Fo"build\bin2h.obj" "tools\bin2h.cpp"
if errorlevel 1 exit /b 1
build\bin2h.exe "build\StorFilter.sys" "build\driver_blob_gen.h"
if errorlevel 1 exit /b 1

set "COMMON_FLAGS=/nologo /c /O2 /EHsc /std:c++20 /MT /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /W3"
set "MAPPER_INC=/Isrc /Ivendor\SinMapper\SinMapper\SinMapper"
set "APP_INC=/Ibuild /Isrc /Ivendor\fav\usermode /Ivendor\imgui /Ivendor\imgui\backends /Ivendor\sweeper"

:: ---------------------------------------------------------------------------
:: SinMapper
:: ---------------------------------------------------------------------------
echo [*] Compiling SinMapper objects...
cl.exe %COMMON_FLAGS% %MAPPER_INC% /Fo"build\mapper\\" ^
    "src\sin_mapper.cpp" ^
    "vendor\SinMapper\SinMapper\SinMapper\drv_image\drv_image.cpp" ^
    "vendor\SinMapper\SinMapper\SinMapper\vdm_ctx\vdm_ctx.cpp"
if errorlevel 1 exit /b 1

:: ---------------------------------------------------------------------------
:: Application
:: ---------------------------------------------------------------------------
echo [*] Compiling application, usermode, sweeper, and ImGui objects...
cl.exe %COMMON_FLAGS% /DUNICODE /D_UNICODE %APP_INC% /Fo"build\obj\\" ^
    "src\main.cpp" ^
    "src\pdb_resolver.cpp" ^
    "src\sin_bridge.cpp" ^
    "src\spoofer.cpp" ^
    "vendor\fav\usermode\driver_client.cpp" ^
    "vendor\fav\usermode\identity.cpp" ^
    "vendor\fav\usermode\journal.cpp" ^
    "vendor\fav\usermode\mac.cpp" ^
    "vendor\fav\usermode\sentry.cpp" ^
    "vendor\fav\usermode\surfaces.cpp" ^
    "vendor\fav\usermode\tpm.cpp" ^
    "vendor\fav\usermode\traces.cpp" ^
    "vendor\fav\usermode\volume.cpp" ^
    "vendor\fav\usermode\winid.cpp" ^
    "vendor\fav\usermode\wmi.cpp" ^
    "vendor\imgui\imgui.cpp" ^
    "vendor\imgui\imgui_draw.cpp" ^
    "vendor\imgui\imgui_tables.cpp" ^
    "vendor\imgui\imgui_widgets.cpp" ^
    "vendor\imgui\backends\imgui_impl_dx11.cpp" ^
    "vendor\imgui\backends\imgui_impl_win32.cpp" ^
    "vendor\sweeper\registry.cpp" ^
    "vendor\sweeper\wmic.cpp"
if errorlevel 1 exit /b 1

echo [*] Linking build\NyxoriaSpoofer.exe...
link.exe /nologo /SUBSYSTEM:WINDOWS /MANIFEST:NO /OUT:"build\NyxoriaSpoofer.exe" ^
    build\obj\*.obj ^
    build\mapper\*.obj ^
    build\resources.res ^
    d3d11.lib dxgi.lib user32.lib gdi32.lib shell32.lib ole32.lib ^
    advapi32.lib bcrypt.lib ntdll.lib setupapi.lib cfgmgr32.lib uuid.lib ^
    iphlpapi.lib winhttp.lib tbs.lib ws2_32.lib
if errorlevel 1 exit /b 1

:: ---------------------------------------------------------------------------
:: Verifier (coherence audit + cross-path agreement)
:: ---------------------------------------------------------------------------
echo [*] Building build\VerifyIdentity.exe...
cl.exe %COMMON_FLAGS% /DUNICODE /D_UNICODE /Isrc /Ibuild /Fo"build\verify\\" ^
    "tools\verify_identity.cpp"
if errorlevel 1 exit /b 1

link.exe /nologo /SUBSYSTEM:CONSOLE /MANIFEST:NO /OUT:"build\VerifyIdentity.exe" ^
    build\verify\*.obj ^
    advapi32.lib iphlpapi.lib
if errorlevel 1 exit /b 1

echo [+] Build succeeded: build\NyxoriaSpoofer.exe
echo [+] Build succeeded: build\VerifyIdentity.exe
exit /b 0
