#Requires -RunAsAdministrator
# NyxCleaner — runtime companion for PublicSpoofer
# Mirrors every gap identified in EAC_Complete_Spoofing_Guide.md
# Pure usermode admin; no driver load. Run AFTER PublicSpoofer.exe (or standalone).

$ErrorActionPreference='SilentlyContinue'
function W([string]$s,[ConsoleColor]$c='Gray'){Write-Host $s -ForegroundColor $c}
function OK($s){W "[+] $s" Green}
function BAD($s){W "[-] $s" Red}
function NFO($s){W "[*] $s" Cyan}

# ---------- Monitor EDID (guide §1.4 / gap #9) ----------
function Spoof-EDID {
    NFO 'Patching monitor EDID (serial + checksum)'
    $root='HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY'
    Get-ChildItem $root -EA 0 | ForEach-Object {
        Get-ChildItem $_.PSPath -EA 0 | ForEach-Object {
            $dp = Join-Path $_.PSPath 'Device Parameters'
            $e = (Get-ItemProperty $dp -Name EDID -EA 0).EDID
            if($e -is [byte[]] -and $e.Length -ge 128 -and
               $e[0] -eq 0x00 -and $e[1] -eq 0xFF -and $e[2] -eq 0xFF -and $e[3] -eq 0xFF -and
               $e[4] -eq 0xFF -and $e[5] -eq 0xFF -and $e[6] -eq 0xFF -and $e[7] -eq 0x00){
                $rng = [byte[]](1..4 | %{Get-Random -Min 0 -Max 256})
                $e[12]=$rng[0];$e[13]=$rng[1];$e[14]=$rng[2];$e[15]=$rng[3]
                # descriptor serial blocks (tag 0xFF)
                foreach($off in 54,72,90,108){
                    if($e[$off] -eq 0 -and $e[$off+1] -eq 0 -and $e[$off+2] -eq 0 -and $e[$off+3] -eq 0xFF){
                        $sn = "SN{0:D10}" -f (Get-Random -Max 9999999999)
                        for($i=0;$i -lt 13;$i++){ $e[$off+5+$i]=[byte][char]$sn[$i%$sn.Length] }
                    }
                }
                $s=0; for($i=0;$i -lt 127;$i++){ $s=($s+$e[$i]) -band 0xFF }
                $e[127]=[byte](((-$s)) -band 0xFF)
                if($e.Length -ge 256){
                    $es=0; for($i=128;$i -lt 255;$i++){ $es=($es+$e[$i]) -band 0xFF }
                    $e[255]=[byte](((-$es)) -band 0xFF)
                }
                Set-ItemProperty $dp -Name EDID -Value $e -Type Binary -Force -EA 0
                OK "EDID: $($_.PSChildName)"
            }
        }
    }
}

# ---------- OUI-matched MAC (guide §7.3) ----------
$OUI = @{
    Intel    = @('001B21','3C970E','A4BB6D','9CB6D0')
    Realtek  = @('00E04C','525400','BC5FF4')
    Broadcom = @('001018','C8B5B7','D03745')
    Atheros  = @('00037F','9CB6D0')
}
function Pick-OUI($desc){
    $d=$desc.ToLower()
    foreach($k in $OUI.Keys){ if($d -match $k.ToLower()){ return $OUI[$k] | Get-Random } }
    return ('B07D64','704D7B','509A4C' | Get-Random)
}
function Spoof-MAC {
    NFO 'Rotating MACs with vendor-matched OUIs'
    $cls='HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
    Get-ChildItem $cls -EA 0 | ?{ $_.PSChildName -match '^\d{4}$' } | ForEach-Object {
        $d=(Get-ItemProperty $_.PSPath -Name DriverDesc -EA 0).DriverDesc
        if(-not $d -or $d -match 'Virtual|WAN|Loopback|Tunnel|Kernel Debug'){return}
        $oui=Pick-OUI $d
        $tail = -join ((1..3) | %{'{0:X2}' -f (Get-Random -Max 256)})
        $mac=$oui+$tail
        Set-ItemProperty $_.PSPath -Name NetworkAddress -Value $mac -Force
        OK "$d -> $mac"
    }
    Get-NetAdapter | ?{ $_.Status -eq 'Up' } | %{ Restart-NetAdapter -Name $_.Name -Confirm:$false }
}

# ---------- ShimCache / AmCache / BAM / MUICache (guide §4.3, §5) ----------
function Clean-Forensics {
    NFO 'Clearing ShimCache (AppCompatCache)'
    Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache' `
        -Name AppCompatCache -Force -EA 0
    OK 'AppCompatCache cleared'

    $needles='loader','PublicSpoofer','spofniger','NyxSpoofer','NyxoriaSpoofer','kdmapper','nyxo','cheatengine'
    NFO 'Scrubbing BAM / DAM'
    foreach($rootPath in 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings','HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings','HKLM:\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings'){
        Get-ChildItem $rootPath -EA 0 | %{
            $sid=$_.PSPath
            (Get-Item $sid -EA 0).Property | %{
                $prop=$_
                foreach($n in $needles){ if($prop -match $n){ Remove-ItemProperty $sid -Name $prop -Force -EA 0; OK "BAM/DAM: $prop" } }
            }
        }
    }

    NFO 'Scrubbing MUICache'
    $mui='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
    (Get-Item $mui -EA 0).Property | %{
        $prop=$_
        foreach($n in $needles){ if($prop -match $n){ Remove-ItemProperty $mui -Name $prop -Force -EA 0; OK "MUI: $prop" } }
    }

    NFO 'Rotating Amcache.hve'
    $am="$env:SystemRoot\AppCompat\Programs\Amcache.hve"
    if(Test-Path $am){
        $bak="$am.bak-{0:yyyyMMddHHmmss}" -f (Get-Date)
        try {
            [System.IO.File]::Move($am,$bak)
            if(-not (Test-Path $am)){ OK "Amcache rotated -> $(Split-Path $bak -Leaf)" }
        } catch {
            Rename-Item $am $bak -Force -EA 0
        }
    }

    NFO 'Prefetch wipe'
    if(Test-Path "$env:SystemRoot\Prefetch"){
        'LOADER','PUBLICSPOOFER','SPOFNIGER','NYXSPOOFER','NYXORIASPOOFER','KDMAPPER','NYXO' | %{
            $n=$_
            Get-ChildItem "$env:SystemRoot\Prefetch\${n}*.pf" -EA 0 | Remove-Item -Force -EA 0
        }
    }
    OK 'Prefetch swept'

    NFO 'USN journal reset (fixed NTFS drives)'
    Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3 AND FileSystem='NTFS'" -EA 0 | %{
        $drv = $_.DeviceID
        if($drv){ fsutil usn deletejournal /d /n $drv 2>$null | Out-Null }
    }
    OK 'USN cleaned'

    NFO 'Jump lists / recents'
    Remove-Item "$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations\*" -Force -EA 0
    Remove-Item "$env:APPDATA\Microsoft\Windows\Recent\CustomDestinations\*"    -Force -EA 0
    Get-ChildItem "$env:APPDATA\Microsoft\Windows\Recent" -File -EA 0 | ?{
        $fn = $_.Name
        $null -ne ($needles | ?{ $fn -match $_ } | Select-Object -First 1)
    } | Remove-Item -Force -EA 0

    NFO 'Defender detection history'
    Remove-Item "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\*" -Recurse -Force -EA 0
    Remove-Item "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Store\*" -Recurse -Force -EA 0
    OK 'Defender history cleared'
}

# ---------- Virtual Wi-Fi Direct nuke (matches report vwifimp removal) ----------
function Remove-VWiFi {
    NFO 'Removing Microsoft Wi-Fi Direct virtual adapters'
    $cls='HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
    Get-ChildItem $cls -EA 0 | ?{ $_.PSChildName -match '^\d{4}$' } | %{
        $d=(Get-ItemProperty $_.PSPath -Name DriverDesc -EA 0).DriverDesc
        if($d -match 'Wi-Fi Direct Virtual'){ Remove-Item $_.PSPath -Recurse -Force; OK "Removed $($_.PSChildName)" }
    }
    pnputil /remove-device "ROOT\VWIFIMP\*" 2>$null | Out-Null
}

# ---------- Network cache wipe (preserves Wi-Fi profiles, Firewall rules, and active IP) ----------
function Wipe-Network {
    NFO 'Network cache wipe (DNS/ARP/NetBIOS/NLA signatures)'
    ipconfig /flushdns  2>$null | Out-Null; OK 'DNS flushed'
    arp -d *            2>$null | Out-Null; OK 'ARP purged'
    nbtstat -R          2>$null | Out-Null; nbtstat -RR 2>$null | Out-Null; OK 'NetBIOS purged'

    Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged\*' -Recurse -Force -EA 0
    Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\*'   -Recurse -Force -EA 0
    Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Nla\Cache\Intranet\*'   -Recurse -Force -EA 0
    OK 'NetworkList signatures / NLA cache cleared'

    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name TcpTimedWaitDelay -Value 30 -Type DWord -Force -EA 0
}

# ---------- EAC / game trace wipe (guide §6) ----------
function Wipe-EAC {
    NFO 'Deleting EAC caches'
    Remove-Item 'C:\ProgramData\EasyAntiCheat'              -Recurse -Force -EA 0
    Remove-Item "$env:LOCALAPPDATA\EasyAntiCheat"           -Recurse -Force -EA 0
    Remove-Item 'C:\ProgramData\EasyAntiCheat_EOS'          -Recurse -Force -EA 0
    Remove-Item "$env:LOCALAPPDATA\EasyAntiCheat_EOS"       -Recurse -Force -EA 0
    Remove-Item "$env:APPDATA\EasyAntiCheat"                -Recurse -Force -EA 0
    Remove-Item "${env:ProgramFiles(x86)}\EasyAntiCheat"     -Recurse -Force -EA 0
    Remove-Item "$env:SystemRoot\System32\drivers\EasyAntiCheat.sys" -Force -EA 0
    Remove-Item "$env:SystemRoot\System32\drivers\EasyAntiCheat_EOS.sys" -Force -EA 0
    Remove-Item "$env:SystemRoot\AppCompat\Programs\RecentFileCache.bcf" -Force -EA 0
    Remove-Item "$env:USERPROFILE\AppData\LocalLow\Facepunch Studios LTD\Rust" -Recurse -Force -EA 0
    Remove-Item 'HKCU:\Software\Facepunch Studios LTD\Rust' -Recurse -Force -EA 0
    Remove-Item "$env:LOCALAPPDATA\FortniteGame"            -Recurse -Force -EA 0
    Remove-Item "$env:LOCALAPPDATA\EpicGamesLauncher"       -Recurse -Force -EA 0
    Remove-Item 'HKCU:\Software\Epic Games'                 -Recurse -Force -EA 0
    $steamCandidates = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $sp = (Get-ItemProperty 'HKCU:\Software\Valve\Steam' -Name SteamPath -EA 0).SteamPath
    if($sp){ [void]$steamCandidates.Add($sp.Replace('/','\')) }
    $ip = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam' -Name InstallPath -EA 0).InstallPath
    if($ip){ [void]$steamCandidates.Add($ip.Replace('/','\')) }
    Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -EA 0 | %{
        $d = $_.DeviceID
        if($d){
            [void]$steamCandidates.Add("$d\Program Files (x86)\Steam")
            [void]$steamCandidates.Add("$d\Program Files\Steam")
            [void]$steamCandidates.Add("$d\Steam")
            [void]$steamCandidates.Add("$d\SteamLibrary")
        }
    }
    foreach($steam in $steamCandidates){
        $ud = Join-Path $steam 'userdata'
        if(Test-Path $ud){
            Get-ChildItem $ud -Directory -EA 0 | ForEach-Object {
                Remove-Item (Join-Path $_.FullName '252490') -Recurse -Force -EA 0
                Remove-Item (Join-Path $_.FullName '4262460') -Recurse -Force -EA 0
            }
        }
    }
    OK 'EAC artifacts and guide-listed game traces purged'
}

# ---------- Event log wipe ----------
function Wipe-EventLogs {
    NFO 'Clearing classic & operational event logs'
    wevtutil el 2>$null | ?{ $_ -notmatch '/(Analytic|Debug)$' } | %{ wevtutil cl $_ 2>$null }
    OK 'Event logs cleared'
}

# ---------- Admin check ----------
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not ([Security.Principal.WindowsPrincipal]$id).IsInRole('Administrators')){ BAD 'Run as admin.'; exit 1 }

# ---------- MENU ----------
while($true){
    W ''
    W '  ███╗   ██╗██╗   ██╗██╗  ██╗' DarkMagenta
    W '  ████╗  ██║╚██╗ ██╔╝╚██╗██╔╝' DarkMagenta
    W '  ██╔██╗ ██║ ╚████╔╝  ╚███╔╝ ' Magenta
    W '  ██║╚██╗██║  ╚██╔╝   ██╔██╗ ' Magenta
    W '  ██║ ╚████║   ██║   ██╔╝ ██╗' Magenta
    W "  NyxCleaner - PublicSpoofer v2 companion`n" Gray
    W '  [1] EDID + MAC (OUI-matched) spoof'
    W '  [2] Forensic wipe (Shim/BAM/MUI/Amcache/Prefetch/USN)'
    W '  [3] Remove Wi-Fi Direct virtual adapters'
    W '  [4] Full network wipe'
    W '  [5] Wipe EAC cache + game traces'
    W '  [6] Clear all event logs'
    W '  [9] ALL OF THE ABOVE'
    W '  [0] Exit'
    $c = Read-Host "`n  >"
    switch($c){
        '1'{ Spoof-EDID; Spoof-MAC }
        '2'{ Clean-Forensics }
        '3'{ Remove-VWiFi }
        '4'{ Wipe-Network }
        '5'{ Wipe-EAC }
        '6'{ Wipe-EventLogs }
        '9'{ Spoof-EDID; Spoof-MAC; Clean-Forensics; Remove-VWiFi; Wipe-EAC; Wipe-Network; Wipe-EventLogs
             W "`n[+] All operations complete. REBOOT for full propagation.`n" Green }
        '0'{ break }
    }
}
