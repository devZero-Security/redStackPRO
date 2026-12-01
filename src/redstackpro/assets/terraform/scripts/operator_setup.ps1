# redStackPRO Windows operator setup. A STANDALONE PowerShell script, delivered
# verbatim (never through a terraform template, so its $ and ${ need no escaping)
# and run once at first boot on the offense Windows operator only. It installs
# the operator kit and pre-configures MobaXterm and the browser, so the box is a
# ready operator workstation the moment someone RDPs in -- a faithful port of the
# original redStack windows_setup.
#
# Two things are passed in through the environment by the caller (the boot
# script), so this file stays static:
#   RSP_HOSTS    - a hosts-file block mapping the range's teamservers/redirector
#                  by name, appended to the machine hosts file.
#   RSP_OPERATOR - the account the operator actually logs in as (redop for ops).
#                  The per-user kit (MobaXterm sessions, browser bookmarks,
#                  desktop markers) is seeded into the Default profile so the
#                  operator's not-yet-created profile inherits it at first logon,
#                  and dropped straight into the operator profile too if it
#                  already exists. Writing only to Administrator (as the first
#                  cut did) put the kit in a profile the operator never opens.
#
# The Adaptix client is deliberately NOT installed here. It is a build-it-yourself
# GUI, and these operator VMs are large enough to compile it after the fact;
# the recommended flow is to compile the Windows client (or keep a prebuilt one)
# and upload it to this box when Adaptix is actually needed.

$ErrorActionPreference = 'Continue'

# The transcript lives where the OPERATOR can read it, not in C:\Windows\Temp.
# This script runs as SYSTEM, so it could write anywhere, but the operator logs
# in as a normal user: their account is a local administrator and UAC still
# refuses a non-elevated session access to C:\Windows\Temp, so the log the
# markers and the desktop shortcut point at was unreadable by the only person
# who needs it. Found on a live range 2026-11-30. C:\redstackpro inherits the
# root ACL, which grants Users read; the private key beside it keeps its own
# restrictive ACL set below.
$RspLogPath = "C:\redstackpro\operator-setup.log"
New-Item -ItemType Directory -Force -Path "C:\redstackpro" | Out-Null
Start-Transcript -Path $RspLogPath -Append

Write-Host "===== redStackPRO operator setup started $(Get-Date) ====="

# The profiles the per-user kit lands in. Default seeds the operator's future
# profile; the operator's own profile is added when it already exists.
$operator = $env:RSP_OPERATOR
if ([string]::IsNullOrWhiteSpace($operator)) { $operator = "Administrator" }
$profileDirs = @("C:\Users\Default")
if (Test-Path "C:\Users\$operator") { $profileDirs += "C:\Users\$operator" }

# The range's teamservers/redirector by name, so MobaXterm's saved sessions and
# the browser bookmarks resolve without hardcoded IPs. The caller fills RSP_HOSTS.
if ($env:RSP_HOSTS) {
    Add-Content -Path "C:\Windows\System32\drivers\etc\hosts" -Value "`n$($env:RSP_HOSTS)"
}

# The stack's SSH key, so the saved sessions key-auth instead of prompting for
# the password. Its public half is already an authorized key for the platform
# account on every host (it is the Guacamole key the portal's SSH tiles use), so
# nothing has to be authorized here -- the key just has to be present. Password
# auth stays enabled on the hosts as the fallback, so a session still works if
# the key is ever absent. Kept at one machine-wide path the sessions reference by
# absolute path, so it does not matter which profile logs in. The caller fills
# RSP_SSH_KEY. Written LF-only with no BOM: an OpenSSH key with CRLF or a BOM is
# rejected as malformed.
$RspKeyPath = "C:\redstackpro\id_ed25519"
if ($env:RSP_SSH_KEY) {
    New-Item -ItemType Directory -Force -Path "C:\redstackpro" | Out-Null
    $keyText = ($env:RSP_SSH_KEY -replace "`r`n", "`n").Trim() + "`n"
    [System.IO.File]::WriteAllText($RspKeyPath, $keyText,
        (New-Object System.Text.UTF8Encoding $false))
    # Lock it down: SYSTEM and Administrators, plus the operator who reads it.
    # SSH refuses a world-readable private key.
    & icacls $RspKeyPath /inheritance:r /grant:r `
        "SYSTEM:R" "Administrators:R" "$operator`:R" 2>&1 | Out-Null
    # A convenience copy at the operator's own default identity path, for the
    # Windows OpenSSH client, git, and the VS Code terminal.
    foreach ($dir in $profileDirs) {
        $sshDir = "$dir\.ssh"
        New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
        [System.IO.File]::WriteAllText("$sshDir\id_ed25519", $keyText,
            (New-Object System.Text.UTF8Encoding $false))
    }
}

# A visible "still running" marker plus a shortcut that tails the live log, so
# anyone who RDPs in mid-provision knows to wait. Seeded into every target
# profile's desktop.
foreach ($dir in $profileDirs) {
    $deskDir = "$dir\Desktop"
    New-Item -ItemType Directory -Force -Path $deskDir | Out-Null
    Set-Content -Path "$deskDir\_SETUP-IN-PROGRESS.txt" -Encoding ASCII -Value @"
redStackPRO operator setup is STILL RUNNING - do not rely on this box yet.
This file is replaced by _SETUP-COMPLETE.txt when provisioning finishes, or by
_SETUP-INCOMPLETE.txt naming what failed if any of the kit did not install.
Live log: C:\redstackpro\operator-setup.log  (or the "Setup Log" desktop shortcut)
"@
    try {
        $wshLog = New-Object -ComObject WScript.Shell
        $logLnk = $wshLog.CreateShortcut("$deskDir\Setup Log.lnk")
        $logLnk.TargetPath = "powershell.exe"
        $logLnk.Arguments = "-NoExit -Command `"Get-Content '$RspLogPath' -Wait`""
        $logLnk.IconLocation = "powershell.exe,0"
        $logLnk.Save()
    } catch {}
}

# This is the operator's own workstation, and it runs offensive tooling (C2
# clients, payload artifacts) that Defender would quarantine. Turn real-time
# protection off and exclude the tools drive, the way the original redStack
# operator box did. This is the OPERATOR box only -- range targets keep their
# posture (Defender there is a per-host toggle).
Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue
Set-MpPreference -DisableIOAVProtection $true -ErrorAction SilentlyContinue
Set-MpPreference -DisableBehaviorMonitoring $true -ErrorAction SilentlyContinue
Set-MpPreference -DisableScriptScanning $true -ErrorAction SilentlyContinue
Add-MpPreference -ExclusionPath "C:\Tools" -ErrorAction SilentlyContinue

# And the host firewall, which the original redStack operator box also turned
# off and this port had dropped. It matters for more than convenience: an
# operator box receives things -- a listener, a callback, a relayed auth -- and
# the host firewall blocks those inbound silently, which reads as a broken tool
# rather than a blocked port. The box has no public address and its exposure is
# already decided by the cloud security groups, so this removes a second
# enforcement point that only gets in the way. OPERATOR box only: range targets
# keep their posture, since their firewall state is part of what is being
# attacked. Verified needed on a live deploy, where all three profiles were
# still Enabled after setup reported success.
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False `
    -ErrorAction SilentlyContinue
# Belt and braces for an image where the cmdlet is unavailable or refuses.
& netsh advfirewall set allprofiles state off 2>&1 | Out-Null

# Easier browsing on a training box: drop IE Enhanced Security.
$AdminKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}"
$UserKey  = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}"
Set-ItemProperty -Path $AdminKey -Name "IsInstalled" -Value 0 -Force -ErrorAction SilentlyContinue
Set-ItemProperty -Path $UserKey  -Name "IsInstalled" -Value 0 -Force -ErrorAction SilentlyContinue

# Chocolatey, then the operator kit. MobaXterm first: it is the operator's SSH
# client to every box in the range, and it gets its saved sessions below.
#
# Every step here RETRIES and is VERIFIED, because the installs run over the
# public internet from a cloud egress address and fail transiently: the
# community feed rate limits a shared NAT IP with a 429, and the MobaXterm
# package fetches its installer from mobatek.net, which breaks whenever they cut
# a release and retire the old URL. This loop used to be a bare `choco install`
# with no exit-code check under $ErrorActionPreference = 'Continue', so a failed
# package was SILENT: the box went on to write _SETUP-COMPLETE.txt and the boot
# wrapper marked setup done, which also suppressed the retry on the next boot.
# A user found MobaXterm missing on a box that reported success. Reported
# 2026-11-30.
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
$env:chocolateyUseWindowsCompression = 'true'
$choco = "$env:ProgramData\chocolatey\bin\choco.exe"

# The bootstrap is a download too, so it gets the same treatment. Without
# choco.exe nothing below can work, and the old code did not look.
for ($try = 1; $try -le 3 -and -not (Test-Path $choco); $try++) {
    Write-Host "[*] chocolatey bootstrap, attempt $try"
    try {
        Invoke-Expression ((New-Object System.Net.WebClient).DownloadString(
            'https://community.chocolatey.org/install.ps1'))
    } catch {
        Write-Host "[!] chocolatey bootstrap attempt $try failed: $_"
    }
    if (-not (Test-Path $choco)) { Start-Sleep -Seconds (20 * $try) }
}
$env:PATH = [System.Environment]::GetEnvironmentVariable("PATH", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("PATH", "User")

# Collected so the markers at the end can tell the truth and the script can exit
# non-zero, which is what lets the boot wrapper withhold its done marker.
$rspFailed = @()

# What each package actually installed, so "it broke after an update" becomes
# diagnosable. Nothing is pinned: a pinned MobaXterm fails MORE often, since the
# package fetches from the vendor's site and old release URLs get retired.
$rspVersions = [ordered]@{}

# MobaXterm major the hand-written MobaXterm.ini below was verified against.
# Set from a live AWS range on 2026-11-30, where MobaXterm 26.6.0 installed and
# the seeded sessions were present on the operator's first logon. Raise it only
# after checking the sessions still load on the newer major, since that is the
# whole thing this guards.
$RspMobaIniVerifiedFor = '26'

if (-not (Test-Path $choco)) {
    Write-Host "[!] chocolatey never installed, skipping the operator kit"
    $rspFailed = @('chocolatey', 'mobaxterm', '7zip', 'chromium', 'vscode', 'git')
} else {
    foreach ($pkg in @('mobaxterm', '7zip', 'chromium', 'vscode', 'git')) {
        # Presence is read from the package library rather than `choco list`,
        # whose arguments moved between choco 1.x and 2.x. lib\<id> is created
        # for every installed package on both.
        $pkgDir = "$env:ProgramData\chocolatey\lib\$pkg"
        for ($try = 1; $try -le 3; $try++) {
            if (Test-Path $pkgDir) { break }
            Write-Host "[*] choco install $pkg (attempt $try)"
            & $choco install $pkg -y --no-progress
            # 1641 and 3010 are chocolatey's reboot codes, not failures.
            if ($LASTEXITCODE -notin 0, 1641, 3010) {
                Write-Host "[!] $pkg exited $LASTEXITCODE on attempt $try"
            }
            if (-not (Test-Path $pkgDir)) { Start-Sleep -Seconds (20 * $try) }
        }
        if (Test-Path $pkgDir) {
            # local-name() so the nuspec's namespace does not matter.
            $ver = ''
            try {
                $nuspec = Join-Path $pkgDir "$pkg.nuspec"
                if (Test-Path $nuspec) {
                    $ver = (Select-Xml -Path $nuspec `
                        -XPath "//*[local-name()='version']").Node.InnerText
                }
            } catch { }
            if (-not $ver) { $ver = 'unknown' }
            $rspVersions[$pkg] = $ver
            Write-Host "[+] $pkg installed, version $ver"
        } else {
            Write-Host "[!] $pkg FAILED after 3 attempts"
            $rspFailed += $pkg
        }
    }
}

# The only package this script has a config contract with. The rest are
# installed and left alone, so their versions cannot break anything.
$rspMobaNote = ''
$rspMobaVersion = $rspVersions['mobaxterm']
if ($rspMobaVersion -and $RspMobaIniVerifiedFor) {
    $installedMajor = ($rspMobaVersion -split '\.')[0]
    if ($installedMajor -ne $RspMobaIniVerifiedFor) {
        $rspMobaNote = "MobaXterm $rspMobaVersion is newer than the $RspMobaIniVerifiedFor" +
            " this box's saved sessions were written for. If the redStackPRO" +
            " sessions are missing or prompt for a password, the session format" +
            " changed; the SSH key is still at $RspKeyPath."
        Write-Host "[!] $rspMobaNote"
    }
}

# --- MobaXterm saved sessions -------------------------------------------------
# The INI is derived from a fully-initialized MobaXterm: [Misc] LocalShell
# suppresses the first-run wizard, and each session uses the ' = #109#' format
# (the leading space matters). Sessions point at the range hosts by name -- the
# canvas node names, resolved through RSP_HOSTS, with the conventional aliases
# (mythic/sliver/adaptix/redirector/kali) also mapped there for the stock names.
#
# Each session names the private key in the field after `%0%-1%0%`, so it
# key-auths instead of prompting. The path is inserted into an existing empty
# field, so the field COUNT is unchanged: if this ever turns out to be the wrong
# slot on a MobaXterm build, the session degrades to the password prompt rather
# than breaking. UseInternalMobAgent is on below so the key is offered even
# where the session field is not honored.
#
# The path is a __RSP_KEY__ token substituted below rather than written inline.
# It was inline, and the backslash-r of C:\redstackpro had become a real carriage
# return byte, so every session carried C:<CR>edstackpro\id_ed25519. MobaXterm
# read up to the CR and reported: Unable to use key file "C:". Five sessions,
# all silently password-only, and the corruption is invisible when the file is
# printed because the CR just returns the cursor to the start of the line.
# Found on the win-op RDP check the field comment above was asking for.
$mobaIni = @'
[Misc]
PasswordsInRegistry=1
LocalShell=Bash (64 bit)
SlashDir=_AppDataDir_\MobaXterm\slash
HomeDir=_AppDataDir_\MobaXterm\home
RDMSessionsAlreadyImported=1
SkinSat=80
SkinName3=Windows dark theme
DefTextEditor=<MobaTextEditor>
StorePasswords=Ask
AllowMultiInstances=0

[SSH]
SFTPShowDotFiles=1
MonitorHost=1
UseInternalMobAgent=1
DisplaySSHBanner=1
UseNewMoTTY=1
StrictHostKeyChecking=1
AutoStartSSHGUI=1
EnableSFTP=1
RemoteMonitoring=1
UseGSSAPI=1

[Display]
SidebarRight=0
VisibleTabNum=1
MenuAndButtons=2
IconsTheme=0
RoundedTabs=1

[Bookmarks]
SubRep=redStackPRO Sessions
ImgNum=42
Mythic C2 (SSH)= #109#0%mythic%22%redop%%-1%-1%%%%%0%-1%0%__RSP_KEY__%%-1%-1%0%0%%%%0%0%1%%0%%%%0%-1%-1%0%%%0#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1%0%#0# #-1
Sliver C2 (SSH)= #109#0%sliver%22%redop%%-1%-1%%%%%0%-1%0%__RSP_KEY__%%-1%-1%0%0%%%%0%0%1%%0%%%%0%-1%-1%0%%%0#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1%0%#0# #-1
Adaptix C2 (SSH)= #109#0%adaptix%22%redop%%-1%-1%%%%%0%-1%0%__RSP_KEY__%%-1%-1%0%0%%%%0%0%1%%0%%%%0%-1%-1%0%%%0#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1%0%#0# #-1
Apache Redirector (SSH)= #109#0%redirector%22%redop%%-1%-1%%%%%0%-1%0%__RSP_KEY__%%-1%-1%0%0%%%%0%0%1%%0%%%%0%-1%-1%0%%%0#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1%0%#0# #-1
Kali Linux (SSH)= #109#0%kali%22%redop%%-1%-1%%%%%0%-1%0%__RSP_KEY__%%-1%-1%0%0%%%%0%0%1%%0%%%%0%-1%-1%0%%%0#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1%0%#0# #-1
'@
# Point every session at the key this script actually wrote, from the one
# variable that holds the path, so the two can never drift again.
$mobaIni = $mobaIni.Replace('__RSP_KEY__', $RspKeyPath)

# No BOM: MobaXterm silently rejects a UTF-8 BOM and recreates a blank config.
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
# Only when MobaXterm is actually here: seeding a config for an absent
# application is the one artefact that makes a failed install look fine.
if ($rspMobaVersion) {
    foreach ($dir in $profileDirs) {
        $mobaDir = "$dir\AppData\Roaming\MobaXterm"
        New-Item -ItemType Directory -Force -Path $mobaDir | Out-Null
        [System.IO.File]::WriteAllText("$mobaDir\MobaXterm.ini", $mobaIni, $utf8NoBom)
    }
} else {
    Write-Host "[*] MobaXterm is not installed, skipping its saved sessions"
}

# --- Chromium bookmarks -------------------------------------------------------
$bookmarks = @'
{
   "checksum": "00000000000000000000000000000000",
   "roots": {
      "bookmark_bar": {
         "children": [
            { "date_added": "13000000000000000", "guid": "11111111-1111-1111-1111-111111111111", "id": "2", "name": "Mythic C2", "type": "url", "url": "https://mythic:7443" },
            { "date_added": "13000000000000001", "guid": "22222222-2222-2222-2222-222222222222", "id": "3", "name": "Guacamole", "type": "url", "url": "https://guac/guacamole" }
         ],
         "date_added": "13000000000000000", "date_modified": "13000000000000000",
         "guid": "0bc5d13f-2cba-5d74-951f-3f233fe6c908", "id": "1", "name": "Bookmarks bar", "type": "folder"
      },
      "other":  { "children": [], "date_added": "13000000000000000", "guid": "82b081ec-3d0b-5e97-a7b6-c3c8e4cce5c4", "id": "4", "name": "Other bookmarks", "type": "folder" },
      "synced": { "children": [], "date_added": "13000000000000000", "guid": "4cf2e351-0e85-532b-bb37-df045d8f8d0f", "id": "5", "name": "Mobile bookmarks", "type": "folder" }
   },
   "version": 1
}
'@
foreach ($dir in $profileDirs) {
    $chromiumDir = "$dir\AppData\Local\Chromium\User Data\Default"
    New-Item -ItemType Directory -Force -Path $chromiumDir | Out-Null
    [System.IO.File]::WriteAllText("$chromiumDir\Bookmarks", $bookmarks, $utf8NoBom)
    [System.IO.File]::WriteAllText("$chromiumDir\Preferences", '{"bookmark_bar":{"show_on_all_tabs":true}}', $utf8NoBom)
}

# Adaptix client: not installed here by design -- compile it on this box or
# upload a prebuilt Windows client when needed (see the header). A Tools folder
# is created for it and is already a Defender exclusion.
New-Item -ItemType Directory -Force -Path "C:\Tools" | Out-Null

# Done markers, one per seeded profile. COMPLETE is written only when the kit is
# actually there; otherwise the desktop says what is missing and how to finish,
# and the script exits non-zero so the boot wrapper leaves its done marker off
# and the next boot retries. A marker that lies is worse than no marker: it sends
# the operator looking for their own mistake.
# A failed package is usually transient, so the box should repair itself on the
# next boot. It used to rely on the cloud re-running user data, which on a live
# AWS range it did not do (issue #17), so the retry is a scheduled task instead:
# ours, identical on all three providers, and the same approach the GCP domain
# controller promotion uses when WinRM drops under it.
#
# The retry deliberately does NOT carry RSP_HOSTS or RSP_SSH_KEY. Both steps are
# guarded by their variable, the hosts line is Add-Content and would append a
# duplicate every boot, and the key is already on disk from the first run. What
# is left to redo is the package install, which is what failed.
$RspRetryTask = "redStackPRO-operator-kit-retry"
$RspRetryDir = "C:\redstackpro"
$RspRetryScript = "$RspRetryDir\retry-operator-kit.ps1"
$RspRetryInstaller = "$RspRetryDir\operator_setup.ps1"

function Remove-RspRetryTask {
    try {
        if (Get-ScheduledTask -TaskName $RspRetryTask -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $RspRetryTask -Confirm:$false
            Write-Host "[*] removed the retry task; the kit is complete"
        }
    } catch { Write-Host "[*] could not remove the retry task: $_" }
}

function Register-RspRetryTask {
    try {
        New-Item -ItemType Directory -Force -Path $RspRetryDir | Out-Null
        # Keep our own copy: the boot wrapper leaves the installer in
        # C:\Windows\Temp, which is not somewhere to depend on across reboots.
        Copy-Item -Path $PSCommandPath -Destination $RspRetryInstaller -Force
        Set-Content -Path $RspRetryScript -Encoding ASCII -Value @"
# Written by operator_setup.ps1. Re-runs the kit after a failed install.
# No RSP_HOSTS or RSP_SSH_KEY on purpose: the hosts line would be appended
# twice and the key is already on disk. See issue #17.
`$env:RSP_OPERATOR = '$operator'
`$env:RSP_NODE = '$($env:RSP_NODE)'
& powershell.exe -ExecutionPolicy Bypass -File '$RspRetryInstaller'
"@
        $action = New-ScheduledTaskAction -Execute "powershell.exe" `
            -Argument "-NonInteractive -ExecutionPolicy Bypass -File `"$RspRetryScript`""
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" `
            -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable `
            -DontStopOnIdleEnd -ExecutionTimeLimit (New-TimeSpan -Hours 1)
        Register-ScheduledTask -TaskName $RspRetryTask -Action $action `
            -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
        Write-Host "[*] registered $RspRetryTask so the next boot retries the kit"
        return $true
    } catch {
        Write-Host "[*] could not register the retry task: $_"
        return $false
    }
}

if ($rspFailed.Count -eq 0) { Remove-RspRetryTask } else { $rspRetryArmed = Register-RspRetryTask }

foreach ($dir in $profileDirs) {
    $deskDir = "$dir\Desktop"
    Remove-Item "$deskDir\_SETUP-IN-PROGRESS.txt" -Force -ErrorAction SilentlyContinue
    Remove-Item "$deskDir\_SETUP-INCOMPLETE.txt" -Force -ErrorAction SilentlyContinue
    Remove-Item "$deskDir\_SETUP-COMPLETE.txt" -Force -ErrorAction SilentlyContinue
    if ($rspFailed.Count -eq 0) {
        Set-Content -Path "$deskDir\_SETUP-COMPLETE.txt" -Encoding ASCII -Value @"
redStackPRO operator setup COMPLETE - $(Get-Date)
All operator tools are installed and MobaXterm has its saved sessions.

Installed:
$($rspVersions.Keys | ForEach-Object { "  $_ $($rspVersions[$_])" } | Out-String)
$(if ($rspMobaNote) { "NOTE: $rspMobaNote`n" })
Full log: $RspLogPath
"@
    } else {
        Set-Content -Path "$deskDir\_SETUP-INCOMPLETE.txt" -Encoding ASCII -Value @"
redStackPRO operator setup INCOMPLETE - $(Get-Date)

These packages did not install after 3 attempts each:
  $($rspFailed -join ", ")

Installed:
$($rspVersions.Keys | ForEach-Object { "  $_ $($rspVersions[$_])" } | Out-String)
The rest of the box is set up. This is usually a transient download failure
(the chocolatey community feed rate limits cloud addresses, and some packages
fetch their installer from the vendor's own site).

Finish it by hand in an elevated PowerShell:
  choco install $($rspFailed -join ' ') -y --no-progress

$(if ($rspRetryArmed) {
"Or reboot: a scheduled task ($RspRetryTask) runs the kit again at startup and
removes itself once every package is installed."
} else {
"A reboot will NOT redo this: the retry task could not be registered, so finish
it by hand with the command above."
})
Full log: $RspLogPath
"@
    }
}
# Report the result to the jumpbox, so something other than a human with an RDP
# session can tell whether the kit landed. This box has no WinRM, and a normal
# account cannot reach its admin shares, so without this a range can pass every
# check and still hand over an operator box with half its tooling missing. See
# issue #10. Best effort and never fatal: the jumpbox is `guac` in the hosts
# block, the key is already an authorized key for the platform account on every
# host, and an offense stack allows its hosts to reach each other.
if (Get-Command ssh -ErrorAction SilentlyContinue) {
    # This runs as SYSTEM, and the shared key is readable by the operator on
    # purpose, so MobaXterm can use it. Windows OpenSSH refuses a private key
    # another account can read ("UNPROTECTED PRIVATE KEY FILE", key ignored),
    # which failed every report on a live range while the key itself was fine.
    # Report from a copy only SYSTEM and Administrators can read, and delete it
    # after. Same bug class as the key ACL deploy.ps1 fixes for the operator.
    $rspKeyForReport = Join-Path $env:TEMP "rsp-report-key"
    Copy-Item $RspKeyPath $rspKeyForReport -Force
    & icacls $rspKeyForReport /inheritance:r /grant:r "SYSTEM:R" "Administrators:R" 2>&1 | Out-Null
    # Report under the canvas node name, not the Windows computer name. AWS
    # names the box EC2AMAZ-xxxxxxx, which matches nothing in the export, so a
    # report that arrived was still read as "has not reported its kit".
    $rspNode = $env:RSP_NODE
    if ([string]::IsNullOrWhiteSpace($rspNode)) { $rspNode = $env:COMPUTERNAME }
    $rspReport = @"
host: $rspNode
computer: $env:COMPUTERNAME
when: $(Get-Date -Format s)
result: $(if ($rspFailed.Count -eq 0) { 'complete' } else { 'incomplete' })
missing: $($rspFailed -join ' ')
installed: $(($rspVersions.Keys | ForEach-Object { "$_=$($rspVersions[$_])" }) -join ' ')
"@
    for ($try = 1; $try -le 3; $try++) {
        # Keep ssh's own words. Piping them to Out-Null, as this did, left
        # "did not land" as the only evidence, which says a report failed and
        # nothing about why. A live range failed all three attempts with the key
        # authorized, sshd up, the folder present and the firewall open, and the
        # reason was unrecoverable because it had been discarded.
        $rspOut = ($rspReport | & ssh -i $rspKeyForReport -o StrictHostKeyChecking=no `
            -o UserKnownHostsFile=NUL -o ConnectTimeout=10 -o BatchMode=yes `
            "$operator@guac" `
            "mkdir -p /opt/redstackpro/status && cat > /opt/redstackpro/status/$rspNode" 2>&1)
        if ($LASTEXITCODE -eq 0) { Write-Host "[+] result reported to the jumpbox"; break }
        Write-Host "[*] jumpbox report attempt $try did not land: $($rspOut -join ' ')"
        Start-Sleep -Seconds (15 * $try)
    }
    Remove-Item $rspKeyForReport -Force -ErrorAction SilentlyContinue
} else {
    Write-Host "[!] no ssh client, cannot report the result to the jumpbox"
}

if ($rspFailed.Count -eq 0) {
    Write-Host "===== redStackPRO operator setup completed $(Get-Date) ====="
    Stop-Transcript
    exit 0
} else {
    Write-Host "===== redStackPRO operator setup INCOMPLETE $(Get-Date): $($rspFailed -join ', ') ====="
    Stop-Transcript
    exit 1
}
