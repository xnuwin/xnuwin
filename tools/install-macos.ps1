# Builds a macOS root for xnuwin from Apple's own installer, on a plain Windows:
# no WSL, containers or third-party tools. Windows' tar.exe reads Apple's xar and
# zip archives; xnuwin-setup.exe does the rest; Apple's RawImagePatch (under
# xnuwin) builds the OS cryptex. Nothing of Apple's comes with xnuwin.
#
#   powershell -ExecutionPolicy Bypass -File install-macos.ps1 [-Installer <InstallAssistant.pkg>] [-Root <dir>]
#
# The installer: macOS Sequoia's InstallAssistant.pkg, from Apple. The root
# (default %USERPROFILE%\.macos, where xnuwin.exe looks first) gets:
#   .system\                the system volume: the installer's payload decoded into one Apple
#                           Archive (system.aar) and its index (system.idx). xnuwin-server
#                           mounts it read-only on /, with macOS's firmlinks: the data
#                           volume's paths stay real folders here
#   the data volume         /private/etc, /private/var, /Users, ... from the system's template
#   .cryptex\os.dmg         the OS cryptex (dylibs, the dyld shared cache), mounted by
#                           xnuwin-server on /System/Cryptexes/OS
#   .bootstrap\             the installer's ramdisk: loose libraries for the two jobs that
#                           cannot use the shared cache (building the cryptex, decoding it)
# Needs about 40 GB free while it runs (about 20 GB after). macOS's symlinks become Windows symlinks
# where Windows allows them (Developer Mode), else xnuwin's own links (XNUWIN_LINKS=shim: always those).
# Each step is skipped when its result is there already, so a run that stopped can be started again.
param(
    [string]$Installer = "$env:USERPROFILE\Downloads\InstallAssistant.pkg",
    [string]$Root = "$env:USERPROFILE\.macos",
    [string]$Bin = ''
)
$ErrorActionPreference = 'Stop'
if (-not $Bin) { $Bin = if (Test-Path "$PSScriptRoot\..\out\xnuwin.exe") { "$PSScriptRoot\..\out" } else { $PSScriptRoot } }
$Bin = (Resolve-Path $Bin).Path
$setup = "$Bin\xnuwin-setup.exe"; $xnuwin = "$Bin\xnuwin.exe"; $prep = "$Bin\xnuwin-prep.exe"; $rawpatch = "$Bin\rawpatch"
$tar = "$env:SystemRoot\System32\tar.exe"
$work = "$Root\.setup"
$t0 = Get-Date
function Step($what) { Write-Host ("[{0:mm\:ss}] {1}" -f ((Get-Date) - $t0), $what) -ForegroundColor Cyan }
# (a program's progress on stderr is shown as plain text: Windows PowerShell would show it as an error)
function Run($exe) {
    $ErrorActionPreference = 'Continue'
    & $exe @args 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE) { throw "$(Split-Path $exe -Leaf) failed (exit $LASTEXITCODE)" }
}

# ---- checks --------------------------------------------------------------------------------------
foreach ($f in $setup, $xnuwin, $prep, $rawpatch, $tar) { if (-not (Test-Path $f)) { throw "missing $f" } }
New-Item -ItemType Directory -Force $Root, $work | Out-Null
$probe = "$work\symlink-probe"
Remove-Item $probe -Force -ErrorAction SilentlyContinue
cmd /c mklink "$probe" "nowhere" 2>&1 | Out-Null
if ($env:XNUWIN_LINKS -eq 'shim' -or (-not (Test-Path $probe -PathType Leaf) -and -not (Get-Item $probe -Force -ErrorAction SilentlyContinue))) {
    Write-Host "macOS's symlinks in the root: as xnuwin's own links (Windows symlinks need Developer Mode; either works)"
}
Remove-Item $probe -Force -ErrorAction SilentlyContinue
$drive = Get-PSDrive -Name $Root.Substring(0, 1)

$zip = "$work\update.zip"
$ramdisk = "$work\AssetData\usr\standalone\update\ramdisk\x86_64SURamDisk.dmg"
$patch = "$work\AssetData\payloadv2\image_patches\cryptex-system-x86_64"
$cryptex = "$Root\.cryptex\os.dmg"
$apppatch = "$work\AssetData\payloadv2\image_patches\cryptex-app"
$appcx = "$Root\.cryptex\app.dmg"           # the App cryptex: Safari (/Applications/Safari.app links into it)

# ---- 1. the update zip: InstallAssistant.pkg (xar) > SharedSupport.dmg (UDIF, HFS+) > *.zip ----------
$need = -not (Test-Path "$Root\.bootstrap\usr\lib\dyld") -or -not (Test-Path "$Root\.system\system.idx") -or -not (Test-Path $cryptex) -or -not (Test-Path $appcx)
if ($need -and $drive.Free -lt 25GB) { Write-Warning ("only {0:N0} GB free on {1}: the install needs about 40 GB while it runs" -f ($drive.Free / 1GB), $drive.Name) }
if ($need -and -not (Test-Path $zip)) {
    if (-not (Test-Path $Installer)) { throw "no installer at $Installer (macOS Sequoia's InstallAssistant.pkg, from Apple): -Installer <path>" }
    Step "SharedSupport.dmg out of $(Split-Path $Installer -Leaf)"
    Run $tar -xf $Installer -C $work SharedSupport.dmg
    Step 'the update zip out of SharedSupport.dmg'
    Run $setup dmg "$work\SharedSupport.dmg" .zip $zip
    Remove-Item "$work\SharedSupport.dmg"
}

# ---- 2. the ramdisk and the cryptex patch out of the zip --------------------------------------------
if (-not (Test-Path "$Root\.cryptex\os.dmg") -or -not (Test-Path $appcx) -or -not (Test-Path "$Root\.bootstrap\usr\lib\dyld")) {
    Step 'the ramdisk and the cryptex patches out of the zip'
    Push-Location $work
    Run $tar -xf $zip AssetData/usr/standalone/update/ramdisk/x86_64SURamDisk.dmg AssetData/payloadv2/image_patches/cryptex-system-x86_64 AssetData/payloadv2/image_patches/cryptex-app
    Pop-Location
}

# ---- 3. the bootstrap root: the ramdisk as loose files ---------------------------------------------------
if (-not (Test-Path "$Root\.bootstrap\usr\lib\dyld")) {
    Step 'the bootstrap root (the installer ramdisk) in .bootstrap'
    Run $setup apfs $ramdisk "$Root\.bootstrap"
    Run $prep --root "$Root\.bootstrap"
}

# ---- 4. the system volume (one archive and its index), and the data volume from its template ----------
if (-not (Test-Path "$Root\.system\system.idx")) {
    Step 'the system volume: one archive of about 16 GB (the longest step)'
    Run $setup system $zip $Root $work
}

# ---- 5. the OS cryptex: Apple's RawImagePatch, under xnuwin on the bootstrap root ------------------------
if (-not (Test-Path $cryptex)) {
    Step 'the OS cryptex (RawImagePatch, about 30 s)'
    New-Item -ItemType Directory -Force "$Root\.cryptex" | Out-Null
    $env:XNUWIN_AUTOMOUNT = '0'
    Run $xnuwin --root "$Root\.bootstrap" $rawpatch $patch "$cryptex.part" - 8
    Remove-Item Env:\XNUWIN_AUTOMOUNT
    Move-Item "$cryptex.part" $cryptex
}

# ---- 5b. the App cryptex (Safari and its agents) the same way, from its own patch; xnuwin-server mounts it on
# /System/Cryptexes/App --------------------------------------------------------------------------------------
if (-not (Test-Path $appcx)) {
    Step 'the App cryptex (Safari)'
    New-Item -ItemType Directory -Force "$Root\.cryptex" | Out-Null
    $env:XNUWIN_AUTOMOUNT = '0'
    Run $xnuwin --root "$Root\.bootstrap" $rawpatch $apppatch "$appcx.part" - 8
    Remove-Item Env:\XNUWIN_AUTOMOUNT
    Move-Item "$appcx.part" $appcx
}

# ---- the account for uid 501 (what every xnuwin process is): the Windows user name -----------
$user = (($env:USERNAME.ToLower()) -replace '[^a-z0-9._-]', '')
if ($user) {
    foreach ($db in "$Root\private\etc\master.passwd", "$Root\private\etc\passwd") {
        if ((Test-Path $db) -and -not (Select-String -Path $db -Pattern "^${user}:" -Quiet)) {
            $line = if ($db -like '*master.passwd') { "${user}:*:501:20::0:0:${user}:/Users/${user}:/bin/zsh" } else { "${user}:*:501:20:${user}:/Users/${user}:/bin/zsh" }
            [IO.File]::AppendAllText($db, "$line`n")
        }
    }
    New-Item -ItemType Directory -Force "$Root\Users\$user" | Out-Null
}

# ---- 6. what a desktop session needs (setup-session.ps1), and the work folder goes ----------------------------
Step 'the desktop session: login, keyboard and pointer, host names, Spotlight stand-in, lean service list'
# the cryptex steps ran on the installer's ramdisk (--root .bootstrap), and the server they started still serves that
# root: programs for the new root need a server of their own. (The system keychain is made at the first start of a
# session, by start-session.ps1: Apple's systemkeychain needs the security services of a booted system.)
& (Join-Path $PSScriptRoot 'stop-session.ps1') -Quiet
& (Join-Path $PSScriptRoot 'setup-session.ps1') -Root $Root
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
Step ("done: {0}" -f $Root)
Write-Host "A shell:     `"$xnuwin`" /bin/zsh -i"
Write-Host "A desktop:   powershell -ExecutionPolicy Bypass -File tools\start-session.ps1 -Apps Finder,Safari"
