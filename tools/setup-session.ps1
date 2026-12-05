# Puts what a desktop session needs into a macOS root made by install-macos.ps1 (which runs this at its end), from
# out\ (build.sh). Run it again after a rebuild. No session may be running (launchd writes its job database back).
#   powershell -ExecutionPolicy Bypass -File tools\setup-session.ps1 [-Root <dir>]
# - /Library/Xnuwin/XnuwinHID.plugin: the windows' keyboard and pointer, a HID plugin WindowServer loads
# - /Library/Xnuwin/xnuwin-dnssd and its launchd job: host names for Network.framework (NSURLSession, Safari)
# - /Library/Xnuwin/xnuwin-session: the login (session\session.c): logs the user in, as loginwindow would, unseen
# - Spotlight's server, mds, replaced by a stand-in that answers every query with no results (session\mds.c):
#   Apple's Intel mds is encrypted with a key only a Mac has, and without an answer Finder waits for ever
# - the lean service list (session\lean.sh): launchd jobs with nothing to do here, turned off
# - configd without its network plugins (session\configd-nonet.sh): they crash it on sockets xnuwin doesn't have
# - login(1) permitted without Open Directory (session\login-permit.sh): Terminal's shells start through it
param([string]$Root = "$env:USERPROFILE\.macos", [string[]]$Keep = @())   # -Keep: xnuwin pids stop-session leaves alone
$Keep = @($Keep | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | ForEach-Object { [int]$_ })   # "1,2" from -File too
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$out = Join-Path $repo 'out'
$xnuwin = Join-Path $out 'xnuwin.exe'
foreach ($f in 'xnuwin.exe', 'xnuwin-dnssd', 'xnuwin-mds', 'xnuwin-session', 'XnuwinHID.plugin\Contents\MacOS\XnuwinHID') {
    if (-not (Test-Path (Join-Path $out $f))) { throw "out\$f is missing: build first (see README)" }
}
if (-not (Test-Path "$Root\.system\system.idx")) { throw "no macOS root at ${Root}: run tools\install-macos.ps1 first" }
if (Get-Process xnuwin-server -ErrorAction SilentlyContinue) { throw "a session is running: tools\stop-session.ps1 first" }

$lib = Join-Path $Root 'Library\Xnuwin'
New-Item -ItemType Directory -Force "$lib\XnuwinHID.plugin\Contents\MacOS", (Join-Path $Root 'Library\LaunchDaemons') | Out-Null
Copy-Item "$out\XnuwinHID.plugin\Contents\Info.plist" "$lib\XnuwinHID.plugin\Contents\Info.plist" -Force
Copy-Item "$out\XnuwinHID.plugin\Contents\MacOS\XnuwinHID" "$lib\XnuwinHID.plugin\Contents\MacOS\XnuwinHID" -Force
Copy-Item "$out\xnuwin-dnssd" "$lib\xnuwin-dnssd" -Force
# its job beside Apple's, as a copy over the system volume's folder: launchd reads /System/Library/LaunchDaemons in
# the boot's first stage (it may not reach the stage that reads /Library/LaunchDaemons under xnuwin)
New-Item -ItemType Directory -Force (Join-Path $Root 'System\Library\LaunchDaemons') | Out-Null
Copy-Item "$repo\helper\com.xnuwin.dnssd.plist" (Join-Path $Root 'System\Library\LaunchDaemons\com.xnuwin.dnssd.plist') -Force
Remove-Item (Join-Path $Root 'Library\LaunchDaemons\com.xnuwin.dnssd.plist') -ErrorAction SilentlyContinue   # where it was
Copy-Item "$out\xnuwin-session" "$lib\xnuwin-session" -Force
Copy-Item "$out\xnuwin-mds" "$lib\xnuwin-mds" -Force
foreach ($s in 'lean.sh', 'configd-nonet.sh', 'login-permit.sh') { Copy-Item "$repo\session\$s" "$lib\$s" -Force }
# SIP's configuration (what csrutil sets in a Mac's NVRAM; xnuwin reads it from here): CSR_ALLOW_UNRESTRICTED_FS (0x2).
# With SIP fully on, launchd drops the lean list's system daemons from its disabled list at boot, and starts them.
if (-not (Test-Path "$lib\csr-active-config")) { [IO.File]::WriteAllText("$lib\csr-active-config", "0x2`n") }
"installed the keyboard and pointer plugin, xnuwin-dnssd and xnuwin-session in $lib"

# Under xnuwin, as root: the copy over the system volume's mds (Apple's file is untouched; deleting the copy brings it
# back), and the lean list in launchd's database
# (from the root's folder, which is "/" to them; their stderr is not an error to PowerShell)
$env:XNUWIN_UID = '0'
$ErrorActionPreference = 'Continue'
Push-Location $Root
try {
    $mds = '/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mds'
    & $xnuwin --root $Root /bin/sh -c "cat /Library/Xnuwin/xnuwin-mds > $mds && chmod 755 $mds && echo 'installed the mds stand-in'" 2>$null
    foreach ($s in 'lean.sh', 'configd-nonet.sh', 'login-permit.sh') { & $xnuwin --root $Root /bin/sh "/Library/Xnuwin/$s" 2>$null }
} finally {
    Pop-Location
    Remove-Item Env:\XNUWIN_UID
    & (Join-Path $PSScriptRoot 'stop-session.ps1') -Keep $Keep -Quiet      # the server these runs started
}
