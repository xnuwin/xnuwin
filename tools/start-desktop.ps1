# Starts the whole macOS desktop in one Windows window: boots launchd, logs the Windows user's macOS account in, starts
# the desktop's agents and the apps. Returns once they run. The root needs tools\setup-desktop.ps1 first.
#   powershell -ExecutionPolicy Bypass -File tools\start-desktop.ps1 [-Mode fit|full|1440x900] [-Retina] [-Apps Finder,Terminal] [-Root <dir>]
# An app is Finder, Safari, Terminal, the name of an app in /System/Applications, or a macOS program's path.
# A new root starts itself twice more, once each: for its system keychain, and for the desktop's own settings.
# Stop it all:  tools\stop-session.ps1.  Logs: out\logs.
# It stops the session if Windows runs low on commit memory (under -MinFreeGB): each macOS process is a Windows one.
param([string]$Mode = 'fit', [switch]$Retina, [string[]]$Apps = @('Finder'), [string]$Root = "$env:USERPROFILE\.macos", [double]$MinFreeGB = 3, [string[]]$Keep = @())
$Keep = @($Keep | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | ForEach-Object { [int]$_ })   # "1,2" from -File too
$ErrorActionPreference = 'Stop'
$Apps = @($Apps | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
$repo = Split-Path $PSScriptRoot -Parent
$out = Join-Path $repo 'out'
$xnuwin = Join-Path $out 'xnuwin.exe'
$logs = Join-Path $out 'logs'
if (-not (Test-Path "$Root\Library\Xnuwin\desktop-agents.sh")) { throw "no desktop set up in ${Root}: run tools\install-macos.ps1, then tools\setup-desktop.ps1" }
if (Get-Process xnuwin-server -ErrorAction SilentlyContinue) { throw "a session is already running: tools\stop-session.ps1 first" }
New-Item -ItemType Directory -Force "$logs\spawn" | Out-Null
Get-ChildItem $logs -Recurse -File | Remove-Item -ErrorAction SilentlyContinue
# macOS programs run from the root's folder ("/" to them), and their stderr is not an error to PowerShell
$ErrorActionPreference = 'Continue'
Push-Location $Root

Remove-Item "$Root\private\var\run\xnuwin-windows" -ErrorAction SilentlyContinue
# the server (it starts the display window itself), then launchd as pid 1, as root
$env:XNUWIN_DISPLAY_MODE = $Mode; $env:XNUWIN_ROOT = $Root        # (where the display looks for the Mac's sound)
if ($Retina) { $env:XNUWIN_DISPLAY_SCALE = '2' } else { Remove-Item Env:\XNUWIN_DISPLAY_SCALE -ErrorAction SilentlyContinue }
# the name servers Windows uses for the internet: those of the connection with the default route
$via = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if ($via) {
    $dns = @((Get-DnsClientServerAddress -InterfaceIndex $via.ifIndex -AddressFamily IPv4).ServerAddresses)
    $etc = "$Root\private\etc\resolv.conf"; Remove-Item "$etc.xnuwin-link" -Force -ErrorAction SilentlyContinue
    [IO.File]::WriteAllText($etc, (($dns | ForEach-Object { "nameserver $_" }) -join "`n") + "`n")
}
Start-Process (Join-Path $out 'xnuwin-server.exe') -ArgumentList '--root', "`"$Root`"" -WindowStyle Hidden `
    -RedirectStandardError "$logs\server.log" -RedirectStandardOutput "$logs\server.out"
Start-Sleep 2
& $xnuwin --root $Root /usr/bin/true 2>$null   # waits while the server prepares the shared cache (some seconds)
$env:XNUWIN_UID = '0'; $env:XNUWIN_SPAWN_STDERR = "$logs\spawn"
Start-Process $xnuwin -ArgumentList '--root', "`"$Root`"", '--pid', '1', '/sbin/launchd' -WindowStyle Hidden `
    -RedirectStandardError "$logs\launchd.log" -RedirectStandardOutput "$logs\launchd.out"
Remove-Item Env:\XNUWIN_SPAWN_STDERR
Start-Process powershell -WindowStyle Hidden -ArgumentList (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSScriptRoot\memguard.ps1`"",
    '-MinGB', $MinFreeGB, '-Log', "`"$logs\memguard.log`"") + $(if ($Keep) { @('-Keep', ($Keep -join ',')) } else { @() }))
"booting (logs in $logs)"

$up = $false
for ($i = 0; $i -lt 90 -and -not $up; $i++) {
    Start-Sleep 1
    $up = (& $xnuwin --root $Root (Join-Path $out 'svcping') com.apple.windowserver 0 2000 2>&1 | Out-String) -match 'reply'
}
if (-not $up) { Remove-Item Env:\XNUWIN_UID; Pop-Location; throw "WindowServer did not come up: see $logs" }
Start-Sleep 3
# the first start: the system keychain, as macOS's installer makes it (Apple's systemkeychain, as root). It needs
# the security services of a booted system, so install-macos.ps1 can't. Without it trustd trusts no certificate.
# The boot that made it started without one: its trustd gave up waiting for it, and Finder waits on that, so the
# session starts once more.
if (-not (Test-Path "$Root\Library\Keychains\System.keychain")) {
    & $xnuwin --root $Root /usr/sbin/systemkeychain -vfcC 2>$null | Out-Null
    if (Test-Path "$Root\Library\Keychains\System.keychain") {
        'made the system keychain (first start); starting once more'
        Remove-Item Env:\XNUWIN_UID
        Pop-Location
        & (Join-Path $PSScriptRoot 'stop-session.ps1') -Keep $Keep -Quiet
        & $PSCommandPath @PSBoundParameters
        return
    }
    Write-Warning 'could not make the system keychain: HTTPS will fail'
}
Copy-Item (Join-Path $out 'xnuwin-winlist') "$Root\Library\Xnuwin\xnuwin-winlist" -Force
Start-Process $xnuwin -ArgumentList '--root', "`"$Root`"", '/Library/Xnuwin/xnuwin-winlist' -WindowStyle Hidden `
    -RedirectStandardError "$logs\winlist.log" -RedirectStandardOutput "$logs\winlist.out"

# the login, with the apps (the account install-macos.ps1 made: the Windows user name)
$user = ($env:USERNAME.ToLower()) -replace '[^a-z0-9._-]', ''
$known = @{ Dock = '/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock'; Finder = '/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder'; Safari = '/Applications/Safari.app/Contents/MacOS/Safari' }
$sargs = @('--root', "`"$Root`"", '/Library/Xnuwin/xnuwin-session', $user)
foreach ($a in $Apps) {
    if ($a -eq 'Finder') { continue }   # launchd's own job (desktop-agents.sh), as on a Mac; started here too, there were two
    $path = if ($known[$a]) { $known[$a] } elseif ($a.StartsWith('/')) { $a } else { "/System/Applications/$a.app/Contents/MacOS/$a" }
    if ($a -eq 'Terminal') { $path = '/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal' }
    $sargs += "`"$path`""; $sargs += '--'
}
if ($sargs.Count -eq 4) { $sargs += '--' }     # no app of its own: still the whole login (Finder comes to the front)
Start-Process $xnuwin -ArgumentList $sargs -WindowStyle Hidden -RedirectStandardError "$logs\session.log" -RedirectStandardOutput "$logs\session.out"
Remove-Item Env:\XNUWIN_UID
"logged in as $user; starting $($Apps -join ', ')"
$env:XNUWIN_UID = '0'; Start-Process $xnuwin -WindowStyle Hidden -ArgumentList '--root', "`"$Root`"", '/bin/sh', '/Library/Xnuwin/desktop-agents.sh' -RedirectStandardOutput "$logs\agents.out" -RedirectStandardError "$logs\agents.log"; Remove-Item Env:\XNUWIN_UID

# Finder opens no window by itself (on a Mac it draws the desktop): ask it for one, as a Dock click would
if ($Apps -contains 'Finder') {
    $list = "$Root\private\var\run\xnuwin-windows"      # (the last session's was removed before the start)
    # Finder answers Apple events only once it has started up: a minute or so, several on a new root's first start
    $ask = $null
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep 10
        if ((Test-Path $list) -and (Select-String -Quiet ' Finder$' $list)) { break }
        if ($ask -and -not $ask.HasExited) { continue }          # the last request is still waiting for an answer
        # not waited for here: until Finder answers Apple events, osascript waits up to 2 minutes
        $ask = Start-Process $xnuwin -WindowStyle Hidden -PassThru -RedirectStandardError "$logs\reopen.log" -RedirectStandardOutput "$logs\reopen.out" `
            -ArgumentList '--root', "`"$Root`"", '/usr/bin/osascript', '-e', '"tell application \"Finder\" to reopen"', '-e', '"tell application \"Finder\" to activate"'
    }
    if (-not ((Test-Path $list) -and (Select-String -Quiet ' Finder$' $list))) { Write-Warning "Finder has no window yet: see $logs" }
}
# once, with a session running: what the whole desktop needs (session\desktop.sh), and Windows' time zone; then again
if (-not (Test-Path "$Root\.xnuwin\desktop-done")) {
    $zone = [Windows.Globalization.Calendar, Windows.Globalization, ContentType = WindowsRuntime]::new().GetTimeZone()
    $env:XNUWIN_UID = '0'; & $xnuwin --root $Root /bin/sh /Library/Xnuwin/desktop.sh 501 $zone 2>$null | Tee-Object -Variable did
    Remove-Item Env:\XNUWIN_UID
    if ("$did" -match 'time zone') {
        Set-Content "$Root\.xnuwin\desktop-done" (Get-Date -Format s) -Encoding ascii
        'set up the desktop (first start); starting once more'
        Pop-Location
        & (Join-Path $PSScriptRoot 'stop-session.ps1') -Keep $Keep -Quiet
        & $PSCommandPath @PSBoundParameters
        return
    }
    Write-Warning "the desktop's services could not be turned on: start it again"
}
Pop-Location
'session running; stop it with tools\stop-session.ps1'
