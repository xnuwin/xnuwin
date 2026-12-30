# The whole macOS desktop (Dock, menu bar, widgets, wallpaper, sound, OpenGL on the PC's card) in one Windows window:
# puts what it needs into a macOS root made by install-macos.ps1. Run it again after an update. No session may be running.
#   powershell -ExecutionPolicy Bypass -File tools\setup-desktop.ps1 [-Root <dir>] [-Bin <dir>]      then: tools\start-desktop.ps1
# - what setup-session.ps1 installs (it runs first)
# - /Library/Audio/Plug-Ins/HAL/XnuwinSound.driver: the Mac's sound; an empty stand-in for the Bluetooth sound plugin
# - /Library/Xnuwin/XnuwinGL.dylib: OpenGL on the PC's graphics card, if it was built (gl\)
# - the account's folders, a still wallpaper and a Dock without missing apps (session\desktop.sh)
# - the desktop's scripts (session\), and the agents launchd starts at once instead of on demand
param([string]$Root = "$env:USERPROFILE\.macos", [string]$Bin = '', [string[]]$Keep = @())
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
if (-not $Bin) { $Bin = "$repo\out" }
$driver = @("$Bin\XnuwinSound.driver", "$repo\out\XnuwinSound.driver") | Where-Object { Test-Path "$_\Contents\MacOS\XnuwinSound" } | Select-Object -First 1
$gl = @("$Bin\XnuwinGL.dylib", "$repo\out\XnuwinGL.dylib") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $driver) { throw "XnuwinSound.driver is missing in ${Bin}: build first (see README)" }
& "$PSScriptRoot\setup-session.ps1" -Root $Root -Keep $Keep

$lib = "$Root\Library\Xnuwin"; $hal = "$Root\Library\Audio\Plug-Ins\HAL"
$bt = "$Root\System\Library\Audio\Plug-Ins\HAL\BTAudioHALPlugin.driver\Contents"
New-Item -ItemType Directory -Force $hal, $bt, "$Root\.xnuwin" | Out-Null
Copy-Item $driver $hal -Recurse -Force
[IO.File]::WriteAllText("$bt\Info.plist", @'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.apple.audio.BTAudioHALPlugin</string><key>CFBundlePackageType</key><string>BNDL</string></dict></plist>
'@.Replace("`r`n", "`n") + "`n")
if ($gl) { Copy-Item $gl "$lib\XnuwinGL.dylib" -Force } else { Write-Warning 'no XnuwinGL.dylib: OpenGL stays on the processor' }
foreach ($s in 'desktop.sh', 'desktop-agents.sh', 'modes.rb', 'wallpaper.plist') { Copy-Item "$repo\session\$s" "$lib\$s" -Force }
[IO.File]::WriteAllText("$Root\.xnuwin\boot-services", "com.apple.WindowManager.agent`ncom.apple.Dock.agent`ncom.apple.wallpaper.agent`n")
# the account's part, under xnuwin as root (from the root's folder, which is "/" to it; its stderr is not an error to PowerShell)
$env:XNUWIN_UID = '0'; $ErrorActionPreference = 'Continue'; Push-Location $Root
try { & "$repo\out\xnuwin.exe" --root $Root /bin/sh /Library/Xnuwin/desktop.sh 501 '""' offline 2>$null }
finally { Pop-Location; Remove-Item Env:\XNUWIN_UID; & "$PSScriptRoot\stop-session.ps1" -Keep $Keep -Quiet }
Remove-Item "$Root\.xnuwin\desktop-done" -ErrorAction SilentlyContinue        # the next start applies desktop.sh once (again)
"installed the desktop: sound$(if ($gl) { ', OpenGL on the graphics card' }), scripts. Start it: tools\start-desktop.ps1"
