# Two macOS processes talking through xnuwin-server.
# Usage (from the xnuwin folder):  powershell -File test\run-ipc.ps1
$ErrorActionPreference = 'Continue'   # native stderr lines are not errors
$out = Join-Path $PSScriptRoot '..\out'
$loader = Join-Path $out 'xnuwin.exe'
$ipc = Join-Path $out 'ipc'
$root = Join-Path $PSScriptRoot '..\apple\root'      # Apple's dyld and libSystem
$serverLog = Join-Path $out 'ipc-server.log'

$server = Start-Process -FilePath $loader -ArgumentList "--root `"$root`" `"$ipc`" server" -NoNewWindow -PassThru `
    -RedirectStandardOutput $serverLog -RedirectStandardError "$serverLog.err"
$null = $server.Handle      # keeps the exit code readable after exit
& $loader --root $root $ipc client
$clientExit = $LASTEXITCODE
if (-not $server.WaitForExit(10000)) { $server.Kill(); Write-Output 'server did not exit' }
Write-Output '--- server process output'
Get-Content $serverLog, "$serverLog.err" | ForEach-Object { "  $_" }
Write-Output "client exit: $clientExit, server exit: $($server.ExitCode)"
exit $clientExit
