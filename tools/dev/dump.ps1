# What every thread of a running macOS program is doing right now (loader/signal.c, dump_now):
#   tools\dev\dump.ps1 -Match '*Finder*' [-Out C:\path\to\out]      -Match: its Windows command line, with wildcards
# Prints what was added to logs\dump-<windows pid>.log beside xnuwin.exe.
param([Parameter(Mandatory)][string]$Match, [string]$Out = "$PSScriptRoot\..\..\out")
Get-CimInstance Win32_Process -Filter "name='xnuwin.exe'" | Where-Object { $_.CommandLine -like $Match } | Select-Object -First 4 | ForEach-Object {
    $e = $null
    if (-not [Threading.EventWaitHandle]::TryOpenExisting("Local\xnuwin-dump-$($_.ProcessId)", [ref]$e)) { "windows pid $($_.ProcessId): takes no dumps"; return }
    $f = "$Out\logs\dump-$($_.ProcessId).log"; $n = 0
    if (Test-Path $f) { $n = @(Get-Content $f).Count }
    [void]$e.Set()
    foreach ($i in 1..16) { Start-Sleep -Milliseconds 500; if ((Test-Path $f) -and @(Get-Content $f).Count -gt $n) { break } }
    "=== windows pid $($_.ProcessId)"
    if (Test-Path $f) { Get-Content $f | Select-Object -Skip $n } else { "no answer in 8 s (a fork child that went on to exec only waits for the new image, which has its own process)" }
}
