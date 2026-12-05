# Started by start-session.ps1: stops the session when Windows has less than -MinGB of commit memory left (each
# macOS process is a Windows process; a machine running out of commit fails everywhere). Ends with the session.
param([double]$MinGB = 3, [string[]]$Keep = @(), [string]$Log)
$Keep = @($Keep | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | ForEach-Object { [int]$_ })   # "1,2" from -File too
$stop = Join-Path $PSScriptRoot 'stop-session.ps1'
$seen = $false
while ($true) {
    Start-Sleep 5
    if (-not (Get-Process xnuwin-server -ErrorAction SilentlyContinue)) { if ($seen) { break } else { continue } }
    $seen = $true
    $free = (Get-CimInstance Win32_OperatingSystem).FreeVirtualMemory / 1MB
    if ($free -lt $MinGB) {
        if ($Log) { Add-Content $Log "$(Get-Date -Format s): $([math]::Round($free, 1)) GB of commit left: the session was stopped" }
        & $stop -Keep $Keep -Quiet
        break
    }
}
