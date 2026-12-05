# Stops the macOS session: every process of this xnuwin (out\xnuwin*.exe), and the session's memory guard.
#   powershell -ExecutionPolicy Bypass -File tools\stop-session.ps1 [-Keep <pid>,...]
param([string[]]$Keep = @(), [switch]$Quiet)
$Keep = @($Keep | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | ForEach-Object { [int]$_ })   # "1,2" from -File too
Add-Type -Namespace XnuwinStop -Name K -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint GetLongPathNameW(string s, System.Text.StringBuilder b, uint n);'
function Get-LongPath([string]$p) {          # one spelling for comparing (C:\Users\ABCDEF~1\... is the same folder)
    $b = New-Object System.Text.StringBuilder 1024
    if ([XnuwinStop.K]::GetLongPathNameW($p, $b, 1024)) { $b.ToString() } else { $p }
}
$out = Get-LongPath (Resolve-Path (Join-Path $PSScriptRoot '..\out')).Path
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -match 'memguard\.ps1' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
for ($i = 0; $i -lt 10; $i++) {
    $p = @(Get-Process xnuwin* -ErrorAction SilentlyContinue | Where-Object { $_.Path -and (Get-LongPath $_.Path).StartsWith($out + '\', 'OrdinalIgnoreCase') -and $Keep -notcontains $_.Id })
    if (-not $p) { break }
    $p | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}
if (-not $Quiet) { 'session stopped' }
