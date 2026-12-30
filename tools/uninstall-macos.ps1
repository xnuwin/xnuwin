# Removes what install-macos.ps1 made: stops the session, then deletes the macOS root (default %USERPROFILE%\.macos),
# with the macOS user's home folder in it (/Users/<name>). Nothing else on Windows is changed by xnuwin, so that is all.
# The xnuwin folder itself (this repository, with out\) stays: delete it by hand afterwards if you like.
#   powershell -ExecutionPolicy Bypass -File tools\uninstall-macos.ps1 [-Root <dir>] [-Yes]
# -Yes: no question first. It deletes only a folder that holds an xnuwin root (.system\system.idx or .xnuwin), and it
# does not follow the symlinks in it: what they point to stays.
param([string]$Root = "$env:USERPROFILE\.macos", [switch]$Yes, [string[]]$Keep = @())   # -Keep: xnuwin pids left running
$Keep = @($Keep | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | ForEach-Object { [int]$_ })   # "1,2" from -File too
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Root)) { "nothing to remove: no folder at $Root"; return }
$Root = (Resolve-Path -LiteralPath $Root).Path.TrimEnd('\')
if (-not ((Test-Path -LiteralPath "$Root\.system\system.idx") -or (Test-Path -LiteralPath "$Root\.xnuwin") -or (Test-Path -LiteralPath "$Root\.setup"))) {
    throw "$Root does not look like an xnuwin macOS root (no .system\system.idx, .xnuwin or .setup): not touching it"
}
if ($Root.Length -le 3 -or $Root -eq $env:USERPROFILE.TrimEnd('\') -or $Root -eq $env:SystemRoot) { throw "refusing to delete $Root" }

$drive = Get-PSDrive -Name $Root.Substring(0, 1)
$homes = @(Get-ChildItem -LiteralPath "$Root\Users" -Directory -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne 'Shared' -and -not $_.Name.StartsWith('.') } | ForEach-Object { $_.Name })
"This deletes the macOS root at $Root"
if ($homes) { "  with the macOS home folder(s) in it: $($homes -join ', ') (Users\...). Copy out anything you want to keep." }
if (-not $Yes) {
    $a = Read-Host 'Delete it? Type yes'
    if ($a -ne 'yes') { 'nothing removed'; return }
}

# the session first: its processes keep files in the root open
& (Join-Path $PSScriptRoot 'stop-session.ps1') -Keep $Keep -Quiet
$left = @(Get-Process | Where-Object { ($_.ProcessName -like 'xnuwin*' -or $_.Path -like '*\out\run\*') -and $Keep -notcontains $_.Id })
if ($left) { throw "xnuwin processes still run ($(($left | ForEach-Object { "$($_.Name) $($_.Id)" }) -join ', ')): stop them, then run this again" }

$free0 = $drive.Free
# rmdir /s removes a symlink or junction without going into it; \\?\ passes MAX_PATH (the root has deep paths)
$ErrorActionPreference = 'Continue'                           # rmdir's complaints are not fatal: it is checked below
for ($i = 0; $i -lt 3 -and (Test-Path -LiteralPath $Root); $i++) {
    if ($i) { Start-Sleep 2 }                                  # again: a file a closing process held a moment
    cmd /c rmdir /s /q "\\?\$Root" 2>$null
}
$freed = [math]::Max(((Get-PSDrive -Name $drive.Name).Free - $free0) / 1GB, 0)
if (Test-Path -LiteralPath $Root) {
    if (Get-ChildItem -LiteralPath $Root -Force -ErrorAction SilentlyContinue | Select-Object -First 1) {
        throw "some of $Root could not be deleted (a file in use?): close what uses it and run this again"
    }
    # only the empty folder is left: some program's current folder (a console in it?); it goes once that one is closed
    "removed what was in $Root ({0:N1} GB freed); the empty folder stays while a program has it as its current folder" -f $freed
} else {
    "removed $Root ({0:N1} GB freed)" -f $freed
}
$logs = Join-Path (Split-Path $PSScriptRoot -Parent) 'out\logs'
if (Test-Path $logs) { Remove-Item -LiteralPath $logs -Recurse -Force -ErrorAction SilentlyContinue; 'removed the session logs (out\logs)' }
'xnuwin itself is still in its folder; delete that folder too to remove it completely'
