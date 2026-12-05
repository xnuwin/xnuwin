# A procmon-style view of an XNUWIN_TRACE_DIR capture: every process's trace-<winpid>.log as one timeline.
#   .\tools\dev\trace.ps1 [-Dir out\crash\trace] [-MinMs 0] [-Proc Terminal] [-Match regex] [-Top 0] [-Csv file] [-Summary]
# -Dir      the folder XNUWIN_TRACE_DIR named
# -MinMs    only calls that took at least this long (ms)
# -Proc     only processes whose name matches (regex; the macOS program's file name)
# -Match    only lines whose call, result or detail matches (regex), e.g. 'iconservices|ViewBridge'
# -Top n    the n slowest calls instead of the timeline
# -Csv f    also write the selected rows to f (open it in Excel and filter there)
# -Summary  per process and call: count, total and longest time (where the time goes)
# Columns: seconds since the capture began, process (macOS pid), thread, call, ms, result, detail, callers.
# A Mach message's detail names its peer as "pid N name", the service its port is, and its XPC keys.
param([string]$Dir = 'out\crash\trace', [double]$MinMs = 0, [string]$Proc = '', [string]$Match = '', [int]$Top = 0,
      [string]$Csv = '', [switch]$Summary)
$ErrorActionPreference = 'Stop'
$files = Get-ChildItem -Path $Dir -Filter 'trace-*.log' -File
if (!$files) { throw "no trace-*.log in $Dir" }

# the process name from a loader command line: --exec-path's program, else the first macOS path in it
function Get-ProgName([string]$cmd) {
    if ($cmd -match '--exec-path\s+"?([^"\s]+)') { $p = $Matches[1] }
    elseif ($cmd -match '\s"?(/[^"\s]+)') { $p = $Matches[1] }
    elseif ($cmd -match '\s"?(\.[\\/][^"\s]+)') { $p = $Matches[1] }
    else { return '?' }
    return ($p -split '[\\/]')[-1]
}

$minUs = [int64]($MinMs * 1000)
$rows = New-Object System.Collections.Generic.List[object]
$winName = @{}; $macName = @{}
foreach ($f in $files) {
    $win = $f.BaseName.Substring(6)
    foreach ($line in [System.IO.File]::ReadLines($f.FullName)) {
        if ($line.StartsWith('#process')) {
            $h = $line.Split("`t", 4)
            if ($h.Count -ge 4) { $winName[$win] = Get-ProgName $h[3] }
            continue
        }
        $c = $line.Split("`t")
        if ($c.Count -lt 9) { continue }
        $dur = [int64]$c[6]
        if ($dur -ge 0 -and $dur -lt $minUs) { continue }
        if ($c[2] -ne '0' -and $winName[$win]) { $macName[$c[2]] = $winName[$win] }
        $rows.Add([pscustomobject]@{ T = [int64]$c[0]; Win = $win; Mac = $c[2]; Tid = $c[3]; Kind = $c[4]; Call = $c[5]
                                     Us = $dur; Result = $c[7]; Detail = $c[8]; Callers = $(if ($c.Count -gt 9) { $c[9] } else { '' }) })
    }
}
if (!$rows.Count) { "no calls of $MinMs ms or more"; return }
$t0 = ($rows | Measure-Object -Property T -Minimum).Minimum

# names in the details: "(pid 57 ..." / "from pid 57" -> "pid 57 iconservicesagent"
$pidRe = [regex]'pid (\d+)'
$sel = foreach ($r in $rows) {
    $name = $winName[$r.Win]; if (!$name) { $name = '?' }
    if ($Proc -and $name -notmatch $Proc) { continue }
    $det = $pidRe.Replace($r.Detail, { param($m) $n = $macName[$m.Groups[1].Value]; if ($n) { "pid $($m.Groups[1].Value) $n" } else { $m.Value } })
    if ($Match -and "$($r.Call) $($r.Result) $det" -notmatch $Match) { continue }
    [pscustomobject]@{
        Sec = [math]::Round(($r.T - $t0) / 1e6, 4); Process = "$name ($($r.Mac))"; Tid = $r.Tid; Call = $r.Call
        Ms = $(if ($r.Us -lt 0) { 'start' } else { [math]::Round($r.Us / 1000, 3) }); Result = $r.Result; Detail = $det; Callers = $r.Callers
        Us = $r.Us
    }
}
if (!$sel) { 'nothing matches'; return }

if ($Summary) {
    $sel | Where-Object Us -ge 0 | Group-Object Process, Call | ForEach-Object {
        $m = $_.Group | Measure-Object -Property Us -Sum -Maximum
        [pscustomobject]@{ Process = $_.Group[0].Process; Call = $_.Group[0].Call; Count = $_.Count
                           TotalMs = [math]::Round($m.Sum / 1000, 1); MaxMs = [math]::Round($m.Maximum / 1000, 1) }
    } | Sort-Object TotalMs -Descending | Select-Object -First $(if ($Top) { $Top } else { 40 }) | Format-Table -AutoSize | Out-String -Width 400
    return
}
$out = if ($Top) { $sel | Sort-Object Us -Descending | Select-Object -First $Top } else { $sel | Sort-Object Sec }
if ($Csv) { $out | Select-Object Sec, Process, Tid, Call, Ms, Result, Detail, Callers | Export-Csv -NoTypeInformation -Path $Csv }
foreach ($o in $out) {
    "{0,10:F4} {1,-28} {2,6} {3,-22} {4,10} {5,-12} {6}" -f $o.Sec, $o.Process, $o.Tid, $o.Call, $o.Ms, $o.Result, $o.Detail
    if ($o.Callers) { "           <- $($o.Callers)" }
}
