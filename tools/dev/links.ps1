# Converts a macOS root's symlinks between the two kinds xnuwin follows: Windows symlinks (what install-macos.ps1
# makes with Developer Mode on) and xnuwin's own links, "<path>.xnuwin-link" files holding the target (what it makes
# without). For testing one kind on a root made with the other. No session may be running.
#   powershell -ExecutionPolicy Bypass -File tools\dev\links.ps1 -To shim|windows [-Root <dir>] [-List]
# -List: only count them. Both the root and its .bootstrap (the installer's ramdisk, a root of its own) are done.
# Only links are touched: a Windows symlink is removed with rmdir/del, which never go into what it points to.
param([ValidateSet('shim', 'windows')][string]$To, [string]$Root = "$env:USERPROFILE\.macos", [switch]$List)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).Path.TrimEnd('\')
if (-not $List -and -not $To) { throw '-To shim|windows (or -List)' }
if (-not $List -and (Get-Process xnuwin-server -ErrorAction SilentlyContinue)) { throw 'a session is running: tools\stop-session.ps1 first' }

# every Windows symlink and every xnuwin link under $dir, without going into links (or into the system volume's
# archive folders .system*, which hold no links)
function Find-Links([string]$dir) {
    $win = New-Object System.Collections.Generic.List[string]; $shim = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Generic.Stack[string]; $stack.Push($dir)
    while ($stack.Count) {
        $d = $stack.Pop()
        foreach ($e in [IO.Directory]::EnumerateFileSystemEntries("\\?\$d")) {
            $p = $e.Substring(4); $name = [IO.Path]::GetFileName($p)
            $a = [IO.File]::GetAttributes($e)
            if ($a -band [IO.FileAttributes]::ReparsePoint) { $win.Add($p); continue }
            if ($a -band [IO.FileAttributes]::Directory) {
                if ($d -eq $Root -and ($name -like '.system*' -or $name -eq '.bootstrap')) { continue }   # (.bootstrap: its own pass)
                $stack.Push($p); continue
            }
            if ($name.EndsWith('.xnuwin-link')) { $shim.Add($p) }
        }
    }
    @{ win = $win; shim = $shim }
}
function Get-Target([string]$p) {                       # a Windows symlink's target, as written
    $t = (Get-Item -LiteralPath $p -Force).Target
    if ($t -is [array]) { $t = $t[0] }
    $t
}

foreach ($r in @("$Root\.bootstrap", $Root)) {
    if (-not (Test-Path -LiteralPath $r)) { continue }
    $f = Find-Links $r
    "{0}: {1} Windows symlinks, {2} xnuwin links" -f $r, $f.win.Count, $f.shim.Count
    if ($List) { continue }
    $done = 0; $failed = 0; $sockets = 0
    $mark = "$r\.xnuwin\shim-links"
    $converted = New-Object System.Collections.Generic.List[string]
    $listed = @(if (Test-Path -LiteralPath $mark) { Get-Content -LiteralPath $mark | Where-Object { $_ } })
    if ($To -eq 'shim') {
        foreach ($p in $f.win) {
            if ($r -eq $Root -and $p.StartsWith("$Root\.bootstrap\", 'OrdinalIgnoreCase')) { continue }
            $t = Get-Target $p
            if (-not $t) { $sockets++; continue }               # a Unix socket's file (a reparse point too): not a link
            # macOS's form: relative stays relative; absolute (under this root) becomes a macOS path
            if ($t.StartsWith('\\?\')) { $t = $t.Substring(4) }
            if ($t.StartsWith("$r\", 'OrdinalIgnoreCase') -or $t -eq $r) { $t = '/' + $t.Substring($r.Length).TrimStart('\') }
            $t = $t -replace '\\', '/'
            [IO.File]::WriteAllText("\\?\$p.xnuwin-link", $t)
            $isdir = ([IO.File]::GetAttributes("\\?\$p") -band [IO.FileAttributes]::Directory) -ne 0
            if ($isdir) { cmd /c rmdir "\\?\$p" } else { cmd /c del /q /a "\\?\$p" }
            if (Test-Path -LiteralPath "\\?\$p") { $failed++ } else { $done++; $converted.Add($p.Substring($r.Length)) }
        }
    } else {
        # a link through another link (Resources -> Versions/Current/Resources) is made once that one is a Windows
        # symlink again, so that Windows sees whether its target is a folder (a folder needs a folder link):
        # passes, as setup/xnuwin-setup.c does; what still doesn't resolve is made dangling, as a file link
        $todo = New-Object System.Collections.Generic.List[string]
        foreach ($s in $f.shim) {
            if ($r -eq $Root -and $s.StartsWith("$Root\.bootstrap\", 'OrdinalIgnoreCase')) { continue }
            $p = $s.Substring(0, $s.Length - '.xnuwin-link'.Length)
            if ($listed -and $listed -notcontains $p.Substring($r.Length)) { continue }   # made as xnuwin's own: stays
            $todo.Add($s)
        }
        for ($pass = 0; $todo.Count -and $pass -lt 16; $pass++) {
            $last = $pass -eq 15; $left = New-Object System.Collections.Generic.List[string]
            foreach ($s in $todo) {
                $p = $s.Substring(0, $s.Length - '.xnuwin-link'.Length)
                $t = [IO.File]::ReadAllText("\\?\$s").Trim()
                # as Windows sees it: an absolute macOS target is under this root
                $wt = if ($t.StartsWith('/')) { $r + ($t -replace '/', '\') } else { $t -replace '/', '\' }
                $abs = if ($t.StartsWith('/')) { $wt } else { Join-Path (Split-Path $p -Parent) $wt }
                $there = Test-Path -LiteralPath $abs
                if (-not $there -and -not $last) { $left.Add($s); continue }
                $dir = $there -and (Test-Path -LiteralPath $abs -PathType Container)
                $out = if ($dir) { cmd /c mklink /d "$p" "$wt" 2>&1 } else { cmd /c mklink "$p" "$wt" 2>&1 }
                if (Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue) { [IO.File]::Delete("\\?\$s"); $done++ }
                else { $failed++; if ($failed -le 3) { "  ${p}: $out" } }
            }
            if ($left.Count -eq $todo.Count -and $pass -lt 14) { $pass = 14 }   # only dangling ones left
            $todo = $left
        }
    }
    "  converted {0} to {1}, {2} failed ({3} Unix sockets left as they are)" -f $done, $To, $failed, $sockets
    # the mark that makes the loader follow xnuwin's links midway in a path (loader/bsd.c); it lists what was converted
    if ($To -eq 'shim') {
        New-Item -ItemType Directory -Force "$r\.xnuwin" | Out-Null
        [IO.File]::WriteAllLines($mark, [string[]]@($listed + $converted | Select-Object -Unique))
    } elseif (Test-Path -LiteralPath $mark) { Remove-Item -LiteralPath $mark }
}
