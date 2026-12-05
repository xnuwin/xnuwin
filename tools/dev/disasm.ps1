# Disassembles code from the macOS shared cache: out\symdump (under xnuwin) copies the bytes, the llvm-mingw
# image assembles and disassembles them at their real address, and the call targets are named with dladdr.
#   powershell -File tools\dev\disasm.ps1 -Lib /System/Library/PrivateFrameworks/GPUWrangler.framework/GPUWrangler -Sym _GPUWranglerOpenWithTimeout
# Needs xnuwin-server running. Output: the listing, with "# -> symbol+off" after calls and jumps out of the range.
param([Parameter(Mandatory)][string]$Lib, [Parameter(Mandatory)][string]$Sym, [int]$Bytes = 2048, [string]$Out)
$ErrorActionPreference = 'Stop'
$work = Join-Path $env:TEMP "xnuwin-disasm"
New-Item -ItemType Directory -Force $work | Out-Null
$s = & .\out\xnuwin.exe .\out\symdump $Lib $Sym $Bytes
if ($LASTEXITCODE) { throw "symdump failed ($LASTEXITCODE)" }
[IO.File]::WriteAllText("$work\code.s", (($s -join "`n") + "`n"))
$base = [Convert]::ToUInt64((($s | Where-Object { $_ -like '.set BASE*' }) -replace '.*0x', ''), 16)
$lst = docker run --rm -v "${work}:/w" -w /w mstorsjo/llvm-mingw:latest sh -c "clang -c -target x86_64-apple-macos13 code.s -o code.o && llvm-objdump -d --no-show-raw-insn code.o"
# name every call/jump target outside the dumped bytes
$targets = @()
# offsets in the listing are from the start of the bytes: + BASE gives the address
function Hx([string]$off) { $v = ([System.Numerics.BigInteger]$base + [System.Numerics.BigInteger]::Parse('0' + $off, 'AllowHexSpecifier')) % [System.Numerics.BigInteger]::Pow(2, 64); return $v.ToString('x').TrimStart('0') }
$lst = foreach ($l in $lst) {
    [regex]::Replace($l, '(^\s*)([0-9a-f]+)(:)|(call\w*|j\w+)(\s+)0x([0-9a-f]+) <__text\+0x[0-9a-f]+>|## 0x([0-9a-f]+) <__text\+0x[0-9a-f]+>', {
        param($m)
        if ($m.Groups[2].Success) { return $m.Groups[1].Value + (Hx $m.Groups[2].Value) + ':' }
        if ($m.Groups[6].Success) { return $m.Groups[4].Value + $m.Groups[5].Value + '0x' + (Hx $m.Groups[6].Value) }
        return '## 0x' + (Hx $m.Groups[7].Value)
    })
}
foreach ($l in $lst) { if ($l -match '(call|jmp)\w*\s+0x([0-9a-f]+)') { $t = [Convert]::ToUInt64($Matches[2], 16); if ($t -lt $base -or $t -ge $base + $Bytes) { $targets += '0x' + $Matches[2] } } }
foreach ($l in $lst) { if ($l -match '## (0x[0-9a-f]+)') { $t = $Matches[1]; if ($l -match '(call|jmp)\w*\s+\*') { $targets += '*' + $t } else { $targets += $t } } }   # data it loads; calls through pointer slots
$names = @{}
if ($targets) {
    foreach ($r in (& .\out\xnuwin.exe .\out\symdump -a $Lib @($targets | Select-Object -Unique))) { $p = $r -split ' ', 2; $names[$p[0]] = $p[1] }
}
$res = foreach ($l in $lst) {
    if ($l -match '(call|jmp)\w*\s+(0x[0-9a-f]+)' -and $names.ContainsKey($Matches[2])) { "$l    # -> $($names[$Matches[2]])" }
    elseif ($l -match '(call|jmp)\w*\s+\*.*## (0x[0-9a-f]+)' -and $names.ContainsKey('*' + $Matches[2])) { "$l    # $($names['*' + $Matches[2]])" }
    elseif ($l -match '## (0x[0-9a-f]+)' -and $names.ContainsKey($Matches[1])) { "$l    # $($names[$Matches[1]])" } else { $l }
}
if ($Out) { $res | Set-Content -Encoding utf8 $Out } else { $res }
