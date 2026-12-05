# Run xnuwin with a time limit; kill every xnuwin process if it hangs.
#   .\test\run-to.ps1 [-Seconds 15] -- <xnuwin args...>
param([int]$Seconds = 15, [Parameter(ValueFromRemainingArguments = $true)] [string[]]$XnuArgs)
$exe = Join-Path $PSScriptRoot '..\out\xnuwin.exe'
$out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
$quoted = $XnuArgs | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
$p = Start-Process -FilePath $exe -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
$null = $p.Handle          # keeps the exit code readable after exit
if (-not $p.WaitForExit($Seconds * 1000)) {
    Get-Process xnuwin -ErrorAction SilentlyContinue | Stop-Process -Force
    "[run-to] TIMEOUT after $Seconds s"
}
Get-Content $out; Get-Content $err | Where-Object { $_ -notmatch 'unimplemented BSD syscall|started .*xnuwin-server' }
"[run-to] exit $($p.ExitCode)"
Remove-Item $out, $err -ErrorAction SilentlyContinue
