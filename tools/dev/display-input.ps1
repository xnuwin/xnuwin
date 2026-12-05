# Types text and clicks into xnuwin-display's window (class "xnuwin-display") with posted window messages, as
# the window would get them from Windows: for testing keyboard and pointer input without touching the real ones.
#   .\tools\dev\display-input.ps1 -Text "echo hi`r"        keys (letters, digits, space, Enter as `r, - . / = ,)
#   .\tools\dev\display-input.ps1 -Click 720,450           a left click at a point of the window's client area
#   .\tools\dev\display-input.ps1 -Combo cmd+n               Command (the Windows key) with a key
param([string]$Text = '', [int[]]$Click = @(), [string]$Combo = '', [int]$DelayMs = 30)
$ErrorActionPreference = 'Stop'
Add-Type -Namespace X -Name W -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool PostMessageW(System.IntPtr h, uint m, System.IntPtr w, System.IntPtr l);
'@
$p = Get-Process xnuwin-display -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Select-Object -First 1
if (!$p) { throw 'no xnuwin-display window' }
$h = $p.MainWindowHandle
# PC scancodes (set 1) and virtual keys
$sc = @{}
'1234567890'.ToCharArray() | ForEach-Object -Begin { $i = 2 } -Process { $sc[[string]$_] = @($i, [int][char]$_); $i++ }
$rows = @(@('qwertyuiop', 0x10), @('asdfghjkl', 0x1E), @('zxcvbnm', 0x2C))
foreach ($r in $rows) { $i = $r[1]; foreach ($c in $r[0].ToCharArray()) { $sc[[string]$c] = @($i, [int][char]([string]$c).ToUpper()); $i++ } }
$sc[' '] = @(0x39, 0x20); $sc["`r"] = @(0x1C, 0x0D); $sc['-'] = @(0x0C, 0xBD); $sc['='] = @(0x0D, 0xBB)
$sc['.'] = @(0x34, 0xBE); $sc['/'] = @(0x35, 0xBF); $sc[','] = @(0x33, 0xBC)
function Send-Key([int]$scan, [int]$vk, [bool]$down, [bool]$ext = $false) {
    $l = 1 -bor ($scan -shl 16)
    if ($ext) { $l = $l -bor (1 -shl 24) }               # an extended key (the Windows keys: Command)
    if (!$down) { $l = $l -bor (3 -shl 30) }
    [void][X.W]::PostMessageW($h, $(if ($down) { 0x100 } else { 0x101 }), [IntPtr]$vk, [IntPtr]$l)
}
foreach ($c in $Text.ToCharArray()) {
    $k = $sc[[string]$c]
    if (!$k) { Write-Warning "no key for '$c'"; continue }
    Send-Key $k[0] $k[1] $true; Start-Sleep -Milliseconds $DelayMs
    Send-Key $k[0] $k[1] $false; Start-Sleep -Milliseconds $DelayMs
}
if ($Combo) {                                          # cmd+<key>: the left Windows key (Command in macOS) held around it
    $k = $sc[$Combo.Substring($Combo.IndexOf('+') + 1)]
    if (!$k) { throw "no key for combo $Combo" }
    Send-Key 0x5B 0x5B $true $true; Start-Sleep -Milliseconds $DelayMs
    Send-Key $k[0] $k[1] $true; Start-Sleep -Milliseconds $DelayMs
    Send-Key $k[0] $k[1] $false; Start-Sleep -Milliseconds $DelayMs
    Send-Key 0x5B 0x5B $false $true
}
if ($Click.Count -eq 2) {
    $p = [IntPtr](($Click[1] -shl 16) -bor ($Click[0] -band 0xFFFF))
    [void][X.W]::PostMessageW($h, 0x200, [IntPtr]0, $p); Start-Sleep -Milliseconds $DelayMs   # WM_MOUSEMOVE
    [void][X.W]::PostMessageW($h, 0x201, [IntPtr]1, $p); Start-Sleep -Milliseconds $DelayMs   # WM_LBUTTONDOWN
    [void][X.W]::PostMessageW($h, 0x202, [IntPtr]0, $p)                                       # WM_LBUTTONUP
}
