# Clicks into and captures xnuwin-display's seamless windows (XNUWIN_SEAMLESS), with posted window messages, as the
# windows would get them from Windows: for testing without the real mouse.
#   .\tools\dev\seamless-input.ps1 -Title Finder -Click 784,161          a left click at a framebuffer point, sent to the
#                                                                     window of that app (the title is the app's name)
#   .\tools\dev\seamless-input.ps1 -Title Finder -Shot out\crash\f.png   raises that window for a moment and captures it
param([Parameter(Mandatory)][string]$Title, [int[]]$Click = @(), [string]$Shot = '')
$ErrorActionPreference = 'Stop'
Add-Type -Namespace XS -Name W -MemberDefinition @'
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern System.IntPtr FindWindowW(string c, string t);
[DllImport("user32.dll")] public static extern bool PostMessageW(System.IntPtr h, uint m, System.IntPtr w, System.IntPtr l);
[DllImport("user32.dll")] public static extern bool SetWindowPos(System.IntPtr h, System.IntPtr a, int x, int y, int cx, int cy, uint f);
[DllImport("user32.dll")] public static extern bool GetWindowRect(System.IntPtr h, out RECT r);
public struct RECT { public int L, T, R, B; }
'@
$h = [XS.W]::FindWindowW('xnuwin-seamless', $Title)
if ($h -eq [IntPtr]::Zero) { throw "no seamless window titled $Title" }
$r = New-Object XS.W+RECT
[XS.W]::GetWindowRect($h, [ref]$r) | Out-Null
if ($Click.Count -eq 2) {
    $l = [IntPtr]((($Click[1] - $r.T) -shl 16) -bor (($Click[0] - $r.L) -band 0xFFFF))   # client coordinates
    [XS.W]::PostMessageW($h, 0x200, [IntPtr]0, $l) | Out-Null; Start-Sleep -Milliseconds 100   # WM_MOUSEMOVE
    [XS.W]::PostMessageW($h, 0x201, [IntPtr]1, $l) | Out-Null; Start-Sleep -Milliseconds 120   # WM_LBUTTONDOWN
    [XS.W]::PostMessageW($h, 0x202, [IntPtr]0, $l) | Out-Null                                  # WM_LBUTTONUP
}
if ($Shot) {
    [XS.W]::SetWindowPos($h, [IntPtr](-1), 0, 0, 0, 0, 0x13) | Out-Null       # HWND_TOPMOST, for the capture
    Start-Sleep -Milliseconds 500
    Add-Type -AssemblyName System.Drawing
    $bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($r.L, $r.T, 0, 0, $bmp.Size)
    $bmp.Save((Join-Path $PWD $Shot), [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    [XS.W]::SetWindowPos($h, [IntPtr](-2), 0, 0, 0, 0, 0x13) | Out-Null       # HWND_NOTOPMOST again
}
