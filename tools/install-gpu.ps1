# Adds Metal on the PC's GPU to a macOS root made by install-macos.ps1: the Metal plugin (gpu\, the separate GPU
# download or gpu\build.sh) into /Library/GPUBundles, named in /Library/Xnuwin/MetalPlugin, where xnuwin-server looks
# for one when it starts (it then shows Metal a GPU, as a Mac's kernel does), the demo app MtlWin into /Users/Shared
# and the tests (mtldev, mtlblit, mtladd, mtltri) into /Users/Shared/gpu-tests. Takes effect at the next session start.
#   powershell -ExecutionPolicy Bypass -File tools\install-gpu.ps1 [-Root <dir>] [-Undo]
# A program uses the GPU only when it asks (for now: WindowServer would take it up too, before it can draw it all).
# From the root's folder, as macOS programs are run (Metal needs a program inside the root):
#   $env:XNUWIN_MAC_ENV = 'XNUWIN_METAL=1'; <xnuwin>\out\xnuwin.exe /Users/Shared/MtlWin.app/Contents/MacOS/mtlwin
#   $env:XNUWIN_MAC_ENV = 'XNUWIN_METAL=1'; <xnuwin>\out\xnuwin.exe /Users/Shared/gpu-tests/mtladd
param([string]$Root = "$env:USERPROFILE\.macos", [switch]$Undo)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$src = Join-Path $repo 'gpu\out'
$bundle = Join-Path $Root 'Library\GPUBundles\XnuwinMetal.bundle'
$plugin = Join-Path $Root 'Library\Xnuwin\MetalPlugin'
$demo = Join-Path $Root 'Users\Shared\MtlWin.app'
$tests = Join-Path $Root 'Users\Shared\gpu-tests'
$testnames = 'mtldev', 'mtlblit', 'mtladd', 'mtltri'
if (-not (Test-Path "$Root\.system\system.idx")) { throw "no macOS root at ${Root}: run tools\install-macos.ps1 first" }
# \\?\ paths: an unzipped folder deep in a profile passes Windows PowerShell's 260-character limit
function Test-Long([string]$p) { [IO.File]::Exists("\\?\$p") -or [IO.Directory]::Exists("\\?\$p") }
function Copy-Tree([string]$from, [string]$to) {
    [void][IO.Directory]::CreateDirectory("\\?\$to")
    foreach ($f in [IO.Directory]::GetFiles("\\?\$from")) { [IO.File]::Copy($f, "\\?\$to\$([IO.Path]::GetFileName($f))", $true) }
    foreach ($d in [IO.Directory]::GetDirectories("\\?\$from")) { Copy-Tree $d.Substring(4) "$to\$([IO.Path]::GetFileName($d))" }
}

if ($Undo) {
    foreach ($d in $bundle, $demo, $tests) { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force } }
    if (Test-Path -LiteralPath $plugin) { Remove-Item -LiteralPath $plugin }
    'removed the Metal plugin, MtlWin and the tests (from the next session start)'
    return
}
$need = @('XnuwinMetal.bundle\Contents\MacOS\XnuwinMetal', 'XnuwinMetal.bundle\Contents\Frameworks\libxnuwin_m2v.dylib',
          'XnuwinMetal.bundle\Contents\Frameworks\libvulkan.1.dylib', 'MtlWin.app\Contents\MacOS\mtlwin') + $testnames
foreach ($f in $need) {
    if (-not (Test-Long (Join-Path $src $f))) { throw "gpu\out\$f is missing: unzip the GPU download into this folder (or build gpu\)" }
}
foreach ($d in $bundle, $demo, $tests) { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force } }
New-Item -ItemType Directory -Force (Split-Path $bundle), (Split-Path $plugin), (Split-Path $demo), $tests | Out-Null
Copy-Tree (Join-Path $src 'XnuwinMetal.bundle') $bundle
Copy-Tree (Join-Path $src 'MtlWin.app') $demo
foreach ($t in $testnames) { [IO.File]::Copy("\\?\$(Join-Path $src $t)", (Join-Path $tests $t), $true) }
[IO.File]::WriteAllText($plugin, "XnuwinMetal XnuwinMetalDevice`n")
# Metal trusts a plugin outside the sealed system volume only when SIP allows an unrestricted file system (0x2), as on
# a Mac; setup-session.ps1 sets that already
$csr = Join-Path $Root 'Library\Xnuwin\csr-active-config'
if (-not (Test-Path $csr)) { [IO.File]::WriteAllText($csr, "0x2`n") }
"installed the Metal plugin in $bundle, MtlWin in $demo and the tests in $tests (from the next session start)"
