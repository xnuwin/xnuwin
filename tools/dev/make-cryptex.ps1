# Builds the macOS system cryptex (the OS volume that holds the dyld shared
# cache) out of the macOS installer, once, into the root (git-ignored), where
# macOS keeps it: /System/Volumes/Preboot/cryptex1/current/os.dmg (without the
# Preboot volume's UUID). Every step that understands Apple's formats is
# Apple's own code:
#   1. take the system cryptex patch (RIDIFF10) out of the installer zip (7-Zip,
#      in a throwaway container)
#   2. apply it with Apple's RawImagePatch (libParallelCompression), under
#      xnuwin -> an APFS image
# xnuwin-server mounts it on /System/Cryptexes/OS when it starts, as macOS does
# at boot. By hand (XNUWIN_AUTOMOUNT=0), Apple's mount_apfs does the same:
#   mount_apfs -o rdonly /System/Volumes/Preboot/cryptex1/current/os.dmg /System/Cryptexes/OS
# Needs: out\ built (build.sh), apple\root (make-root.sh), apple\stage2\*.zip.
#   powershell -File tools\dev\make-cryptex.ps1
$ErrorActionPreference = 'Stop'
$x = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$apple = Join-Path $x 'apple'
$root = Join-Path $apple 'root'
$xnuwin = Join-Path $x 'out\xnuwin.exe'
$long = "\\?\$root"                               # deep roots pass MAX_PATH
$patch = "$long\tmp\cryptex-system-x86_64"
$image = "$long\System\Volumes\Preboot\cryptex1\current\os.dmg"

function Step($what) { Write-Output "== $what" }

if (-not (Test-Path -LiteralPath $image)) {
    if (-not (Test-Path -LiteralPath $patch)) {
        Step 'taking the system cryptex patch out of the installer'
        docker run --rm -v "${apple}:/work" -w /work python:3.12-alpine sh -c 'apk add --no-cache 7zip >/dev/null 2>&1; 7zz e -y -oroot/tmp stage2/*.zip AssetData/payloadv2/image_patches/cryptex-system-x86_64 >/dev/null'
    }
    Step 'applying it with RawImagePatch (about 30 s)'
    New-Item -ItemType Directory -Force "$long\System\Volumes\Preboot\cryptex1\current" | Out-Null
    $env:XNUWIN_AUTOMOUNT = '0'
    & $xnuwin --root $root (Join-Path $x 'out\rawpatch') '/tmp/cryptex-system-x86_64' '/System/Volumes/Preboot/cryptex1/current/os.dmg' '-' '8'
    if ($LASTEXITCODE -ne 0) { throw "RawImagePatch failed (exit $LASTEXITCODE)" }
    Remove-Item -LiteralPath $patch                 # 1.35 GB, no longer needed
}
New-Item -ItemType Directory -Force "$long\System\Cryptexes\OS" | Out-Null   # the mount point
Get-Item -LiteralPath $image | Select-Object Name, Length | Format-Table -AutoSize
