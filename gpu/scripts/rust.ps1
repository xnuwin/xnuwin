# rust.ps1 <script.sh> [log]: runs a script of this repository in the xnuwin-gpu-rust container (docker/rust.Dockerfile),
# with this folder at /src and metal2vulkan's checkout and build in the volume /work. Its output goes to the log
# (default out\rust.log) and ends with an "exit N" line.
#   .\scripts\rust.ps1 scripts\build-bridge.sh
param([Parameter(Mandatory)][string]$Script, [string]$Log = 'out\rust.log')
$here = Split-Path $PSScriptRoot -Parent
Set-Location $here
New-Item -ItemType Directory -Force out | Out-Null
docker run --rm -v "${here}:/src" -v xnuwin-gpu-work:/work -v xnuwin-gpu-cargo:/usr/local/cargo/registry -w /src xnuwin-gpu-rust sh ($Script -replace '\\', '/') *> $Log
"exit $LASTEXITCODE" | Add-Content $Log
