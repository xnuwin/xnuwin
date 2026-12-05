# image.ps1: (re)builds the xnuwin-gpu-rust image (docker/rust.Dockerfile); output in out\image.log
Set-Location (Split-Path $PSScriptRoot -Parent)
New-Item -ItemType Directory -Force out | Out-Null
docker build -t xnuwin-gpu-rust -f docker/rust.Dockerfile docker *> out\image.log
"exit $LASTEXITCODE" | Add-Content out\image.log
