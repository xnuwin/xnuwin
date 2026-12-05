#!/bin/sh
# Builds out/libxnuwin_m2v.dylib (bridge/: metal2vulkan's runtime, macOS code) in the xnuwin-gpu-rust image
# (docker/rust.Dockerfile), with no Apple SDK, from gpu/. metal2vulkan's source and the build stay in /work (a Docker
# volume); what comes out, into out/:
#   libxnuwin_m2v.dylib                      the bridge, metal2vulkan built in (GPL-2.0-or-later)
#   licenses/metal2vulkan/                   metal2vulkan's licence texts, which go with every copy of the dylib
#   metal2vulkan-<rev>-source.tar.gz         the exact source it was built from, which goes with every release
# From PowerShell, in gpu\:  .\scripts\rust.ps1 scripts\build-bridge.sh        (output: out\rust.log)
# Remove everything with: docker rmi xnuwin-gpu-rust; docker volume rm xnuwin-gpu-work xnuwin-gpu-cargo
set -e
W=/work
M=$W/third_party/metal2vulkan
sh scripts/fetch.sh $M
rm -rf $W/bridge && cp -r bridge $W/bridge
export CARGO_TARGET_DIR=$W/target CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER=mac-cc
cargo build --release --target x86_64-apple-darwin --manifest-path $W/bridge/Cargo.toml
mkdir -p out/licenses/metal2vulkan
cp $W/target/x86_64-apple-darwin/release/libxnuwin_m2v.dylib out/
cp $M/LICENSE* out/licenses/metal2vulkan/
rev=$(git -C $M rev-parse --short HEAD)
rm -f out/metal2vulkan-*-source.tar.gz
git -C $M archive --format=tar.gz --prefix=metal2vulkan-$rev/ -o "$PWD/out/metal2vulkan-$rev-source.tar.gz" HEAD
llvm-objdump --macho --dylibs-used out/libxnuwin_m2v.dylib 2>/dev/null || true
echo "built: out/libxnuwin_m2v.dylib, out/licenses/metal2vulkan, out/metal2vulkan-$rev-source.tar.gz"
