#!/bin/sh
# Packs the GPU download from gpu/out/ (scripts/build-bridge.sh, then build.sh): a zip to unzip into an xnuwin folder
# (an unzipped release or a clone), whose tools\install-gpu.ps1 then puts Metal into the macOS root. In this
# repository's layout, like the main zip. Run from the repository's folder, in the llvm-mingw image:
#   docker run --rm -v "${PWD}:/src" -w /src mstorsjo/llvm-mingw:latest sh gpu/release.sh v0.2.0
# Result, in out/release/: xnuwin-gpu-<version>-windows-x64.zip and its .sha256, and
# xnuwin-gpu-<version>-source-metal2vulkan.tar.gz: the GPL code in the zip is metal2vulkan, built from that source.
set -e
commit=$(git -c safe.directory="*" rev-parse --short HEAD 2>/dev/null || echo unknown)
version=${1:-dev-$commit}
name=xnuwin-gpu-$version-windows-x64
o=gpu/out
for f in XnuwinMetal.bundle/Contents/MacOS/XnuwinMetal XnuwinMetal.bundle/Contents/Frameworks/libxnuwin_m2v.dylib \
         XnuwinMetal.bundle/Contents/Frameworks/libvulkan.1.dylib MtlWin.app/Contents/MacOS/mtlwin \
         mtldev mtlblit mtladd mtltri licenses/metal2vulkan/LICENSE; do
    [ -f "$o/$f" ] || { echo "$o/$f is missing: gpu/scripts/build-bridge.sh, then gpu/build.sh" >&2; exit 1; }
done
src=$(ls $o/metal2vulkan-*-source.tar.gz | head -1)
[ -f "$src" ] || { echo "no metal2vulkan source archive in $o (gpu/scripts/build-bridge.sh)" >&2; exit 1; }

mkdir -p out/release
stage=out/release/$name
rm -rf "$stage" "out/release/$name.zip" "out/release/$name.zip.sha256"
mkdir -p "$stage/gpu/out" "$stage/tools"
cp -r $o/XnuwinMetal.bundle $o/MtlWin.app $o/mtldev $o/mtlblit $o/mtladd $o/mtltri $o/licenses "$stage/gpu/out/"
cp gpu/README.md gpu/LICENSE "$stage/gpu/"
cp tools/install-gpu.ps1 "$stage/tools/"
for f in "$stage/tools/install-gpu.ps1" "$stage/gpu/README.md" "$stage/gpu/LICENSE"; do sed -i 's/\r*$/\r/' "$f"; done
printf 'xnuwin-gpu %s (commit %s), built %s; metal2vulkan %s\r\n' "$version" "$commit" "$(date -u +%Y-%m-%d)" \
    "$(basename "$src" | sed 's/^metal2vulkan-//; s/-source.tar.gz$//')" > "$stage/gpu/VERSION"
# one folder in the zip, named as the main release's, so it unzips into the same place
(cd out/release && rm -rf "xnuwin-$version-windows-x64" && mv "$name" "xnuwin-$version-windows-x64" && zip -q -r -X "$name.zip" "xnuwin-$version-windows-x64" \
    && rm -rf "xnuwin-$version-windows-x64" && sha256sum "$name.zip" > "$name.zip.sha256")
cp "$src" "out/release/xnuwin-gpu-$version-source-metal2vulkan.tar.gz"
ls -l out/release/xnuwin-gpu-$version-*; cat "out/release/$name.zip.sha256"
