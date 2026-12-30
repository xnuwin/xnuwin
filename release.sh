#!/bin/sh
# Packs a release from out/ (build.sh first): the programs users need and the scripts, in this repository's own
# layout, so the scripts work from the unzipped folder as from a clone, with no build and no Docker. Our own code
# only: the macOS programs link against test/libSystem.tbd (a list of names) and use Apple's libraries from the
# user's own macOS root at run time. The pipeline (.github/workflows/release.yml) runs it; by hand, Docker only:
#   docker run --rm -v "${PWD}:/src" -w /src mstorsjo/llvm-mingw:latest sh -c "sh build.sh && sh release.sh v0.1.0"
# Result: out/release/xnuwin-<version>-windows-x64.zip and its .sha256.
set -e
commit=$(git -c safe.directory="*" rev-parse --short HEAD 2>/dev/null || echo unknown)   # (a mounted folder has another owner)
version=${1:-dev-$commit}
name=xnuwin-$version-windows-x64
bins="xnuwin.exe xnuwin-server.exe xnuwin-display.exe xnuwin-setup.exe xnuwin-prep.exe
      xnuwin-decmpd rawpatch svcping xnuwin-winlist xnuwin-dnssd xnuwin-mds xnuwin-session
      XnuwinHID.plugin/Contents/Info.plist XnuwinHID.plugin/Contents/MacOS/XnuwinHID
      XnuwinSound.driver/Contents/Info.plist XnuwinSound.driver/Contents/MacOS/XnuwinSound XnuwinGL.dylib"
files="README.md LICENSE docs/session.md docs/desktop.md helper/com.xnuwin.dnssd.plist session/lean.sh session/configd-nonet.sh session/login-permit.sh
       session/desktop.sh session/desktop-agents.sh session/modes.rb session/wallpaper.plist tools/setup-desktop.ps1 tools/start-desktop.ps1
       tools/install-macos.ps1 tools/uninstall-macos.ps1 tools/setup-session.ps1 tools/start-session.ps1
       tools/stop-session.ps1 tools/memguard.ps1"

stage=out/release/$name
rm -rf "$stage" "out/release/$name.zip" "out/release/$name.zip.sha256"
for b in $bins; do
    [ -f "out/$b" ] || { echo "out/$b is missing: run build.sh first" >&2; exit 1; }
    mkdir -p "$stage/out/$(dirname "$b")"; cp "out/$b" "$stage/out/$b"
done
for f in $files; do mkdir -p "$stage/$(dirname "$f")"; cp "$f" "$stage/$f"; done
# Windows' line ends for the scripts and text a Windows user opens (the repository keeps LF)
for f in $files; do case $f in *.ps1|*.md|LICENSE) sed -i 's/\r*$/\r/' "$stage/$f" ;; esac; done
printf 'xnuwin %s (commit %s), built %s\r\n' "$version" "$commit" "$(date -u +%Y-%m-%d)" > "$stage/VERSION"
(cd out/release && zip -q -r -X "$name.zip" "$name" && sha256sum "$name.zip" > "$name.zip.sha256")
rm -rf "$stage"
ls -l "out/release/$name.zip"; cat "out/release/$name.zip.sha256"
