#!/bin/sh
# Inside alpine with 7zip, /work = xnuwin/apple: first bytes of candidate entries in the OS zip.
apk add --no-cache 7zip >/dev/null 2>&1
Z=$(ls stage2/*.zip)
for e in \
  AssetData/payloadv2/payload.000 \
  AssetData/payloadv2/image_patches/cryptex-system-x86_64 \
  AssetData/payloadv2/basesystem_patches/x86_64BaseSystem.dmg \
  AssetData/usr/standalone/update/ramdisk/x86_64SURamDisk.dmg ; do
  echo "== $e"
  7zz e -so "$Z" "$e" 2>/dev/null | head -c 64 | od -A x -t x1 -t c | head -6
done
