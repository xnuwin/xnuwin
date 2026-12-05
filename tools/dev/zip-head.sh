#!/bin/sh
# In python:3.12-alpine, /work = xnuwin/apple: the first bytes of a zip entry
# (to tell its format: AEA1, pbzx, a dmg's koly trailer is at the end).
#   zip-head.sh AssetData/payloadv2/image_patches/cryptex-system-x86_64 [bytes]
apk add --no-cache 7zip >/dev/null 2>&1
7zz e -so stage2/*.zip "$1" 2>/dev/null | head -c "${2:-256}" | hexdump -C | head -20
