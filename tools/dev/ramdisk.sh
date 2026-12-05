#!/bin/sh
# Inside alpine with 7zip, /work = xnuwin/apple: pull the x86_64 update ramdisk
# (a raw APFS image) out of the OS zip and list what matters for running sh.
apk add --no-cache 7zip >/dev/null 2>&1
mkdir -p stage3
Z=$(ls stage2/*.zip)
[ -f stage3/x86_64SURamDisk.dmg ] || 7zz e -y -ostage3 "$Z" AssetData/usr/standalone/update/ramdisk/x86_64SURamDisk.dmg >/dev/null
7zz l -slt stage3/x86_64SURamDisk.dmg > /tmp/r.txt 2>&1
echo "entries: $(grep -c '^Path = ' /tmp/r.txt)"
awk '/^Path = /{p=substr($0,8)} /^Size = /{print substr($0,8), p}' /tmp/r.txt \
  | grep -E ' (bin/|usr/bin/(true|echo|cat|ls|env)$|System/Library/dyld/|usr/lib/dyld|usr/lib/libSystem)' | head -40
