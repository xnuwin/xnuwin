#!/bin/sh
# /work = xnuwin/apple: what the update ramdisk has (after ramdisk.sh)
apk add --no-cache 7zip >/dev/null 2>&1
7zz l -slt stage3/x86_64SURamDisk.dmg > /tmp/r.txt 2>&1
awk '/^Path = /{p=substr($0,8)} /^Size = /{print substr($0,8), p}' /tmp/r.txt > /tmp/s.txt
echo "--- bin, sbin, usr/bin (names)"
grep -E ' (bin|sbin|usr/bin|usr/sbin)/[^/]+$' /tmp/s.txt | awk '{print $2}' | tr '\n' ' '; echo
echo "--- usr/lib/system dylibs: $(grep -c ' usr/lib/system/.*dylib$' /tmp/s.txt)"
grep ' usr/lib/system/.*dylib$' /tmp/s.txt | awk '{print $2}' | sed 's#usr/lib/system/##' | tr '\n' ' '; echo
echo "--- usr/lib top-level dylibs"
grep -E ' usr/lib/[^/]+\.dylib$' /tmp/s.txt | awk '{print $2}' | sed 's#usr/lib/##' | tr '\n' ' '; echo
echo "--- any dyld cache?"; grep -i 'dyld_shared_cache' /tmp/s.txt | head
