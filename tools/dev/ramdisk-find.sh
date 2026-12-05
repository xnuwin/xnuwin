#!/bin/sh
# /work = xnuwin/apple: search the ramdisk listing; args = extended regexes (case-insensitive)
apk add --no-cache 7zip >/dev/null 2>&1
7zz l stage3/x86_64SURamDisk.dmg > /tmp/r.txt 2>&1
for re in "$@"; do
  echo "--- /$re/"
  grep -iE "$re" /tmp/r.txt | awk '{print $4, $NF}' | head -20
done
echo "--- test errors"
7zz t stage3/x86_64SURamDisk.dmg 2>&1 | grep -iE 'error|unsupported|cannot' | head -10
