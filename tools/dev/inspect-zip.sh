#!/bin/sh
# Inside alpine with 7zip, /work = xnuwin/apple: summarize the OS update zip.
apk add --no-cache 7zip >/dev/null 2>&1
7zz l -slt stage2/*.zip > /tmp/l.txt 2>&1
echo "entries: $(grep -c '^Path = ' /tmp/l.txt)"
# path + size of every entry bigger than 50 MB, plus everything directly under AssetData/
awk '/^Path = /{p=substr($0,8)} /^Size = /{s=substr($0,8); if (s+0 > 50000000 || p ~ /^AssetData\/[^\/]+$/) print s, p}' /tmp/l.txt | sort -k2 | head -80
