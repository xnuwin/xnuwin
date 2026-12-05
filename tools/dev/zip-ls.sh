#!/bin/sh
# In python:3.12-alpine, /work = xnuwin/apple: list the installer zip's entries
# that match a pattern, and its largest entries.
#   zip-ls.sh 'cryptex|dyld|\.aea|\.dmg'
apk add --no-cache 7zip >/dev/null 2>&1
7zz l -slt stage2/*.zip > /tmp/l.txt
echo "entries: $(grep -c '^Path' /tmp/l.txt)"
awk '/^Path = /{p = substr($0, 8)} /^Size = /{print substr($0, 8), p}' /tmp/l.txt > /tmp/s.txt
echo "== matching '$1'"
grep -iE "$1" /tmp/s.txt | head -60
echo "== largest"
sort -n /tmp/s.txt | tail -12
