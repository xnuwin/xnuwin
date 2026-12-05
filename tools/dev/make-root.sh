#!/bin/sh
# /work = xnuwin/apple. Build the macOS root for xnuwin:
#   the x86_64 update ramdisk (all of libSystem + frameworks as real files)
#   + binaries picked from the system payload (sh, bash, ls, ...).
# Extracted inside the container first, so symlinks work; then copied to the
# Windows-side folder with symlinks resolved into real files.
set -e
apk add --no-cache 7zip >/dev/null 2>&1
rm -rf /tmp/rd && mkdir -p /tmp/rd
7zz x -y -o/tmp/rd stage3/x86_64SURamDisk.dmg >/tmp/x.log 2>&1 || { tail -5 /tmp/x.log; }
grep -iE 'error|cannot' /tmp/x.log | head -5 || true
# picked binaries overwrite/extend the ramdisk's
cp -r picks/. /tmp/rd/
find /tmp/rd -name '*.symlink' -delete
# select sh -> bash, as a fresh install does
mkdir -p /tmp/rd/private/var/select && ln -sf /bin/bash /tmp/rd/private/var/select/sh
rm -rf root && mkdir root
# -L: dereference symlinks (Windows bind mounts cannot hold them); skip dangling ones
cd /tmp/rd && find . -type l ! -exec test -e {} \; -delete && cp -rL . /work/root/
cd /work && du -sh root && ls root
echo "CoreFoundation: $(ls -la root/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation 2>&1)"
echo "bin: $(ls root/bin | tr '\n' ' ')"

# symlinks the root needs, as xnuwin sidecars (NTFS here holds no macOS symlinks)
printf /bin/bash > /work/root/private/var/select/sh.xnuwin-link
