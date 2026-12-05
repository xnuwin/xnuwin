# The OS cryptex, mounted on /System/Cryptexes/OS: looks around in it.
# Needs the OS cryptex image in the root (tools/dev/make-cryptex.ps1 makes it). xnuwin-server
# mounts it when it starts; with XNUWIN_AUTOMOUNT=0 this mounts it.
img=/.cryptex/os.dmg; [ -f $img ] || img=/System/Volumes/Preboot/cryptex1/current/os.dmg
mp=/System/Cryptexes/OS
[ -f $img ] || { echo "SKIP: no $img"; exit 0; }
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2], want [$3]"; fail=1; fi; }

if df | awk -v m=$mp '$NF == m {f = 1} END {exit !f}'; then
    echo "ok   mounted already (it lasts while xnuwin-server runs)"
else
    mount_apfs -o rdonly $img $mp
    check "mount_apfs" "$?" "0"
fi
check "a new program runs (on the shared cache, once mounted)" "$(/bin/echo cached)" "cached"
mount_apfs -o rdonly $img $mp 2>/dev/null
check "mounting twice fails" "$([ $? -ne 0 ] && echo yes)" "yes"
check "root of the volume" "$(ls $mp | tr '\n' ' ')" "System usr "
d=$mp/System/Library/dyld
check "the cache is there" "$(ls $d | sed -n '/^dyld_shared_cache_x86_64h$/p')" "dyld_shared_cache_x86_64h"
check "its size (decmpfs)" "$(ls -l $d/dyld_shared_cache_x86_64h | awk '{print $5}')" "870727680"
check "its magic (decoded by libcompression)" "$(head -c 15 $d/dyld_shared_cache_x86_64h)" "dyld_v1 x86_64h"
check "the last bytes too" "$(tail -c 100000 $d/dyld_shared_cache_x86_64h | wc -c | tr -d ' ')" "100000"
check "as stdin of a child" "$(head -c 7 < $d/dyld_shared_cache_x86_64h)" "dyld_v1"
exec 3< $d/dyld_shared_cache_x86_64h.01
check "an fd kept across fork and exec" "$(head -c 7 <&3)" "dyld_v1"
exec 3<&-
check "read-only" "$(touch $mp/x 2>&1 | sed -n 's/.*\(Read-only file system\).*/\1/p')" "Read-only file system"
cd $mp/System/Library
check "cd into the mount" "$(pwd)" "$mp/System/Library"
check "relative paths" "$(ls -d dyld)" "dyld"
check "and back out" "$(cd ../../..; pwd; ls -d OS)" "/System/Cryptexes
OS"
cd /
l=$(find $mp/usr/lib -maxdepth 1 -type l | head -1)
[ -n "$l" ] && check "a symlink ($l)" "$(ls -l $l | sed -n 's/.* -> .*/link/p')" "link"
check "df lists the mount" "$(df | awk -v m=$mp '$NF == m {print "yes"}')" "yes"
exit $fail
