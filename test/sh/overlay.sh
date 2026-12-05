# The system volume on / (Apple's archive, read-only) with the root folder over it: every
# write goes through to the folder. Needs a root from tools/install-macos.ps1. Leaves nothing.
[ -d /System/Library/CoreServices ] && [ -f /usr/bin/grep ] || { echo "SKIP: no system volume"; exit 0; }
fail=0
c() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2], want [$3]"; fail=1; fi; }

c "ls /usr/bin has grep (the archive)" "$(ls /usr/bin | grep -c '^grep$')" "1"
c "readlink /etc (an archive symlink)" "$(readlink /etc)" "private/etc"
c "the data volume through it" "$(head -c 2 /etc/master.passwd)" "##"
c "vi -> vim" "$(ls -l /usr/bin/vi | sed 's/.*-> //')" "vim"

echo hi > /usr/bin/xnuwin-overlay-test
c "a new file in /usr/bin (on NTFS)" "$(cat /usr/bin/xnuwin-overlay-test)" "hi"
c "listed with the archive's" "$(ls /usr/bin | grep -c -e '^xnuwin-overlay-test$' -e '^grep$')" "2"
rm /usr/bin/xnuwin-overlay-test
c "and removed" "$(ls /usr/bin/xnuwin-overlay-test 2>&1 | grep -c 'No such')" "1"

mkdir -p /usr/share/xnuwin-test/sub && echo x > /usr/share/xnuwin-test/sub/f
c "mkdir -p in the system volume" "$(cat /usr/share/xnuwin-test/sub/f)" "x"
rm -r /usr/share/xnuwin-test

f=/usr/share/misc/ascii
before=$(wc -c < $f | tr -d ' ')
printf 'appended\n' >> $f
c "appending to an archive file (copied up)" "$(tail -1 $f)" "appended"
c "its bytes kept" "$(wc -c < $f | tr -d ' ')" "$((before + 9))"
rm $f
c "removing the copy brings the archive's back" "$(wc -c < $f | tr -d ' ')" "$before"

rm /usr/bin/grep 2>/dev/null
c "an archive file cannot be removed" "$?" "1"
c "grep still runs" "$(echo abc | grep -o b)" "b"
exit $fail
