# Files with long paths (over Windows' 260 characters): made, written, renamed into place, attributes, listed, removed
d=/Users/Shared/lp.$$; mkdir -p $d; ok() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: '$2', not '$3'"; fi; }
for n in 60 200 250; do
  p=$d/$n; mkdir -p $p; cd /; while [ ${#p} -lt $n ]; do p=$p/$(printf 'folder-%040d' 1); mkdir -p "$p" 2>&1; done
  f="$p/$(printf 'systemSmall%080d' 2).chrono-timeline"; l=${#f}
  echo hello > $d/t; mv $d/t "$f" 2>&1; ok "$l: rename there" "$(cat "$f" 2>&1)" hello
  xattr -w ArchiveFilePromise_ReloadDate 12345 "$f" 2>&1; ok "$l: attribute" "$(xattr -p ArchiveFilePromise_ReloadDate "$f" 2>&1)" 12345
  xattr -w com.apple.quarantine q "$d/$n" 2>&1; ok "$l: attribute on a folder" "$(xattr -p com.apple.quarantine "$d/$n" 2>&1)" q
  ok "$l: listed" "$(ls "$p" | wc -l | tr -d ' ')" 1
  xattr -d ArchiveFilePromise_ReloadDate "$f" 2>&1; ok "$l: attribute gone" "$(xattr "$f" 2>&1)" ""
  mv "$f" "$f.2" 2>&1; ok "$l: renamed" "$(cat "$f.2" 2>&1)" hello
  rm "$f.2" 2>&1; ok "$l: removed" "$(ls "$p" | wc -l | tr -d ' ')" 0
done
rm -r $d
