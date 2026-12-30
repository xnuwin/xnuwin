# Spotlight's questions with our mds: names, kinds, dates, text, places, tags, live changes. In the Mac, as the user:  sh search.sh
D=$HOME/Documents/search-test; mkdir -p "$D"; rmdir "$D/Zebra Folder" 2>/dev/null; ok=0; bad=0
printf 'the quick zebra jumped\n' > "$D/zebranotes.txt"; printf 'nothing here\n' > "$D/other.txt"; mkdir -p "$D/Zebra Folder"
xattr -w com.apple.metadata:_kMDItemUserTags '<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><array><string>Red
6</string></array></plist>' "$D/other.txt"
sleep 3
want() { what=$1 n=$2; shift 2; got=$("$@" 2>/dev/null); c=$(printf '%s' "$got" | grep -c .)
  if [ "$c" "${n%% *}" "${n##* }" ]; then ok=$((ok+1)); echo "ok   $what ($c)"; else bad=$((bad+1)); echo "FAIL $what: $c, wanted $n"; printf '%s\n' "$got" | head -5; fi; }
want "by name"            "-eq 2" mdfind -onlyin "$D" -name zebra
want "text or name"       "-eq 2" mdfind -onlyin "$D" zebra
want "text only"          "-eq 1" mdfind -onlyin "$D" 'kMDItemTextContent == "*jumped*"cd'
want "kind text"          "-eq 2" mdfind -onlyin "$D" 'kMDItemContentTypeTree == "public.text"'
want "folders"            "-eq 1" mdfind -onlyin "$D" 'kMDItemContentType == "public.folder"'
want "changed today"      "-ge 3" mdfind -onlyin "$D" 'kMDItemFSContentChangeDate >= $time.today'
want "changed long ago"   "-eq 0" mdfind -onlyin "$D" 'kMDItemFSContentChangeDate < $time.today(-300)'
want "by size"            "-eq 1" mdfind -onlyin "$D" 'kMDItemFSSize == 13'
want "by tag"             "-eq 1" mdfind -onlyin "$D" 'kMDItemUserTags == "Red"'
want "apps"               "-ge 30" mdfind 'kMDItemContentTypeTree == "com.apple.application"'
want "one app by id"      "-eq 1" mdfind 'kMDItemCFBundleIdentifier == "com.apple.calculator"'
want "nothing"            "-eq 0" mdfind -name zzqqxxnotthere
want "attributes"         "-ge 5" mdls -name kMDItemFSName -name kMDItemKind -name kMDItemContentType -name kMDItemFSSize -name kMDItemContentTypeTree "$D/zebranotes.txt"
mdfind -live -onlyin "$D" -name zebra > /tmp/live.$$ 2>&1 & p=$!; sleep 3; touch "$D/zebra-new.txt"; sleep 8; rm "$D/zebra-new.txt"; sleep 8; kill $p
echo "live:"; tr '\r' '\n' < /tmp/live.$$ | tail -6; rm -f /tmp/live.$$
echo "$ok ok, $bad wrong"
