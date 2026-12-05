#!/bin/sh
# launchd-ondemand.sh [--undo]: system daemons start when something asks for them, not at boot.
#   $env:XNUWIN_UID = '0'; .\out\xnuwin.exe tools\dev\launchd-ondemand.sh
# RunAtLoad and KeepAlive come off each plist in /System/Library/LaunchDaemons, except the
# daemons in $keep. The edited plists are copies in the root folder over the system volume's;
# removing a copy brings the original back. --undo removes them all (the originals can't be
# removed, so every plist that goes is a copy). A daemon still starts on demand: a lookup of
# its MachServices, its Sockets, its LaunchEvents.
# opendirectoryd starts at boot as on a Mac: started on demand, the request of the client that starts it
# could stay unanswered, and every user lookup waits on it.
keep=" com.apple.logd com.apple.syslogd com.apple.notifyd com.apple.opendirectoryd "
d=/System/Library/LaunchDaemons
n=0
if [ "$1" = --undo ]; then
    for f in "$d"/*.plist; do rm "$f" 2>/dev/null && n=$((n + 1)); done
    echo "launchd-ondemand: $n plists back to the system volume's"
    exit 0
fi
for f in "$d"/*.plist; do
    x=$(/usr/bin/plutil -convert xml1 -o - "$f" 2>/dev/null) || continue
    case "$x" in *"<key>XnuwinOnDemand</key>"*) /usr/bin/plutil -remove XnuwinOnDemand "$f" ;; esac   # an earlier version's mark
    case "$x" in *"<key>RunAtLoad</key>"*|*"<key>KeepAlive</key>"*) ;; *) continue ;; esac
    label=$(/usr/bin/plutil -extract Label raw -o - "$f" 2>/dev/null)
    case "$keep" in *" $label "*) continue ;; esac
    /usr/bin/plutil -remove RunAtLoad "$f" 2>/dev/null
    /usr/bin/plutil -remove KeepAlive "$f" 2>/dev/null
    n=$((n + 1))
done
echo "launchd-ondemand: $n daemons now start on demand (kept at boot:$keep)"
