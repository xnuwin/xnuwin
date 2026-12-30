#!/bin/sh
# desktop-agents.sh [uid]: as root, after the login: the agents a Mac's own login starts and launchd leaves here
uid=${1:-501}
for a in Finder Dock.agent wallpaper.agent notificationcenterui.agent controlcenter; do
    n=0; until /bin/launchctl kickstart gui/$uid/com.apple.$a; do n=$((n + 1)); [ $n -gt 60 ] && break; sleep 2; done
    echo "$a: started after $n tries"
done
# a Retina screen (XNUWIN_DISPLAY_SCALE=2) starts in its small-text mode: the double-pixel one, if there is one. Only once
# an app is in front and has settled: with the switch in the middle of Finder's start, it and the menu bar never showed
if [ -f /Library/Xnuwin/modes.rb ]; then
    n=0; until /bin/launchctl asuser $uid /usr/bin/lsappinfo front 2>/dev/null | grep -q ASN; do n=$((n + 1)); [ $n -gt 60 ] && break; sleep 2; done
    echo "an app is in front after $n tries, $(date +%T)"; sleep 12
    n=0; while [ $n -lt 10 ]; do
        /bin/launchctl asuser $uid /usr/bin/ruby /Library/Xnuwin/modes.rb retina 2>&1 && break
        n=$((n + 1)); sleep 3
    done
fi
