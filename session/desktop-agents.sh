#!/bin/sh
# desktop-agents.sh [uid]: as root, after the login: the agents a Mac's own login starts and launchd leaves here
uid=${1:-501}
for a in Dock.agent wallpaper.agent notificationcenterui.agent controlcenter; do
    n=0; until /bin/launchctl kickstart gui/$uid/com.apple.$a; do n=$((n + 1)); [ $n -gt 60 ] && break; sleep 2; done
    echo "$a: started after $n tries"
done
