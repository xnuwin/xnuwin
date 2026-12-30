#!/bin/sh
# desktop.sh [uid] [zone]: what macOS's whole desktop needs on top of lean.sh, as root, with a session running:
#   the jobs lean.sh turned off that draw widgets, Stage Manager, thumbnails and the open dialogs are on again;
#   configd no longer announces the DNS settings its left-out plugin would serve (uptime, nslookup waited for them for
#   ever: without the name they read /etc/resolv.conf); zone: the time zone (Asia/Riyadh).
# Takes effect at the next start.
uid=${1:-501}
for j in notificationcenterui.agent WindowManager.agent quicklook.ThumbnailsAgent coreservices.uiagent pbs donotdisturbd; do
    /bin/launchctl enable gui/$uid/com.apple.$j && echo "desktop: $j on"
done
f=/System/Library/LaunchDaemons/com.apple.configd.plist
if /usr/libexec/PlistBuddy -c "Print :MachServices:com.apple.SystemConfiguration.DNSConfiguration" $f >/dev/null 2>&1; then
    /usr/libexec/PlistBuddy -c "Delete :MachServices:com.apple.SystemConfiguration.DNSConfiguration" $f && echo "desktop: configd announces no DNS settings"
fi
[ -n "$2" ] && [ -f "/usr/share/zoneinfo/$2" ] && ln -sfn "/var/db/timezone/zoneinfo/$2" /etc/localtime && echo "desktop: time zone $2"
exit 0
