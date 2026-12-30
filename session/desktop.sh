#!/bin/sh
# desktop.sh [uid] [zone] [offline]: what macOS's whole desktop needs on top of lean.sh, as root, with a session running:
#   AirPlayXPCHelper is on (an older lean.sh turned it off, and streams in a browser had no sound);
#   the jobs lean.sh turned off that draw widgets, Stage Manager, thumbnails and the open dialogs are on again;
#   configd no longer announces the DNS settings its left-out plugin would serve (uptime, nslookup waited for them for
#   ever: without the name they read /etc/resolv.conf); zone: the time zone (Area/City).
# Takes effect at the next start. offline (with the account's folders and the Dock's list): before a first start, with no launchd running: lean.sh --desktop left the jobs on.
uid=${1:-501}
if [ "$3" != offline ]; then
/bin/launchctl enable system/com.apple.AirPlayXPCHelper && echo "desktop: AirPlayXPCHelper on"
for j in notificationcenterui.agent WindowManager.agent quicklook.ThumbnailsAgent coreservices.uiagent pbs donotdisturbd; do
    /bin/launchctl enable gui/$uid/com.apple.$j && echo "desktop: $j on"
done
fi
f=/System/Library/LaunchDaemons/com.apple.configd.plist
if /usr/libexec/PlistBuddy -c "Print :MachServices:com.apple.SystemConfiguration.DNSConfiguration" $f >/dev/null 2>&1; then
    /usr/libexec/PlistBuddy -c "Delete :MachServices:com.apple.SystemConfiguration.DNSConfiguration" $f && echo "desktop: configd announces no DNS settings"
fi
[ -n "$2" ] && [ -f "/usr/share/zoneinfo/$2" ] && ln -sfn "/var/db/timezone/zoneinfo/$2" /etc/localtime && echo "desktop: time zone $2"
# a new account's folders, and the Dock without the apps that do not come with macOS (Keynote, Numbers, Pages): question marks there
if [ "$3" = offline ]; then
    home=$(sed -n "s/^[^:]*:[^:]*:$uid:[^:]*:[^:]*:\\([^:]*\\):.*/\\1/p" /etc/passwd | head -1)
    [ -d "$home" ] && for d in Desktop Documents Downloads Movies Music Pictures Public; do
        [ -d "$home/$d" ] || { mkdir "$home/$d" && : > "$home/$d/.localized" && chown -R $uid:20 "$home/$d" && chmod 700 "$home/$d" && echo "desktop: $d"; }
    done
    # macOS's own choice is a film, which stays white here: Sonoma's still picture, unless the account has chosen already
    # (and the note that the choice is in today's form: WallpaperAgent writes its default over it otherwise)
    w="$home/Library/Application Support/com.apple.wallpaper/Store"
    [ -d "$home" ] && [ ! -f "$w/Index.plist" ] && [ -f /Library/Xnuwin/wallpaper.plist ] && mkdir -p "$w" && cp /Library/Xnuwin/wallpaper.plist "$w/Index.plist" &&
        chown $uid:20 "$home/Library" "$home/Library/Application Support" && chown -R $uid:20 "$home/Library/Application Support/com.apple.wallpaper" &&
        p="$home/Library/Preferences" && mkdir -p "$p" && /usr/libexec/PlistBuddy -c "Add :StoreIndexMigrationVersion integer 3" -c "Add :SonomaFirstRunMigrationPerformed bool true" "$p/com.apple.wallpaper.plist" >/dev/null &&
        chown $uid:20 "$p" "$p/com.apple.wallpaper.plist" && echo "desktop: wallpaper Sonoma"
    [ -d "$home" ] && mkdir -p "$home/Library" && chown $uid:20 "$home/Library" && chflags hidden "$home/Library"        # as macOS makes it
    f=/System/Library/CoreServices/Dock.app/Contents/Resources/default.plist; pb=/usr/libexec/PlistBuddy; n=0
    while $pb -c "Print :persistent-apps:$n" $f >/dev/null 2>&1; do n=$((n + 1)); done
    while [ $n -gt 0 ]; do
        n=$((n - 1)); a=$($pb -c "Print :persistent-apps:$n:tile-data:file-data:_CFURLString" $f 2>/dev/null)
        case "$a" in /Applications/*) [ -d "$a" ] || { $pb -c "Delete :persistent-apps:$n" $f && echo "desktop: not in the Dock: $a"; };; esac
    done
fi
exit 0
