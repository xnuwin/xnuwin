#!/bin/sh
# configd-nonet.sh [--undo]: configd without its network plugins, as root:
#   tools/setup-session.ps1 runs it (from /Library/Xnuwin) with no session running
# xnuwin has no PF_SYSTEM or PF_ROUTE sockets. The network plugins' load() fails on its first socket (PF_SYSTEM,
# PF_ROUTE, AF_INET) and leaves the plugin's queue unset; its prime() then dispatches onto that
# null queue and configd crashes. Every lookup of configd's service waits for it until launchd has
# restarted it, which stalls diskarbitrationd, coreservicesd, runningboardd, launchservicesd and
# WindowServer. configd -B <bundle id> leaves a plugin out. The edited plist is a copy in the root
# folder over the system volume's; --undo removes it.
f=/System/Library/LaunchDaemons/com.apple.configd.plist
if [ "$1" = --undo ]; then
    rm "$f" 2>/dev/null && echo "configd-nonet: configd's plist is the system volume's again" || echo "configd-nonet: no copy to remove"
    exit 0
fi
case "$(/usr/bin/plutil -convert xml1 -o - "$f")" in *"<string>-B</string>"*) echo "configd-nonet: already done"; exit 0 ;; esac
n=$(/usr/bin/plutil -extract ProgramArguments raw -o - "$f")       # the number of arguments
for b in KernelEventMonitor IPMonitor IPConfiguration LinkConfiguration InterfaceNamer PPPController \
         EAPOLController QoSMarking CaptiveNetworkSupport ISPreference; do
    /usr/bin/plutil -insert ProgramArguments.$n -string -B "$f" || exit 1
    /usr/bin/plutil -insert ProgramArguments.$((n + 1)) -string "com.apple.SystemConfiguration.$b" "$f" || exit 1
    n=$((n + 2))
done
/usr/bin/plutil -extract ProgramArguments xml1 -o - "$f" | grep '<string>' | tr -d '\t' | tr '\n' ' '
echo
echo "configd-nonet: configd starts without its network plugins"
