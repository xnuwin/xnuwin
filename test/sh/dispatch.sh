# libdispatch and what is built on it: workqueue threads, the kevent queue, workloops,
# XPC (whose connections fail cleanly: no daemons yet), CoreFoundation and Foundation.
# Needs a root from tools/install-macos.ps1.
[ -x /usr/bin/sw_vers ] || { echo "SKIP: no system volume"; exit 0; }
fail=0
c() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2], want [$3]"; fail=1; fi; }
m() { if echo "$2" | grep -Eq "$3"; then echo "ok   $1"; else echo "FAIL $1: got [$2], want /$3/"; fail=1; fi; }

c "sw_vers -productName (CoreFoundation, XPC)" "$(sw_vers -productName)" "macOS"
m "sw_vers -productVersion" "$(sw_vers -productVersion)" '^[0-9]+\.[0-9]+'
c "id -un" "$(id -un)" "$(whoami)"
m "id" "$(id 2>/dev/null)" '^uid=501\('
m "uuidgen" "$(uuidgen)" '^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$'
m "plutil -p (CoreFoundation plists)" "$(plutil -p /System/Library/CoreServices/SystemVersion.plist)" '"ProductName" => "macOS"'
# Foundation: NSUserDefaults and NSLog (preferences need cfprefsd, which is not there yet)
m "defaults (Foundation, NSLog)" "$(defaults read xnuwin.test.nothing 2>&1)" 'does not exist'
exit $fail
