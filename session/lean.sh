#!/bin/sh
# lean.sh [--undo | --desktop] [uid]: a lean boot. Turns off launchd jobs that have nothing to do under xnuwin (iPhone and AirPlay
# devices, software update, Time Machine, malware scans, diagnostics, telephony, device management...), in launchd's
# own database of disabled jobs: disabled.plist for the system's daemons, disabled.<uid>.plist (default 501) for the
# user's agents. Each macOS process is a Windows process costing tens of MB of commit, and a full boot started 330.
# tools/setup-session.ps1 runs it, as root, under xnuwin, with no session running (launchd writes its database back):
#   $env:XNUWIN_UID = '0'; .\out\xnuwin.exe /bin/sh session\lean.sh
# A disabled job isn't started; a client asking for one of its services gets an error at once. --undo enables them
# again; --desktop leaves on what the whole desktop draws with (widgets, Stage Manager, thumbnails, dialogs). Takes effect at the next boot.
uid=501; undo=; desk=
for a in "$@"; do case "$a" in --undo) undo=1;; --desktop) desk=1;; *) uid=$a;; esac; done
db=/private/var/db/com.apple.xpc.launchd
pb=/usr/libexec/PlistBuddy

# the system's daemons
sys="AmbientDisplayAgent MobileSoftwareUpdate.CleanupPreparePathService SubmitDiagInfo
analyticsd aslmanager backupd biomed bluetoothd cmio.registerassistantservice contextstored dmd
mobile.softwareupdated softwareupdated suhelperd osanalytics.osanalyticshelper spindump storagekitd usbmuxd
XProtect.daemon.scan.startup XprotectFramework.PluginService mDNSResponder.reloaded PerfPowerServices
PerfPowerServicesExtended locationd airportd mobileassetd coreduetd nsurlsessiond_privileged apsd nehelper
powerexperienced corebrightnessd systemstatusd wifip2pd audiomxd cloudd netbiosd timed
icloud.findmydeviced icloud.searchpartyd findmy.findmybeaconingd accessoryupdaterd nearbyd WirelessRadioManager
audioanalyticsd adid"
# (the last two lines: Find My, updates of accessories, ultra wideband, radios, sound statistics, advertising ids)
# (netbiosd, timed: Windows does their work itself, names and the clock, and their open ports made Windows' firewall ask at the first start)
# AirPlayXPCHelper stays: it serves com.apple.coremedia.routingcontext.xpc, without which streams in a browser have no sound.
# (asset downloads, Duet's usage learning, background downloads as root, push notifications, VPN, power and
# brightness policy, the menu bar's status items: nothing for them to do here, about 30 MB each)
# (locationd and airportd deadlock at start: airportd's Wi-Fi queue asks locationd for a CoreLocation client and
# waits, while locationd's queue asks airportd for the Wi-Fi interface and waits; Finder waits on airportd behind
# them, and gets no window. Location services have nothing to locate with here. With locationd off, airportd
# still waits on itself: with no Wi-Fi interface it asks its own XPC service for the virtual interfaces, and nothing
# answers. Off, Finder's AirDrop check fails at once and it gets its window.)
# (wifip2pd, audiomxd, and below cloudpairing, security.agent and heard: no Wi-Fi, Bluetooth, hearing aids or audio session
# hardware here, so each ended at once and launchd started it again, about 100 times in an hour. With launchd, configd and the
# log that was 22 processor cores with nobody at the Mac; 0.5 without them.)
# (the system's cloudd asks nsurlsessiond_privileged, off above, for a session again and again, 2,000 times a second)
# (mDNSResponder: xnuwin-server answers host names on its socket with Windows' resolver; the real one would need the
# Mac's network configuration, and would take that socket.
# PowerLog: PerfPowerServices relays each client's request to PerfPowerServicesExtended and waits; the helper exits
# a second after each start, so clients wait for ever: locationd, and through it airportd and Finder. Turned off, a
# client's request fails at once.)
# the user's agents (on top of those the session turns off)
usr="AMPDeviceDiscoveryAgent CommCenter XProtect.agent.scan.startup XprotectFramework.PluginService cdpd dmd
followupd identityservicesd telephonyutilities.callservicesd spindump_agent transparencyd ScreenTimeAgent
corespotlightd notificationcenterui.agent quicklook.ThumbnailsAgent WindowManager.agent bird cloudd accountsd
coreservices.uiagent pbs
amsengagementd itunescloudd parsecd passd Safari.PasswordBreachAgent SafariBookmarksSyncAgent SafariNotificationAgent
sociallayerd synapse.contentlinkingd translationd inputanalyticsd donotdisturbd coreservices.useractivityd
siri.context.service geod accessibility.mediaaccessibilityd akd
BTServer.cloudpairing security.agent accessibility.heard
homed findmy.findmylocateagent icloud.searchpartyuseragent milod wifi.WiFiAgent familycircled intelligentroutingd
CallHistoryPluginHelper CallHistorySyncHelper"
# (the last two lines: Home accessories, Find My, places, Wi-Fi's dialogs, Family Sharing, AirPlay's guesses, calls)
# those the login turns off too (session.c says why), here before a first login: talagentd was running by then, and Finder waited for it
usr="$usr
talagent syncdefaultsd AddressBook.AssistantService AirPlayUIAgent amp.mediasharingd amsaccountsd appleseed.seedusaged
appleseed.seedusaged.postinstall askpermissiond AskPermissionUI assistant_cdmd assistant_service assistantd BiomeAgent
cloudpaird ContextStoreAgent CoreLocationAgent corespeechd diagnostics_agent duetexpertd ExpansionSlotNotification
financed FolderActionsDispatcher gamed icdd intelligencecontextd intelligenceflowd intelligenceplatformd knowledge-
agent knowledgeconstructiond mediaanalysisd MemorySlotNotification mobiletimerd newsd parentalcontrols.check
photoanalysisd photolibraryd proactived remindd routined ScriptMenuApp sharingd Siri.agent siriactionsd siriinferenced
siriknowledged sirittsd SiriTTSTrainingAgent spotlightknowledged spotlightknowledged.importer
spotlightknowledged.updater suggestd TextInputMenuAgent tipsd weatherd"
# (NotificationCenter needs the Dock, which the seamless session doesn't run: "Dock connection invalid!", abort.
# Started late, on demand: QuickLook's thumbnails for Finder (500 MB), Stage Manager's WindowManager (Windows places
# the windows), iCloud, the Gatekeeper dialogs' agent, the Services menu: 1.2 GB together)
# (Safari's start brought up about 70 more: the App Store's engagement, iTunes in the Cloud, Spotlight's web
# suggestions, Wallet, password breach checks, iCloud bookmark sync, web push, SharePlay, Quick Note links,
# translation, typing analytics, Focus, Handoff, Siri, Maps' location, media accessibility, Apple Account sign-in.
# Safari keeps its History, launch agent, WebPrivacy, networking, TCC, notifications, pasteboard and LaunchServices.)

# session/desktop.sh turns these on again; with --desktop they are not turned off in the first place
[ -n "$desk" ] && for l in notificationcenterui.agent WindowManager.agent quicklook.ThumbnailsAgent coreservices.uiagent pbs donotdisturbd; do
    usr=$(echo $usr | tr ' ' '\n' | grep -vx "$l")
done

edit() {   # edit <plist> <labels>
    f=$1; n=0
    [ -f "$f" ] || [ -n "$undo" ] || $pb -c "Save" "$f" >/dev/null 2>&1
    for l in $2; do
        if [ -n "$undo" ]; then $pb -c "Delete :com.apple.$l" "$f" >/dev/null 2>&1 && n=$((n + 1))
        else $pb -c "Add :com.apple.$l bool true" "$f" >/dev/null 2>&1 || $pb -c "Set :com.apple.$l true" "$f" >/dev/null 2>&1
             n=$((n + 1)); fi
    done
    echo "lean: $f: $n jobs $([ -n "$undo" ] && echo enabled again || echo off)"
}
edit $db/disabled.plist "$sys"
edit $db/disabled.$uid.plist "$usr"
chown $uid $db/disabled.$uid.plist 2>/dev/null
exit 0
