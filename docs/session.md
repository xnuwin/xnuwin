# The desktop session's own programs

`session/` holds the few macOS programs of our own that a desktop session needs, and the list of launchd jobs it
turns off. They live apart from the loader and the server, which stay generic: those run Apple's unmodified programs
and know nothing about any one of them.

Each program is a small x86_64 macOS program. `build.sh` builds it without an SDK, against `test/libSystem.tbd` (a
text list of the symbols it uses), and it runs against Apple's real libSystem. `tools/setup-session.ps1` (which
`tools/install-macos.ps1` runs at its end) puts them into the root, under `/Library/Xnuwin`. A program that replaces
one of Apple's goes in as a copy in the root folder over the system volume's file, so Apple's own file is never
touched, and deleting the copy brings it back.

## mds: Spotlight's server (`session/mds.c`)

**Why:** Apple's Intel `mds` can't run under xnuwin. Its `__TEXT` segment is flagged `SG_PROTECTED_VERSION_1`: past
its first pages the code is encrypted, and only Apple's kernel decrypts it, with a key from Mac hardware. Run as it
is, it crashes on its first instruction. xnuwin doesn't decrypt it. With no `mds`, every Spotlight client waits for an
answer that never comes: Finder hangs on Cmd+N, because making a window follows an alias, which starts a query.

**What it does:** it answers every query with no results.

- A client (Metadata.framework, `_MDAccessCopyClientPort`) sends `{message: "GetClientPort"}` over XPC to
  `com.apple.metadata.mds` and takes the send right `clientPort` from the reply. The stand-in gives it a port of its
  own.
- Queries then come as XPC messages (`openQuery`, `Schema`) and MIG requests to that port. Each XPC request gets an
  empty reply, and each MIG request a `KERN_FAILURE` reply.
- An `openQuery` also gets its end. The client waits for results on the stream connection it sends
  (`streamConnection`, an endpoint), not in the reply. So the stand-in connects to it and sends
  `{message: "queryResults", status: 0, oidVector}`, with `oidVector` a single 64-bit word, `0x0E010000`. That word
  is an MDStoreOIDArray command with no oids, opcode `0xe01` and tag 0. The client takes it as "gathering done":
  it posts `kMDQueryDidFinishNotification`, and a synchronous `MDQueryExecute` returns with no results.
  - Without it, lsd waits forever while building its app database, since it scans the installed apps with a
    Spotlight query. Finder waits on lsd and shows "Loading…".
  - Where it comes from (Metadata.framework, macOS 15.8.3): `__MDQueryHandleConnection_block_invoke` reads the
    stream's messages, `_MDStoreOIDArrayApplyFunction` decodes each word as length (bits 0–15), opcode (16–31) and
    tag (32–63), and `processUpdatesLocked` finishes the query on opcode `0xe01` with tag 0.
- It listens on all of `mds`'s services: `com.apple.metadata.mds`, `.xpcs`, `.cachedelete` (XPC) and `.legacy`
  (raw Mach, checked in with launchd).
- It logs each request (the first 500) to `/private/var/log/mds-stub.log` in the root.

**Installed** by `setup-session.ps1` over
`/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mds`. Deleting that file
from the root brings Apple's back, at the next boot (launchd starts `mds` on demand).

**Result:** Finder's Cmd+N opens a window. It lands on Recents, itself a Spotlight query, which shows nothing. Search
finds nothing.

## xnuwin-session: a logged-in user, with no login screen (`session/session.c`)

**Why:** some apps need a logged-in session. System Settings quits at start while WindowServer's session says nobody
has logged in (`kCGSessionLoginDoneKey`), and only the session's owner, the loginwindow connection, may change that.
Apple's loginwindow would also draw a login screen, a desktop and a Dock, which breaks the illusion of macOS apps
running straight on Windows.

**What it does:** only the session part of loginwindow, and it shows nothing:

- It claims the loginwindow connection (`SLSSetLoginwindowConnection`). WindowServer allows that only to a process
  with the entitlement `com.apple.private.SkyLight.loginwindow`. `build.sh` links the program with an ad-hoc
  signature and `tools/entitle.c` adds the entitlement to it, as XML and DER, the way Apple's codesign stores them.
  The signature isn't valid for Apple's kernel; xnuwin reads entitlements from it without verifying them.
- It names the user (`SLSSetLoginName`: WindowServer takes the uid, gid and groups from the user's directory record),
  sets the session's properties and marks the login done.
- It asks launchd for the user's GUI domain (`create_and_switch_to_per_session_launchd`), asking again while launchd
  answers 125, so the apps and the agents launchd starts for them are in the user's Aqua domain.
- `xnuwin-session <user> program [args] -- program ...` then starts the programs as the user (posix_spawn with the
  user's uid and gid, HOME and USER), in its audit session.
- It then stays running: the session belongs to its connection. Killed, the session goes off-console, and a new
  login can't claim it until the next boot.

**The user** is a normal macOS user (uid 501, home `/Users/<name>`), named after the Windows user, that
`install-macos.ps1` adds to the root's `/etc/passwd` and `/etc/master.passwd`. Programs started later from Windows join that login.

**Run** by `tools/start-session.ps1`, as root, once WindowServer is up.

**Result:** WindowServer's session reports the user (`kCGSSessionUserIDKey = 501`) and `kCGSessionLoginDoneKey = 1`,
and `launchctl managername` says "Aqua" for the apps.

## lean.sh: a lean boot (`session/lean.sh`)

**Why:** each macOS process is a Windows process, and a full boot started about 250 of them (330 starts with the
crash loops), some 10 GB of Windows commit. Many have nothing to do here: iPhone and AirPlay devices, software update,
Time Machine, malware scans, diagnostics, telephony, device management.

**What it does:** it turns them off in launchd's own database of disabled jobs (`disabled.plist` for the system's
daemons, `disabled.<uid>.plist` for the user's agents), as `launchctl disable` would. A disabled job isn't started,
and a client asking for one of its services gets an error at once instead of waiting. Some are off because they can't
work under xnuwin yet, and waiting on them blocked others: PowerLog (its helper quits at every start, and locationd
waited on it), locationd (it and airportd wait on each other at start, and Finder waits on airportd),
NotificationCenter (it needs the Dock). mDNSResponder stays off because xnuwin's own `xnuwin-dnssd` answers host
names. The list, and the reason for each group, is in the script. A boot then runs about 150 processes, about 5.5 GB.

**Run** by `setup-session.ps1`, as root, with no session running (launchd writes its database back as it runs); it
takes effect at the next boot. `lean.sh --undo` turns the jobs back on:

```powershell
$env:XNUWIN_UID = '0'; .\out\xnuwin.exe --root "$env:USERPROFILE\.macos" /bin/sh /Library/Xnuwin/lean.sh --undo
```

## The rest of the setup

`setup-session.ps1` also makes these changes to the root. Each one was found by installing from scratch: a root that
had been used for a long time had them already, by hand.

- **configd without its network plugins** (`session/configd-nonet.sh`): the plugins' `load()` fails on its first
  `PF_SYSTEM` or `PF_ROUTE` socket, which xnuwin doesn't have, and leaves the plugin's queue unset; `prime()` then
  dispatches onto that null queue and configd crashes. Everything that asks for configd waits for it, Finder too. The
  edited job file is a copy over the system volume's; `--undo` removes it.
- **login(1) without Open Directory** (`session/login-permit.sh`): Terminal starts each shell through
  `/usr/bin/login -pf <user>`, whose PAM stack asks opendirectoryd whether the account may log in, which xnuwin's
  opendirectoryd doesn't answer yet. `/etc/pam.d/login` and `login.term` permit the session (`pam_permit`); the
  originals are kept as `*.xnuwin-orig`, and `--undo` puts them back.
- **SIP's configuration** (`/Library/Xnuwin/csr-active-config`: `0x2`, `CSR_ALLOW_UNRESTRICTED_FS`; xnuwin reads it
  where a Mac reads NVRAM). With SIP fully on, launchd drops the lean list's system daemons from its disabled list at
  boot and starts them anyway (airportd, locationd and others that Finder then waits for).
- **xnuwin-dnssd's job** goes beside Apple's, over `/System/Library/LaunchDaemons`: launchd reads that folder in the
  boot's first stage, and under xnuwin the boot may not reach the stage that reads `/Library/LaunchDaemons`.

And `start-session.ps1`, at a root's first start, makes **the system keychain** (`/Library/Keychains/System.keychain`)
with Apple's `systemkeychain -vfcC`, as macOS's installer would. It needs the security services of a booted system,
so the install can't make it. Without it trustd trusts no certificate, and every HTTPS connection fails. The boot
that made it started without one, and its trustd has given up waiting for it (Finder then never answers), so that
first start restarts the session once: a new root's first start takes about four minutes.
