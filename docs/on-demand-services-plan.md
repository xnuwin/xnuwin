# Plan: macOS services on demand

Goal: a session starts only what the first app needs, and every other macOS service starts the first time something asks for it. Starting Terminal should take a few dozen processes, not about 300. Finder or Safari opened later bring up their own services then.

This is xnuwin's way of booting macOS, not a tweak: xnuwin runs macOS as a subsystem for apps, not as a whole Mac. `XNUWIN_FULL_BOOT=1` boots everything, as a Mac does.

## Why

A session as the user today runs about 300 processes and 6–7 GB of Windows commit memory before any app does anything:
- launchd starts every job marked to start at boot or to stay running, whether anything needs it or not.
- About 15 jobs crash here and are started again and again: NotificationCenter, dmd, mDNSResponder, ScreenTimeAgent, usbmuxd, wifip2pd, audioaccessoryd, apsd, biomed and others. In one hour launchd started over 8,000 processes (2,651 of them NotificationCenter). The session grew past 12 GB, and the memory guard stopped it.

launchd already starts jobs on demand: a job that has Mach service names but no start-at-boot setting starts the first time a program looks one of those names up (or one of its sockets or `LaunchEvents` fires).

## What exists

`tools/dev/launchd-ondemand.sh`, run once by hand, does the first half for system daemons. It writes edited copies of `/System/Library/LaunchDaemons/*.plist` into the root folder over the system volume's files, with `RunAtLoad` and `KeepAlive` removed. Four daemons are kept at boot: logd, syslogd, notifyd and opendirectoryd. 139 copies are in place now. With them about 20 daemons start at boot instead of about 80.

What it leaves out:
- **The user's agents:** nothing in `/System/Library/LaunchAgents` is changed. Most of today's processes are agents in the user's GUI domain and in root's: NotificationCenter, ScreenTimeAgent, usernotificationsd, dmd's agent, chronod, mlhostd, the user's cfprefsd and distnoted, and so on.
- **Repeated lookups:** a job that crashes still restarts if clients keep looking it up. mDNSResponder starts on demand now, yet it crashed 466 times in an hour.
- **When it applies:** it's a manual step. The copies go stale when macOS is updated, and switching back to a full boot means undoing it.

macOS 15 also has a signed cache of all 836 Apple jobs, `/System/Library/xpc/launchd.plist` (2.1 MB, binary plist). In it, 73 jobs have `RunAtLoad` true, 45 have `KeepAlive` true, 85 have `KeepAlive` with conditions, and 22 have a timer. The copies over the separate files took effect, so launchd reads those files here, at least for the system domain. The first step checks the same for agents.

## The approach

1. **The server does it, at every boot, for daemons and agents both.** When launchd reads a job file under `/System/Library/LaunchDaemons` or `/System/Library/LaunchAgents`, the server serves a version without `RunAtLoad`, `KeepAlive`, `StartInterval` and `StartCalendarInterval`, unless the job is on the boot list.
   - Mach service names, sockets and `LaunchEvents` stay, so every job still starts when it's asked for.
   - Apple's files stay untouched, no copies are written, and nothing goes stale after a macOS update.
   - Edited versions are made the first time launchd reads a file, then kept in memory.
   - `XNUWIN_FULL_BOOT=1` serves the originals.
   - `tools/dev/launchd-ondemand.sh` and its copies retire (`--undo`).
2. **The boot list ships with xnuwin.** It's compiled into the server, with job names only and no Apple code. A file, `%USERPROFILE%\.macos\.xnuwin\boot-services`, adds to it, one name per line. To start with, it holds what WindowServer and an app's first window need:
   - logd, syslogd, notifyd, opendirectoryd: kept at boot today, for the reasons in the tool.
   - configd, cfprefsd, distnoted (daemon and agent), UserEventAgent, securityd, diskarbitrationd.
   - WindowServer, coreservicesd, lsd, fontd.
   - The session stand-in, which replaces loginwindow.

   Steps 1–4 of the ladder grow the list. Finder and the Dock are apps: they start when the user or the stand-in opens them.
3. **A limit on crash loops.** A job that crashes, say, 5 times in 10 minutes is held for the rest of the session. The server answers its launches with "not now" (in the spawn path it already handles), and its lookups fail as they would for a missing service. The server logs every job it holds, with its crash place. Each such job is a bug to fix in xnuwin or, where it is only one job's problem, with a stand-in in `session/`. The limit keeps one broken service from eating the machine meanwhile.
4. **On-demand starts are logged** (job and who asked for it). A lookup that waits for a job that never answers is logged too. That's how a job missing from the boot list shows up. `out/crash/lookups.ps1` already lists the lookups that found no running job.

**Trade-off:** some jobs do their work only because they start at boot or on a timer, and nothing asks for them by name. Periodic cleanup and Spotlight indexing are examples. They stay off until someone needs them and adds them to the boot list.

## The ladder (acceptance tests, in order)

| Step | Test | Proves |
|---|---|---|
| 0 | Change one agent's job file in the server, boot, `launchctl print gui/501/<job>` | launchd reads agents from their files here too (otherwise the cache needs the same change) |
| 1 | Boot with only the boot list, no app; `launchctl list` | the cut works: process count and commit memory, against about 300 processes and 6–7 GB now |
| 2 | Terminal as the user, typing in it | an app's first window with the boot list alone, and on-demand starts as it asks |
| 3 | Then Finder, then switching between the two | services started later, for a second app |
| 4 | Then Safari loads a page | network services on demand |
| 5 | Session left running for 2 hours | no growth from crash loops (held jobs listed) |
| 6 | The shell, Mach and fork test suites, and a boot with `XNUWIN_FULL_BOOT=1` | nothing else changed |

Each step records the process count, commit memory and the time to the first window. The README's "Memory per process" gets the final numbers.

## Work packages

1. **Undo the experiment:** `out/crash/minimal-off.ps1 -Restore` puts launchd's disabled lists back from the test that switched the looping jobs off.
2. **Agents (step 0):** find out where launchd reads the user's agents from, with `XNUWIN_STRACE_ONLY=launchd` around a login.
3. **The server's job-file edit** (`server/vfs.c`, where system-volume files are opened): a plist reader and writer for XML and binary plists, the boot list, `XNUWIN_FULL_BOOT`. Then retire `tools/dev/launchd-ondemand.sh`.
4. **The crash-loop limit** in the server's spawn handling, with its log.
5. **Grow the boot list** with steps 1–4 of the ladder.
6. **The session program (`session/session.c`):** it stops starting SystemUIServer itself if launchd now does it on demand. It keeps switching off the user's agents that do nothing here (Siri, Apple Intelligence, …), because some of them are looked up even when nothing needs them.
7. **README:** "System daemons" describes on-demand start as the default; "Memory per process" gets the new numbers.
