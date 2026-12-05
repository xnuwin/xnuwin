# Interactive bash in a pseudoconsole (out\conpty.exe), typed at like a person:
# readline editing and history, Ctrl-C at the prompt and on running commands,
# the tty line discipline, traps, job control, SIGPIPE, read -t.
#   .\test\run-tty.ps1 [-Root ..\apple\root]
param([string]$Root = (Join-Path $PSScriptRoot '..\apple\root'))
$ErrorActionPreference = 'Continue'
$out = Join-Path $PSScriptRoot '..\out'
$x = (Resolve-Path (Join-Path $out 'xnuwin.exe')).Path
$r = (Resolve-Path $Root).Path
$h = ((Resolve-Path (Join-Path $PSScriptRoot 'sh\tty-helpers.sh')).Path -replace '\\', '/')

# step, then what the screen must show afterwards
$steps = @(
    'e:$ ', "s:. $h\r",
    's:echo one\r', 'e:one',
    's:\e[A\r', 'e:one',                                         # history: up arrow
    's:ech\t tab-done\r', 'e:tab-done',                          # completion
    's:abc', 'w:300', 's:\x03', 'w:500', 's:echo after-ctrlc\r', 'e:after-ctrlc',   # Ctrl-C at the prompt
    's:spin\r', 'w:2500', 's:\x03', 'w:1000', 's:echo spin=$?\r', 'e:spin=130',    # Ctrl-C, busy child
    's:sleepint\r', 'w:2000', 's:\x03', 'w:800', 's:echo sleep=$?\r', 'e:sleep=130',  # Ctrl-C, blocked child
    's:readtimeout\r', 'e:read-timeout=1',                       # SIGALRM ends a tty read
    's:read v\r', 'w:700', 's:hellx\x7fo wor\x17world\r', 'w:300', 's:echo v=[$v]\r', 'e:v=[hello world]',   # erase, ^W
    's:cat\r', 'w:700', 's:line1\r', 'w:300', 's:\x04', 'w:500', 's:echo cat=$?\r', 'e:cat=0',              # ^D
    's:f() { echo caught-usr1; }; trap f USR1; kill -USR1 $$\r', 'e:caught-usr1',
    's:selfterm; echo term=$?\r', 'e:term=143',
    's:trapint; echo trapint=$?\r', 'e:trapint=3',
    's:pipefail; echo pipe=$?\r', 'e:got-yy',
    's:killbg\r', 'e:killed=143',
    's:sleep 1 &\r', 'w:3000', 's:\r', 'e:Done',                 # SIGCHLD: bash reaps and reports the job
    's:exit\r'
)
Get-Process xnuwin -ErrorAction SilentlyContinue | Stop-Process -Force
$o = & (Join-Path $out 'conpty.exe') -p -t 15000 @steps -- $x --root $r "$r\bin\bash" -i 2>&1
$o
if ($LASTEXITCODE -eq 0) { "run-tty: all steps passed" } else { "run-tty: FAILED (exit $LASTEXITCODE)"; exit 1 }
