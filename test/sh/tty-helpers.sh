# Helpers for test/run-tty.ps1: sourced by the interactive bash under test.
spin() { bash -c 'while :; do :; done'; }                 # a busy child, for Ctrl-C
selfterm() { bash -c 'kill -TERM $$'; }                  # a child that signals itself
trapint() { bash -c 'trap "echo trapped-int; exit 3" INT; kill -INT $$; echo not-reached'; }
bgjob() { bash -c 'sleep 1; exit 5' & }                  # reported by bash as "Exit 5" at a later prompt
killbg() { sleep 30 & pid=$!; sleep 1; kill -TERM $pid; wait $pid; echo killed=$?; }   # (after the child reset SIGTERM)
pipefail() { bash -c 'while :; do echo y; done' | bash -c 'read a; read b; echo got-$a$b'; }
readtimeout() { read -t 1 x; echo read-timeout=$?; }     # setitimer -> SIGALRM
sleepint() { sleep 30; }                                   # a child blocked in a syscall, for Ctrl-C
