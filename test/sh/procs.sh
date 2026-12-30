# ps, top, pgrep, lsof and job control, inside macOS: prints ok/FAIL per check
t() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fi; }
t "ps shows this shell" 'ps -p $$ | grep -q " *$$ "'
t "ps -ax lists more than 20 processes" '[ $(ps -ax | wc -l) -gt 20 ]'
t "launchd is process 1, without a parent" '[ "$(ps -o ppid= -p 1 | tr -d " ")" = 0 ]'
sleep 57 & p=$!
t "pgrep finds a program by name" 'pgrep -x sleep | grep -qx $p'
t "kill -STOP stops it" 'kill -STOP $p; sleep 0.5; ps -o state= -p $p | grep -q T'
t "kill -CONT lets it run on" 'kill -CONT $p; sleep 0.5; ! ps -o state= -p $p | grep -q T'
exec 7</etc/hosts
t "lsof shows an open file" 'lsof -p $$ | grep -q /etc/hosts'
t "top measures the load" 'top -l 1 -n 3 | grep -q "Load Avg"'
kill $p
