# When the front application quits, does another one come to the front? Runs in the desktop, as its user:
#   frontquit.sh: ends Calculator TIMES times and says who is in front after it
TIMES=${TIMES:-4}; bad=0
l() { /usr/bin/lsappinfo "$@" 2>/dev/null; }
who() { l info -only name $(l front) | sed 's/.*=//' | tr -d '"\n'; }
n=0; while [ $n -lt $TIMES ]; do
  /usr/bin/open -a Calculator; i=0; until [ "$(who)" = Calculator ] || [ $i -gt 12 ]; do i=$((i+1)); sleep 0.5; done
  sleep 1.5; a=$(who); kill $(pgrep -x Calculator); sleep 1.5; b=$(who)
  [ "$a" = Calculator ] && [ -n "$b" ] && [ "$b" != Calculator ] && r="ok  " || { r=FAIL; bad=1; }
  echo "$r front: $a, after it quit: ${b:-nobody}"; n=$((n+1))
done; exit $bad
