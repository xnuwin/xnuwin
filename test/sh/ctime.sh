# A file's change time (ctime) moves with its attributes, mode and name, and the contents' time stays.  sh ctime.sh
f=/tmp/ctime.$$; echo x > $f; bad=0; m=$(stat -f %m $f)
t() { a=$(stat -f %Fc $f); m=$(stat -f %Fm $f); sleep 0.3; "$@"; b=$(stat -f %Fc $f); [ "$a" != "$b" ] && [ "$(stat -f %Fm $f)" = "$m" ] && echo "ok   $1 $2" || { echo "FAIL $*: change $a, $b; contents $m, $(stat -f %Fm $f)"; bad=$((bad+1)); }; }
t xattr -w user.a 1 $f; t xattr -w user.a 2 $f; t xattr -d user.a $f; t chmod 600 $f
a=$(stat -f %Fc $f); [ "$a" = "$(python3 -c 0 2>/dev/null; ruby -e "print File.open('$f').stat.ctime.strftime('%s.%N')")" ] && echo "ok   open file says the same" || { echo "FAIL open file: $a"; bad=$((bad+1)); }
rm $f; exit $bad
