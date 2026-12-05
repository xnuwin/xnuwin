echo "== redirection"
echo "line one" > /tmp/xnuwin-t.txt
echo "line two" >> /tmp/xnuwin-t.txt
/bin/cat /tmp/xnuwin-t.txt
echo "== cat < file | cat"
/bin/cat < /tmp/xnuwin-t.txt | /bin/cat
echo "== while read"
n=0
while read l; do n=$((n+1)); echo "  $n: $l"; done < /tmp/xnuwin-t.txt
echo "== test / if"
if [ -f /tmp/xnuwin-t.txt ]; then echo "  file exists"; fi
if /usr/bin/false; then echo "  wrong"; else echo "  false is false"; fi
/usr/bin/true && echo "  true && works"
echo "== status"
(exit 7); echo "  subshell exit: $?"
/bin/sh -c 'exit 5'; echo "  sh -c exit: $?"
echo "== ls /bin"
/bin/ls /bin
echo "== ls -l"
/bin/ls -l /tmp/xnuwin-t.txt
echo "== uname, pwd, env"
/usr/bin/uname -a
cd /tmp && /bin/pwd
/usr/bin/env | /bin/cat >/dev/null; echo "  env ok"
echo "== three-stage pipeline"
/bin/echo "c b a" | /bin/cat | /bin/cat
echo "== background + wait"
/bin/echo "  from the background" &
wait
echo "done"
