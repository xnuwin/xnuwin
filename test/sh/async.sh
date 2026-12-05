# Asynchronous signal delivery: the shell computes (builtins only, no syscalls)
# while a child keeps signalling it; every trap must run and the loop survive.
n=0
trap 'n=$((n+1))' USR1
( i=0; while [ $i -lt 300 ]; do kill -USR1 $$; i=$((i+1)); done ) &
k=0
while [ $n -lt 300 ] && [ $k -lt 3000000 ]; do k=$((k+1)); done
wait
echo "traps: $n"                       # fewer than 300: signals pending at once merge, as POSIX allows
[ $n -gt 0 ] && echo "async ok"
