# Folders deeper than Windows' 260 characters: walked, entered, worked in.   sh deep.sh
B=/tmp/deep.$$; mkdir -p "$B"; ok=0; bad=0; t() { if [ "$2" = "$3" ]; then ok=$((ok+1)); else bad=$((bad+1)); echo "FAIL $1: got '$2', wanted '$3'"; fi; }
# at every length around the limit: a folder with a folder with a file in it, and a neighbour after them
for n in 222 $(seq 232 2 250); do s=$(printf 'x%.0s' $(seq 1 $((n - ${#B} - 1)))); d=$B/$s; mkdir -p "$d/in" "$d/later" && echo hi > "$d/in/f" && echo hi > "$d/later/g"; t "find, $n" "$(find "$d" 2>&1 | wc -l | tr -d ' ')" 5
  t "cd and back, $n" "$(cd "$d/in" && cat f && cd .. && ls | tr '\n' ' ')" "hi
in later "; rm -rf "$d"; [ -e "$d" ] && t "rm -rf, $n" there gone; done
D=$B; for i in 1 2 3 4 5 6 7 8; do D=$D/a_folder_with_a_rather_long_name_number_$i; done; mkdir -p "$D"; cd "$D" || echo "FAIL cd"
t pwd "$(/bin/pwd -P)" "/private$D"; echo one > f; t "a relative file" "$(cat f)" one; mkdir s; mv f s/g; t "mv" "$(ls s)" g; t "a program started here" "$(ruby -e 'print Dir.pwd.length, File.read("s/g")')" "$(printf '%s' "/private$D" | wc -c | tr -d ' ')one"
t "a shell's child" "$(sh -c 'cd s; cat g; cd ..; ls')" "one
s"; t "find from here" "$(find . | wc -l | tr -d ' ')" 3; cd /; t "ls -R" "$(ls -R "$B" | grep -c :)" 9; rm -rf "$B"; [ -e "$B" ] && t "rm" there gone
echo "$ok ok, $bad wrong"
