echo "builtins: hello from $0"
x=world
echo "variables: hi $x, 6*7=$((6*7)), bash $BASH_VERSION"
for i in 1 2 3; do printf 'loop %s\n' "$i"; done
echo "external command (fork + exec):"
/bin/echo "  /bin/echo says hi"
echo "exit status of /usr/bin/false: $(/usr/bin/false; echo $?)"
echo "command substitution: [$(/bin/echo from a subshell)]"
echo "pipeline:"
/bin/echo "  one two three" | /bin/cat
echo "done"
