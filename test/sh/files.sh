cd /tmp
/bin/rm -rf /tmp/xw
echo "== mkdir -p"
/bin/mkdir -p /tmp/xw/a/b && echo "  made /tmp/xw/a/b"
echo "hello file" > /tmp/xw/a/b/f.txt
echo "== mv"
/bin/mv /tmp/xw/a/b/f.txt /tmp/xw/g.txt && /bin/cat /tmp/xw/g.txt
echo "== ln -s + readlink via ls -l"
/bin/ln -s g.txt /tmp/xw/link && /bin/ls /tmp/xw | /bin/cat
echo "== expr"
echo "  2+3 = $(/bin/expr 2 + 3)"
echo "== ls -R"
/bin/ls -R /tmp/xw
echo "== rm -r"
/bin/rm -r /tmp/xw && echo "  removed"
[ -d /tmp/xw ] && echo "  still there?!" || echo "  gone"
# (zsh needs /usr/lib/libpcre.0.dylib, which tools/dev/make-root.sh does not pick yet)
echo "done"
