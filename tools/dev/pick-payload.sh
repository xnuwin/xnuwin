#!/bin/sh
# In python:3.12-alpine, /work = xnuwin/apple, /tools = xnuwin/tools:
# stream all payloadv2 chunks out of the OS zip into aa_pick.py.
#   docker run --rm -v "${PWD}\apple:/work" -v "${PWD}\tools:/tools" -w /work python:3.12-alpine sh /tools/dev/pick-payload.sh PATH...
# The root's tools so far (then tools/dev/make-root.sh, or copy apple/picks into apple/root):
#   bin/sh bin/bash bin/zsh bin/cat bin/echo bin/ls bin/pwd usr/bin/env usr/bin/false usr/bin/true usr/bin/uname
#   bin/sleep bin/kill bin/ps bin/date bin/test bin/chmod bin/cp bin/dd bin/df bin/hostname bin/rmdir bin/stty
#   usr/bin/yes usr/bin/head usr/bin/tail usr/bin/wc usr/bin/sort usr/bin/uniq usr/bin/tr usr/bin/cut usr/bin/find
#   usr/bin/xargs usr/bin/less usr/bin/clear usr/bin/tput usr/bin/which usr/bin/basename usr/bin/dirname
#   usr/bin/touch usr/bin/awk usr/bin/seq usr/bin/printf usr/bin/tee usr/bin/du usr/bin/diff usr/bin/top usr/bin/time
apk add --no-cache 7zip >/dev/null 2>&1
Z=$(ls stage2/*.zip)
mkdir -p picks
i=0
while [ $i -le 43 ]; do
  n=$(printf '%03d' $i)
  7zz e -so "$Z" "AssetData/payloadv2/payload.$n" 2>/dev/null
  i=$((i + 1))
done | python3 -u /tools/dev/aa_pick.py picks - -- "$@"
