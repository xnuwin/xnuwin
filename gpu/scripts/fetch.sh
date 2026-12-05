#!/bin/sh
# fetch.sh <dir>: metal2vulkan (GPL-2.0-or-later OR LGPL-3.0-or-later) at the revision xnulinux uses, clean (any
# earlier edits undone), into <dir>. Run in the build container (scripts/build-bridge.sh); never committed.
set -e
d=$1
rev=d9236a8a11d3b90a1aa27b54e2d74d3891c4d2e5   # v0.2.0
if [ "$(git -C $d rev-parse HEAD 2>/dev/null)" != $rev ]; then
    rm -rf $d && mkdir -p $d
    git -C $d init -q
    git -C $d remote add origin https://github.com/steelbrain/metal2vulkan.git
    git -C $d fetch -q --depth 1 origin $rev && git -C $d checkout -q FETCH_HEAD
fi
git -C $d checkout -q -- . && git -C $d clean -qfd
echo "metal2vulkan at $(git -C $d rev-parse --short HEAD)"
