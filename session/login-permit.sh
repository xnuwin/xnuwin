#!/bin/sh
# login-permit.sh [--undo]: login(1) without Open Directory, as root:
#   tools/setup-session.ps1 runs it (from /Library/Xnuwin)
# Terminal.app runs each shell through /usr/bin/login -pf <user> (already authenticated), and
# login's PAM stack still asks opendirectoryd whether the account may log in (pam_opendirectory's
# account module), which xnuwin's opendirectoryd does not answer yet: the window stays empty.
# This makes /etc/pam.d/login and login.term permit the session (pam_permit), as a container image
# would; the originals are kept as <file>.xnuwin-orig and --undo puts them back.
for f in /etc/pam.d/login /etc/pam.d/login.term; do
    if [ "$1" = --undo ]; then
        [ -f "$f.xnuwin-orig" ] && mv "$f.xnuwin-orig" "$f" && echo "login-permit: $f restored"
        continue
    fi
    if [ -f "$f.xnuwin-orig" ]; then echo "login-permit: $f already done"; continue; fi
    cat "$f" > "$f.xnuwin-orig" || exit 1      # (cp needs fcopyfile, not in xnuwin yet)
    cat > "$f" <<'EOF'
# login under xnuwin (session/login-permit.sh; the original is login*.xnuwin-orig)
auth       sufficient     pam_permit.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
EOF
    echo "login-permit: $f permits the session"
done
