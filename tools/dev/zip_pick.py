"""Take files of macOS's system volume out of the installer's update zip, on Windows, without unpacking it (read-only):
   python tools/dev/zip_pick.py UPDATE.zip OUTDIR bin/ps usr/bin/top ...
Streams AssetData/payloadv2/payload.NNN into aa_pick.py (what pick-payload.sh does in a container)."""
import os
import re
import shutil
import subprocess
import sys
import zipfile

if len(sys.argv) < 4:
    sys.exit(__doc__)
pick = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aa_pick.py")
p = subprocess.Popen([sys.executable, "-u", pick, sys.argv[2], "-", "--", *sys.argv[3:]], stdin=subprocess.PIPE)
with zipfile.ZipFile(sys.argv[1]) as z:
    parts = sorted(n for n in z.namelist() if re.fullmatch(r"AssetData/payloadv2/payload\.\d{3}", n))
    try:
        for n in parts:
            with z.open(n) as f:
                shutil.copyfileobj(f, p.stdin, 1 << 22)
        p.stdin.close()
    except OSError:
        pass                           # aa_pick.py has all it was asked for and is gone
sys.exit(p.wait())
