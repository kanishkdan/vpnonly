#!/usr/bin/env python3
"""parse-wg.py: MTU handling and the session file it writes.

    python3 tests/parse-wg-test.py
"""
import pathlib
import subprocess
import sys
import tempfile

PARSER = pathlib.Path(__file__).resolve().parent.parent / "parse-wg.py"
KEY = "A" * 43 + "="
CONF = ("[Interface]\nPrivateKey = %s\nAddress = 10.64.1.2/32, fc00::2/128\n%s\n"
        "[Peer]\nPublicKey = %s\nEndpoint = 1.2.3.4:51820\n")

# (MTU line in the config, expected MTU printed; None means it must be refused)
CASES = [
    ("", "1420"),
    ("MTU = 1380", "1380"),
    ("MTU = 1280 # Mullvad over PPPoE", "1280"),
    ("mtu=1500", "1500"),
    ("MTU = 01400", "1400"),
    ("MTU = 1279", None),
    ("MTU = 1501", None),
    ("MTU = 9000", None),
    ("MTU = abc", None),
    ("MTU =", None),
    ("MTU = -1400", None),
    ("MTU = 1380 1400", None),
    ("MTU = ١٣٨٠", None),   # Arabic-Indic digits: isdigit() but not ASCII
]

failed = 0
with tempfile.TemporaryDirectory() as tmp:
    src, out = pathlib.Path(tmp, "in.conf"), pathlib.Path(tmp, "out.conf")
    for line, want in CASES:
        src.write_text(CONF % (KEY, line, KEY), encoding="utf-8")
        out.unlink(missing_ok=True)
        r = subprocess.run([sys.executable, str(PARSER), str(src), str(out)],
                           capture_output=True, text=True)
        if want is None:
            ok = r.returncode == 1 and "invalid MTU" in r.stderr and not out.exists()
        else:
            # wg setconf rejects an MTU line, so it must not reach the session file
            ok = (r.returncode == 0 and r.stdout.split() == ["10.64.1.2", "1.2.3.4:51820", want]
                  and "mtu" not in out.read_text().lower())
        if not ok:
            failed += 1
            print("FAIL %r: rc=%d out=%r err=%r" % (line, r.returncode, r.stdout, r.stderr))

print("%d/%d passed" % (len(CASES) - failed, len(CASES)))
sys.exit(1 if failed else 0)
