#!/usr/bin/env python3
"""ONTUSER SSH password for Nokia G-010S-A firmware that generates it at boot.

On firmware with this behaviour (seen on the Telus build 3FE46398HJJI05 / HJJ.I05p01),
/sbin/lcfgmgr sets the ONTUSER password at every boot unless the RI OperatorID is
0000 or 9999 (then it restores SUGAR2A041):

    password = base64(sha256(39 10 75 | version[3] | "mp" | KEY))[:12]

version[3] is characters 9-11 of IMAGEVERSION (/usr/etc/buildinfo), and KEY is the
32-byte static key from libsec_engine.so (getStaticVersion type 3).

Usage:
    g010sa_ontuser_password.py 3FE46398HJJI05     # IMAGEVERSION
    g010sa_ontuser_password.py HJJ.I05p01         # SOFTWAREVERSION
    g010sa_ontuser_password.py JJI                # the 3 characters directly
    g010sa_ontuser_password.py --known            # passwords for known versions
"""
import base64
import hashlib
import re
import sys

PREFIX = bytes.fromhex("391075")
SUFFIX = b"mp"
KEY = bytes.fromhex("10f5a403164a84491616c08511cb05ea2c492c162956c9973c4b3fbdba7c3281")
UNLOCKED_PASSWORD = "SUGAR2A041"

# Firmware checked so far: (IMAGEVERSION, SOFTWAREVERSION, generates a password?, notes).
# Add rows as more builds are checked (look for gen_password in /sbin/lcfgmgr).
KNOWN_VERSIONS = [
    ("3FE46398HJJI05", "HJJ.I05p01", True, "Telus, 2022 (tested on a real stick)"),
    ("3FE46398BGCB22", "BGC.B22p03", False, "Nokia stock, 2019 (no gen_password in lcfgmgr)"),
]


def version_code(text: str) -> str:
    """Return the 3 characters lcfgmgr takes from IMAGEVERSION."""
    t = text.strip().upper()
    if re.fullmatch(r"[0-9A-Z]{3}", t):
        return t
    if t.startswith("3FE") and len(t) >= 12:
        return t[9:12]
    if t.startswith("ALCL") and len(t) >= 11:
        return t[8:11]
    m = re.fullmatch(r"[0-9A-Z]([0-9A-Z]{2})\.([0-9A-Z])[0-9A-Z]{2}.*", t)
    if m:  # SOFTWAREVERSION like HJJ.I05p01 -> IMAGEVERSION 3FE46398HJJI05
        return m.group(1) + m.group(2)
    raise ValueError(f"can't read a version from {text!r}")


def password(code: str) -> str:
    digest = hashlib.sha256(PREFIX + code.encode("ascii") + SUFFIX + KEY).digest()
    return base64.b64encode(digest).decode("ascii")[:12]


def main(argv):
    if len(argv) != 2 or argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 1
    if argv[1] == "--known":
        print(f"{'IMAGEVERSION':16} {'SW version':12} {'password':14} notes")
        for image, sw, generates, note in KNOWN_VERSIONS:
            pw = password(version_code(image)) if generates else UNLOCKED_PASSWORD
            print(f"{image:16} {sw:12} {pw:14} {note}")
        print(f"\nIf OperatorID is 0000 or 9999 the password is {UNLOCKED_PASSWORD}.")
        return 0
    code = version_code(argv[1])
    print(f"version code: {code}")
    print(f"ONTUSER password: {password(code)}")
    print(f"(if OperatorID is 0000/9999, or the firmware doesn't generate one: {UNLOCKED_PASSWORD})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
