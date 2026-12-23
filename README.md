# Nokia G-010S-A tools for TELUS firmware

On the TELUS firmware for the Nokia G-010S-A GPON SFP stick, the usual `ONTUSER` / `SUGAR2A041` SSH login doesn't work. The stick generates its SSH password at every boot from 3 characters of its firmware version. Background and the full how-to: [hack-gpon.org: Nokia G-010S-A](https://hack-gpon.org/ont-nokia-g-010s-a/).

Use these only on a stick you own.

| Script | What it does |
|---|---|
| `g010sa_ontuser_password.py` | Prints the `ONTUSER` password for a firmware version. No network. |
| `bruteforce_timing.py` | For a stick whose version you don't know: tries the 3-character codes over SSH until one logs in. It only logs in and disconnects, it never runs a command on the stick. |

## Known passwords

| `IMAGEVERSION` | Software version | `ONTUSER` password | Notes |
|---|---|---|---|
| `3FE46398HJJI05` | HJJ.I05p01 | `s954VSGvss+B` | TELUS, 2022. Tested on a real stick |
| (any) | | `SUGAR2A041` | When `OperatorID` is `0000` or `9999` (unlocked) |

Once you're in, `cat /usr/etc/buildinfo` shows your `IMAGEVERSION`. Please open an issue or PR to add new TELUS versions.

## Password for a known version

Plain Python 3, nothing to install:

```sh
python3 g010sa_ontuser_password.py 3FE46398HJJI05   # IMAGEVERSION
python3 g010sa_ontuser_password.py HJJ.I05p01       # SOFTWAREVERSION
python3 g010sa_ontuser_password.py JJI              # just the 3 characters
python3 g010sa_ontuser_password.py --known          # table of known versions
```

## Finding the password when the version is unknown

Needs [uv](https://docs.astral.sh/uv/), which installs the right paramiko by itself (paramiko 3.x: 4.x and later dropped the old SHA-1 key exchange this stick's dropbear needs). Put the stick in an SFP-to-Ethernet media converter and give your computer an address in 192.168.1.0/24 (not .10).

```sh
# Quick check first: 30 wrong guesses, then confirms the stick still lets you in
uv run bruteforce_timing.py --limit 30 --verify JJI

# Fastest: likely codes first (JJ*, JK*, ...): finds JJI in seconds
uv run bruteforce_timing.py --order likely --workers 4 --kex group1

# Blind search, no assumptions (AAA, AAB, ...)
uv run bruteforce_timing.py --order blind --workers 4 --kex group1
```

| Option | Meaning |
|---|---|
| `--workers N` | Parallel SSH connections. 4 worked well; dropbear limits unauthenticated connections per address |
| `--kex group1` | Cheaper 1024-bit handshake on each reconnect |
| `--pattern J??` | Only codes matching, `?` = any character. `JJ?` = 26 codes, `??I` = 676 |
| `--start JAA` | Start at this code |
| `--digits` | Also try 0-9 (46,656 codes) |
| `--resume` | Carry on after Ctrl-C. Progress is saved in `bruteforce_state.json` |
| `--host` | Stick address, default 192.168.1.10 |

Each run adds a row to `bruteforce_runs*.csv`.

### Measured on a real stick (HJJ.I05p01, 400 MHz)

| Setup | Speed | Time to find `JJI` blind (guess 6,327) | All 17,576 letter codes |
|---|---|---|---|
| 1 connection, default handshake | 1.46 tries/s | ~73 min (estimated) | ~3.4 h |
| `--workers 4 --kex group1` | 4.76 tries/s | **22.2 min** (measured) | ~1.0 h |
| `--order likely` | | 9 guesses, seconds | |

No lockout was seen over 6,000+ failed logins, but the stick did reboot itself once at some point after the runs.

## How the password is made

```
password = first 12 chars of base64( sha256( 39 10 75 | V | "mp" | KEY ) )
```

`V` is characters 9-11 of `IMAGEVERSION` (`JJI` for `3FE46398HJJI05`). `KEY` is a 32-byte static key from `libsec_engine.so`. It's in `g010sa_ontuser_password.py`. Found by reading the flash chip and checked by running the stick's own `/sbin/lcfgmgr` under qemu-mips.

## Credits

Builds on [hack-gpon.org](https://hack-gpon.org/ont-nokia-g-010s-a/) and [hwti/G-010S-A](https://github.com/hwti/G-010S-A).
