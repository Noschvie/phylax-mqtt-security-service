#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Noschvie
"""Take over password hashes from a Mosquitto password file into DynSec.

    import-pwfile.py PWFILE DYNSEC_JSON USER [USER ...]

PMSS design 6.2, step 5. Rules:
  - only $7$ hashes (same encoding DynSec uses for "encoded_password")
  - only clients that already exist in DYNSEC_JSON (created during bootstrap)
  - never for certificate clients (user names containing "=" or ",")
  - the file is rewritten in place: owner and mode stay unchanged
Run it only while no broker uses DYNSEC_JSON: DynSec reads the file at
start and overwrites it on every change.
"""
import json
import sys


def main(argv):
    if len(argv) < 4:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    pwfile, dynsec, users = argv[1], argv[2], argv[3:]

    hashes = {}
    with open(pwfile, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, sep, pw = line.partition(":")
            if sep:
                hashes[name] = pw

    with open(dynsec, encoding="utf-8") as f:
        data = json.load(f)
    clients = {c.get("username"): c for c in data.get("clients", [])}

    errors = []
    for user in users:
        if "=" in user or "," in user:
            errors.append(f"{user}: certificate client, never gets a password")
        elif user not in hashes:
            errors.append(f"{user}: not in {pwfile}")
        elif not hashes[user].startswith("$7$"):
            errors.append(f"{user}: hash is not $7$")
        elif user not in clients:
            errors.append(f"{user}: client does not exist in {dynsec}")
    if errors:
        for e in errors:
            print("error:", e, file=sys.stderr)
        print("nothing written", file=sys.stderr)
        return 1

    for user in users:
        c = clients[user]
        for old in ("password", "salt", "iterations"):  # 2.0 format
            c.pop(old, None)
        c["encoded_password"] = hashes[user]

    # r+ and truncate keep inode, owner and mode of the file
    with open(dynsec, "r+", encoding="utf-8") as f:
        f.seek(0)
        json.dump(data, f, indent=2)
        f.write("\n")
        f.truncate()
    print(f"hash taken over for: {', '.join(users)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
