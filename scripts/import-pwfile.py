#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Noschvie
"""Take over password hashes from a Mosquitto password file into DynSec.

    import-pwfile.py PWFILE DYNSEC_JSON USER [USER ...]

PMSS design 6.2, step 5. Rules:
  - only $7$ hashes (same encoding DynSec uses for "encoded_password")
  - only clients that already exist in DYNSEC_JSON (created during bootstrap)
  - never for certificate clients (user names containing "=" or ",")
  - never for admin identities: reserved names (pmss-*, dynsec-bootstrap)
    and clients with role_security_manager, assigned directly or through a
    group, authenticate by certificate only; a password would make them
    usable on the password listeners
  - the file is replaced atomically (temporary file in the same directory,
    then rename); owner and mode of the original are kept
Exit status: 0 done; 1 refused or failed, original untouched; 2 usage;
3 original already replaced, but syncing the directory failed afterwards.
Run it only while no broker uses DYNSEC_JSON: DynSec reads the file at
start and overwrites it on every change.
"""
import json
import os
import sys
import tempfile

RESERVED_PREFIX = "pmss-"            # design 7.3, SEC-23
RESERVED_NAMES = {"dynsec-bootstrap"}  # bootstrap admin, design 6.2
ADMIN_ROLE = "role_security_manager"
EXIT_REPLACED_UNSYNCED = 3


class DirectorySyncError(OSError):
    """The file was already replaced; only its durability is unconfirmed."""


def write_atomic(path, data):
    """Replace path with data without ever leaving a partial file.

    The new content goes to a temporary file in the same directory, gets
    the owner and mode of the original, is flushed to disk and then
    renamed over the original. On any error up to the rename the original
    is untouched. After the rename only the directory sync is left; if it
    fails, DirectorySyncError is raised although the new file is in place.
    """
    st = os.stat(path)
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".import-pwfile-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, st.st_mode & 0o7777)
        if (st.st_uid, st.st_gid) != (os.geteuid(), os.getegid()):
            os.chown(tmp, st.st_uid, st.st_gid)  # needs root, as with sudo
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    try:
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as e:
        raise DirectorySyncError(e.errno, e.strerror, directory) from e


def effective_roles(data, username, client):
    """Roles of a client: its own plus those of every group it belongs to.

    Membership is read from the groups' "clients" lists and from the
    client's own "groups" list, so either form of the file is covered.
    """
    roles = {r.get("rolename") for r in client.get("roles", [])}
    joined = {g.get("groupname") for g in client.get("groups", [])}
    for group in data.get("groups", []):
        members = {m.get("username") for m in group.get("clients", [])}
        if group.get("groupname") in joined or username in members:
            roles |= {r.get("rolename") for r in group.get("roles", [])}
    return roles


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
        roles = effective_roles(data, user, clients.get(user, {}))
        if "=" in user or "," in user:
            errors.append(f"{user}: certificate client, never gets a password")
        elif user.startswith(RESERVED_PREFIX) or user in RESERVED_NAMES:
            errors.append(f"{user}: reserved admin identity, never gets a password")
        elif ADMIN_ROLE in roles:
            errors.append(f"{user}: has {ADMIN_ROLE} (directly or via a group), admins never get a password")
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

    taken_over = f"hash taken over for: {', '.join(users)}"
    try:
        write_atomic(dynsec, data)
    except DirectorySyncError as e:
        print(f"warning: {dynsec} was replaced ({taken_over}), but syncing "
              f"its directory failed: {e}", file=sys.stderr)
        print("the new file is in place and may not survive a crash or power "
              "loss yet; run sync before relying on it", file=sys.stderr)
        return EXIT_REPLACED_UNSYNCED
    print(taken_over)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
