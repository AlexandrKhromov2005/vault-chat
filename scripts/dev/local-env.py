#!/usr/bin/env python3
"""Check the .env file of the local stack or print the Auth operator DSN from it.

The file is read as data and never executed. Symlinks, anything but a regular
file, and a missing, repeated, quoted or interpolated AUTH_DB_PASSWORD are
refused: Compose could take another value than the one read here.
"""
import os
import re
import stat
import sys
from urllib.parse import quote

KEY = "AUTH_DB_PASSWORD"
LIMIT = 64 * 1024


def read(path):
    # O_NONBLOCK: opening a FIFO must fail the check below instead of hanging.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if os.path.islink(path):
        sys.exit(f"{path} is a symlink; remove it")
    try:
        fd = os.open(path, flags)
    except OSError as error:
        sys.exit(f"Cannot read {path}: {error.strerror}")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        sys.exit(f"{path} is not a regular file; remove it")
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(LIMIT + 1)
    if not data:
        sys.exit(f"{path} is empty; remove it")
    if len(data) > LIMIT:
        sys.exit(f"{path} is larger than {LIMIT} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        sys.exit(f"{path} is not UTF-8 text")


def password(path):
    lines = re.findall(rf"^[ \t]*(?:export[ \t]+)?{KEY}[ \t]*[=:].*$", read(path), re.M)
    if len(lines) != 1:
        sys.exit(f"{path} must set {KEY} exactly once, found {len(lines)}")
    match = re.fullmatch(rf"{KEY}=([^\s'\"`$\\#]+)", lines[0].rstrip("\r"))
    if not match:
        sys.exit(f"{path} must set {KEY} to a plain value without quotes, spaces, $, # or backslashes")
    return match[1]


def main(argv):
    if len(argv) != 3 or argv[1] not in ("check", "auth-dsn"):
        sys.exit(f"Usage: {argv[0]} check|auth-dsn PATH")
    value = password(argv[2])
    if argv[1] == "auth-dsn":
        print(f"postgres://auth:{quote(value, safe='')}@127.0.0.1:5432/auth_db?sslmode=disable")


if __name__ == "__main__":
    main(sys.argv)
