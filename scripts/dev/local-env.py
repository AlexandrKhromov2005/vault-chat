#!/usr/bin/env python3
"""Check the .env file of the local stack or print the Auth operator DSN from it.

The file is read as data and never executed. Only the format of init-local-db.py
is accepted: a regular file with comments and one plain KEY=value per line.
Compose supports more (quotes, multi-line values, interpolation), but could then
take another password than the one read here. An exported AUTH_DB_PASSWORD wins
over the file in Compose, so a different one is refused too.
"""
import os
import re
import stat
import sys
from urllib.parse import quote

KEY = "AUTH_DB_PASSWORD"
LIMIT = 64 * 1024
COMMENT = re.compile(r"#[^\x00-\x08\x0a-\x1f\x7f]*")
# Printable ASCII except the characters that dotenv treats specially.
ASSIGNMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=((?:(?!['\"`$\\#])[!-~])*)")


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
    values = []
    for number, line in enumerate(read(path).replace("\r\n", "\n").split("\n"), 1):
        if not line or COMMENT.fullmatch(line):
            continue
        match = ASSIGNMENT.fullmatch(line)
        if not match:
            sys.exit(f"{path}:{number}: expected a comment or KEY=value without quotes, spaces, $, # or backslashes")
        if match[1] == KEY:
            values.append(match[2])
    if len(values) != 1 or not values[0]:
        sys.exit(f"{path} must set {KEY} exactly once to a non-empty value")
    if os.environ.get(KEY, values[0]) != values[0]:
        sys.exit(f"the exported {KEY} differs from {path} and Compose would use it; run: unset {KEY}")
    return values[0]


def main(argv):
    if len(argv) != 3 or argv[1] not in ("check", "auth-dsn"):
        sys.exit(f"Usage: {argv[0]} check|auth-dsn PATH")
    value = password(argv[2])
    if argv[1] == "auth-dsn":
        print(f"postgres://auth:{quote(value, safe='')}@127.0.0.1:5432/auth_db?sslmode=disable")


if __name__ == "__main__":
    main(sys.argv)
