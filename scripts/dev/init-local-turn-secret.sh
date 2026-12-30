#!/bin/sh
# Generate the secret that local Calls and coturn share.
#
# Usage: scripts/dev/init-local-turn-secret.sh [DIR]   (default DIR: secrets)
#
# An existing regular file is kept; delete it to rotate. Anything else at its
# path, a symlink included, is refused: Compose would mount whatever it names.
#
# Permissions are those of gen-jwt-keys.sh: the containers run as another user,
# so the file is world-readable and the directory is accessible to its owner
# only. Run gen-jwt-keys.sh first, it creates the directory.
set -eu

dir=${1:-secrets}
path=$dir/turn_secret

fail() {
	echo "init-local-turn-secret: $1" >&2
	exit 1
}

[ -d "$dir" ] && [ ! -L "$dir" ] || fail "$dir is not a directory; run scripts/gen-jwt-keys.sh first"
[ ! -L "$path" ] || fail "$path is a symlink; remove it"
if [ -e "$path" ]; then
	[ -f "$path" ] || fail "$path is not a regular file; remove it"
	[ -s "$path" ] || fail "$path is empty; remove it"
	echo "keeping existing $path"
	exit 0
fi

secret=$(openssl rand -hex 32)
umask 022
# noclobber: does not follow or replace what appeared since the checks.
(set -C && printf '%s\n' "$secret" >"$path") || fail "cannot create $path"
echo "generated $path"
