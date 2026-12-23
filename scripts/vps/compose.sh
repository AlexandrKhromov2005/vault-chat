#!/bin/sh
# The production Compose project, for scripts that are not written in sh.
set -eu
. "$(dirname -- "$0")/common.sh"
root_only
compose "$@"
