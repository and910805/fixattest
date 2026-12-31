#!/bin/sh
# Locally generated training example. Never derive a real approval pin from the submission.
set -eu
cd "$(dirname "$0")"
. .venv/bin/activate
test "$#" -le 1 || { echo 'Usage: ./demo.sh [text|json]' >&2; exit 64; }
exec .venv/bin/fixattest verify --case examples/current/case --review examples/current/review \
 --realm owned-example --policy-sha256 "$(cat examples/current/PIN)" \
 --as-of "$(cat examples/current/AS_OF)" --format "${1-text}"
