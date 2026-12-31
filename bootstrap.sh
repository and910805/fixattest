#!/bin/sh
# Build and install the reviewer tool from a trusted source tree and local wheelhouse.
set -eu
umask 077
test "$#" = 1 && test -d "$1" || { echo 'Usage: ./bootstrap.sh LOCAL_WHEEL_DIRECTORY' >&2; exit 64; }
cache=$(realpath -- "$1")
cd "$(dirname "$0")"
for folder in .builder .venv dist; do
  if test -e "$folder" || test -L "$folder"; then
    echo 'Use a fresh working tree for installation.' >&2
    exit 1
  fi
done
python3 -IB -c 'import sys,platform; assert sys.platform=="linux" and sys.implementation.name=="cpython" and sys.version_info[:2]==(3,12) and platform.machine()=="x86_64", "Use Linux x86-64 and CPython 3.12"'
python3 -IB tools/check_dependencies.py "$cache"
export PIP_CONFIG_FILE=/dev/null
install_local() {
  executable=$1
  shift
  "$executable" -IB -m pip --isolated --disable-pip-version-check install --no-compile --no-index --no-cache-dir --only-binary=:all: --require-hashes --find-links "$cache" "$@"
}
python3 -IB -m venv .builder
install_local .builder/bin/python --force-reinstall -r build.lock
.builder/bin/python -IB tools/build_wheel.py
python3 -IB -m venv .venv
install_local .venv/bin/python --find-links dist -r requirements.lock -r application.lock
.venv/bin/python -IB -m pip --isolated --disable-pip-version-check check
.venv/bin/fixattest --version
echo 'Ready. Activate with . .venv/bin/activate'
