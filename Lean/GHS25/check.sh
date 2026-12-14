#!/bin/sh
# Run from any directory in a checkout that includes the three Lean packages.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$here/../FrodoSecurity"
case "${1-}" in
  --cache) cache=yes ;;
  '') cache=no ;;
  *) echo "Usage: sh check.sh [--cache]" >&2; exit 2 ;;
esac
version=$(lean --version)
printf '%s\n' "$version"
case "$version" in
  *"version 4.36.0,"*) ;;
  *) echo "Use the repository's Lean 4.36.0 toolchain." >&2; exit 1 ;;
esac
if test "$cache" = yes; then
  # One Mathlib import per line, with no filenames or globs.
  set -f
  lake exe cache get $(cat "$here/mathlib-modules.txt")
fi
lake build SecurityProofs.Claims.GHS SecurityProofs.GHSFrodo.Audit
lake env lean SecurityProofs/Claims/GHS.lean
lake env lean SecurityProofs/GHSFrodo/Audit.lean
lake env lean --run "$here/Replay.lean" "$here/modules.txt"
python3 -B "$here/test_example.py"
