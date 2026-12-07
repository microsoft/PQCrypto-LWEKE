#!/bin/sh
# Replay the two refinement proofs and validate the C callers they describe.
set -eu
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
lake build
lake env lean Tests/Audit.lean
lake env lean Tests/IetfVectors.lean
lake env python3 Tests/imports.py
python3 CRef_to_Lean/check-source.py
python3 CRef_to_Lean/caller-heap/extract.py
python3 CRef_to_Lean/api-c/wrapper.py
