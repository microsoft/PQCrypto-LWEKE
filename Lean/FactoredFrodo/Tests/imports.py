#!/usr/bin/env python3
"""Check the local module boundaries using the Lean parser (no build needed).

Run: lake env python3 Tests/imports.py
"""
import os
from collections import deque
from functools import lru_cache
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, LEAN_SRC_PATH=os.pathsep.join(filter(None, (
    str(ROOT), os.environ.get("LEAN_SRC_PATH")
))))
ALG, IETF = "AlgebraicFrodoKEM", "IetfFrodoKEM"
AI, CI, PACKAGE = "AlgebraicIetfRefinement", "CRefIetfRefinement", "FactoredFrodo"


def module(path):
    return ".".join(path.relative_to(ROOT).with_suffix("").parts)


@lru_cache(maxsize=None)
def imports(name):
    source = Path(*name.split(".")).with_suffix(".lean")
    result = subprocess.run(["lean", "--src-deps", str(source)], cwd=ROOT,
                            env=ENV, text=True, stdout=subprocess.PIPE, check=True)
    paths = ((ROOT / line).resolve() for line in result.stdout.splitlines())
    return [module(p) for p in paths if p.is_relative_to(ROOT) and
            not p.is_relative_to(ROOT / ".lake")]


def check(start, allowed, required=()):
    """Breadth first search gives a shortest import path in each diagnostic."""
    seen = {start}
    pending = deque([(start,)])
    while pending:
        path = pending.popleft()
        for child in imports(path[-1]):
            if child in seen:
                continue
            seen.add(child)
            route = (*path, child)
            if allowed(child):
                pending.append(route)
            else:
                yield "forbidden import: " + " -> ".join(route)
    for name in sorted(set(required) - seen):
        yield f"{start} does not reach {name}"


def main():
    common = lambda n: n.startswith("Common.")
    cmodel = lambda n: n.startswith("CRef_to_Lean.")
    problems = []
    # Check every foundation and C module, even one not currently used by the bridges.
    for group, allowed in [("Common", common), ("CRef_to_Lean", lambda n: cmodel(n) or common(n))]:
        for file in sorted((ROOT / group).rglob("*.lean")):
            problems.extend(check(module(file), allowed))
    problems.extend(check(ALG, lambda _: False))  # only external mathematics
    problems.extend(check(IETF, common))
    problems.extend(check(AI, lambda n: not cmodel(n) and n not in (CI, PACKAGE), [ALG, IETF]))
    problems.extend(check(CI, lambda n: n not in (ALG, AI, PACKAGE),
                          [IETF, "CRef_to_Lean.ReferenceAPI"]))
    for bridge in [AI, CI]:
        if bridge not in imports(PACKAGE):
            problems.append(f"{PACKAGE} does not import {bridge}")
    if problems:
        sys.exit("\n".join(problems))
    print("Import boundaries checked: independent specifications, C model and two refinement proofs.")


if __name__ == "__main__":
    main()
