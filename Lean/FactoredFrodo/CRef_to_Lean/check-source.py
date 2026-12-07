"""Verify the shipped scalar source and reconstruct the pinned upstream inventory."""
import hashlib
from pathlib import Path
from shutil import copytree
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent

def inventory(directory):
    return {f.relative_to(directory).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in directory.rglob("*") if f.is_file()}

def manifest(name):
    entries = {}
    for line in (ROOT / f"{name}.sha256").read_text().splitlines():
        digest, filename = line.split("  ", 1)
        path = Path(filename).relative_to(name).as_posix()
        if path in entries:
            raise ValueError(f"duplicate file in manifest: {path}")
        entries[path] = digest
    return entries

def main():
    original = manifest("upstream")
    candidate = manifest("reference")
    if inventory(ROOT / "reference") != candidate:
        raise ValueError("shipped C files differ from reference.sha256")
    with TemporaryDirectory(prefix="frodo-source-replay-") as tmp:
        fresh = Path(tmp) / "source"
        copytree(ROOT / "reference", fresh)
        # Applying outside a Git repository works for tarball distributions too.
        patch = ROOT / "FrodoKEM-portability.patch"
        subprocess.run(["git", "apply", "--reverse", "--whitespace=nowarn", patch], cwd=fresh, check=True)
        if inventory(fresh) != original:
            raise ValueError("reversing the patch did not reproduce upstream.sha256")
        subprocess.run(["git", "apply", "--whitespace=nowarn", patch], cwd=fresh, check=True)
        if inventory(fresh) != candidate:
            raise ValueError("replaying the patch did not reproduce the candidate")
    changes = sum(original.get(f) != candidate.get(f) for f in original.keys() | candidate.keys())
    print(f"Reproduced the {len(candidate)}-file candidate from the pinned source ({changes} changed).")

if __name__ == "__main__":
    main()
