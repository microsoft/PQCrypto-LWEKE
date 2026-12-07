#!/usr/bin/env python3
"""Reconstruct the helper-verification layout; no downloads or writes to the source tree."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
PACKAGE = SRC.parent
ARCHIVE = HERE / 'artifacts.tar.gz'
LEAN_436_OVERLAY = HERE / 'native-evidence-lean436.patch'
LEAN_436_OVERLAY_SHA256 = '092911f3e7f085ca09dcc5e4a4287fd9a46a0fe33bcc6ef79a7aac0f1d338e35'

def stage(work):
    manifest = dict(line.split('  ', 1)[::-1] for line in (HERE/'v3.sha256').read_text().splitlines())
    seen = set()
    with tarfile.open(ARCHIVE, 'r:gz') as archive:
        for member in archive:
            name = member.name
            if (name not in manifest or name in seen or not member.isfile() or
                    Path(name).is_absolute() or '..' in Path(name).parts):
                raise SystemExit(f'unexpected archive entry: {name}')
            payload = archive.extractfile(member).read()
            if manifest[name] != hashlib.sha256(payload).hexdigest():
                raise SystemExit(f'native evidence differs from v3.sha256: {name}')
            target = work/name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)
            seen.add(name)
    if seen != set(manifest):
        raise SystemExit('incomplete native evidence archive')
    (work/'reference').symlink_to(SRC/'reference', target_is_directory=True)
    for f in [*SRC.glob('*.lean'), *(PACKAGE/'Common').glob('*.lean')]:
        target = work/'Frodo'/f.name
        if target.exists():
            raise RuntimeError(f'duplicate Lean input: {target.name}')
        target.write_text(re.sub(r'^import (?:CRef_to_Lean|Common)\.', 'import Frodo.', f.read_text(), flags=re.M))
    shutil.copyfile(PACKAGE/'lean-toolchain',work/'lean-toolchain')
    (work/'lakefile.toml').write_text('name = "NativeEvidence"\n\n[[lean_lib]]\nname = "Frodo"\n')
    if (work/'lean-toolchain').read_text().strip() == 'leanprover/lean4:v4.36.0':
        if hashlib.sha256(LEAN_436_OVERLAY.read_bytes()).hexdigest() != LEAN_436_OVERLAY_SHA256:
            raise SystemExit('Lean 4.36 staged overlay differs from its pinned digest')
        execute(work, 'git', 'apply', '--check', '--whitespace=error', LEAN_436_OVERLAY)
        execute(work, 'git', 'apply', '--whitespace=error', LEAN_436_OVERLAY)

def execute(work, *cmd, env=None):
    cmd = [str(arg) for arg in cmd]
    print('+', ' '.join(cmd), flush=True)
    subprocess.run(cmd, cwd=work, env=env, check=True)

def run(work, mode):
    def py(script, *args, env=None):
        execute(work, sys.executable, script, *args, env=env)
    # Calibration, source-tree identity and byte-for-byte regeneration do not use a solver.
    py(SRC/'check-source.py')
    if mode in ('source','all'):
        for path in ['cproof/check_profiles.py','linked-noise-c/bind.py','generator-raw/extract.py',
                     'linked-matrix-c/extract.py','linked-codec/message_map.py','linked-codec/packing_map.py',
                     'shake-bytes/check.py','shake-bytes/negative.py']:
            py(path)
    if mode in ('aes','all'):
        execute(work,'lake','build','Frodo.ByteCircuit')
        py('linked-aes/verify.py','--mutations')
    if mode in ('solvers','all'):
        bins = ['cbmc','goto-cc','goto-instrument','frama-c','z3','alt-ergo','gcc','g++','lean','lake']
        missing = [name for name in bins if shutil.which(name) is None]
        if missing:
            raise SystemExit('native solvers/tools missing from PATH: '+', '.join(missing))
        execute(work,'lake','build','Frodo.KEM','Frodo.LinkedMatrixExtract','Frodo.ReachableContracts')
        execute(work,'lake','env','lean','genmul-c/Contract.lean')
        execute(work,'lake','env','lean','gen-c/Word.lean')
        py('genmul-c/verify.py')
        py('gen-c/check.py')
        execute(work,'sh','aes-c/verify.sh')
        for path in ['check-permutation.sh','check-sponge.sh','check-long.sh']:
            execute(work,'bash','sponge-c/'+path)
        py('linked-decap-c/check.py')
        py('linked-decap-c/check.py','--controls-only')
        py('linked-matrix-c/check.py')
        py('linked-codec/check.py')
        py('linked-codec/loop_contracts.py')
        py('linked-codec/roundtrips.py')
        py('linked-codec/verify.py','--n','640','--family','FrodoKEM','--generator','AES','--case','honest','--control')
        nenv = os.environ.copy()
        if 'FRODO_NOISE_Z3_BIN_DIR' in nenv:
            nenv['PATH'] = nenv['FRODO_NOISE_Z3_BIN_DIR']+os.pathsep+nenv['PATH']
        py('linked-noise-c/verify.py',env=nenv)
        py('linked-noise-c/exit.py',env=nenv)
        py('linked-noise-c/pair.py',env=nenv)
        py('linked-noise-c/verify.py','--variant','FrodoKEM','--level','640','--generator','AES','--negative-control',env=nenv)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['source','aes','solvers','all','prepare'])
    parser.add_argument('--out', type=Path, help='for prepare: a new directory for inspecting or replaying individual original drivers')
    args = parser.parse_args()
    if args.mode == 'prepare':
        if args.out is None:
            parser.error('prepare requires --out NEW_DIRECTORY')
        args.out.mkdir(parents=True, exist_ok=False)
        stage(args.out.resolve())
        print('Checked and staged supplemental files in', args.out.resolve())
        sys.exit(0)
    if args.out is not None:
        parser.error('--out is reserved for prepare')
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    with tempfile.TemporaryDirectory(prefix='frodo-native-') as d:
        work = Path(d)
        stage(work)
        run(work, args.mode)
