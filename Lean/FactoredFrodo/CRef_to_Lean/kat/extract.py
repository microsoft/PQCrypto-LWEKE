"""Recreate count0.json from the unmodified upstream KATs and their own DRBG."""
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

def extract(upstream, tmp):
    # The DRBG files in both upstream variant directories are identical.
    rng_so = tmp / "rng.so"
    subprocess.run(["cc", "-fPIC", "-shared", "-O2", "-DNIX", "-D_AMD64_",
                    "-D_REFERENCE_", "-D_AES128_FOR_A_", upstream / "FrodoKEM/tests/rng.c",
                    upstream / "common/aes/aes_c.c", "-o", rng_so], check=True)
    rng = ctypes.CDLL(str(rng_so))
    rng.randombytes.argtypes = [ctypes.c_void_p, ctypes.c_ulonglong]
    records = {}
    for n, sec, sk in [(640, 16, 19888), (976, 24, 31296), (1344, 32, 43088)]:
        for variant, sub in [("standard", "FrodoKEM"), ("ephemeral", "eFrodoKEM")]:
            for gen in ["shake", "aes"]:
                filename = f"PQCkemKAT_{sk}{'_shake' if gen == 'shake' else ''}.rsp"
                rel = Path(sub, "KAT", filename)
                fields = {}
                with (upstream / rel).open() as f:
                    for line in f:
                        if line.startswith("count = 1"):
                            break
                        if " = " in line:
                            k, v = line.strip().split(" = ")
                            fields[k] = v
                assert fields["count"] == "0"
                x = bytes.fromhex(fields["seed"])
                assert len(x) == 48
                rng.randombytes_init(x, None, 256)
                def grab(length):
                    buf = ctypes.create_string_buffer(length)
                    assert rng.randombytes(buf, length) == 0
                    return buf.raw.hex()
                key_len = (3 if variant == "standard" else 2)*sec + 16
                enc_len = (3 if variant == "standard" else 1)*sec
                records[f"{n}-{variant}-{gen}"] = {
                    "path": str(rel), "seed": fields["seed"], "keyCoins": grab(key_len),
                    "encCoins": grab(enc_len),
                    "sha256": {k: hashlib.sha256(bytes.fromhex(fields[k])).hexdigest()
                               for k in ["pk", "sk", "ct", "ss"]}}
    return records

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(extract(Path(sys.argv[1]).resolve(), Path(directory)), indent=2))
