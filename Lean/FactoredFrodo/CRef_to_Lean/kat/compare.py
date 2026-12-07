"""Check the patched scalar C public API against upstream count=0 known-answer vectors."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
U8 = ctypes.c_ubyte
PTR = ctypes.POINTER(U8)


class Buffer:
    """Provide a separate public byte range with a chosen alignment and two guards."""

    def __init__(self, size, odd):
        self.storage = (U8 * (size + 48))()
        ctypes.memset(self.storage, 0xA5, len(self.storage))
        base = ctypes.addressof(self.storage)
        self.offset = 16 + (-(base + 16) % 16) + int(odd)
        self.view = (U8 * size).from_buffer(self.storage, self.offset)
        self.guards = self.guard_bytes()

    def guard_bytes(self):
        return (bytes(self.storage[:self.offset]),
                bytes(self.storage[self.offset + len(self.view):]))

    def check(self):
        if self.guard_bytes() != self.guards:
            raise ValueError("a C call wrote outside a public buffer")


def build(profile, compiler, so, sanitize):
    n, variant, gen = profile.split("-")
    standard = variant == "standard"
    source = ROOT / "reference" / ("FrodoKEM" if standard else "eFrodoKEM") / "src"
    stem = "frodo" if standard else "efrodo"
    genflag = "AES128" if gen == "aes" else "SHAKE128"
    common = ROOT / "reference/common"
    command = [compiler, "-O3", "-std=gnu11", "-fstrict-aliasing", "-DNIX", "-D_AMD64_",
               "-D_REFERENCE_", f"-D_{genflag}_FOR_A_", "-fPIC", "-shared"]
    if sanitize:
        command += ["-fsanitize=alignment", "-fsanitize-undefined-trap-on-error"]
    subprocess.run([*command, source / f"{stem}{n}.c", source / "util.c",
                    common / "aes/aes_c.c", common / "sha3/fips202.c",
                    ROOT / "kat/tape.c", "-o", so], check=True)
    lib = ctypes.CDLL(str(so))
    lib.kat_set_tape.argtypes = [PTR, ctypes.c_size_t]
    lib.kat_set_tape.restype = None
    lib.kat_remaining.restype = ctypes.c_size_t
    lib.kat_calls.restype = ctypes.c_size_t
    lib.kat_request_size.argtypes = [ctypes.c_size_t]
    lib.kat_request_size.restype = ctypes.c_ulonglong
    return lib


def c_record(record, profile, lib, odd):
    n_str, variant, _ = profile.split("-")
    n = int(n_str)
    standard = variant == "standard"
    bits, d = {640: (2, 15), 976: (3, 16), 1344: (4, 16)}[n]
    s = 8 * bits
    seed_len = (2 if standard else 1) * s
    pk_len = 16 + n * d
    buffers = [Buffer(size, odd) for size in (pk_len, 2*s + pk_len + 16*n,
               n*d + 8*d + (2*s if standard else 0), s, s, s)]
    pk, sk, ct, ss, valid, bad = [buf.view for buf in buffers]
    key, enc = (bytes.fromhex(record[k]) for k in ("keyCoins", "encCoins"))
    tape = (U8 * (len(key) + len(enc))).from_buffer_copy(key + enc)
    suffix = ("Frodo" if standard else "eFrodo") + n_str

    def call(op, expected_status, *args):
        fn = getattr(lib, f"crypto_kem_{op}_{suffix}")
        fn.argtypes = [PTR] * len(args)
        status = fn(*args)
        if status != expected_status:
            raise ValueError(f"{op} returned {status}, expected {expected_status}")
        for buf in buffers:
            buf.check()

    def check_draws(sizes, remaining=0):
        seen = [lib.kat_request_size(i) for i in range(lib.kat_calls())]
        if seen != sizes or lib.kat_remaining() != remaining:
            raise ValueError(f"entropy draw mismatch: {seen} ({lib.kat_remaining()} left)")

    lib.kat_set_tape(tape, len(tape))
    if standard:
        call("keypair", 0, pk, sk)
        check_draws([len(key)], len(enc))
        call("enc", 0, ct, ss, pk)
    else:
        call("keypair_enc", 0, ct, ss, pk, sk)
    check_draws([len(key), len(enc)])
    output = {k: bytes(buf) for k, buf in zip(("pk", "sk", "ct", "ss"), (pk, sk, ct, ss))}
    for field, raw in output.items():
        if hashlib.sha256(raw).hexdigest() != record["sha256"][field]:
            raise ValueError(f"upstream count=0 mismatch for {profile} {field}")
    call("dec", 0, valid, ct, sk)
    if bytes(valid) != bytes(ss):
        raise ValueError("C decapsulation disagrees with encapsulation")
    if n == 640:
        # The serialized secret retains 16-bit words; decryption uses them modulo 2^15.
        start = s + len(pk)
        high_bytes = range(start + 1, start + 16 * n, 2)
        for i in high_bytes:
            sk[i] ^= 0x80
        call("dec", 0, valid, ct, sk)
        if bytes(valid) != bytes(ss):
            raise ValueError("decapsulation depends on a redundant secret coefficient bit")
        for i in high_bytes:
            sk[i] ^= 0x80
    ct[0] ^= 1
    ciphertext = bytes(ct)
    call("dec", 0, bad, ct, sk)
    if bytes(ct) != ciphertext or bytes(sk) != output["sk"] or bytes(pk) != output["pk"]:
        raise ValueError("a decapsulation input changed")
    shake = hashlib.shake_128 if n == 640 else hashlib.shake_256
    if bytes(bad) != shake(ciphertext + key[:s]).digest(s):
        raise ValueError("C decapsulation disagrees with implicit rejection oracle")
    check_draws([len(key), len(enc)])
    output.update(s=key[:s], seedSE=key[s:s + seed_len], z=key[s + seed_len:],
                  msg=enc[:s], salt=enc[s:], ssValid=bytes(valid),
                  ctModified=ciphertext, ssModified=bytes(bad))

    # The entropy stub records a request even when it returns an error.
    lib.kat_set_tape(tape, 0)
    if standard:
        call("keypair", 1, pk, sk)
        check_draws([len(key)])
        lib.kat_set_tape(tape, 0)
        call("enc", 1, ct, ss, pk)
        check_draws([len(enc)])
    else:
        call("keypair_enc", 1, ct, ss, pk, sk)
        check_draws([len(key)])
        lib.kat_set_tape(tape, len(key))
        call("keypair_enc", 1, ct, ss, pk, sk)
        check_draws([len(key), len(enc)])
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profiles", nargs="*")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--cc", action="append", help="compiler to test (can be repeated)")
    parser.add_argument("--check-alignment", action="store_true",
                        help="also instrument for alignment violations and trap on detection")
    args = parser.parse_args()
    records = json.loads((ROOT / "kat/count0.json").read_text())
    profiles = list(records) if args.all else args.profiles or ["640-standard-shake"]
    if platform.machine() != "x86_64" or platform.system() != "Linux":
        parser.error("this harness selects the x86-64 Linux configuration")
    for profile in profiles:
        if profile not in records:
            parser.error(f"unknown profile {profile!r}; available: {', '.join(records)}")
        with tempfile.TemporaryDirectory(prefix="frodo-kat-") as td:
            print(f"{profile}: count=0", flush=True)
            directory = Path(td)
            canonical = None
            for compiler in args.cc or [os.environ.get("CC", "cc")]:
                so = directory / f"{Path(compiler).name}-reference.so"
                lib = build(profile, compiler, so, args.check_alignment)
                for odd in (False, True):
                    current = c_record(records[profile], profile, lib, odd)
                    if canonical is None:
                        canonical = current
                    elif current != canonical:
                        raise ValueError("C builds or alignments disagree")
                print(f"  {compiler} scalar C: aligned and odd addresses, KAT, valid, "
                      "fallback and RNG failures passed", flush=True)


if __name__ == "__main__":
    main()
