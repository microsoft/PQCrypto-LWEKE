"""Integer certificates for a single honest Frodo exchange with iid Table 3 noise.

For one entry of S'E + E'' - E'S, all 2n products use independent variables.
Symmetry removes the negation in the second dot product. Entries within the
8x8 matrix need not be independent, so use the union bound across 64 entries.

Represent a polynomial by nonnegative integer coefficients divided by 2^BITS.
The starting laws are exact. Each multiplication computes the integer
convolution, then rounds every coefficient down to the fixed grid. This
maintains a coefficientwise lower bound on the actual distribution by
induction. At the end, one minus the exact stored mass bounds all rounding
loss, including any discarded tails. The convolution is on the integers;
reduction modulo q for decoding is done only at the end.

Run: python3 Numerics/FailureBounds.py   (requires a C compiler and GMP)
"""
import argparse
import ctypes
from collections import Counter
import os
from pathlib import Path
import subprocess
import tempfile

BITS = 384
SCALE = 1 << BITS
# Each convolution coefficient is bounded by the product of the two masses,
# so it is at most SCALE^2. These base-256 chunks therefore never carry.
WIDTH = (2 * BITS + 1 + 7) // 8
PROFILES = (
    (640, 15, 2, 1387, (9288, 8720, 7216, 5264, 3384, 1918, 958, 422, 164, 56, 17, 4, 1)),
    (976, 16, 3, 1996, (11278, 10277, 7774, 4882, 2545, 1101, 396, 118, 29, 6, 1)),
    (1344, 16, 4, 2525, (18286, 14320, 6876, 2023, 364, 40, 2)),
)


def load_product(directory):
    library = Path(directory) / 'multiply.so'
    src = Path(__file__).with_name('FailureMultiply.c')
    subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-shared', '-fPIC',
                    str(src), '-o', str(library), '-lgmp'], check=True)
    fn = ctypes.CDLL(str(library)).failure_multiply
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                   ctypes.c_size_t, ctypes.c_void_p]
    fn.restype = None
    def multiply(x, y):
        buf = ctypes.create_string_buffer(len(x) + len(y))
        fn(x, len(x), y, len(y), buf)
        return memoryview(buf).cast('B')
    return multiply


def python_product(x, y):
    a = int.from_bytes(x, 'little')
    b = a if x is y else int.from_bytes(y, 'little')
    return memoryview((a*b).to_bytes(len(x) + len(y), 'little'))


def from_counts(counts, denominator):
    assert sum(counts.values()) == denominator and SCALE % denominator == 0
    lo, hi = min(counts), max(counts)
    return lo, [counts.get(i, 0) * (SCALE // denominator) for i in range(lo, hi + 1)]


def convolve(f, g, multiply):
    lo, a = f
    shift, b = g
    assert sum(a) <= SCALE and sum(b) <= SCALE
    def pack(coeffs):
        return b''.join(x.to_bytes(WIDTH, 'little') for x in coeffs)
    x = pack(a)
    y = x if f is g else pack(b)
    data = multiply(x, y)
    length = len(a) + len(b) - 1
    assert not any(data[length * WIDTH:])
    c = [int.from_bytes(data[i*WIDTH:(i+1)*WIDTH], 'little') >> BITS
         for i in range(length)]
    assert sum(c) <= SCALE
    start = next(i for i, v in enumerate(c) if v)
    end = next(i for i in range(length - 1, -1, -1) if c[i])
    return lo + shift + start, c[start:end + 1]


def exponent_interval(lo, hi):
    # Certify thousandth-bit brackets by integer comparisons. Reporting floats
    # is unnecessary even when the probability is much smaller than 2^-250.
    def lower_exponent_thousandths(weight):
        low, high = 0, 1000 * BITS
        numerator = weight**1000
        denominator = SCALE**1000
        while high - low > 1:
            mid = (low + high) // 2
            if (numerator << mid) <= denominator:
                low = mid
            else:
                high = mid
        return low
    return lower_exponent_thousandths(hi), lower_exponent_thousandths(lo) + 1


def calculate(n, d, msg_bits, target_tenths, frequencies, multiply):
    noise = {k: frequencies[abs(k)] for k in range(1-len(frequencies), len(frequencies))}
    products = Counter()
    for a, x in noise.items():
        for b, y in noise.items():
            products[a*b] += x*y
    accum = from_counts(noise, 2**16)
    factor = from_counts(products, 2**32)
    powers = 2*n
    while powers:
        if powers & 1:
            accum = convolve(accum, factor, multiply)
        powers >>= 1
        if powers:
            factor = convolve(factor, factor, multiply)
    lo, counts = accum
    q = 2**d
    threshold = q // 2**(msg_bits + 1)
    # Correct centered interval [-threshold, threshold), ties round upward.
    tail = sum(weight for k, weight in enumerate(counts, lo)
               if threshold <= k % q < q - threshold)
    deficit = SCALE - sum(counts)
    union_low = 64 * tail
    union_high = 64 * (tail + deficit)
    bits_low, bits_high = exponent_interval(union_low, union_high)
    target_ok = (union_high**10 << target_tenths) <= SCALE**10
    def fixed(x):
        return f'{x//1000}.{x%1000:03d}'
    print(f'{n}: -log2(64 p_entry) in [{fixed(bits_low)}, {fixed(bits_high)}], '
          f'64 p_entry <= 2^(-{target_tenths / 10:.1f}) = {target_ok}')
    return target_ok


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python', action='store_true', help='use standard Python integers instead of GMP')
    parser.add_argument('--profile', type=int, choices=[p[0] for p in PROFILES], help='check just one level')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        product = python_product if args.python else load_product(directory)
        profiles = [p for p in PROFILES if args.profile in (None, p[0])]
        if not all(calculate(*p, product) for p in profiles):
            raise SystemExit('requested upper bound was not certified')
