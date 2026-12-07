#!/usr/bin/env python3
"""Rational interval certificates for FrodoKEM Tables 3 and 4 and Appendix C.1.1.

Run with Python 3 and its standard library. All comparisons use fractions and
integers. Gaussian cells use Definition 16. Security estimates use the paper's
gate model and decryption-failure input. The sensitivity calculation varies
the CPA loss from four to five bits. The LWE cost bounds are assumptions.
No floating-point logarithm, exponential, error function or root is invoked.
"""

from dataclasses import dataclass
from fractions import Fraction as F
from functools import cache
from math import factorial, isqrt

PRECISION = 144  # Relative binary interval precision.


def check(condition, message):
    if not condition:
        raise ArithmeticError(message)


def dyadic(exponent):
    return F(2) ** exponent


def rounded(value, up):
    """Endpoint rounded outward to a dyadic number, preserving relative precision."""
    if value == 0:
        return F(0)
    bits = abs(value.numerator).bit_length() - value.denominator.bit_length()
    unit = dyadic(bits - PRECISION)
    v = value / unit
    n = -((-v.numerator) // v.denominator) if up else v.numerator // v.denominator
    return n * unit


@dataclass(frozen=True)
class Interval:
    lo: F
    hi: F

    def __post_init__(self):
        check(self.lo <= self.hi, "reversed interval")

    @staticmethod
    def enclose(lo, hi):
        return Interval(rounded(lo, False), rounded(hi, True))

    def __add__(self, other):
        return Interval.enclose(self.lo + other.lo, self.hi + other.hi)

    def __sub__(self, other):
        return Interval.enclose(self.lo - other.hi, self.hi - other.lo)

    def __mul__(self, other):
        products = [x * y for x in (self.lo, self.hi) for y in (other.lo, other.hi)]
        return Interval.enclose(min(products), max(products))

    def __truediv__(self, other):
        check(other.lo > 0, "nonpositive denominator")
        return self * Interval.enclose(1 / other.hi, 1 / other.lo)

    def integer_power(self, n):
        check(self.lo >= 0 and n >= 0, "integer power outside certificate domain")
        return Interval.enclose(self.lo**n, self.hi**n)


def point(x):
    return Interval(F(x), F(x))


@cache
def log_two():
    # ln 2 = 2 atanh(1/3). The unretained positive terms are bounded by
    # the first omitted term times 1/(1-1/9).
    x = F(1, 3)
    terms = 56
    partial = sum(x**(2*k+1) / (2*k+1) for k in range(terms))
    tail = x**(2*terms+1) / ((2*terms+1)*(1-x*x))
    return Interval.enclose(2*partial, 2*(partial+tail))


def exp_endpoint(x, upper):
    check(0 <= x <= 2, "exponential outside certificate domain")
    # Positive Taylor series. After degree n, consecutive terms have ratio
    # at most x/(n+2).
    n = 45
    partial = sum(x**i / factorial(i) for i in range(n+1))
    if not upper:
        return partial
    return partial + x**(n+1) / (factorial(n+1) * (1 - x/(n+2)))


def exp(x):
    return Interval.enclose(exp_endpoint(x.lo, False), exp_endpoint(x.hi, True))


@cache
def two_power(exponent):
    exponent = F(exponent)
    integer = exponent.numerator // exponent.denominator
    return point(dyadic(integer)) * exp(point(exponent-integer) * log_two())


def atan_reciprocal(m):
    # Two adjacent alternating partial sums enclose atan(1/m).
    x = F(1, m)
    n = 60
    lower = sum((-1)**k * x**(2*k+1)/(2*k+1) for k in range(n))
    return Interval.enclose(lower, lower + x**(2*n+1)/(2*n+1))


@cache
def sqrt_two_pi():
    # Machin's identity pi = 16 atan(1/5) - 4 atan(1/239).
    p = point(2) * (point(16)*atan_reciprocal(5) - point(4)*atan_reciprocal(239))
    scale = 2**PRECISION
    a = isqrt((p.lo.numerator*scale**2)//p.lo.denominator)
    b = 1 + isqrt((p.hi.numerator*scale**2)//p.hi.denominator)
    return Interval(F(a, scale), F(b, scale))


def gaussian_cell(k, sigma):
    # Integrate exp(-u) on the rounding cell, with u=x^2/(2 sigma^2).
    # Taylor's remainder has sign (-1)^(N+1) for every u>=0 by Lagrange's
    # formula. Odd and even orders give lower and upper bounds respectively.
    a, b = F(k)-F(1, 2), F(k)+F(1, 2)
    def term(j):
        j2 = 2*j+1
        return ((-1)**j * (b**j2-a**j2) /
                (j2 * factorial(j) * (2*sigma*sigma)**j))
    even_degree = 94
    upper = sum(term(j) for j in range(even_degree+1))
    lower = upper + term(even_degree+1)
    check(lower > 0, "insufficient precision in Gaussian cell")
    return Interval.enclose(lower, upper) / (point(sigma) * sqrt_two_pi())


@dataclass(frozen=True)
class Profile:
    n: int
    ell: int
    sigma: str
    alpha: int
    weights: tuple
    divergence: str
    d_lower: str
    d_upper: str
    failure_bits: str
    cost_b: str
    cost_c: str


PROFILES = [
    Profile(640,128,'2.8',200,(9288,8720,7216,5264,3384,1918,958,422,164,56,17,4,1),
            '.0000324','.00003236955860','.00003236955863','138.7','149.8','138.5'),
    Profile(976,192,'2.3',500,(11278,10277,7774,4882,2545,1101,396,118,29,6,1),
            '.0000140','.00001395277185','.00001395277189','199.6','212.6','199.8'),
    Profile(1344,256,'1.4',1000,(18286,14320,6876,2023,364,40,2),
            '.0000264','.00002635904964','.00002635904968','252.5','266.8','254.8'),
]


def certify_divergence(p):
    check(2*sum(p.weights)-p.weights[0] == 65536, "sampler mass")
    moment = point(0)
    for k, weight in enumerate(p.weights):
        mass = point(F(weight, 65536))
        q = gaussian_cell(k, F(p.sigma))
        moment += point(1 if k==0 else 2)*mass*(mass/q).integer_power(p.alpha-1)
    # Compare M against exp((alpha-1) d), which avoids computing log M.
    lower, upper = F(p.d_lower), F(p.d_upper)
    check(exp(point((p.alpha-1)*lower)).hi < moment.lo, "divergence lower bound")
    check(moment.hi < exp(point((p.alpha-1)*upper)).lo, "divergence upper bound")
    check(upper <= F(p.divergence), "Table 3 bound")
    return Interval(lower, upper)


def worked_terms(p, lwe_cost, divergence, qcoef=8, keep_time_factor=False, cpa_loss=4):
    # Appendix C.1.1 assumes the listed LWE cost and a loss of log2(8+8).
    # qRO/t <= 2^-18, t >= 2^32, nU = nC = 1.
    cpa = F(lwe_cost)-cpa_loss
    delta = two_power(-F(p.failure_bits))
    inv_msg = two_power(-p.ell)
    s = 32*p.n + 64
    base = ((point(qcoef)*two_power(-18) + two_power(-32))*inv_msg +
            two_power(-544) + two_power(-18)*delta + point(2)*two_power(-cpa))
    x = base * exp(point(s)*divergence)
    y = two_power(-32)*delta + two_power(-18)*inv_msg
    z = two_power(-F(32,p.alpha)) if keep_time_factor else point(1)
    # The worked expression equals 2*(z*x^((alpha-1)/alpha)+y).
    return x, y, z


def positive_gap(p, terms, bits, direction):
    """Certify bits < -log2(RHS) for '<', or -log2(RHS) < bits for '>'."""
    x,y,z = terms
    # RHS < 2^-b iff x^(alpha-1) < ((2^(-b-1)-y)/z)^alpha.
    # Scaling both bases by 2^ell keeps integer powers near unity.
    scale = two_power(p.ell)
    threshold = ((two_power(-F(bits)-1) - y) / z) * scale
    check(threshold.lo > 0, "threshold sign")
    left = (x*scale).integer_power(p.alpha-1)
    right = threshold.integer_power(p.alpha) / scale
    if direction == '<':
        check(left.hi < right.lo, f"bits lower bound {bits}")
    else:
        check(right.hi < left.lo, f"bits upper bound {bits}")


def certify_bits(p, terms, lower, upper):
    positive_gap(p,terms,lower,'<')
    positive_gap(p,terms,upper,'>')


# Cost estimates are inputs from Tables 6 and 7, in their published order.
# B covers the C-LSF-Sieve columns of Table 7, for both BKZ and PBKZ.
# C and Q cover the C-LSF-Sieve and Q-RW-Sieve rows of Table 6.
TABLE_COSTS = [
    (('154.7', '149.8', '155.5', '154.3', '150.5', '155.1'),
     ('138.5', '139.5', '145.7', '144.4'), ('123.0', '124.0', '129.3', '128.3')),
    (('218.6', '212.6', '217.6', '218.2', '213.1', '217.2'),
     ('199.8', '200.8', '207.9', '205.4'), ('177.0', '178.0', '184.1', '183.3')),
    (('282.9', '275.4', '267.2', '282.4', '276.0', '266.8'),
     ('261.8', '262.8', '270.9', '254.8'), ('231.6', '232.6', '239.6', '227.6')),
]


def certify_cpa_table():
    published = [(145, 134, 119), (208, 195, 173), (262, 250, 223)]
    for p, costs, target in zip(PROFILES, TABLE_COSTS, published):
        minima = [min(map(F, column)) for column in costs]
        check(minima[:2] == [F(p.cost_b), F(p.cost_c)], "CCA input consistency")
        discounted = tuple((v - 4) // 1 for v in minima)
        check(discounted == target, "Table 4 CPA arithmetic")
        print(f"Table 4 {p.n} CPA: floor(minimum listed cost - 4), B/C/Q = {target}")


def certify_normalization_sensitivity():
    # Each decimal is the strict lower endpoint of an interval of width .0001.
    # Compare four- and five-bit CPA losses at identical remaining inputs.
    # Each tuple contains Eq.(7), Eq.(3) with t factor discarded, and Eq.(3)
    # with t factor retained, in that order. Values are -log2 of Adv/t RHS.
    endpoints = [
        (('139.9236','139.6423'), ('140.2233','139.8839'), ('140.3772','140.0390')),
        (('130.8749','129.8809'), ('130.8754','129.8812'), ('131.0354','130.0412')),
        (('204.1733','203.7061'), ('204.3993','203.8658'), ('204.4606','203.9279')),
        (('192.7792','191.7813'), ('192.7793','191.7814'), ('192.8433','191.8454')),
        (('258.8933','257.8973'), ('258.8939','257.8976'), ('258.9259','257.9296')),
        (('246.9113','245.9123'), ('246.9113','245.9123'), ('246.9433','245.9443')),
    ]
    row = 0
    for p in PROFILES:
        for model, cost in [('B', p.cost_b), ('C', p.cost_c)]:
            for (qcoef, keep_time), pair in zip([(8, False), (6, False), (6, True)], endpoints[row]):
                for loss, lower in zip([4, 5], pair):
                    terms = worked_terms(p, cost, point(p.divergence), qcoef, keep_time, loss)
                    certify_bits(p, terms, lower, F(lower) + F(1,10000))
            print(f"Normalization sensitivity {p.n}-{model}, CPA loss 4 to 5, "
                  f"CCA lower endpoints (width .0001): {endpoints[row]}")
            row += 1


def main():
    certify_cpa_table()
    exact = {}
    for p in PROFILES:
        exact[p.n] = certify_divergence(p)
        print(f"Table 3, {p.n}: {p.d_lower} < D_{p.alpha} < {p.d_upper} <= {p.divergence}")
    p = PROFILES[0]
    variants = [
        ("Eq. (7), literal displayed inputs",8,False,point(p.divergence),"130.8749446817","130.8749446819"),
        ("Eq. (7), actual divergence",8,False,exact[640],"130.87584236","130.87584237"),
        ("Eq. (3) coefficient 6, displayed D",6,False,point(p.divergence),"130.8754396801","130.8754396803"),
        ("Eq. (3) coefficient 6, actual D",6,False,exact[640],"130.87633736","130.87633737"),
        ("Eq. (7) coefficient 8, retain time factor",8,True,point(p.divergence),"131.0349352115","131.0349352118"),
        ("Eq. (3) coefficient 6, retain time factor",6,True,point(p.divergence),"131.0354302066","131.0354302069"),
    ]
    for name,k,keep_time_factor,d,lo,hi in variants:
        certify_bits(p,worked_terms(p,p.cost_c,d,k,keep_time_factor),lo,hi)
        print(f"{name}: {lo} < bits < {hi}")
    # Model B and C only have classical IND-CCA entries in Table 4. The
    # minimum attack costs in Tables 6 and 7 are inputs, not proved facts.
    rows = [
        ('139.92362', '139.92363', '130.87494', '130.87495', 140, 130),
        ('204.17332', '204.17333', '192.77923', '192.77924', 204, 192),
        ('258.89336', '258.89337', '246.91134', '246.91136', 258, 246),
    ]
    for p,(blo,bhi,clo,chi,btable,ctable) in zip(PROFILES,rows):
        for model,cost,lo,hi,reported in [('B',p.cost_b,blo,bhi,btable),('C',p.cost_c,clo,chi,ctable)]:
            certify_bits(p,worked_terms(p,cost,point(p.divergence)),lo,hi)
            positive_gap(p,worked_terms(p,cost,point(p.divergence),6),str(reported),'<')
            print(f"Table 4 {p.n}-{model}: Eq. (7) gives ({lo}, {hi}); Eq. (3) implies > {reported} bits")

    certify_normalization_sensitivity()


if __name__ == "__main__":
    main()
