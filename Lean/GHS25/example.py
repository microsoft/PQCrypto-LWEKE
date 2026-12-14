"""Numerical illustration for page 4, with the GHS25 win-bias convention.

Run with Python 3.11+. No external libraries are needed. These additions
exclude the two computational decision gaps. The supplied --pass-queries
is an assumption on the compiled monitor, independent of the G,H budgets.
"""
from argparse import ArgumentParser
from decimal import Decimal as Real, getcontext
from math import comb, isqrt

getcontext().prec = 72
getcontext().Emin = -10000000
getcontext().Emax = 10000000
two = Real(2)


def bits(x):
    return "infinite" if x == 0 else f"{-x.ln() / two.ln():.2f}"


def terms(users, challenges, pass_queries, amplified):
    n = 640
    N = users * challenges
    # Counts of messages, salts, key-generation noise seeds and encryption noise seeds.
    M, S, I, R = 2**128, 2**256, 2**256, 2**256
    if min(users, challenges) < 1 or N > M*S or pass_queries < 0:
        raise ValueError("Require positive counts, N <= 2^384, and a nonnegative query count.")
    g = h = dec = 2**40
    r = g+h+dec
    slots = 2*r
    L = isqrt(2*slots-1)+1
    K = Real(4*L*L-1)/3 if amplified else Real(1)
    coef = 2 if amplified else slots
    tau = 1+Real(comb(N, 2))/S
    delta = users * two**Real('-138.7')
    eps = Real(1)/R
    values = {
        "Correctness and spread": (2*g*(2*delta).sqrt()+2*dec*(1+tau.sqrt())*eps.sqrt())**2,
        "Simulation cost": 8*(g*Real(dec).sqrt()+dec*(tau+2*two.sqrt()))*eps.sqrt(),
        "Oracle and salt loss": (N*(Real(5)/R+Real(4*r)/(M*S-N+1))).sqrt()+Real(comb(N, 2))/(2*M*S),
        "Guessing": coef*8*K*slots*tau/M,
        "Repeated seeds": coef*(Real(comb(users, 2))/I+Real(comb(N, 2))/R),
        "Coherent table queries": coef*4*K*pass_queries**2*max(Real(users)/I, Real(N)/R),
        "Public-key collision": Real(comb(users, 2))*two**(-15*n*n)/2,
        "Bad key vector": users*Real(comb(R, 2))*two**(-2*8*(n+8))/2,
    }
    values["Total excluding LWE"] = sum(values.values())
    return values, (8*coef*users, 8*coef*N), L


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--users", type=int, default=2**32)
    parser.add_argument("--challenges", type=int, default=2**64)
    parser.add_argument("--pass-queries", type=int, default=2**40)
    a = parser.parse_args()
    try:
        v, cv, L = terms(a.users, a.challenges, a.pass_queries, False)
        w, cw, _ = terms(a.users, a.challenges, a.pass_queries, True)
    except ValueError as exc:
        parser.error(str(exc))
    print(f"Users {a.users}, challenges per user {a.challenges}, one-pass queries {a.pass_queries}")
    print(f"L = {L}, max passes = {2*L-1}")
    print(f"{'Negative log2 of win bias':<29} {'One pass':>13} {'Amplified':>13}")
    for name, x in v.items():
        print(f"{name:<29} {bits(x):>13} {bits(w[name]):>13}")
    print(f"Decision coefficients (column, row) for one pass {cv} and amplification {cw}")
