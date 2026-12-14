"""Additive losses on the first page of the GHS25 comparison (Python 3.11+).

The outputs are negative base-two logarithms of win-bias terms. The PKE
advantage and the public-key collision term are left symbolic. This is a
generic transform calculation, before any Frodo noise-expansion argument.
Printed rows evaluate the statements under the caps specified in the note.
No cryptographic hardness or distinguisher runtime is inferred here.
"""
from decimal import Decimal, localcontext
from math import comb, isqrt


def losses(users, challenges):
    """Use the illustrative parameters from the comparison, with t = 1."""
    with localcontext() as ctx:
        ctx.prec = 80
        two = Decimal(2)
        M, S, R = two**128, two**256, two**256
        if min(users, challenges) < 1 or users * challenges > M * S:
            raise ValueError("Require positive counts and at most M*S slots")
        n = users * challenges
        per_user_pairs = users * comb(challenges, 2)
        all_pairs = comb(n, 2)
        g = h = dec = 2**40
        q = g + h
        r = q + dec
        delta = users * two**Decimal("-138.7")
        sigma = two**-128
        # The printed compositions assume the indicated intermediate caps.
        q_cpa = r
        q_7 = q
        depth = r
        pair_loss = 2 * per_user_pairs / (M*S)
        main = pair_loss + (2*q_cpa + h)/M + (h + dec)*delta
        appendix = pair_loss + (challenges + 2*q_7 + q)/M + (q_7 + 1)*delta
        direct = ((challenges + q + h)/M + per_user_pairs/S
                  + (2*per_user_pairs + challenges*dec)/(M*S) + q*delta)/2

        def printed_quantum(finder):
            return (pair_loss + 4*(depth*r/M).sqrt()
                    + 10*(finder + dec + 1)**2*delta + 12*dec*(g + 4*dec)*sigma)

        slots = 2*r
        length = isqrt(2*slots - 1) + 1
        moment = Decimal(4*length**2 - 1)/3
        tau = 1 + all_pairs/S
        failure = (2*g*(2*delta).sqrt() + 2*dec*(1 + tau.sqrt())*sigma)**2
        disturbance = 8*(g*Decimal(dec).sqrt() + dec*(tau + 2*two.sqrt()))*sigma
        overhead = all_pairs/(2*M*S) + (n*(5/R + 4*r/(M*S - n + 1))).sqrt()
        common = failure + disturbance + overhead
        return {
            "ROM printed 1+3": main,
            "ROM printed 7+8": appendix,
            "ROM direct": direct,
            "QROM printed 5+6+11": printed_quantum(g),
            "QROM repriced finder": printed_quantum(g + n),
            "QROM one pass": common + 8*slots**2*tau/M,
            "QROM amplified": common + 16*moment*slots*tau/M,
        }


def display(value):
    if value >= Decimal("0.5"):
        return "vacuous"
    return f"{-value.ln()/Decimal(2).ln():.2f}"


CASES = ((1, 1), (2**32, 1), (1, 2**64), (2**32, 2**64))


if __name__ == "__main__":
    columns = [losses(*pair) for pair in CASES]
    print("Negative log2 of the additive loss in absolute win bias")
    print(f"{'(users, cap)':<25}{'(1,1)':>12}{'(2^32,1)':>12}{'(1,2^64)':>12}{'(2^32,2^64)':>14}")
    for row in columns[0]:
        print(f"{row:<25}" + "".join(f"{display(col[row]):>12}" for col in columns))
