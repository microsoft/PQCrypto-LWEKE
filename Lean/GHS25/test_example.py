"""Regression tests for the numerical example. No hard-coded LWE advantage."""
import unittest
from decimal import localcontext
from comparison import CASES, display, losses
from example import bits, terms


class ExampleTests(unittest.TestCase):
    def test_seeded_table(self):
        # Rows appear in the same order as the worked example on page 4.
        rows = ("Correctness and spread", "Simulation cost", "Oracle and salt loss",
                "Guessing", "Repeated seeds", "Coherent table queries", "Total excluding LWE")
        for amplified, expected in [
            (False, ("23.70", "65.00", "78.84", "39.83", "22.42", "35.42", "21.92")),
            (True, ("23.70", "65.00", "78.84", "37.42", "64.00", "33.00", "23.70")),
        ]:
            v, coefficients, length = terms(2**32, 2**64, 2**40, amplified)
            self.assertEqual(tuple(bits(v[key]) for key in rows), expected)
            self.assertEqual(length, 3_632_374)
            if amplified:
                self.assertEqual(coefficients, (2**36, 2**100))

    def test_single_target(self):
        for amplified, total in [(False, "39.83"), (True, "37.42")]:
            values, _, _ = terms(1, 1, 2**40, amplified)
            self.assertEqual(values["Repeated seeds"], 0)
            self.assertEqual(values["Public-key collision"], 0)
            self.assertEqual(bits(values["Total excluding LWE"]), total)

    def test_key_reuse_and_pass_budget(self):
        for amplified in (False, True):
            _, single, _ = terms(7, 1, 8, amplified)
            v, many, _ = terms(7, 5, 8, amplified)
            self.assertEqual(many, (single[0], 5 * single[1]))
            w, _, _ = terms(7, 5, 16, amplified)
            self.assertEqual(w["Coherent table queries"], 4 * v["Coherent table queries"])

    def test_domain(self):
        for args in [(0, 1, 0), (1, 0, 1), (1, 1, -1), (2**384, 2, 0)]:
            with self.assertRaises(ValueError):
                terms(*args, False)



class ComparisonTests(unittest.TestCase):
    def test_printed_and_verified(self):
        # GHS25.pdf, page 1. Columns are single, many users, many
        # challenges, both. Exclude the PKE term and public-key collisions.
        expected = {
            "ROM printed 1+3": ("85.19", "65.70", "85.19", "65.70"),
            "ROM printed 7+8": ("85.41", "65.70", "64.00", "63.61"),
            "ROM direct": ("87.41", "66.70", "65.00", "64.61"),
            "QROM printed 5+6+11": ("20.42", "19.82", "20.42", "19.82"),
            "QROM repriced finder": ("20.42", "19.82", "7.38", "vacuous"),
            "QROM one pass": ("39.83", "23.70", "39.83", "23.70"),
            "QROM amplified": ("37.42", "23.70", "37.42", "23.70"),
        }
        columns = [losses(*case) for case in CASES]
        self.assertEqual(list(columns[0]), list(expected))
        for row in expected:
            self.assertEqual(tuple(display(col[row]) for col in columns), expected[row])

    def test_generic_terms_against_seeded_example(self):
        # Before expansion, both formulas have exactly four common terms.
        with localcontext() as ctx:
            ctx.prec = 72
            for case in CASES:
                costs = losses(*case)
                for amp, label in [(False, "QROM one pass"), (True, "QROM amplified")]:
                    values, _, _ = terms(*case, 2**40, amp)
                    common = sum(values[k] for k in ("Correctness and spread", "Simulation cost",
                                                     "Oracle and salt loss", "Guessing"))
                    self.assertLess(abs(common / costs[label] - 1), 10**-65)


if __name__ == "__main__":
    unittest.main()
