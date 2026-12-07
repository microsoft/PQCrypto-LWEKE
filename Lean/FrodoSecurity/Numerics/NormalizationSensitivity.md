# Table 4 sensitivity to the hybrid reduction’s extra factor of two

For normalized IND-CPA advantage, Lean proves a bound of 16 times the column distinguisher’s advantage plus 16 times the row distinguisher’s advantage. If each advantage is at most $t/2^b$, this gives a CPA bound of $t/2^{b-5}$. The paper’s Table 4 assumes a four-bit loss, $t/2^{b-4}$. The comparison below applies both losses to the same input costs. [Normalized hybrid theorem](../SecurityProofs/PKE/Theorem3.lean)

The single-challenge Figure 5 reduction has a separate 8+8 theorem for its padded list-recovery distinguisher. Its full CCA bound also includes the simulator’s noise draws, seed collisions and decryption terms. The numerical sensitivity calculations below use the paper’s displayed formulas. [Single-challenge Figure 5 bound](../SecurityProofs/Classical/Figure5/OnePrinted.lean)

Each CCA cell gives the exponent of the calculated upper bound on advantage divided by time, first with a four-bit CPA loss and then with a five-bit loss. Each displayed exponent is the strict lower endpoint of a certified interval of width 0.0001. The decimal CPA costs are exact for the reported inputs.

| Dimension | Model | Assumed LWE cost $b$ | CPA bits, 4 → 5 loss | CCA Eq. (7), 4 → 5 loss | CCA Eq. (3), coefficient 6, time factor dropped, 4 → 5 loss | CCA Eq. (3), coefficient 6, time factor retained, 4 → 5 loss |
|---:|:---:|---:|---:|---:|---:|---:|
| 640 | B | 149.8 | 145.8 → 144.8 | 139.9236 → 139.6423 | 140.2233 → 139.8839 | 140.3772 → 140.0390 |
| 640 | C | 138.5 | 134.5 → 133.5 | 130.8749 → 129.8809 | 130.8754 → 129.8812 | 131.0354 → 130.0412 |
| 976 | B | 212.6 | 208.6 → 207.6 | 204.1733 → 203.7061 | 204.3993 → 203.8658 | 204.4606 → 203.9279 |
| 976 | C | 199.8 | 195.8 → 194.8 | 192.7792 → 191.7813 | 192.7793 → 191.7814 | 192.8433 → 191.8454 |
| 1344 | B | 266.8 | 262.8 → 261.8 | 258.8933 → 257.8973 | 258.8939 → 257.8976 | 258.9259 → 257.9296 |
| 1344 | C | 254.8 | 250.8 → 249.8 | 246.9113 → 245.9123 | 246.9113 → 245.9123 | 246.9433 → 245.9443 |

B uses the paper’s beyond-core-SVP classical cost model. C uses its core-SVP classical cost model. The calculation assumes the minima from Tables 6 and 7 bound both distinguishers for all relevant running times and uses the paper’s convention that reduction overhead is ignored. Each pair fixes the Frodo noise law, Table 3 rounded divergence, Table 4 failure input, one user and one challenge, $t\geq 2^{32}$ and $q_{\rm RO}/t\leq 2^{-18}$. The single key-generation and challenge-encryption tape sizes $s=32n+64$ are 20,544, 31,296 and 43,072. Applying the calculation to a security game also requires that the tape covers all its relevant noise draws and that the stated failure bound applies.

Equation (7) uses coefficient 8 and discards the time factor. Equation (3) allows coefficient 6. Its first term contributes $t^{-1/\alpha}$ after division by $t$, which is at most $2^{-32/\alpha}$ in this gate range. The final column uses that factor. With a five-bit loss it gives integer exponents 140/130, 203/191 and 257/245 in models B/C respectively.

Run `python3 Numerics/CheckedNumerics.py` from the project root to verify all 36 CCA intervals with rational arithmetic. The Lean proof establishes the hybrid coefficients and time normalization. The table is a model-conditional arithmetic calculation for one user and one challenge. [Interval checker](CheckedNumerics.py) · [Time normalization](../SecurityProofs/Correctness/CheckedNumerics.lean)
