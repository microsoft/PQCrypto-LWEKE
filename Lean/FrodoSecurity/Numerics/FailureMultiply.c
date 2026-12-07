/* Exact little-endian multiplication for the integer-packed polynomial in
   FailureBounds.py. The caller provides space for a_size+b_size bytes. */
#include <gmp.h>
#include <stddef.h>

void failure_multiply(const unsigned char *a, size_t a_size,
                      const unsigned char *b, size_t b_size,
                      unsigned char *product)
{
    mpz_t x, y;
    mpz_inits(x, y, NULL);
    mpz_import(x, a_size, -1, 1, 0, 0, a);
    if (a == b && a_size == b_size) {
        mpz_mul(x, x, x);
    } else {
        mpz_import(y, b_size, -1, 1, 0, 0, b);
        mpz_mul(x, x, y);
    }
    mpz_export(product, NULL, -1, 1, 0, 0, x);
    mpz_clears(x, y, NULL);
}
