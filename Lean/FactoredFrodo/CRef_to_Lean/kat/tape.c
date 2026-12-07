/* Test-only randomness provider. The driver controls available bytes and
 * checks both call boundaries, including requests that report failure. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "../reference/common/random/random.h"

static const uint8_t *data;
static size_t left, calls;
static unsigned long long requests[2];

void kat_set_tape(const uint8_t *bytes, size_t n) {
    data = bytes;
    left = n;
    calls = 0;
}

size_t kat_remaining(void) { return left; }
size_t kat_calls(void) { return calls; }
unsigned long long kat_request_size(size_t index) {
    return index < 2 ? requests[index] : 0;
}

int randombytes(unsigned char *out, unsigned long long nbytes) {
    if (calls < 2) requests[calls] = nbytes;
    ++calls;
    if (nbytes > left) return -1;
    memcpy(out, data, (size_t)nbytes);
    data += nbytes;
    left -= (size_t)nbytes;
    return 0;
}
