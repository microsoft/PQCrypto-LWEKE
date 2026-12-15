/********************************************************************************************
* FrodoKEM: Learning with Errors Key Encapsulation
*
* Abstract: concurrency test for the KEM (build with -fsanitize=thread)
*********************************************************************************************/

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/api_frodo640.h"

#define NTHREADS 4
#define NITER    2

static int failures = 0;
static pthread_mutex_t failures_lock = PTHREAD_MUTEX_INITIALIZER;

static void *worker(void *arg)
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ss_enc[CRYPTO_BYTES], ss_dec[CRYPTO_BYTES];
    (void)arg;

    for (int i = 0; i < NITER; i++) {
        crypto_kem_keypair_Frodo640(pk, sk);
        crypto_kem_enc_Frodo640(ct, ss_enc, pk);
        crypto_kem_dec_Frodo640(ss_dec, ct, sk);
        if (memcmp(ss_enc, ss_dec, CRYPTO_BYTES) != 0) {
            pthread_mutex_lock(&failures_lock);
            failures++;
            pthread_mutex_unlock(&failures_lock);
        }
    }
    return NULL;
}

int main(void)
{
    pthread_t t[NTHREADS];

    for (int i = 0; i < NTHREADS; i++) pthread_create(&t[i], NULL, worker, NULL);
    for (int i = 0; i < NTHREADS; i++) pthread_join(t[i], NULL);

    printf("%s (%d failures)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}