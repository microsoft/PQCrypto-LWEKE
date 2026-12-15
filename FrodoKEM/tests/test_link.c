/********************************************************************************************
* FrodoKEM: Learning with Errors Key Encapsulation
*
* Abstract: link test - all parameter sets of FrodoKEM and eFrodoKEM in one program
*********************************************************************************************/

#include <stdio.h>

typedef int (*kem_fn)(void);

int crypto_kem_keypair_Frodo640(unsigned char *pk, unsigned char *sk);
int crypto_kem_enc_Frodo640(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int crypto_kem_dec_Frodo640(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);
int crypto_kem_keypair_Frodo976(unsigned char *pk, unsigned char *sk);
int crypto_kem_enc_Frodo976(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int crypto_kem_dec_Frodo976(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);
int crypto_kem_keypair_Frodo1344(unsigned char *pk, unsigned char *sk);
int crypto_kem_enc_Frodo1344(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int crypto_kem_dec_Frodo1344(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);
int crypto_kem_keypair_enc_eFrodo640(unsigned char *ct, unsigned char *ss, unsigned char *pk, unsigned char *sk);
int crypto_kem_dec_eFrodo640(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);
int crypto_kem_keypair_enc_eFrodo976(unsigned char *ct, unsigned char *ss, unsigned char *pk, unsigned char *sk);
int crypto_kem_dec_eFrodo976(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);
int crypto_kem_keypair_enc_eFrodo1344(unsigned char *ct, unsigned char *ss, unsigned char *pk, unsigned char *sk);
int crypto_kem_dec_eFrodo1344(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

int main(void)
{
    volatile kem_fn fns[] = {
        (kem_fn)crypto_kem_keypair_Frodo640,  (kem_fn)crypto_kem_enc_Frodo640,  (kem_fn)crypto_kem_dec_Frodo640,
        (kem_fn)crypto_kem_keypair_Frodo976,  (kem_fn)crypto_kem_enc_Frodo976,  (kem_fn)crypto_kem_dec_Frodo976,
        (kem_fn)crypto_kem_keypair_Frodo1344, (kem_fn)crypto_kem_enc_Frodo1344, (kem_fn)crypto_kem_dec_Frodo1344,
        (kem_fn)crypto_kem_keypair_enc_eFrodo640,  (kem_fn)crypto_kem_dec_eFrodo640,
        (kem_fn)crypto_kem_keypair_enc_eFrodo976,  (kem_fn)crypto_kem_dec_eFrodo976,
        (kem_fn)crypto_kem_keypair_enc_eFrodo1344, (kem_fn)crypto_kem_dec_eFrodo1344,
    };
    printf("PASSED: linked %zu KEM entry points\n", sizeof(fns) / sizeof(fns[0]));
    return 0;
}