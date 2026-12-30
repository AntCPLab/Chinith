#include <stdio.h>
#include "compat.h"
#include "drng.h"
#include "sm4th_em_d2_128s_loose_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

int main(void)
{
    unsigned char seed[64];
    unsigned char msg[] = "hello, Chinith";
    const unsigned long long msg_len = sizeof(msg) - 1;
    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes();
    unsigned char pk[pk_len], sk[sk_len], sn[sn_len];
    int result = 1;

    FILE *rng = fopen("/dev/urandom", "rb");
    if (!rng) {
        perror("/dev/urandom");
        return 1;
    }
    size_t n = fread(seed, 1, sizeof(seed), rng);
    fclose(rng);

    if (n != sizeof(seed) ||
        init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0 ||
        sig_keygen(pk, &pk_len, sk, &sk_len) != 0 ||
        sig_sign(sk, sk_len, msg, msg_len, sn, &sn_len) != 0 ||
        sig_verify(pk, pk_len, sn, sn_len, msg, msg_len) != 0) {
        fputs("Chinith example failed\n", stderr);
    } else {
        printf("Verified (public key: %llu bytes, signature: %llu bytes)\n",
               pk_len, sn_len);
        result = 0;
    }

    explicit_bzero(seed, sizeof(seed));
    explicit_bzero(sk, sizeof(sk));
    explicit_bzero(&drng_algorithm, sizeof(drng_algorithm));
    return result;
}
