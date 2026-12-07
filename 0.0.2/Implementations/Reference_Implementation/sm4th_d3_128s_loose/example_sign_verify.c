/*
 * Minimal sign/verify example for the official NGCC algorithm-instance API.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "drng.h"
#include "sm4th_d3_128s_loose_AlgorithmInstance.h"

/* Required by sm4th_d3_128s_loose_AlgorithmInstance.c (extern DRNG_ctx). */
DRNG_ctx drng_algorithm;

int main(void)
{
	unsigned char seed[64];
	unsigned char msg[] = "hello, Chinith";
	unsigned long long msg_len = sizeof(msg) - 1u;
	unsigned long long pk_len = sig_get_pk_len_bytes();
	unsigned long long sk_len = sig_get_sk_len_bytes();
	unsigned long long sn_len = sig_get_sn_len_bytes();
	unsigned char *pk = calloc(pk_len, 1u);
	unsigned char *sk = calloc(sk_len, 1u);
	unsigned char *sn = calloc(sn_len, 1u);
	int rc;

	if (!pk || !sk || !sn) {
		fprintf(stderr, "allocation failed\n");
		free(pk);
		free(sk);
		free(sn);
		return 1;
	}

	memset(seed, 0x5a, sizeof(seed));
	if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
		fprintf(stderr, "init_random_number failed\n");
		free(pk);
		free(sk);
		free(sn);
		return 1;
	}

	rc = sig_keygen(pk, &pk_len, sk, &sk_len);
	if (rc != 0) {
		fprintf(stderr, "sig_keygen failed: %d\n", rc);
		free(pk);
		free(sk);
		free(sn);
		return 1;
	}

	rc = sig_sign(sk, sk_len, msg, msg_len, sn, &sn_len);
	if (rc != 0) {
		fprintf(stderr, "sig_sign failed: %d\n", rc);
		free(pk);
		free(sk);
		free(sn);
		return 1;
	}

	rc = sig_verify(pk, pk_len, sn, sn_len, msg, msg_len);
	if (rc != 0) {
		fprintf(stderr, "sig_verify failed: %d\n", rc);
		free(pk);
		free(sk);
		free(sn);
		return 1;
	}

	printf("keygen/sign/verify succeeded\n");
	free(pk);
	free(sk);
	free(sn);
	return 0;
}
