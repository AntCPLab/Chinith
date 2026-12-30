# Chinith

Chinith is a family of post-quantum signature schemes — **SM4th**, **uBlockith**, and **Vistrutith** — built from the VOLE-in-the-head (VOLEitH) paradigm and established symmetric-key primitives (block-cipher OWFs plus SM3). Like FAEST, it avoids extra number-theoretic or coding-theoretic assumptions and relies only on well-studied symmetric cryptography, which we view as a more conservative design choice for post-quantum signatures. The schemes target 128 / 256 / 512-bit classical security via SM4, uBlock, and Vistrutah, respectively. Our reference implementation follows the same overall structure and engineering patterns as FAEST, adapted to these Chinese and related block ciphers.

This repository hosts the NGCC Round-1 reference package.

## Authors

Weihan Li, Yuchen Wang, Zhelei Zhou, Cheng Hong, and Tao Wei  
Ant Group,  China

## History

### 0.0.1
The initial NGCC submitted version.

### 0.0.2
- 2026-11-02: NGCC-v0.0.2 author revision from leeweihanwickham/Chinith @ 5b5559e6 (includes Optimized_Implementation + Test_Vectors).
- 2026-12-07: add `HASH=shake128` compile option for deploy usage. The default remains unchanged (`HASH=ngcc`).

## Layout 

Versioned packages live in `0.0.1/` and `0.0.2/`:

- `Algorithm specifications/` — specification PDF  
- `Implementations/` — portable C implementations (`Reference_Implementation/`; `Optimized_Implementation/` in 0.0.2)
- `Test_Vectors/` — known-answer tests (0.0.2)

| Scheme | Security | Parameter sets |
|--------|----------|----------------|
| SM4th | 128-bit | `sm4th_d3_128{f,s}_{loose,tight}`, `sm4th_em_d2_128{f,s}_{loose,tight}` |
| uBlockith | 256-bit | `ublockith_d3_256{f,s}`, `ublockith_em_d3_256{f,s}` |
| Vistrutith | 512-bit | `vistrutith_d3_512{f,s}` |

## Build

### For NGCC test

For official NGCC testing, run `make` with the default SM3-based protocol hash.

```bash
cd 0.0.2/Implementations/Reference_Implementation/<param_set>
make
```

### For deployment

We recommend `sm4th_em_d2_128s_loose` with `HASH=shake128` for the shortest SM4th signatures in Chinith 0.0.2. Each signature is **3,818 bytes** and the public key is **32 bytes**.

Build the reference benchmark from the repository root:

```bash
make HASH=shake128 -C 0.0.2/Implementations/Reference_Implementation/sm4th_em_d2_128s_loose
```

Use the same parameter set and hash on both sides. `HASH=shake128` selects SHAKE128 for H1–H4. Plain `make` uses the NGCC SM3-based functions. Signatures from the two builds are incompatible.

The [optimized implementation](0.0.2/Implementations/Optimized_Implementation/sm4th_em_d2_128s_loose) accepts the same build commands. For OpenSSL and Tongsuo integration tests, see [NGCC Provider](https://github.com/Tongsuo-Project/NGCC-provider).

## Usage

The included [example.c](0.0.2/Implementations/Reference_Implementation/sm4th_em_d2_128s_loose/example.c) generates a key pair, signs a message and verifies the signature. Run it from the repository root on a system with `/dev/urandom`:

```bash
cd 0.0.2/Implementations/Reference_Implementation/sm4th_em_d2_128s_loose
make HASH=shake128 example
./example
```

Expected output: `Verified (public key: 32 bytes, signature: 3818 bytes)`

```c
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
```
