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

No extra compile options. Just `make`. This uses the default `HASH=ngcc` (NGCC SM3-based protocol hash) and is the command for official NGCC testing.

```bash
cd 0.0.2/Implementations/Reference_Implementation/<param_set>
make
```

### For deployment

Add the compile option: `make HASH=shake128`. This is the SHAKE128 build for deployment use.

```bash
cd 0.0.2/Implementations/Reference_Implementation/sm4th_d3_128f_loose
make HASH=shake128
```

We recommend using the [NGCC Provider](https://github.com/Tongsuo-Project/NGCC-provider) tool to test Chinith in OpenSSL/Tongsuo.

## Usage

Sign and verify through the official NGCC algorithm-instance API in `sm4th_d3_128s_loose_AlgorithmInstance.h`: `sig_get_pk_len_bytes`, `sig_get_sk_len_bytes`, `sig_get_sn_len_bytes`, `sig_keygen`, `sig_sign`, and `sig_verify`.

That API expects a process-global `DRNG_ctx drng_algorithm` (`extern` in the AlgorithmInstance `.c` file). Call `init_random_number(&drng_algorithm, seed, seed_len)` before keygen and sign.

```c
#include "drng.h"
#include "sm4th_d3_128s_loose_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

unsigned char seed[64];
unsigned long long pk_len = sig_get_pk_len_bytes();
unsigned long long sk_len = sig_get_sk_len_bytes();
unsigned long long sn_len = sig_get_sn_len_bytes();
unsigned char *pk = calloc(pk_len, 1);
unsigned char *sk = calloc(sk_len, 1);
unsigned char *sn = calloc(sn_len, 1);
unsigned char *msg = /* message */;
unsigned long long msg_len = /* message length */;

init_random_number(&drng_algorithm, seed, sizeof(seed));
sig_keygen(pk, &pk_len, sk, &sk_len);
sig_sign(sk, sk_len, msg, msg_len, sn, &sn_len);
sig_verify(pk, pk_len, sn, sn_len, msg, msg_len);
```

Each call returns 0 on success. Check those return values; `sig_verify` returns `-1` if the signature is invalid.
