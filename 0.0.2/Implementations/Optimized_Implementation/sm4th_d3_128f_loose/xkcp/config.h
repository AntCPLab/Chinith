#ifndef SM4TH_XKCP_CONFIG_H
#define SM4TH_XKCP_CONFIG_H

#define XKCP_has_KeccakP1600

#ifdef SM4TH_HASH_SHAKE128_AVX2
#define XKCP_has_KeccakP1600times4
#endif

#endif
