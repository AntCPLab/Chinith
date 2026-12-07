CC ?= gcc

# Reference implementation: portable C only, no instruction-set acceleration sources or flags.
CFLAGS = -O2 -std=c11 -pedantic -Wall -Wextra -I. -I./utils_sm4 -include fallbacks.h
# Opt in to legacy lookup tables with REF_USE_LOOKUP_TABLES=1.
REF_USE_LOOKUP_TABLES ?= 0
LDFLAGS = -lm

NDEBUG ?= 1
LTO_FLAG := -flto
ifeq (,$(findstring clang,$(shell $(CC) --version 2>/dev/null)))
LTO_FLAG := -flto=auto
endif
ifeq ($(NDEBUG),1)
CFLAGS += -DNDEBUG -O3 $(LTO_FLAG)
endif

# Append lookup mode last so release/debug CFLAGS remain effective.
override CFLAGS += -DREF_USE_LOOKUP_TABLES=$(REF_USE_LOOKUP_TABLES)

HASH ?= ngcc
ifeq ($(HASH),shake128)
override CFLAGS += -DSM4TH_HASH_SHAKE128
HASH_SRCS = xkcp/KeccakHash.c xkcp/KeccakSponge.c xkcp/KeccakP-1600-reference.c
else ifneq ($(HASH),ngcc)
$(error Unsupported HASH '$(HASH)'. Use ngcc or shake128)
endif

SOURCES = auxfunc.c bavc.c compat.c drng.c fields.c owf.c params.c prg.c random_oracle.c sig_impl.c sig_timing.c sm4_witness.c sm4th_d3_128s_loose.c sm4th_d3_128s_loose_AlgorithmInstance.c sm4th_sm4_128.c universal_hashing.c utils.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c vole.c 
SOURCES += $(HASH_SRCS)
OBJECTS = $(SOURCES:.c=.o)

all: sm4th_d3_128s_loose_bench

# The fixed domain is private to sig_impl.c in SOURCES.
# Track the existing initialization and build-option headers.
KAT_SIG: KAT_SIG.c $(SOURCES) compat.h macros.h
	$(CC) $(CFLAGS) -o $@ KAT_SIG.c $(SOURCES) $(LDFLAGS)

sm4th_d3_128s_loose_bench: sm4th_d3_128s_loose_bench.c $(SOURCES) compat.h macros.h
	$(CC) $(CFLAGS) -o $@ sm4th_d3_128s_loose_bench.c $(SOURCES) $(LDFLAGS)

example_sign_verify: example_sign_verify.c $(SOURCES) compat.h macros.h
	$(CC) $(CFLAGS) -o $@ example_sign_verify.c $(SOURCES) $(LDFLAGS)

clean:
	rm -f sm4th_d3_128s_loose_bench sm4th_d3_128s_loose_test KAT_SIG example_sign_verify $(OBJECTS)
	rm -f *.o */*.o
	rm -rf output

.PHONY: all clean KAT_SIG sm4th_d3_128s_loose_bench example_sign_verify
