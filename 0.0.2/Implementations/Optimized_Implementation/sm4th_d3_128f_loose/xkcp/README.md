# XKCP

SHAKE128 uses the Keccak team's [XKCP](https://github.com/XKCP/XKCP)
at commit `64404beeeb261b08a1076fe2f076e4e28dd9b040`. The files are included here
so this implementation can be built as a standalone directory.
See [LICENSE](LICENSE) and the notices in the source files.

The four-way sponge and hash wrappers are from
[faest-avx](https://github.com/faest-sign/faest-avx) at commit
`1d8330979cb467c54edac43ffe695da249fa3417`. The wrapper uses the aligned
state buffer required by the pinned XKCP API. XKCP's four-way byte
absorb and extract use `memcpy` for full lanes to support unaligned
inputs and outputs. See [LICENSE.faest](LICENSE.faest).
