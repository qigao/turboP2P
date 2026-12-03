# TurboP2P third-party notices

## Noise-C

- Project: [rweather/noise-c](https://github.com/rweather/noise-c)
- Source: pinned upstream [`cfe25410979a87391bb9ac8d4d4bef64e9f268c6`](https://github.com/rweather/noise-c/commit/cfe25410979a87391bb9ac8d4d4bef64e9f268c6); configure rejects a different revision.
- Offline builds may explicitly select a clean checkout of that same revision using `TURBO_P2P_NOISE_C_SOURCE_DIR`.
- Copyright: Copyright (C) 2016 Southern Storm Software, Pty Ltd.
- License: MIT

TurboP2P builds only the Noise protocol state machine and the fixed-suite
`25519/ChaChaPoly/BLAKE2s` dependencies. X25519 key generation and agreement,
plus the operating-system random source, are supplied by the local
`p2p_noise_c_platform.c` adapter using the existing Monocypher dependency
and Salts Platform CSPRNG.

The upstream MIT license text is available at
[COPYING](https://github.com/rweather/noise-c/blob/cfe25410979a87391bb9ac8d4d4bef64e9f268c6/COPYING)
and must accompany redistributed Noise-C object code.

## Monocypher

- Project: [LoupVaillant/Monocypher](https://github.com/LoupVaillant/Monocypher)
- Source: [`4.0.3`](https://github.com/LoupVaillant/Monocypher/tree/4.0.3/src), with only the post-release constant-time comparison correction [`55158d37`](https://github.com/LoupVaillant/Monocypher/commit/55158d37f4d86a536fb807096fa9cacc7d4469db) backported to `neq0`.
- Source blobs before backport: `monocypher.c` c7c5450e84e4dffda44514d9f918162f1830de56; `monocypher.h` cf635e88e4f5851e1f58a9e2b3e85b8029a73861. The header is unchanged from the previous vendor copy.
- License: BSD-2-Clause OR CC0-1.0. Copyright and license notices are retained in both vendored source files.
- The 4.0.3 release addresses timing leakage in signatures; the selected follow-up addresses compiler-dependent comparison timing. This source update is not proof of constant-time machine code on all toolchains. Keep cryptographic vectors and authenticated wire-path regression tests required.
