# LATTICE-ASM — 100% Pure x86-64 Assembly NIST FIPS 203 `ML-KEM-768` + 256-Bit AVX2 Montgomery NTT & `rdtsc` Dudect Auditor

[![CI](https://github.com/jdishongh3/lattice-asm/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/lattice-asm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Language: 100% x86-64 Assembly](https://img.shields.io/badge/x86--64%20Assembly-100%25-22d3ee.svg)](src/mlkem.s)
[![Standard: NIST FIPS 203 & 202](https://img.shields.io/badge/NIST-FIPS%20203%20ML--KEM--768-22c55e.svg)](src/mlkem.s)
[![Binary: 26.6 KB Static 0-libc](https://img.shields.io/badge/Static%20ELF64-26.6%20KB%20(0%20libc)-f59e0b.svg)](Makefile)

**Live Interactive Pages:**
- **Project Overview:** [https://jdishongh3.github.io/lattice-asm/](https://jdishongh3.github.io/lattice-asm/)
- **Interactive `ML-KEM-768`, 256-Bit AVX2 NTT & Dudect Studio:** [https://jdishongh3.github.io/lattice-asm/lab.html](https://jdishongh3.github.io/lattice-asm/lab.html)
- **Empirical Benchmarks, OpenSSL 3.6.5 Interop & Dudect Report:** [https://jdishongh3.github.io/lattice-asm/report.html](https://jdishongh3.github.io/lattice-asm/report.html)

---

## Executive Summary

**`lattice-asm`** is a **`27,240`-byte (`26.6 KB`)** stripped, zero-libc, statically linked Linux x86-64 implementation of **NIST FIPS 203 `ML-KEM-768`** (post-quantum Key Encapsulation Mechanism) and **NIST FIPS 202 `Keccak-f[1600]`** (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`) written **100.0% in hand-assembled Intel-syntax x86-64 assembly** (`4,933` LOC across 7 modules — **0 libc, 0 C/C++, 0 external dependencies, 0 RWX segments, NX stack, and 0 variable-time `div`/`idiv` instructions across the entire cryptographic core**).

It delivers four rare systems-cryptography guarantees in one self-contained executable:

1. **100% Bit-Exact NIST FIPS 203 `ML-KEM-768` Compliance — Cross-Verified Live Against OpenSSL 3.6.5 & Go `crypto/mlkem`:** Implements final FIPS 203 `G(d || 0x03)` domain separation, mandatory **§7.2 encapsulation-key modulus validation** (`0 <= c < 3329` over all `768` 12-bit coefficients), division-free constant-time `Compress_d` (`M = 20642679 >> 36`, exhaustively verified `0` mismatches across all `3,329` inputs for `d = 1, 4, 10`), and **branchless Fujisaki-Okamoto (FO) implicit rejection** (`ct_mem_eq_mask` + `ct_cmov_bytes`). Interoperates live in **both directions** with OpenSSL 3.6.5 (`ML-KEM-768`) and Go's standard library `crypto/mlkem`.
2. **All-7-Layer 256-Bit AVX2 Vectorized Montgomery NTT (`20.90×` Speedup, Bit-Exact Parity):** Dispatches via `CPUID` + `XGETBV` to 16-wide `ymm` registers executing **5-instruction parallel Montgomery multiplication** (`vpmullw`/`vpmulhw`/`vpsubw` over `Q=3329`, `QINV=-3327`) and **4-instruction parallel Barrett reduction** (`v=20159`) across ALL 7 Cooley-Tukey & Gentleman-Sande layers (`len = 128..2`, including `vperm2i128` / `vpunpcklqdq` / `vpshufd` intra-lane butterflies), achieving **`761 cycles` per NTT+InvNTT pair (`4.98M pairs/sec`)** with bit-for-bit identical `int16_t` output against Scalar reference NTT.
3. **Built-In Hardware `rdtsc` Dudect (Welch's t-Test) Side-Channel Auditor (`src/audit.s`):** Continuously times randomized, interleaved `ML-KEM-768` decapsulations of **Valid Ciphertexts** vs **1-Bit Tampered Ciphertexts** (FO implicit rejection path) using serialized `lfence; rdtsc` and Welford's online variance, proving constant-time indistinguishability (`|t| = 0.25–0.91`, well below the `< 4.50` threshold).
4. **Hardened RAM Key Vault & Static Opcode Auditing:** Enforces `PR_SET_DUMPABLE = 0`, `madvise(MADV_DONTDUMP)`, `mlock`, and compiler-proof `rep stosb; mfence` secret zeroization across every keygen/encaps/decaps stack frame, backed by CI `objdump` verification of **zero `div`/`idiv` instructions** across `keccak.o`, `ntt.o`, `poly.o`, and `mlkem.o`.

---

## Verified Benchmarks & Telemetry (AMD Ryzen Threadripper 3960X, Linux x86-64)

| Benchmark / Metric | Measured Result | Notes |
|---|---|---|
| **Source Composition** | `4,933` LOC — **100.0% Pure x86-64 Assembly** (`7` `.s` files) | `as --64` + `ld -static -nostdlib` |
| **Stripped Binary Size** | **`27,240 bytes` (`26.6 KB`)** (`14,026 B` `.text`, `6,403 B` `.rodata`) | `0` libc, NX stack, `0` RWX |
| **Variable-Time `div`/`idiv`** | **`0` instructions** across `keccak.o`, `ntt.o`, `poly.o`, `mlkem.o` | Verified by `make audit-ct` |
| **NTT + InvNTT (Scalar)** | `15,920 cyc/pair` · `238,227 pairs/sec` | Reference constant-time oracle |
| **NTT + InvNTT (256-Bit AVX2)** | **`761 cyc/pair` · `4,979,809 pairs/sec` (`20.90×` speedup)** | Bit-exact 256-coeff parity |
| **`ML-KEM-768 KeyGen`** | **`61.74 µs/op` · `16,195 ops/sec`** (`234,179 cyc/op`) | Full FIPS 203 Alg 16 |
| **`ML-KEM-768 Encaps`** | **`70.24 µs/op` · `14,236 ops/sec`** (`266,395 cyc/op`) | Includes §7.2 `ek` validation |
| **`ML-KEM-768 Decaps`** | **`73.30 µs/op` · `13,642 ops/sec`** (`277,998 cyc/op`) | Full branchless FO transform |
| **Hardware `rdtsc` Dudect `\|t\|`** | **`0.25–0.91`** (`254,471` vs `253,901` cyc, `< 4.50` threshold) | Valid CT vs Tampered CT |
| **Live Verification Suite** | **`10 / 10 PASSED` (`LAT-01` .. `LAT-10`)** | `./lattice chaos` |

---

## Live Bilateral Interoperability (OpenSSL 3.6.5 & Go `crypto/mlkem`)

```text
$ make interop-openssl
==> Running live bilateral ML-KEM-768 interop with OpenSSL...
OK: ML-KEM-768 keypair generated (1184B ek, 2400B dk, mode 0600).
OK: ML-KEM-768 constant-time FO decapsulation complete (32B ss).
PASS [Dir 1]: lattice-asm KeyGen -> OpenSSL Encaps -> lattice-asm Decaps == EXACT MATCH!
OK: ML-KEM-768 encapsulation complete (1088B ct, 32B ss).
PASS [Dir 2]: OpenSSL KeyGen -> lattice-asm Encaps -> OpenSSL Decaps == EXACT MATCH!
```

### Cross-Verified NIST FIPS 203 Known-Answer Test (`./lattice kat`)
Deterministic inputs `d = 00..1f`, `z = 20..3f`, `m = 40..5f` — verified bit-identical against **OpenSSL 3.6.5** AND **Go `crypto/mlkem`**:

| Artifact | Verified 256-Bit Hex Value |
|---|---|
| **`SHA3-256(ek)`** | `a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7` |
| **`SHA3-256(ct)`** | `b4cfbd24cef67afd3764276c6980e0f88f8e9ca57f59b7f12fe1a9c1e72f4710` |
| **Valid Shared Secret `K`** | `9cddd089ffe70e3996e76f7c8d06746df34d07e8657bc0fcf2bb0e1c3084aea1` |
| **FO Implicit Reject `K_bar` (`ct[0]^=1`)** | `dcfc80c6db46ff7028e3a4398651c063ae7a42c107a6dc8cb07141861698ab92` |

---

## Quick Start (Linux x86-64, Zero Dependencies Beyond `binutils`)

```bash
git clone https://github.com/jdishongh3/lattice-asm.git
cd lattice-asm
make lattice          # Assembles 26.6 KB static zero-libc ./lattice binary
make verify-elf       # Verifies 0 libc, NX stack, 0 RWX
make audit-ct         # Verifies 0 div/idiv instructions across all crypto objects
./lattice kat         # Verifies bit-exact NIST FIPS 203 ML-KEM-768 KAT
./lattice chaos       # Runs all 10 live verification scenarios (LAT-01..LAT-10)
./lattice dudect      # Runs live hardware rdtsc Welch's t-test side-channel audit
./lattice bench       # Benchmarks Scalar vs 256-Bit AVX2 NTT & ML-KEM-768 ops/sec
make interop-openssl  # Live bilateral OpenSSL >= 3.5 ML-KEM-768 interop test
```

### Real Key Exchange CLI Usage
```bash
./lattice keygen alice.ek alice.dk               # Generates 1184B ek & 2400B dk (mode 0600)
./lattice encaps alice.ek ct.bin bob.ss          # Validates ek (§7.2), outputs 1088B ct & 32B ss
./lattice decaps alice.dk ct.bin alice.ss        # Constant-time FO decaps -> 32B ss
cmp alice.ss bob.ss && echo "Post-quantum shared secrets match!"
```

---

## Repository Layout

| File | LOC | Responsibility |
|---|---:|---|
| [`src/sys.s`](src/sys.s) | `506` | Raw x86-64 Linux syscalls (`getrandom`, `openat`, `read`, `write`, `mmap`, `mlock`, `madvise`, `prctl`, `clock_gettime`), branchless `ct_mem_eq_mask`/`ct_cmov_bytes`/`ct_zeroize`, `CPUID`+`XGETBV`, serialized `rdtsc` |
| [`src/keccak.s`](src/keccak.s) | `463` | Constant-time NIST FIPS 202 `Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, streaming `SHAKE128` XOF, `SHAKE256`, and `PRF_η=2` |
| [`src/ntt.s`](src/ntt.s) | `963` | Bit-exact Scalar & all-7-layer 256-bit AVX2 Montgomery NTT / InvNTT (`vpmullw`/`vpmulhw` 5-insn Montgomery + 4-insn Barrett), `BaseMul`, `poly_tomont`, `csubq_positive` |
| [`src/poly.s`](src/poly.s) | `597` | FIPS 203 `SampleNTT`, `SamplePolyCBD_2`, `ByteEncode_12`, §7.2-checked `ByteDecode_12`, division-free constant-time `Compress_d`/`Decompress_d` (`d=1,4,10`), and `k=3` dot-product accumulator |
| [`src/mlkem.s`](src/mlkem.s) | `759` | Complete NIST FIPS 203 `K-PKE.KeyGen/Encrypt/Decrypt` and `ML-KEM-768.KeyGen/Encaps/Decaps` with constant-time FO implicit rejection and stack secret zeroization |
| [`src/audit.s`](src/audit.s) | `1,349` | Cross-verified NIST FIPS 202/203 KATs, `10/10` live adversarial & vault verification suite (`LAT-01`..`LAT-10`), `20k`-pair Scalar vs AVX2 NTT + `ML-KEM-768` benchmark, and hardware `rdtsc` Welch's `t`-test Dudect auditor |
| [`src/main.s`](src/main.s) | `296` | Zero-libc `_start` CLI (`keygen`, `encaps`, `decaps`, `kat`, `chaos`, `bench`, `dudect`, `cpuid`, `help`) |

---

## Author & Portfolio Context

Created by **Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Systems Security Engineer, and author of *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (ISBN `979-8-1541-3749-9`).

Part of the **18-Layer Vertical Security Architecture** at [github.com/jdishongh3](https://github.com/jdishongh3) as **Layer 3: Bare-Metal Post-Quantum Cryptography (`ML-KEM-768` + 256-Bit AVX2 NTT)**, completing the pure x86-64 Assembly foundation alongside [`sigil-asm`](https://github.com/jdishongh3/sigil-asm) (Layer 0), [`anvil-asm`](https://github.com/jdishongh3/anvil-asm) (Layer 1), and [`razor-asm`](https://github.com/jdishongh3/razor-asm) (Layer 2).
