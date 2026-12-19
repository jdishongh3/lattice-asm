# Security Policy & Cryptographic Hardening Scope

`lattice-asm` (https://github.com/jdishongh3/lattice-asm) is a **100% pure x86-64 Assembly**, zero-libc reference implementation of **NIST FIPS 203 `ML-KEM-768`** and **NIST FIPS 202 `SHA3`/`SHAKE`**, engineered for constant-time execution, hardware 256-bit AVX2 NTT acceleration, RAM key-vault hardening (`mlock`, `MADV_DONTDUMP`, `PR_SET_DUMPABLE=0`, explicit `rep stosb` zeroization), and continuous `rdtsc` Welch's t-test (Dudect) timing verification.

## Reporting a Vulnerability

If you discover any constant-time violation, secret-dependent branch, arithmetic edge case, or FIPS 203 compliance defect, please open a private GitHub Security Advisory at `https://github.com/jdishongh3/lattice-asm/security/advisories/new`.
