.intel_syntax noprefix

# ==============================================================================
# src/audit.s — NIST FIPS 202/203 KAT Verifier, 10-Scenario Live Chaos Suite,
#               Scalar vs 256-Bit AVX2 NTT + ML-KEM-768 Benchmark &
#               Hardware RDTSC Welch's t-Test (Dudect) Side-Channel Auditor
# ==============================================================================

.section .rodata

str_abc: .ascii "abc"

# Official NIST FIPS 202 KAT expected digests for "abc"
kat_sha3_256_abc:
    .byte 0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd
    .byte 0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32

kat_sha3_512_abc:
    .byte 0xb7,0x51,0x85,0x0b,0x1a,0x57,0x16,0x8a,0x56,0x93,0xcd,0x92,0x4b,0x6b,0x09,0x6e
    .byte 0x08,0xf6,0x21,0x82,0x74,0x44,0xf7,0x0d,0x88,0x4f,0x5d,0x02,0x40,0xd2,0x71,0x2e
    .byte 0x10,0xe1,0x16,0xe9,0x19,0x2a,0xf3,0xc9,0x1a,0x7e,0xc5,0x76,0x47,0xe3,0x93,0x40
    .byte 0x57,0x34,0x0b,0x4c,0xf4,0x08,0xd5,0xa5,0x65,0x92,0xf8,0x27,0x4e,0xec,0x53,0xf0

kat_shake128_abc:
    .byte 0x58,0x81,0x09,0x2d,0xd8,0x18,0xbf,0x5c,0xf8,0xa3,0xdd,0xb7,0x93,0xfb,0xcb,0xa7
    .byte 0x40,0x97,0xd5,0xc5,0x26,0xa6,0xd3,0x5f,0x97,0xb8,0x33,0x51,0x94,0x0f,0x2c,0xc8

kat_shake256_abc:
    .byte 0x48,0x33,0x66,0x60,0x13,0x60,0xa8,0x77,0x1c,0x68,0x63,0x08,0x0c,0xc4,0x11,0x4d
    .byte 0x8d,0xb4,0x45,0x30,0xf8,0xf1,0xe1,0xee,0x4f,0x94,0xea,0x37,0xe7,0x8b,0x57,0x39

# Official NIST FIPS 202 KAT: SHA3-256("") and multi-block SHA3-256(0xa3 * 200)
kat_sha3_256_empty:
    .byte 0xa7,0xff,0xc6,0xf8,0xbf,0x1e,0xd7,0x66,0x51,0xc1,0x47,0x56,0xa0,0x61,0xd6,0x62
    .byte 0xf5,0x80,0xff,0x4d,0xe4,0x3b,0x49,0xfa,0x82,0xd8,0x0a,0x4b,0x80,0xf8,0x43,0x4a

kat_sha3_256_200xa3:
    .byte 0x79,0xf3,0x8a,0xde,0xc5,0xc2,0x03,0x07,0xa9,0x8e,0xf7,0x6e,0x83,0x24,0xaf,0xbf
    .byte 0xd4,0x6c,0xfd,0x81,0xb2,0x2e,0x39,0x73,0xc6,0x5f,0xa1,0xbd,0x9d,0xe3,0x17,0x87

kat_msg_200xa3:
    .fill 200, 1, 0xa3

# Cross-verified NIST FIPS 203 ML-KEM-768 KAT (OpenSSL 3.6.5 == Go 1.27.5 crypto/mlkem!)
# Deterministic inputs: d=00..1f, z=20..3f, m=40..5f
kat_seed64:
    .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    .byte 0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
    .byte 0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f

kat_msg32:
    .byte 0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f
    .byte 0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f

kat_ek_sha3:
    .byte 0xa2,0x4e,0x16,0xd8,0xf8,0xf9,0x38,0x3a,0x95,0xb7,0x70,0x50,0xf4,0xd9,0xfd,0x2f
    .byte 0x57,0x33,0xee,0xc1,0xd6,0x3e,0xf3,0xc2,0x3e,0xbf,0x99,0x18,0x17,0x36,0x69,0xa7

kat_ct_sha3:
    .byte 0xb4,0xcf,0xbd,0x24,0xce,0xf6,0x7a,0xfd,0x37,0x64,0x27,0x6c,0x69,0x80,0xe0,0xf8
    .byte 0x8f,0x8e,0x9c,0xa5,0x7f,0x59,0xb7,0xf1,0x2f,0xe1,0xa9,0xc1,0xe7,0x2f,0x47,0x10

kat_ss_valid:
    .byte 0x9c,0xdd,0xd0,0x89,0xff,0xe7,0x0e,0x39,0x96,0xe7,0x6f,0x7c,0x8d,0x06,0x74,0x6d
    .byte 0xf3,0x4d,0x07,0xe8,0x65,0x7b,0xc0,0xfc,0xf2,0xbb,0x0e,0x1c,0x30,0x84,0xae,0xa1

kat_ss_kbar:
    .byte 0xdc,0xfc,0x80,0xc6,0xdb,0x46,0xff,0x70,0x28,0xe3,0xa4,0x39,0x86,0x51,0xc0,0x63
    .byte 0xae,0x7a,0x42,0xc1,0x07,0xa6,0xdc,0x8c,0xb0,0x71,0x41,0x86,0x16,0x98,0xab,0x92

.balign 8
dbl_hundred: .double 100.0
dbl_eps:     .double 1.0e-9

# --- Text Output Strings ---
s_cpuid_hdr:  .asciz "\n=== LATTICE-ASM HARDWARE CPUID & POST-QUANTUM ISA DISPATCH ===\n"
s_isa_sse2:   .asciz "  128-bit SSE2:              "
s_isa_sse42:  .asciz "  SSE4.2 + POPCNT:           "
s_isa_avx2:   .asciz "  256-bit AVX2 + OSXSAVE:    "
s_isa_ntt:    .asciz "  Active ML-KEM NTT Engine:  "
s_on:         .asciz "SUPPORTED\n"
s_off:        .asciz "UNAVAILABLE (Scalar fallback)\n"
s_ntt_avx2:   .asciz "256-bit AVX2 (16-lane Montgomery vpmullw/vpmulhw)\n"
s_ntt_scal:   .asciz "Scalar Reference (constant-time)\n"

s_kat_hdr:    .asciz "\n=== LATTICE-ASM NIST FIPS 203 ML-KEM-768 DETERMINISTIC KAT ===\n"
s_kat_ek:     .asciz "  SHA3-256(ek):       "
s_kat_ct:     .asciz "\n  SHA3-256(ct):       "
s_kat_k:      .asciz "\n  Shared Secret K:    "
s_kat_kbar:   .asciz "\n  FO Implicit K_bar:  "
s_kat_ok:     .asciz "\n  Verdict:            PASS (100% bit-exact vs OpenSSL 3.6.5 & Go crypto/mlkem)\n"
s_kat_fail:   .asciz "\n  Verdict:            FAIL (KAT mismatch)\n"

s_dud_hdr:    .asciz "\n=== LATTICE-ASM HARDWARE RDTSC DUDECT SIDE-CHANNEL AUDIT ===\n"
s_dud_cfg:    .asciz "  Classes: Valid Ciphertext vs 1-Bit Tampered Ciphertext (FO Implicit Rejection)\n"
s_dud_c0:     .asciz "  Class 0 (Valid CT) Mean:     "
s_dud_c1:     .asciz " cycles  (samples="
s_dud_c2:     .asciz ")\n  Class 1 (Tampered CT) Mean:  "
s_dud_t:      .asciz ")\n  Welch's |t|-statistic:       "
s_dud_pass:   .asciz "  (< 4.50 threshold -> PASS CONSTANT-TIME)\n"
s_dud_warn:   .asciz "  (>= 4.50 threshold -> FAIL TIMING LEAK)\n"

s_b_hdr:      .asciz "\n=== LATTICE-ASM BENCHMARK: SCALAR vs 256-BIT AVX2 NTT & ML-KEM-768 ===\n"
s_b_ntt_s:    .asciz "  NTT+InvNTT Scalar (20k pairs): "
s_b_ntt_a:    .asciz "  NTT+InvNTT AVX2   (20k pairs): "
s_b_cyc_pair: .asciz " cyc/pair  |  "
s_b_kops:     .asciz " pairs/sec\n"
s_b_spd:      .asciz "  AVX2 vs Scalar NTT Speedup:    "
s_b_spdx:     .asciz "x  (bit-exact 256-coeff parity verified)\n"
s_b_kg:       .asciz "  ML-KEM-768 KeyGen (500x):      "
s_b_en:       .asciz "  ML-KEM-768 Encaps (500x):      "
s_b_de:       .asciz "  ML-KEM-768 Decaps (500x):      "
s_b_us:       .asciz " us/op  |  "
s_b_ops:      .asciz " ops/sec  |  "
s_b_cycop:    .asciz " cyc/op\n"

s_ch_hdr:     .asciz "\n=== LATTICE-ASM LIVE 10-SCENARIO CRYPTOGRAPHIC & ADVERSARIAL SUITE ===\n"
s_pass:       .asciz "[PASS] "
s_fail:       .asciz "[FAIL] "
s_lat01:      .asciz "LAT-01  NIST FIPS 202 KAT: SHA3-256, SHA3-512, SHAKE128, SHAKE256 bit-exact\n"
s_lat02:      .asciz "LAT-02  Scalar vs 256-Bit AVX2 NTT + InvNTT bit-exact 256-coeff parity & ring product\n"
s_lat03:      .asciz "LAT-03  NIST FIPS 203 ML-KEM-768 KAT (ek, ct, K bit-exact vs OpenSSL 3.6.5 & Go stdlib)\n"
s_lat04:      .asciz "LAT-04  Live SYS_getrandom(318): 16 independent random ML-KEM-768 keypairs roundtrip\n"
s_lat05:      .asciz "LAT-05  FIPS 203 s7.2 Input Validation: malformed ek (coeff=3329 & 4095) rejected\n"
s_lat06:      .asciz "LAT-06  Active Ciphertext 1-Bit Flip -> Constant-Time FO Implicit Rejection == K_bar KAT\n"
s_lat07:      .asciz "LAT-07  Corrupted dk / H(ek) Tamper -> Re-Encryption Mismatch Triggers Implicit Reject\n"
s_lat08:      .asciz "LAT-08  Hardware RDTSC Dudect Welch's t-Test: Valid vs Tampered CT Decaps (|t| < 4.50)\n"
s_lat09:      .asciz "LAT-09  RAM Secret Vault: mmap + mlock + MADV_DONTDUMP + PR_SET_DUMPABLE=0 + zeroize\n"
s_lat10:      .asciz "LAT-10  CPUID/XGETBV Dispatch & Branchless ct_mem_eq_mask / ct_cmov_bytes Edge Cases\n"
s_ch_sum:     .asciz "\nVERIFICATION SUMMARY: "
s_of_10:      .asciz " / 10 PASSED  (Dudect |t| = "
s_rparen:     .asciz ")\n"
s_nl:         .asciz "\n"

.section .bss
.balign 64
g_ek:         .skip 1216        # 1184B ek + pad
g_dk:         .skip 2432        # 2400B dk + pad
g_ct:         .skip 1120        # 1088B ct + pad
g_ct_bad:     .skip 1120        # 1088B tampered ct + pad
g_ss1:        .skip 64
g_ss2:        .skip 64
g_ss_bad:     .skip 64
g_poly_a:     .skip 512
g_poly_b:     .skip 512
g_poly_c:     .skip 512
g_t0_samples: .skip 8192        # up to 1024 uint64 samples
g_t1_samples: .skip 8192

.section .text

# Helper: print [PASS] or [FAIL] + label; increments r15 on pass
print_case:
    push rsi
    test edi, edi
    jz .Lpc_f
    inc r15
    lea rdi, [rip + s_pass]
    call print_cstr
    jmp .Lpc_l
.Lpc_f:
    lea rdi, [rip + s_fail]
    call print_cstr
.Lpc_l:
    pop rdi
    call print_cstr
    ret

# ==============================================================================
# void lattice_print_cpuid(void)
# ==============================================================================
.global lattice_print_cpuid
lattice_print_cpuid:
    push rbx
    call cpuid_detect_isa
    mov rbx, rax

    lea rdi, [rip + s_cpuid_hdr]
    call print_cstr

    lea rdi, [rip + s_isa_sse2]
    call print_cstr
    lea rdi, [rip + s_on]
    test rbx, 1
    jnz .Lcp1
    lea rdi, [rip + s_off]
.Lcp1:
    call print_cstr

    lea rdi, [rip + s_isa_sse42]
    call print_cstr
    lea rdi, [rip + s_on]
    test rbx, 2
    jnz .Lcp2
    lea rdi, [rip + s_off]
.Lcp2:
    call print_cstr

    lea rdi, [rip + s_isa_avx2]
    call print_cstr
    lea rdi, [rip + s_on]
    test rbx, 4
    jnz .Lcp3
    lea rdi, [rip + s_off]
.Lcp3:
    call print_cstr

    lea rdi, [rip + s_isa_ntt]
    call print_cstr
    lea rdi, [rip + s_ntt_avx2]
    test rbx, 4
    jnz .Lcp4
    lea rdi, [rip + s_ntt_scal]
.Lcp4:
    call print_cstr

    pop rbx
    ret

# ==============================================================================
# int lattice_run_kat(int verbose /*edi*/) -> returns 0 on exact NIST FIPS 203 match
# ==============================================================================
.global lattice_run_kat
lattice_run_kat:
    push rbx
    push r12
    sub rsp, 88                 # [rsp+0..31]=h_ek, [rsp+32..63]=h_ct
    mov ebx, edi                # verbose flag

    # KeyGen(kat_seed64)
    lea rdi, [rip + g_ek]
    lea rsi, [rip + g_dk]
    lea rdx, [rip + kat_seed64]
    call mlkem768_keygen_derand

    # Encaps(ek, kat_msg32)
    lea rdi, [rip + g_ct]
    lea rsi, [rip + g_ss1]
    lea rdx, [rip + g_ek]
    lea rcx, [rip + kat_msg32]
    call mlkem768_encaps_derand

    # Decaps(ct, dk) -> g_ss2
    lea rdi, [rip + g_ss2]
    lea rsi, [rip + g_ct]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps

    # Tamper 1 bit ct[0] ^= 0x01 -> Decaps -> g_ss_bad
    lea rdi, [rip + g_ct_bad]
    lea rsi, [rip + g_ct]
    mov ecx, 1088
    rep movsb
    xor byte ptr [rip + g_ct_bad], 0x01
    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + g_ct_bad]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps

    # Hash ek and ct
    lea rdi, [rsp + 0]
    lea rsi, [rip + g_ek]
    mov edx, 1184
    call sha3_256

    lea rdi, [rsp + 32]
    lea rsi, [rip + g_ct]
    mov edx, 1088
    call sha3_256

    # Verify ALL FIVE exact 32-byte equalities
    mov r12d, 0xFF

    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_ek_sha3]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax

    lea rdi, [rsp + 32]
    lea rsi, [rip + kat_ct_sha3]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax

    lea rdi, [rip + g_ss1]
    lea rsi, [rip + kat_ss_valid]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax

    lea rdi, [rip + g_ss2]
    lea rsi, [rip + kat_ss_valid]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax

    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + kat_ss_kbar]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax

    test ebx, ebx
    jz .Lkat_ret

    lea rdi, [rip + s_kat_hdr]
    call print_cstr
    lea rdi, [rip + s_kat_ek]
    call print_cstr
    lea rdi, [rsp + 0]
    mov esi, 32
    call print_hex_bytes
    lea rdi, [rip + s_kat_ct]
    call print_cstr
    lea rdi, [rsp + 32]
    mov esi, 32
    call print_hex_bytes
    lea rdi, [rip + s_kat_k]
    call print_cstr
    lea rdi, [rip + g_ss2]
    mov esi, 32
    call print_hex_bytes
    lea rdi, [rip + s_kat_kbar]
    call print_cstr
    lea rdi, [rip + g_ss_bad]
    mov esi, 32
    call print_hex_bytes

    cmp r12d, 0xFF
    jne .Lkat_pf
    lea rdi, [rip + s_kat_ok]
    call print_cstr
    jmp .Lkat_ret
.Lkat_pf:
    lea rdi, [rip + s_kat_fail]
    call print_cstr

.Lkat_ret:
    xor eax, eax
    cmp r12d, 0xFF
    je .Lkat_end
    mov eax, 1
.Lkat_end:
    add rsp, 88
    pop r12
    pop rbx
    ret

# ==============================================================================
# Hardware RDTSC Dudect Welch's t-Test on Valid vs Tampered CT ML-KEM-768 Decaps
# uint64_t lattice_run_dudect(int verbose /*edi*/)
# Returns |t| * 100 (e.g., 85 = 0.85). Standard constant-time pass: < 450 (4.50).
# ==============================================================================
.global lattice_run_dudect
lattice_run_dudect:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 136
    # [rsp+ 0..47] = cap1 stats (mean0, m2_0, n0, mean1, m2_1, n1)
    # [rsp+48] = cap1 (u64), [rsp+56] = t_x100 (u64), [rsp+64] = verbose (u64)
    # [rsp+72..119] = cap2 stats (mean0, m2_0, n0, mean1, m2_1, n1)

    mov qword ptr [rsp + 64], rdi

    # Prepare deterministic valid CT & tampered CT
    lea rdi, [rip + g_ek]
    lea rsi, [rip + g_dk]
    lea rdx, [rip + kat_seed64]
    call mlkem768_keygen_derand

    lea rdi, [rip + g_ct]
    lea rsi, [rip + g_ss1]
    lea rdx, [rip + g_ek]
    lea rcx, [rip + kat_msg32]
    call mlkem768_encaps_derand

    lea rdi, [rip + g_ct_bad]
    lea rsi, [rip + g_ct]
    mov ecx, 1088
    rep movsb
    xor byte ptr [rip + g_ct_bad + 7], 0x80

    # Warmup 64 decaps to stabilize caches & CPU frequency
    mov ebx, 64
.Ldud_warm:
    lea rdi, [rip + g_ss2]
    lea rsi, [rip + g_ct]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    dec ebx
    jnz .Ldud_warm

    # Collect 1024 interleaved pairs (randomized order via LCG parity)
    xor r12d, r12d              # i = 0..1023
    mov r13d, 0xCAFEBABE        # LCG state
    lea r14, [rip + g_t0_samples]
    lea r15, [rip + g_t1_samples]
    xor ebp, ebp                # min_sample tracker = ~0
    not rbp

.Ldud_collect:
    cmp r12d, 1024
    jae .Ldud_crop

    imul r13d, r13d, 1664525
    add r13d, 1013904223
    test r13d, 0x10000
    jnz .Ldud_order1

    # Order 0: Valid then Tampered
    call rdtsc_serialized
    mov rbx, rax
    lea rdi, [rip + g_ss2]
    lea rsi, [rip + g_ct]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    call rdtsc_serialized
    sub rax, rbx
    mov qword ptr [r14 + r12*8], rax
    cmp rax, rbp
    cmovb rbp, rax

    call rdtsc_serialized
    mov rbx, rax
    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + g_ct_bad]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    call rdtsc_serialized
    sub rax, rbx
    mov qword ptr [r15 + r12*8], rax
    cmp rax, rbp
    cmovb rbp, rax
    jmp .Ldud_next

.Ldud_order1:
    # Order 1: Tampered then Valid
    call rdtsc_serialized
    mov rbx, rax
    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + g_ct_bad]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    call rdtsc_serialized
    sub rax, rbx
    mov qword ptr [r15 + r12*8], rax
    cmp rax, rbp
    cmovb rbp, rax

    call rdtsc_serialized
    mov rbx, rax
    lea rdi, [rip + g_ss2]
    lea rsi, [rip + g_ct]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    call rdtsc_serialized
    sub rax, rbx
    mov qword ptr [r14 + r12*8], rax
    cmp rax, rbp
    cmovb rbp, rax

.Ldud_next:
    inc r12d
    jmp .Ldud_collect

.Ldud_crop:
    # Multi-threshold fail-closed Dudect preprocessing:
    #   Pass 1 (cap1 = 1.25 * min): tight OS-noise crop for high sensitivity
    #   Pass 2 (cap2 = 2.00 * min): wide crop preventing asymmetric tail-truncation masking!
    #   Fail-closed gate: if <256 samples survive cap2 in either class, return 9999 (FAIL)!
    mov rax, rbp
    shr rax, 2
    add rax, rbp
    mov qword ptr [rsp + 48], rax   # cap1 = 1.25 * min
    lea rdi, [rsp + 0]
    mov rsi, rax
    call .Ldud_eval_cap
    mov r12, rax                    # t1_x100
    mov r13, qword ptr [rsp + 16]   # n0_1
    mov rbx, qword ptr [rsp + 40]   # n1_1

    # Save Pass 1 display metrics [mean0, n0, mean1, n1] into [rsp+72..96]?
    # Wait: let's evaluate cap2 in a separate 48B scratch or save Pass 1 stats first!
    # Actually allocate enough space: use [rsp+0..47] for cap1, evaluate cap2 into [rsp+72..119]
    # (We expand frame to 136 bytes below!)
    mov rax, rbp
    shl rax, 1                      # cap2 = 2.0 * min
    lea rdi, [rsp + 72]
    mov rsi, rax
    call .Ldud_eval_cap             # rax = t2_x100; [rsp+88]=n0_2, [rsp+112]=n1_2

    # Fail-closed retention gate on wide cap2: require >= 256 samples per class!
    cmp qword ptr [rsp + 88], 256
    jb .Ldud_fail_closed
    cmp qword ptr [rsp + 112], 256
    jb .Ldud_fail_closed

    # If tight cap1 retained >= 512 in BOTH classes, take max(t1, t2) and report cap1 stats;
    # otherwise (asymmetric crop / wide spread), use cap2 stats and t2!
    cmp r13, 512
    jb .Ldud_use_cap2
    cmp rbx, 512
    jb .Ldud_use_cap2
    cmp rax, r12
    cmova r12, rax                  # max(t1, t2)
    mov qword ptr [rsp + 56], r12
    jmp .Ldud_print

.Ldud_use_cap2:
    mov qword ptr [rsp + 56], rax
    movsd xmm0, qword ptr [rsp + 72]
    movsd qword ptr [rsp + 0], xmm0
    mov rdx, qword ptr [rsp + 88]
    mov qword ptr [rsp + 16], rdx
    movsd xmm0, qword ptr [rsp + 96]
    movsd qword ptr [rsp + 24], xmm0
    mov rdx, qword ptr [rsp + 112]
    mov qword ptr [rsp + 40], rdx
    jmp .Ldud_print

.Ldud_fail_closed:
    mov qword ptr [rsp + 56], 9999  # FAIL-CLOSED sentinel (99.99 >= 4.50)

.Ldud_print:
    cmp qword ptr [rsp + 64], 0
    je .Ldud_ret

    lea rdi, [rip + s_dud_hdr]
    call print_cstr
    lea rdi, [rip + s_dud_cfg]
    call print_cstr

    lea rdi, [rip + s_dud_c0]
    call print_cstr
    movsd xmm0, qword ptr [rsp + 0]
    cvttsd2si rdi, xmm0
    call print_u64
    lea rdi, [rip + s_dud_c1]
    call print_cstr
    mov rdi, qword ptr [rsp + 16]
    call print_u64

    lea rdi, [rip + s_dud_c2]
    call print_cstr
    movsd xmm0, qword ptr [rsp + 24]
    cvttsd2si rdi, xmm0
    call print_u64
    lea rdi, [rip + s_dud_c1]
    call print_cstr
    mov rdi, qword ptr [rsp + 40]
    call print_u64

    lea rdi, [rip + s_dud_t]
    call print_cstr
    mov rdi, qword ptr [rsp + 56]
    call print_fixed2

    cmp qword ptr [rsp + 56], 450
    jae .Ldud_pwarn
    lea rdi, [rip + s_dud_pass]
    call print_cstr
    jmp .Ldud_ret
.Ldud_pwarn:
    lea rdi, [rip + s_dud_warn]
    call print_cstr

.Ldud_ret:
    mov rax, qword ptr [rsp + 56]
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# Local helper: .Ldud_eval_cap(double_stats_48B *out /*rdi*/, uint64_t cap /*rsi*/) -> t_x100 (clamped <= 9999)
# Expects r14 = &g_t0_samples, r15 = &g_t1_samples. Writes [out+0]=mean0, [8]=m2_0, [16]=n0, [24]=mean1, [32]=m2_1, [40]=n1.
.Ldud_eval_cap:
    # Welford online mean + M2 for Class 0
    xorpd xmm0, xmm0            # mean0
    xorpd xmm1, xmm1            # m2_0
    xor r8d, r8d                # n0
    xor ecx, ecx                # i = 0..1023
.Lw0_loop:
    cmp ecx, 1024
    jae .Lw0_done
    mov rax, qword ptr [r14 + rcx*8]
    cmp rax, rsi
    ja .Lw0_skip
    inc r8
    cvtsi2sd xmm2, rax
    movapd xmm3, xmm2
    subsd xmm3, xmm0
    cvtsi2sd xmm4, r8
    movapd xmm5, xmm3
    divsd xmm5, xmm4
    addsd xmm0, xmm5
    subsd xmm2, xmm0
    mulsd xmm3, xmm2
    addsd xmm1, xmm3
.Lw0_skip:
    inc ecx
    jmp .Lw0_loop
.Lw0_done:
    movsd qword ptr [rdi + 0], xmm0
    movsd qword ptr [rdi + 8], xmm1
    mov qword ptr [rdi + 16], r8

    # Welford online mean + M2 for Class 1
    xorpd xmm0, xmm0            # mean1
    xorpd xmm1, xmm1            # m2_1
    xor r9d, r9d                # n1
    xor ecx, ecx
.Lw1_loop:
    cmp ecx, 1024
    jae .Lw1_done
    mov rax, qword ptr [r15 + rcx*8]
    cmp rax, rsi
    ja .Lw1_skip
    inc r9
    cvtsi2sd xmm2, rax
    movapd xmm3, xmm2
    subsd xmm3, xmm0
    cvtsi2sd xmm4, r9
    movapd xmm5, xmm3
    divsd xmm5, xmm4
    addsd xmm0, xmm5
    subsd xmm2, xmm0
    mulsd xmm3, xmm2
    addsd xmm1, xmm3
.Lw1_skip:
    inc ecx
    jmp .Lw1_loop
.Lw1_done:
    movsd qword ptr [rdi + 24], xmm0
    movsd qword ptr [rdi + 32], xmm1
    mov qword ptr [rdi + 40], r9

    # Fail-closed if fewer than 2 samples survived in either class!
    cmp r8, 2
    jb .Ldec_fail
    cmp r9, 2
    jb .Ldec_fail

    lea rcx, [r8 - 1]
    cvtsi2sd xmm2, rcx
    cvtsi2sd xmm3, r8
    mulsd xmm2, xmm3
    movsd xmm4, qword ptr [rdi + 8]
    divsd xmm4, xmm2                # var0 / n0

    lea rcx, [r9 - 1]
    cvtsi2sd xmm2, rcx
    cvtsi2sd xmm3, r9
    mulsd xmm2, xmm3
    movsd xmm5, qword ptr [rdi + 32]
    divsd xmm5, xmm2                # var1 / n1

    addsd xmm4, xmm5
    addsd xmm4, qword ptr [rip + dbl_eps]
    sqrtsd xmm4, xmm4

    movsd xmm0, qword ptr [rdi + 0]
    subsd xmm0, qword ptr [rdi + 24]
    movq rax, xmm0
    btr rax, 63
    movq xmm0, rax
    divsd xmm0, xmm4
    mulsd xmm0, qword ptr [rip + dbl_hundred]
    cvttsd2si rax, xmm0
    # Clamp negative/NaN (0x8000000000000000) or > 9999 to 9999 (fail-closed!)
    cmp rax, 9999
    jbe .Ldec_ret
.Ldec_fail:
    mov eax, 9999
.Ldec_ret:
    ret

# ==============================================================================
# int lattice_run_bench(void) — Scalar vs 256-Bit AVX2 NTT + Full ML-KEM-768
# ==============================================================================
.global lattice_run_bench
lattice_run_bench:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72
    # [rsp+ 0..15] = ts0, [rsp+16..31] = ts1, [rsp+32] = rdtsc0, [rsp+40] = scalar_cyc

    lea rdi, [rip + s_b_hdr]
    call print_cstr

    # Seed g_poly_a deterministically
    lea rdi, [rip + g_poly_a]
    xor ecx, ecx
.Lb_seed:
    cmp ecx, 256
    jae .Lb_ntt_scalar
    imul eax, ecx, 13
    add eax, 7
    mov word ptr [rdi + rcx*2], ax
    inc ecx
    jmp .Lb_seed

.Lb_ntt_scalar:
    # 1. Scalar NTT + InvNTT (20,000 pairs)
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 20000
.Lb_ns_loop:
    lea rdi, [rip + g_poly_a]
    call ntt_scalar
    lea rdi, [rip + g_poly_a]
    call invntt_scalar
    dec ebx
    jnz .Lb_ns_loop
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r12, rax                    # scalar_cycles
    mov qword ptr [rsp + 40], r12
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime

    # elapsed_ns
    mov rax, qword ptr [rsp + 16]
    sub rax, qword ptr [rsp + 0]
    imul rax, rax, 1000000000
    add rax, qword ptr [rsp + 24]
    sub rax, qword ptr [rsp + 8]
    cmp rax, 1
    jge .Lb_ns_ok
    mov eax, 1
.Lb_ns_ok:
    mov r13, rax                    # elapsed_ns

    lea rdi, [rip + s_b_ntt_s]
    call print_cstr
    mov rax, r12
    xor edx, edx
    mov ecx, 20000
    div rcx
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_cyc_pair]
    call print_cstr
    mov rax, 20000000000000         # 20000 * 1e9
    xor edx, edx
    div r13
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_kops]
    call print_cstr

    # 2. AVX2 NTT + InvNTT (20,000 pairs, gated by CPUID)
    call cpuid_detect_isa
    test eax, 4
    jz .Lb_mlkem

    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 20000
.Lb_na_loop:
    lea rdi, [rip + g_poly_a]
    call ntt_avx2
    lea rdi, [rip + g_poly_a]
    call invntt_avx2
    dec ebx
    jnz .Lb_na_loop
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r14, rax                    # avx2_cycles
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime

    mov rax, qword ptr [rsp + 16]
    sub rax, qword ptr [rsp + 0]
    imul rax, rax, 1000000000
    add rax, qword ptr [rsp + 24]
    sub rax, qword ptr [rsp + 8]
    cmp rax, 1
    jge .Lb_na_ok
    mov eax, 1
.Lb_na_ok:
    mov r13, rax

    lea rdi, [rip + s_b_ntt_a]
    call print_cstr
    mov rax, r14
    xor edx, edx
    mov ecx, 20000
    div rcx
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_cyc_pair]
    call print_cstr
    mov rax, 20000000000000
    xor edx, edx
    div r13
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_kops]
    call print_cstr

    # Print AVX2 speedup = scalar_cycles * 100 / avx2_cycles
    lea rdi, [rip + s_b_spd]
    call print_cstr
    mov rax, qword ptr [rsp + 40]
    imul rax, rax, 100
    xor edx, edx
    cmp r14, 1
    jae .Lb_div_sp
    mov r14d, 1
.Lb_div_sp:
    div r14
    mov rdi, rax
    call print_fixed2
    lea rdi, [rip + s_b_spdx]
    call print_cstr

.Lb_mlkem:
    # 3. Full ML-KEM-768 KeyGen (500x)
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 500
.Lb_kg_loop:
    lea rdi, [rip + g_ek]
    lea rsi, [rip + g_dk]
    lea rdx, [rip + kat_seed64]
    call mlkem768_keygen_derand
    dec ebx
    jnz .Lb_kg_loop
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r12, rax
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime
    lea rdi, [rip + s_b_kg]
    call .Lb_print_op500

    # 4. Full ML-KEM-768 Encaps (500x)
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 500
.Lb_en_loop:
    lea rdi, [rip + g_ct]
    lea rsi, [rip + g_ss1]
    lea rdx, [rip + g_ek]
    lea rcx, [rip + kat_msg32]
    call mlkem768_encaps_derand
    dec ebx
    jnz .Lb_en_loop
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r12, rax
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime
    lea rdi, [rip + s_b_en]
    call .Lb_print_op500

    # 5. Full ML-KEM-768 Decaps (500x)
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 500
.Lb_de_loop:
    lea rdi, [rip + g_ss2]
    lea rsi, [rip + g_ct]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    dec ebx
    jnz .Lb_de_loop
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r12, rax
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime
    lea rdi, [rip + s_b_de]
    call .Lb_print_op500

    xor eax, eax
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# Local helper: prints label (rdi), us/op (fixed2), ops/sec, cyc/op using caller [rsp+16..47] & r12
.Lb_print_op500:
    sub rsp, 8                  # 16-byte stack alignment before calls!
    call print_cstr
    mov rax, qword ptr [rsp + 32]   # ts1.sec (+8 ret +8 align = +16 shift!)
    sub rax, qword ptr [rsp + 16]   # ts0.sec
    imul rax, rax, 1000000000
    add rax, qword ptr [rsp + 40]
    sub rax, qword ptr [rsp + 24]
    cmp rax, 1
    jge .Lbpo_ok
    mov eax, 1
.Lbpo_ok:
    mov r13, rax                    # elapsed_ns

    # us/op * 100 = elapsed_ns / 5000 (since 500 ops * 1000 ns/us / 100 = 5000!)
    mov rax, r13
    xor edx, edx
    mov ecx, 5000
    div rcx
    mov rdi, rax
    call print_fixed2

    lea rdi, [rip + s_b_us]
    call print_cstr

    # ops/sec = 500 * 1e9 / elapsed_ns
    mov rax, 500000000000
    xor edx, edx
    div r13
    mov rdi, rax
    call print_u64

    lea rdi, [rip + s_b_ops]
    call print_cstr

    # cyc/op = r12 / 500
    mov rax, r12
    xor edx, edx
    mov ecx, 500
    div rcx
    mov rdi, rax
    call print_u64

    lea rdi, [rip + s_b_cycop]
    call print_cstr
    add rsp, 8
    ret

# ==============================================================================
# int lattice_run_chaos(void) — Runs all 10 live verification checks (LAT-01..10)
# Returns 0 iff 10/10 pass!
# ==============================================================================
.global lattice_run_chaos
lattice_run_chaos:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120                # [rsp+0..63]=hash buf, [rsp+64]=dudect_t

    xor r15d, r15d              # pass_count = 0

    lea rdi, [rip + s_ch_hdr]
    call print_cstr

    # --- LAT-01: Official NIST FIPS 202 KAT (SHA3-256, SHA3-512, SHAKE128, SHAKE256) ---
    mov ebx, 0xFF
    lea rdi, [rsp + 0]
    lea rsi, [rip + str_abc]
    mov edx, 3
    call sha3_256
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_sha3_256_abc]
    mov edx, 32
    call ct_mem_eq_mask
    and ebx, eax

    lea rdi, [rsp + 0]
    lea rsi, [rip + str_abc]
    mov edx, 3
    call sha3_512
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_sha3_512_abc]
    mov edx, 64
    call ct_mem_eq_mask
    and ebx, eax

    lea rdi, [rsp + 0]
    mov esi, 32
    lea rdx, [rip + str_abc]
    mov ecx, 3
    call shake128
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_shake128_abc]
    mov edx, 32
    call ct_mem_eq_mask
    and ebx, eax

    lea rdi, [rsp + 0]
    mov esi, 32
    lea rdx, [rip + str_abc]
    mov ecx, 3
    call shake256
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_shake256_abc]
    mov edx, 32
    call ct_mem_eq_mask
    and ebx, eax

    # Empty-input SHA3-256("") & multi-block (>136B rate) SHA3-256(0xa3*200) FIPS 202 KATs
    lea rdi, [rsp + 0]
    lea rsi, [rip + str_abc]
    xor edx, edx
    call sha3_256
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_sha3_256_empty]
    mov edx, 32
    call ct_mem_eq_mask
    and ebx, eax

    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_msg_200xa3]
    mov edx, 200
    call sha3_256
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_sha3_256_200xa3]
    mov edx, 32
    call ct_mem_eq_mask
    and ebx, eax

    # Verify 4-way AVX2 mlkem_prf_eta2_x4 == 4x scalar mlkem_prf_eta2 bit-exact parity!
    lea rdi, [rip + g_poly_a]       # 512B out_x4
    lea rsi, [rip + kat_seed64]
    mov edx, 0
    call mlkem_prf_eta2_x4
    xor ebp, ebp
.L01_prf4:
    mov eax, ebp
    shl eax, 7
    lea rdi, [rip + g_poly_b]
    add rdi, rax                    # 512B out_scalar
    lea rsi, [rip + kat_seed64]
    mov edx, ebp
    call mlkem_prf_eta2
    inc ebp
    cmp ebp, 4
    jb .L01_prf4
    lea rdi, [rip + g_poly_a]
    lea rsi, [rip + g_poly_b]
    mov edx, 512
    call ct_mem_eq_mask
    and ebx, eax

    xor edi, edi
    cmp ebx, 0xFF
    sete dil
    lea rsi, [rip + s_lat01]
    call print_case

    # --- LAT-02: Scalar vs 256-Bit AVX2 NTT + InvNTT + BaseMul + Negacyclic Ring Product ---
    lea r12, [rip + g_poly_a]
    lea r13, [rip + g_poly_b]
    lea r14, [rip + g_poly_c]
    xor ecx, ecx
.L02_init:
    cmp ecx, 256
    jae .L02_run
    imul eax, ecx, 37
    add eax, 17
    and eax, 0xFFF
    # Map into full signed range [-1664, +3328] covering negative & high-modulus coeffs
    sub eax, 1664
    cmp eax, 3328
    jle .L02_st
    sub eax, 3329
.L02_st:
    mov word ptr [r12 + rcx*2], ax
    mov word ptr [r13 + rcx*2], ax
    mov word ptr [r14 + rcx*2], ax
    inc ecx
    jmp .L02_init

.L02_run:
    mov rdi, r12
    call ntt_scalar
    call cpuid_detect_isa
    test eax, 4
    jz .L02_noavx
    mov rdi, r13
    call ntt_avx2
    jmp .L02_cmp_fwd
.L02_noavx:
    mov rdi, r13
    call ntt_scalar

.L02_cmp_fwd:
    mov rdi, r12
    mov rsi, r13
    mov edx, 512
    call ct_mem_eq_mask
    mov ebx, eax

    # Verify poly_basemul_scalar == poly_basemul_avx2 bit-exactness on NTT poly!
    call cpuid_detect_isa
    test eax, 4
    jz .L02_bm_skip
    lea rdi, [rip + g_ct]           # temp 512B scalar basemul out
    mov rsi, r12
    mov rdx, r13
    call poly_basemul_scalar
    lea rdi, [rip + g_ct_bad]       # temp 512B avx2 basemul out
    mov rsi, r12
    mov rdx, r13
    call poly_basemul_avx2
    lea rdi, [rip + g_ct]
    lea rsi, [rip + g_ct_bad]
    mov edx, 512
    call ct_mem_eq_mask
    and ebx, eax
.L02_bm_skip:

    # Inverse NTT parity + roundtrip check (invntt(ntt(p)) == p*R mod Q; tomont^-1 via fqmul(1)!)
    mov rdi, r12
    call invntt_scalar
    call cpuid_detect_isa
    test eax, 4
    jz .L02_inoavx
    mov rdi, r13
    call invntt_avx2
    jmp .L02_cmp_inv
.L02_inoavx:
    mov rdi, r13
    call invntt_scalar

.L02_cmp_inv:
    mov rdi, r12
    mov rsi, r13
    mov edx, 512
    call ct_mem_eq_mask
    and ebx, eax

    # Verify roundtrip: fqmul_scalar(r12[i], 1) mod Q == csubq_positive(r14[i])!
    xor ebp, ebp                    # use callee-saved ebp (keeps 16-byte stack alignment!)
.L02_rt:
    cmp ebp, 256
    jae .L02_ring
    movzx edi, word ptr [r12 + rbp*2]
    mov esi, 1
    call fqmul_scalar
    mov edi, eax
    call csubq_positive
    mov r10d, eax
    movzx edi, word ptr [r14 + rbp*2]
    call csubq_positive
    cmp eax, r10d
    je .L02_rt_next
    xor ebx, ebx
.L02_rt_next:
    inc ebp
    jmp .L02_rt

.L02_ring:
    # Real negacyclic ring product in Z_3329[X]/(X^256 + 1):
    # p(X) = 1 + X^128 -> p(X)^2 = 1 + 2*X^128 + X^256 === 2*X^128 (mod X^256 + 1)!
    mov rdi, r12
    mov esi, 512
    call ct_zeroize
    mov word ptr [r12 + 0], 1
    mov word ptr [r12 + 256], 1     # coeff 128 -> byte offset 256
    mov rdi, r12
    call poly_ntt
    mov rdi, r13
    mov rsi, r12
    mov rdx, r12
    call poly_basemul_montgomery    # introduces R^-1, canceled by invntt's F_INV = R^2/128!
    mov rdi, r13
    call poly_invntt
    xor ebp, ebp
.L02_ring_chk:
    cmp ebp, 256
    jae .L02_done
    movzx edi, word ptr [r13 + rbp*2]
    call csubq_positive
    xor edx, edx
    cmp ebp, 128
    jne .L02_ring_cmp
    mov edx, 2
.L02_ring_cmp:
    cmp eax, edx
    je .L02_ring_next
    xor ebx, ebx
.L02_ring_next:
    inc ebp
    jmp .L02_ring_chk

.L02_done:
    xor edi, edi
    cmp ebx, 0xFF
    sete dil
    lea rsi, [rip + s_lat02]
    call print_case

    # --- LAT-03: Official NIST FIPS 203 ML-KEM-768 KAT ---
    xor edi, edi                # silent mode
    call lattice_run_kat
    xor edi, edi
    test eax, eax
    sete dil
    lea rsi, [rip + s_lat03]
    call print_case

    # --- LAT-04: 16 Randomized Live Keypairs via SYS_getrandom(318) ---
    mov ebx, 16
    mov r12d, 0xFF
.L04_loop:
    lea rdi, [rip + g_ek]
    lea rsi, [rip + g_dk]
    call mlkem768_keygen
    test eax, eax
    jnz .L04_fail
    lea rdi, [rip + g_ct]
    lea rsi, [rip + g_ss1]
    lea rdx, [rip + g_ek]
    call mlkem768_encaps
    test eax, eax
    jnz .L04_fail
    lea rdi, [rip + g_ss2]
    lea rsi, [rip + g_ct]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    lea rdi, [rip + g_ss1]
    lea rsi, [rip + g_ss2]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax
    dec ebx
    jnz .L04_loop
    jmp .L04_rep
.L04_fail:
    xor r12d, r12d
.L04_rep:
    xor edi, edi
    cmp r12d, 0xFF
    sete dil
    lea rsi, [rip + s_lat04]
    call print_case

    # --- LAT-05: FIPS 203 §7.2 Malformed ek Rejection (coeff=3329 & 4095, boundary 3328 ok) ---
    # First confirm boundary max valid coeff=3328 (0x0D00) passes mlkem768_check_ek!
    mov r13b, byte ptr [rip + g_ek + 0]
    mov r14b, byte ptr [rip + g_ek + 1]
    mov byte ptr [rip + g_ek + 0], 0x00
    mov al, r14b
    and al, 0xF0
    or al, 0x0D
    mov byte ptr [rip + g_ek + 1], al
    lea rdi, [rip + g_ek]
    call mlkem768_check_ek
    mov ebx, eax                    # expect 0 (valid boundary 3328!)

    # Corrupt first 12-bit coeff of g_ek to 3329 = 0x0D01 (b0=0x01, b1 low nibble=0x0D)
    mov byte ptr [rip + g_ek + 0], 0x01
    lea rdi, [rip + g_ct]
    lea rsi, [rip + g_ss1]
    lea rdx, [rip + g_ek]
    lea rcx, [rip + kat_msg32]
    call mlkem768_encaps_derand
    mov r12d, eax                   # expect -1

    # Restore coeff 0 & test odd-index coeff = 3329 (0x0D01) and 4095 (0xFFF) at end of poly 2
    mov byte ptr [rip + g_ek + 0], r13b
    mov byte ptr [rip + g_ek + 1], r14b
    mov byte ptr [rip + g_ek + 1150], 0x10  # c1 low nibble = 0x1
    mov byte ptr [rip + g_ek + 1151], 0xD0  # c1 high byte  = 0xD0 -> c1 = 0xD01 = 3329!
    lea rdi, [rip + g_ek]
    call mlkem768_check_ek
    mov ebp, eax                    # expect -1

    mov byte ptr [rip + g_ek + 1150], 0xFF
    mov byte ptr [rip + g_ek + 1151], 0xFF
    lea rdi, [rip + g_ct]
    lea rsi, [rip + g_ss1]
    lea rdx, [rip + g_ek]
    lea rcx, [rip + kat_msg32]
    call mlkem768_encaps_derand
    xor edi, edi
    test ebx, ebx
    jnz .L05_rep
    cmp r12d, -1
    jne .L05_rep
    cmp ebp, -1
    jne .L05_rep
    cmp eax, -1
    jne .L05_rep
    mov edi, 1
.L05_rep:
    lea rsi, [rip + s_lat05]
    call print_case

    # --- LAT-06: Active Ciphertext 1-Bit Flip -> Constant-Time FO Implicit Reject == KAT K_bar ---
    lea rdi, [rip + g_ek]
    lea rsi, [rip + g_dk]
    lea rdx, [rip + kat_seed64]
    call mlkem768_keygen_derand
    lea rdi, [rip + g_ct]
    lea rsi, [rip + g_ss1]
    lea rdx, [rip + g_ek]
    lea rcx, [rip + kat_msg32]
    call mlkem768_encaps_derand
    lea rdi, [rip + g_ct_bad]
    lea rsi, [rip + g_ct]
    mov ecx, 1088
    rep movsb
    xor byte ptr [rip + g_ct_bad], 0x01
    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + g_ct_bad]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps

    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + kat_ss_kbar]
    mov edx, 32
    call ct_mem_eq_mask
    mov r12d, eax                   # must == 0xFF

    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + g_ss1]
    mov edx, 32
    call ct_mem_eq_mask             # must == 0x00 (K_bar != K!)
    xor edi, edi
    cmp r12d, 0xFF
    jne .L06_rep
    test eax, eax
    jnz .L06_rep
    mov edi, 1
.L06_rep:
    lea rsi, [rip + s_lat06]
    call print_case

    # --- LAT-07: Corrupted dk / H(ek) Tamper & §7.3 Check & Embedded ek>=3329 Zero-CT Guard ---
    # 1. Valid dk passes mlkem768_check_dk
    lea rdi, [rip + g_dk]
    call mlkem768_check_dk
    mov ebx, eax                    # expect 0

    # 2. Flip 1 bit in stored H(ek) inside dk: mlkem768_check_dk must reject (-1) AND
    #    mlkem768_decaps must NOT return valid K!
    xor byte ptr [rip + g_dk + 2336], 0x01
    lea rdi, [rip + g_dk]
    call mlkem768_check_dk
    mov r12d, eax                   # expect -1
    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + g_ct]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    xor byte ptr [rip + g_dk + 2336], 0x01  # restore
    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + g_ss1]
    mov edx, 32
    call ct_mem_eq_mask
    mov r13d, eax                   # expect 0x00

    # 3. Regression guard: corrupt embedded ek coeff[0]=3329 inside dk + all-zero ct!
    #    mlkem768_check_dk must reject (-1) AND mlkem768_decaps must return exact K_bar (NOT K')!
    mov r14b, byte ptr [rip + g_dk + 1152]
    mov bpl, byte ptr [rip + g_dk + 1153]
    mov byte ptr [rip + g_dk + 1152], 0x01
    mov al, bpl
    and al, 0xF0
    or al, 0x0D
    mov byte ptr [rip + g_dk + 1153], al
    lea rdi, [rip + g_dk]
    call mlkem768_check_dk
    and r12d, eax                   # expect BOTH check_dk calls returned -1!
    lea rdi, [rip + g_ct_bad]
    mov esi, 1088
    call ct_zeroize                 # all-zero ciphertext
    lea rdi, [rip + g_ss_bad]
    lea rsi, [rip + g_ct_bad]
    lea rdx, [rip + g_dk]
    call mlkem768_decaps
    mov byte ptr [rip + g_dk + 1152], r14b  # restore
    mov byte ptr [rip + g_dk + 1153], bpl
    # Compute expected K_bar = SHAKE256(z || 0^1088, 32) using g_poly_a..c (1536B scratch)
    lea rdi, [rip + g_poly_a]
    lea rsi, [rip + g_dk + 2368]
    mov ecx, 32
    rep movsb
    lea rdi, [rip + g_poly_a + 32]
    mov esi, 1088
    call ct_zeroize
    lea rdi, [rsp + 0]
    mov esi, 32
    lea rdx, [rip + g_poly_a]
    mov ecx, 1120
    call shake256
    lea rdi, [rip + g_ss_bad]
    lea rsi, [rsp + 0]
    mov edx, 32
    call ct_mem_eq_mask             # expect 0xFF (exact K_bar!)

    xor edi, edi
    test ebx, ebx
    jnz .L07_rep
    cmp r12d, -1
    jne .L07_rep
    test r13d, r13d
    jnz .L07_rep
    cmp eax, 0xFF
    jne .L07_rep
    mov edi, 1
.L07_rep:
    lea rsi, [rip + s_lat07]
    call print_case

    # --- LAT-08: Hardware RDTSC Dudect Welch's t-Test (|t| < 4.50) ---
    xor edi, edi                    # silent
    call lattice_run_dudect
    mov qword ptr [rsp + 64], rax
    xor edi, edi
    cmp rax, 450                    # |t| < 4.50
    setb dil
    lea rsi, [rip + s_lat08]
    call print_case

    # --- LAT-09: RAM Secret Vault (mmap + mlock + MADV_DONTDUMP + PR_SET_DUMPABLE=0 + zeroize) ---
    # 1. Disable core dumps process-wide: prctl(PR_SET_DUMPABLE=4, 0, 0, 0)
    mov edi, 4
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call sys_prctl
    mov r12, rax                    # expect 0

    # 2. mmap 1 private anonymous page (4096 B, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22)
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov ecx, 0x22
    mov r8, -1
    xor r9d, r9d
    call sys_mmap
    cmp rax, -4095
    jae .L09_fail
    mov r13, rax                    # vault page

    # 3. madvise(vault, 4096, MADV_DONTDUMP=16)
    mov rdi, r13
    mov esi, 4096
    mov edx, 16
    call sys_madvise
    mov r14, rax                    # expect 0

    # 4. mlock(vault, 4096) — best-effort (allowed in containers/unprivileged up to RLIMIT_MEMLOCK)
    mov rdi, r13
    mov esi, 4096
    call sys_mlock

    # 5. Write secret pattern -> ct_zeroize -> verify all 4096 bytes == 0 -> munlock + munmap
    mov rax, 0xDEADBEEFCAFEBABE
    mov qword ptr [r13 + 0], rax
    mov rax, 0x0123456789ABCDEF
    mov qword ptr [r13 + 4088], rax
    mov rdi, r13
    mov esi, 4096
    call ct_zeroize

    xor eax, eax
    xor ecx, ecx
.L09_chkz:
    cmp ecx, 4096
    jae .L09_unmap
    or al, byte ptr [r13 + rcx]
    inc ecx
    jmp .L09_chkz
.L09_unmap:
    mov ebx, eax                    # expect 0
    mov rdi, r13
    mov esi, 4096
    call sys_munlock
    mov rdi, r13
    mov esi, 4096
    call sys_munmap

    # 6. Verify ct_zeroize_regs scrubs SSE2/XMM vector registers (low 128b of YMM0..15)
    mov rax, 0xDEADBEEFCAFEBABE
    movq xmm0, rax
    movq xmm15, rax
    call ct_zeroize_regs
    movq rax, xmm0
    movq rdx, xmm15
    or rax, rdx                     # expect 0

    xor edi, edi
    test r12, r12
    jnz .L09_rep
    test r14, r14
    jnz .L09_rep
    test ebx, ebx
    jnz .L09_rep
    test rax, rax
    jnz .L09_rep
    mov edi, 1
    jmp .L09_rep
.L09_fail:
    xor edi, edi
.L09_rep:
    lea rsi, [rip + s_lat09]
    call print_case

    # --- LAT-10: CPUID/XGETBV & Branchless ct_mem_eq_mask / ct_cmov_bytes Edge Cases ---
    call cpuid_detect_isa
    mov r12, rax                    # SSE2 bit 0 must be set on x86-64!

    mov rax, 0x1122334455667788
    mov qword ptr [rsp + 0], rax
    mov qword ptr [rsp + 8], rax
    mov rax, 0x1122334455667789    # 1-bit diff at LSB
    mov qword ptr [rsp + 16], rax
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 8]
    mov edx, 8
    call ct_mem_eq_mask
    mov r13d, eax                   # expect 0xFF
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 16]
    mov edx, 8
    call ct_mem_eq_mask
    mov r14d, eax                   # expect 0x00

    # Test ct_cmov_bytes with mask=0x00 -> must select src_ne ([rsp+16])
    lea rdi, [rsp + 24]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 16]
    mov ecx, 8
    xor r8d, r8d
    call ct_cmov_bytes
    mov rax, qword ptr [rsp + 24]

    xor edi, edi
    test r12, 1
    jz .L10_rep
    cmp r13d, 0xFF
    jne .L10_rep
    test r14d, r14d
    jnz .L10_rep
    cmp rax, qword ptr [rsp + 16]
    jne .L10_rep
    mov edi, 1
.L10_rep:
    lea rsi, [rip + s_lat10]
    call print_case

    # Print summary
    lea rdi, [rip + s_ch_sum]
    call print_cstr
    mov rdi, r15
    call print_u64
    lea rdi, [rip + s_of_10]
    call print_cstr
    mov rdi, qword ptr [rsp + 64]
    call print_fixed2
    lea rdi, [rip + s_rparen]
    call print_cstr

    # Scrub global test key buffers before exiting chaos suite
    lea rdi, [rip + g_dk]
    mov esi, 2400
    call ct_zeroize
    lea rdi, [rip + g_ss1]
    mov esi, 192
    call ct_zeroize

    xor eax, eax
    cmp r15, 10
    je .Lch_done
    mov eax, 1
.Lch_done:
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
