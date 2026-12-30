.intel_syntax noprefix

# ==============================================================================
# src/keccak.s — Constant-Time NIST FIPS 202 Keccak-f[1600] Permutation,
#                SHA3-256, SHA3-512, SHAKE128 (Streaming XOF) & SHAKE256
# ==============================================================================
# Zero variable-time div/idiv instructions; zero secret-dependent branches.
# ==============================================================================

.section .rodata
.balign 8
keccak_rc:
    .quad 0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000
    .quad 0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009
    .quad 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a
    .quad 0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003
    .quad 0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a
    .quad 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008

.section .text

# ==============================================================================
# Fused Ping-Pong Keccak-f[1600] Round Macro (Theta + Rho + Pi + Chi + Iota)
# Single read/write pass per round (55 mem ops vs 148, zero serial Rho/Pi chain,
# all 5 Theta D[0..4] parities in r8..r12, all 5 Chi lanes in rax/rbx/rcx/rdx/rsi).
# ==============================================================================
.macro KECCAK_CHI_STORE dst, off, is_row0, rc_off
    mov rbp, rbx
    not rbp
    and rbp, rcx
    xor rbp, rax
    .if \is_row0
    xor rbp, qword ptr [r15 + \rc_off]
    .endif
    mov qword ptr [\dst + \off + 0], rbp

    mov r13, rcx
    not r13
    and r13, rdx
    xor r13, rbx
    mov qword ptr [\dst + \off + 8], r13

    mov rbp, rdx
    not rbp
    and rbp, rsi
    xor rbp, rcx
    mov qword ptr [\dst + \off + 16], rbp

    mov r13, rsi
    not r13
    and r13, rax
    xor r13, rdx
    mov qword ptr [\dst + \off + 24], r13

    mov rbp, rax
    not rbp
    and rbp, rbx
    xor rbp, rsi
    mov qword ptr [\dst + \off + 32], rbp
.endm

.macro KECCAK_ROUND src, dst, rc_off
    # --- Theta: C[0..4] -> rax, rbx, rcx, rdx, rsi ---
    mov rax, qword ptr [\src + 0]
    xor rax, qword ptr [\src + 40]
    xor rax, qword ptr [\src + 80]
    xor rax, qword ptr [\src + 120]
    xor rax, qword ptr [\src + 160]

    mov rbx, qword ptr [\src + 8]
    xor rbx, qword ptr [\src + 48]
    xor rbx, qword ptr [\src + 88]
    xor rbx, qword ptr [\src + 128]
    xor rbx, qword ptr [\src + 168]

    mov rcx, qword ptr [\src + 16]
    xor rcx, qword ptr [\src + 56]
    xor rcx, qword ptr [\src + 96]
    xor rcx, qword ptr [\src + 136]
    xor rcx, qword ptr [\src + 176]

    mov rdx, qword ptr [\src + 24]
    xor rdx, qword ptr [\src + 64]
    xor rdx, qword ptr [\src + 104]
    xor rdx, qword ptr [\src + 144]
    xor rdx, qword ptr [\src + 184]

    mov rsi, qword ptr [\src + 32]
    xor rsi, qword ptr [\src + 72]
    xor rsi, qword ptr [\src + 112]
    xor rsi, qword ptr [\src + 152]
    xor rsi, qword ptr [\src + 192]

    # --- D[0..4] -> r8..r12 ---
    mov r8, rbx
    rol r8, 1
    xor r8, rsi

    mov r9, rcx
    rol r9, 1
    xor r9, rax

    mov r10, rdx
    rol r10, 1
    xor r10, rbx

    mov r11, rsi
    rol r11, 1
    xor r11, rcx

    mov r12, rax
    rol r12, 1
    xor r12, rdx

    # --- Row dy=0 (dst+0): (0,D0,0), (48,D1,44), (96,D2,43), (144,D3,21), (192,D4,14) + Iota ---
    mov rax, qword ptr [\src + 0]
    xor rax, r8
    mov rbx, qword ptr [\src + 48]
    xor rbx, r9
    rol rbx, 44
    mov rcx, qword ptr [\src + 96]
    xor rcx, r10
    rol rcx, 43
    mov rdx, qword ptr [\src + 144]
    xor rdx, r11
    rol rdx, 21
    mov rsi, qword ptr [\src + 192]
    xor rsi, r12
    rol rsi, 14
    KECCAK_CHI_STORE \dst, 0, 1, \rc_off

    # --- Row dy=1 (dst+40): (24,D3,28), (72,D4,20), (80,D0,3), (128,D1,45), (176,D2,61) ---
    mov rax, qword ptr [\src + 24]
    xor rax, r11
    rol rax, 28
    mov rbx, qword ptr [\src + 72]
    xor rbx, r12
    rol rbx, 20
    mov rcx, qword ptr [\src + 80]
    xor rcx, r8
    rol rcx, 3
    mov rdx, qword ptr [\src + 128]
    xor rdx, r9
    rol rdx, 45
    mov rsi, qword ptr [\src + 176]
    xor rsi, r10
    rol rsi, 61
    KECCAK_CHI_STORE \dst, 40, 0, 0

    # --- Row dy=2 (dst+80): (8,D1,1), (56,D2,6), (104,D3,25), (152,D4,8), (160,D0,18) ---
    mov rax, qword ptr [\src + 8]
    xor rax, r9
    rol rax, 1
    mov rbx, qword ptr [\src + 56]
    xor rbx, r10
    rol rbx, 6
    mov rcx, qword ptr [\src + 104]
    xor rcx, r11
    rol rcx, 25
    mov rdx, qword ptr [\src + 152]
    xor rdx, r12
    rol rdx, 8
    mov rsi, qword ptr [\src + 160]
    xor rsi, r8
    rol rsi, 18
    KECCAK_CHI_STORE \dst, 80, 0, 0

    # --- Row dy=3 (dst+120): (32,D4,27), (40,D0,36), (88,D1,10), (136,D2,15), (184,D3,56) ---
    mov rax, qword ptr [\src + 32]
    xor rax, r12
    rol rax, 27
    mov rbx, qword ptr [\src + 40]
    xor rbx, r8
    rol rbx, 36
    mov rcx, qword ptr [\src + 88]
    xor rcx, r9
    rol rcx, 10
    mov rdx, qword ptr [\src + 136]
    xor rdx, r10
    rol rdx, 15
    mov rsi, qword ptr [\src + 184]
    xor rsi, r11
    rol rsi, 56
    KECCAK_CHI_STORE \dst, 120, 0, 0

    # --- Row dy=4 (dst+160): (16,D2,62), (64,D3,55), (112,D4,39), (120,D0,41), (168,D1,2) ---
    mov rax, qword ptr [\src + 16]
    xor rax, r10
    rol rax, 62
    mov rbx, qword ptr [\src + 64]
    xor rbx, r11
    rol rbx, 55
    mov rcx, qword ptr [\src + 112]
    xor rcx, r12
    rol rcx, 39
    mov rdx, qword ptr [\src + 120]
    xor rdx, r8
    rol rdx, 41
    mov rsi, qword ptr [\src + 168]
    xor rsi, r9
    rol rsi, 2
    KECCAK_CHI_STORE \dst, 160, 0, 0
.endm

# ==============================================================================
# void keccak_f1600(uint64_t state[25] /*rdi*/)
# Fused 2-round ping-pong Keccak-f[1600] (12 x 2 = 24 rounds) with inline stack wipe.
# ==============================================================================
.global keccak_f1600
keccak_f1600:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 208                # [rsp+0..199] = B[25] ping-pong buffer (16-byte aligned!)

    lea r15, [rip + keccak_rc]
    lea r14, [r15 + 192]        # 24 rounds * 8 bytes

.p2align 4
.Lk_round2:
    KECCAK_ROUND rdi, rsp, 0    # Round 2k:   state -> B
    KECCAK_ROUND rsp, rdi, 8    # Round 2k+1: B -> state
    add r15, 16
    cmp r15, r14
    jb .Lk_round2

    # Scrub 200-byte ping-pong buffer B[25] cleanly before returning (zero stack secret residue!)
    cld
    xor eax, eax
    mov rdi, rsp
    mov ecx, 25
    rep stosq

    add rsp, 208
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# void keccak_init(uint64_t state[25] /*rdi*/)
# ==============================================================================
.global keccak_init
keccak_init:
    xor eax, eax
    mov ecx, 25
    rep stosq
    ret

# ==============================================================================
# void keccak_absorb_once(uint64_t state[25] /*rdi*/, const uint8_t *in /*rsi*/,
#                         size_t inlen /*rdx*/, size_t rate /*rcx*/, uint8_t ds /*r8b*/)
# Initializes state, absorbs all blocks + domain-separator + 0x80 padding, permutes.
# ==============================================================================
.global keccak_absorb_once
keccak_absorb_once:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                  # 6 pushes + 8 -> 16-byte aligned before call

    mov r12, rdi                # state
    mov r13, rsi                # in
    mov r14, rdx                # inlen
    mov r15, rcx                # rate (72, 136, or 168 — always a multiple of 8)
    movzx ebx, r8b              # ds byte (0x06 or 0x1F)

    mov rdi, r12
    call keccak_init

.Lka_full:
    cmp r14, r15
    jb .Lka_tail
    xor ecx, ecx
.Lka_xor_blk:
    cmp rcx, r15
    jae .Lka_perm_blk
    mov rax, qword ptr [r13 + rcx]
    xor qword ptr [r12 + rcx], rax
    add rcx, 8
    jmp .Lka_xor_blk
.Lka_perm_blk:
    mov rdi, r12
    call keccak_f1600
    add r13, r15
    sub r14, r15
    jmp .Lka_full

.Lka_tail:
    xor ecx, ecx
    mov rdx, r14
    and rdx, -8                 # largest multiple of 8 <= r14
.Lka_xor_tail8:
    cmp rcx, rdx
    jae .Lka_xor_tail1
    mov rax, qword ptr [r13 + rcx]
    xor qword ptr [r12 + rcx], rax
    add rcx, 8
    jmp .Lka_xor_tail8
.Lka_xor_tail1:
    cmp rcx, r14
    jae .Lka_pad
    mov al, byte ptr [r13 + rcx]
    xor byte ptr [r12 + rcx], al
    inc rcx
    jmp .Lka_xor_tail1

.Lka_pad:
    xor byte ptr [r12 + r14], bl
    xor byte ptr [r12 + r15 - 1], 0x80
    mov rdi, r12
    call keccak_f1600

    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# void keccak_squeeze(uint64_t state[25] /*rdi*/, uint8_t *out /*rsi*/,
#                     size_t outlen /*rdx*/, size_t rate /*rcx*/)
# ==============================================================================
.global keccak_squeeze
keccak_squeeze:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                  # 4 pushes + 8 -> 16-byte aligned before call
    mov r12, rdi                # state
    mov r13, rsi                # out
    mov r14, rdx                # rem
    mov r15, rcx                # rate

.Lksq_loop:
    test r14, r14
    jz .Lksq_done
    mov rcx, r14
    cmp rcx, r15
    jbe .Lksq_copy
    mov rcx, r15
.Lksq_copy:
    mov r8, rcx                 # chunk len
    mov rdi, r13
    mov rsi, r12
    rep movsb
    add r13, r8
    sub r14, r8
    test r14, r14
    jz .Lksq_done
    mov rdi, r12
    call keccak_f1600
    jmp .Lksq_loop
.Lksq_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# ==============================================================================
# Convenience FIPS 202 Wrappers (SHA3-256, SHA3-512, SHAKE128, SHAKE256, PRF)
# ==============================================================================

# void sha3_256(uint8_t out[32] /*rdi*/, const uint8_t *in /*rsi*/, size_t inlen /*rdx*/)
.global sha3_256
sha3_256:
    push r12
    sub rsp, 208
    mov r12, rdi
    mov rdi, rsp
    # rsi=in, rdx=inlen already set
    mov ecx, 136                # rate = 136
    mov r8d, 0x06               # SHA3 domain separator
    call keccak_absorb_once
    mov rdi, rsp
    mov rsi, r12
    mov edx, 32
    mov ecx, 136
    call keccak_squeeze
    mov rdi, rsp
    mov esi, 200
    call ct_zeroize
    add rsp, 208
    pop r12
    ret

# void sha3_512(uint8_t out[64] /*rdi*/, const uint8_t *in /*rsi*/, size_t inlen /*rdx*/)
.global sha3_512
sha3_512:
    push r12
    sub rsp, 208
    mov r12, rdi
    mov rdi, rsp
    mov ecx, 72                 # rate = 72
    mov r8d, 0x06
    call keccak_absorb_once
    mov rdi, rsp
    mov rsi, r12
    mov edx, 64
    mov ecx, 72
    call keccak_squeeze
    mov rdi, rsp
    mov esi, 200
    call ct_zeroize
    add rsp, 208
    pop r12
    ret

# void shake256(uint8_t *out /*rdi*/, size_t outlen /*rsi*/, const uint8_t *in /*rdx*/, size_t inlen /*rcx*/)
.global shake256
shake256:
    push r12
    push r13
    sub rsp, 216                # 200B state + align
    mov r12, rdi                # out
    mov r13, rsi                # outlen
    mov rdi, rsp
    mov rsi, rdx                # in
    mov rdx, rcx                # inlen
    mov ecx, 136                # rate = 136
    mov r8d, 0x1F               # SHAKE domain separator
    call keccak_absorb_once
    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    mov ecx, 136
    call keccak_squeeze
    mov rdi, rsp
    mov esi, 200
    call ct_zeroize
    add rsp, 216
    pop r13
    pop r12
    ret

# void shake128(uint8_t *out /*rdi*/, size_t outlen /*rsi*/, const uint8_t *in /*rdx*/, size_t inlen /*rcx*/)
.global shake128
shake128:
    push r12
    push r13
    sub rsp, 216
    mov r12, rdi
    mov r13, rsi
    mov rdi, rsp
    mov rsi, rdx
    mov rdx, rcx
    mov ecx, 168                # rate = 168
    mov r8d, 0x1F
    call keccak_absorb_once
    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    mov ecx, 168
    call keccak_squeeze
    mov rdi, rsp
    mov esi, 200
    call ct_zeroize
    add rsp, 216
    pop r13
    pop r12
    ret

# void shake128_xof_init(uint64_t state[25] /*rdi*/, const uint8_t seed32 /*rsi*/, uint8_t b0 /*dl*/, uint8_t b1 /*cl*/)
# Absorbs 34 bytes: seed32 || b0 || b1 with SHAKE128 rate=168, ds=0x1F.
.global shake128_xof_init
shake128_xof_init:
    push r12
    sub rsp, 48                 # [rsp+0..33] = 34-byte input buffer
    mov r12, rdi
    mov byte ptr [rsp + 32], dl
    mov byte ptr [rsp + 33], cl
    mov rdi, rsp
    mov ecx, 32
    rep movsb
    mov rdi, r12
    mov rsi, rsp
    mov edx, 34
    mov ecx, 168
    mov r8d, 0x1F
    call keccak_absorb_once
    mov rdi, rsp
    mov esi, 40
    call ct_zeroize
    add rsp, 48
    pop r12
    ret

# void shake128_xof_squeeze168(uint64_t state[25] /*rdi*/, uint8_t out[168] /*rsi*/)
# Copies 168 bytes from state to out, then permutes state for next squeeze.
.global shake128_xof_squeeze168
shake128_xof_squeeze168:
    push r12
    mov r12, rdi
    mov rdi, rsi
    mov rsi, r12
    mov ecx, 21                 # 21 * 8 = 168 bytes
    rep movsq
    mov rdi, r12
    call keccak_f1600
    pop r12
    ret

# void mlkem_prf_eta2(uint8_t out[128] /*rdi*/, const uint8_t sigma[32] /*rsi*/, uint8_t nonce /*dl*/)
.global mlkem_prf_eta2
mlkem_prf_eta2:
    push r12
    sub rsp, 48                 # 33-byte input
    mov r12, rdi
    mov byte ptr [rsp + 32], dl
    mov rdi, rsp
    mov ecx, 32
    rep movsb
    mov rdi, r12
    mov esi, 128
    mov rdx, rsp
    mov ecx, 33
    call shake256
    mov rdi, rsp
    mov esi, 40
    call ct_zeroize
    add rsp, 48
    pop r12
    ret

# ==============================================================================
# 256-Bit AVX2 4-Way Parallel Keccak-f[1600]x4 Permutation (4 x 64-bit lanes/ymm)
# ==============================================================================
.macro VROL64 dst, tmp, n
    .if \n != 0
    vpsllq \tmp, \dst, \n
    vpsrlq \dst, \dst, (64 - \n)
    vpxor  \dst, \dst, \tmp
    .endif
.endm

.macro KECCAK4_CHI_STORE dst, off, is_row0, rc_off
    vpandn ymm5, ymm1, ymm2
    vpxor  ymm5, ymm5, ymm0
    .if \is_row0
    vpbroadcastq ymm15, qword ptr [r15 + \rc_off]
    vpxor  ymm5, ymm5, ymm15
    .endif
    vmovdqu ymmword ptr [\dst + \off + 0], ymm5

    vpandn ymm6, ymm2, ymm3
    vpxor  ymm6, ymm6, ymm1
    vmovdqu ymmword ptr [\dst + \off + 32], ymm6

    vpandn ymm5, ymm3, ymm4
    vpxor  ymm5, ymm5, ymm2
    vmovdqu ymmword ptr [\dst + \off + 64], ymm5

    vpandn ymm6, ymm4, ymm0
    vpxor  ymm6, ymm6, ymm3
    vmovdqu ymmword ptr [\dst + \off + 96], ymm6

    vpandn ymm5, ymm0, ymm1
    vpxor  ymm5, ymm5, ymm4
    vmovdqu ymmword ptr [\dst + \off + 128], ymm5
.endm

.macro KECCAK4_ROUND src, dst, rc_off
    # --- Theta: C[0..4] -> ymm0..ymm4 ---
    vmovdqu ymm0, ymmword ptr [\src + 0]
    vpxor   ymm0, ymm0, ymmword ptr [\src + 160]
    vpxor   ymm0, ymm0, ymmword ptr [\src + 320]
    vpxor   ymm0, ymm0, ymmword ptr [\src + 480]
    vpxor   ymm0, ymm0, ymmword ptr [\src + 640]

    vmovdqu ymm1, ymmword ptr [\src + 32]
    vpxor   ymm1, ymm1, ymmword ptr [\src + 192]
    vpxor   ymm1, ymm1, ymmword ptr [\src + 352]
    vpxor   ymm1, ymm1, ymmword ptr [\src + 512]
    vpxor   ymm1, ymm1, ymmword ptr [\src + 672]

    vmovdqu ymm2, ymmword ptr [\src + 64]
    vpxor   ymm2, ymm2, ymmword ptr [\src + 224]
    vpxor   ymm2, ymm2, ymmword ptr [\src + 384]
    vpxor   ymm2, ymm2, ymmword ptr [\src + 544]
    vpxor   ymm2, ymm2, ymmword ptr [\src + 704]

    vmovdqu ymm3, ymmword ptr [\src + 96]
    vpxor   ymm3, ymm3, ymmword ptr [\src + 256]
    vpxor   ymm3, ymm3, ymmword ptr [\src + 416]
    vpxor   ymm3, ymm3, ymmword ptr [\src + 576]
    vpxor   ymm3, ymm3, ymmword ptr [\src + 736]

    vmovdqu ymm4, ymmword ptr [\src + 128]
    vpxor   ymm4, ymm4, ymmword ptr [\src + 288]
    vpxor   ymm4, ymm4, ymmword ptr [\src + 448]
    vpxor   ymm4, ymm4, ymmword ptr [\src + 608]
    vpxor   ymm4, ymm4, ymmword ptr [\src + 768]

    # --- D[0..4] -> ymm8..ymm12 ---
    vpsllq ymm5, ymm1, 1
    vpsrlq ymm6, ymm1, 63
    vpxor  ymm8, ymm5, ymm6
    vpxor  ymm8, ymm8, ymm4

    vpsllq ymm5, ymm2, 1
    vpsrlq ymm6, ymm2, 63
    vpxor  ymm9, ymm5, ymm6
    vpxor  ymm9, ymm9, ymm0

    vpsllq ymm5, ymm3, 1
    vpsrlq ymm6, ymm3, 63
    vpxor  ymm10, ymm5, ymm6
    vpxor  ymm10, ymm10, ymm1

    vpsllq ymm5, ymm4, 1
    vpsrlq ymm6, ymm4, 63
    vpxor  ymm11, ymm5, ymm6
    vpxor  ymm11, ymm11, ymm2

    vpsllq ymm5, ymm0, 1
    vpsrlq ymm6, ymm0, 63
    vpxor  ymm12, ymm5, ymm6
    vpxor  ymm12, ymm12, ymm3

    # --- Row dy=0 (dst+0): (0,D0,0), (192,D1,44), (384,D2,43), (576,D3,21), (768,D4,14) + Iota ---
    vpxor ymm0, ymm8,  ymmword ptr [\src + 0]
    vpxor ymm1, ymm9,  ymmword ptr [\src + 192]
    VROL64 ymm1, ymm5, 44
    vpxor ymm2, ymm10, ymmword ptr [\src + 384]
    VROL64 ymm2, ymm6, 43
    vpxor ymm3, ymm11, ymmword ptr [\src + 576]
    VROL64 ymm3, ymm5, 21
    vpxor ymm4, ymm12, ymmword ptr [\src + 768]
    VROL64 ymm4, ymm6, 14
    KECCAK4_CHI_STORE \dst, 0, 1, \rc_off

    # --- Row dy=1 (dst+160): (96,D3,28), (288,D4,20), (320,D0,3), (512,D1,45), (704,D2,61) ---
    vpxor ymm0, ymm11, ymmword ptr [\src + 96]
    VROL64 ymm0, ymm5, 28
    vpxor ymm1, ymm12, ymmword ptr [\src + 288]
    VROL64 ymm1, ymm6, 20
    vpxor ymm2, ymm8,  ymmword ptr [\src + 320]
    VROL64 ymm2, ymm5, 3
    vpxor ymm3, ymm9,  ymmword ptr [\src + 512]
    VROL64 ymm3, ymm6, 45
    vpxor ymm4, ymm10, ymmword ptr [\src + 704]
    VROL64 ymm4, ymm5, 61
    KECCAK4_CHI_STORE \dst, 160, 0, 0

    # --- Row dy=2 (dst+320): (32,D1,1), (224,D2,6), (416,D3,25), (608,D4,8), (640,D0,18) ---
    vpxor ymm0, ymm9,  ymmword ptr [\src + 32]
    VROL64 ymm0, ymm5, 1
    vpxor ymm1, ymm10, ymmword ptr [\src + 224]
    VROL64 ymm1, ymm6, 6
    vpxor ymm2, ymm11, ymmword ptr [\src + 416]
    VROL64 ymm2, ymm5, 25
    vpxor ymm3, ymm12, ymmword ptr [\src + 608]
    VROL64 ymm3, ymm6, 8
    vpxor ymm4, ymm8,  ymmword ptr [\src + 640]
    VROL64 ymm4, ymm5, 18
    KECCAK4_CHI_STORE \dst, 320, 0, 0

    # --- Row dy=3 (dst+480): (128,D4,27), (160,D0,36), (352,D1,10), (544,D2,15), (736,D3,56) ---
    vpxor ymm0, ymm12, ymmword ptr [\src + 128]
    VROL64 ymm0, ymm5, 27
    vpxor ymm1, ymm8,  ymmword ptr [\src + 160]
    VROL64 ymm1, ymm6, 36
    vpxor ymm2, ymm9,  ymmword ptr [\src + 352]
    VROL64 ymm2, ymm5, 10
    vpxor ymm3, ymm10, ymmword ptr [\src + 544]
    VROL64 ymm3, ymm6, 15
    vpxor ymm4, ymm11, ymmword ptr [\src + 736]
    VROL64 ymm4, ymm5, 56
    KECCAK4_CHI_STORE \dst, 480, 0, 0

    # --- Row dy=4 (dst+640): (64,D2,62), (256,D3,55), (448,D4,39), (480,D0,41), (672,D1,2) ---
    vpxor ymm0, ymm10, ymmword ptr [\src + 64]
    VROL64 ymm0, ymm5, 62
    vpxor ymm1, ymm11, ymmword ptr [\src + 256]
    VROL64 ymm1, ymm6, 55
    vpxor ymm2, ymm12, ymmword ptr [\src + 448]
    VROL64 ymm2, ymm5, 39
    vpxor ymm3, ymm8,  ymmword ptr [\src + 480]
    VROL64 ymm3, ymm6, 41
    vpxor ymm4, ymm9,  ymmword ptr [\src + 672]
    VROL64 ymm4, ymm5, 2
    KECCAK4_CHI_STORE \dst, 640, 0, 0
.endm

# void keccak_f1600x4_avx2(uint64_t state4[25*4] /*rdi*/)
# 256-bit AVX2 4-way Keccak-f[1600] (requires CPUID AVX2+OSXSAVE!). Wipes 800B stack scratch.
.p2align 4
.global keccak_f1600x4_avx2
keccak_f1600x4_avx2:
    push r14
    push r15
    push rbp
    mov rbp, rsp
    sub rsp, 800
    and rsp, -32                # 32-byte aligned 800B ping-pong B4[25*4]

    lea r15, [rip + keccak_rc]
    lea r14, [r15 + 192]

.p2align 4
.Lk4_round2:
    KECCAK4_ROUND rdi, rsp, 0
    KECCAK4_ROUND rsp, rdi, 8
    add r15, 16
    cmp r15, r14
    jb .Lk4_round2

    # Scrub 800-byte ping-pong buffer B4 cleanly before exit!
    vpxor ymm0, ymm0, ymm0
    xor ecx, ecx
.Lk4_wipe:
    vmovdqa ymmword ptr [rsp + rcx], ymm0
    add ecx, 32
    cmp ecx, 800
    jb .Lk4_wipe
    vzeroupper

    mov rsp, rbp
    pop rbp
    pop r15
    pop r14
    ret

# ==============================================================================
# void mlkem_prf_eta2_x4(uint8_t out4[512] /*rdi*/, const uint8_t sigma[32] /*rsi*/,
#                        uint8_t base_nonce /*dl*/)
# Computes 4 consecutive PRF_eta2(sigma, base_nonce + 0..3) in ONE AVX2 Keccakx4!
# Automatically falls back to 4x scalar mlkem_prf_eta2 if CPU lacks AVX2.
# ==============================================================================
.global mlkem_prf_eta2_x4
mlkem_prf_eta2_x4:
    push rbx
    push r12
    push r13
    push rbp
    mov rbp, rsp
    mov r12, rdi                # out4[512]
    mov r13, rsi                # sigma[32]
    movzx ebx, dl               # base_nonce

    call cpuid_detect_isa
    test eax, 4
    jz .Lprf4_scalar

    sub rsp, 800
    and rsp, -32                # 800B 32-byte aligned state4 (also 16B aligned for calls!)

    # Zeroize state4
    vpxor ymm0, ymm0, ymm0
    xor ecx, ecx
.Lprf4_zero:
    vmovdqa ymmword ptr [rsp + rcx], ymm0
    add ecx, 32
    cmp ecx, 800
    jb .Lprf4_zero

    # Broadcast 32-byte sigma into lanes 0..3
    vpbroadcastq ymm0, qword ptr [r13 + 0]
    vmovdqa ymmword ptr [rsp + 0], ymm0
    vpbroadcastq ymm0, qword ptr [r13 + 8]
    vmovdqa ymmword ptr [rsp + 32], ymm0
    vpbroadcastq ymm0, qword ptr [r13 + 16]
    vmovdqa ymmword ptr [rsp + 64], ymm0
    vpbroadcastq ymm0, qword ptr [r13 + 24]
    vmovdqa ymmword ptr [rsp + 96], ymm0
    vzeroupper

    # Lane 4: byte 0 = (base_nonce + k) & 0xFF, byte 1 = 0x1F (SHAKE256 ds);
    # Lane 16: byte 7 = 0x80 (SHAKE256 rate=136 -> byte 135)
    xor ecx, ecx
    mov r8, 0x8000000000000000
.Lprf4_pad:
    lea eax, [ebx + ecx]
    and eax, 0xFF
    or eax, 0x1F00
    mov qword ptr [rsp + 128 + rcx*8], rax
    mov qword ptr [rsp + 512 + rcx*8], r8
    inc ecx
    cmp ecx, 4
    jb .Lprf4_pad

    # Single 4-way Keccak-f[1600]x4!
    mov rdi, rsp
    call keccak_f1600x4_avx2

    # Extract 16 qwords (128 bytes) per lane into out4[k*128]
    xor ecx, ecx                # q = 0..15
.Lprf4_ext:
    mov rdx, rcx
    shl rdx, 5                  # q * 32
    mov rax, qword ptr [rsp + rdx + 0]
    mov qword ptr [r12 + rcx*8 + 0], rax
    mov rax, qword ptr [rsp + rdx + 8]
    mov qword ptr [r12 + rcx*8 + 128], rax
    mov rax, qword ptr [rsp + rdx + 16]
    mov qword ptr [r12 + rcx*8 + 256], rax
    mov rax, qword ptr [rsp + rdx + 24]
    mov qword ptr [r12 + rcx*8 + 384], rax
    inc ecx
    cmp ecx, 16
    jb .Lprf4_ext

    # Zeroize secret state4 before returning!
    mov rdi, rsp
    mov esi, 800
    call ct_zeroize

    mov rsp, rbp
    pop rbp
    pop r13
    pop r12
    pop rbx
    ret

.Lprf4_scalar:
    # 4 pushes (32B) + entry ret (8B) -> rsp%16==8 -> sub rsp, 8 for 16B alignment
    sub rsp, 8
    mov rdi, r12
    mov rsi, r13
    mov edx, ebx
    call mlkem_prf_eta2
    lea rdi, [r12 + 128]
    mov rsi, r13
    lea edx, [ebx + 1]
    call mlkem_prf_eta2
    lea rdi, [r12 + 256]
    mov rsi, r13
    lea edx, [ebx + 2]
    call mlkem_prf_eta2
    lea rdi, [r12 + 384]
    mov rsi, r13
    lea edx, [ebx + 3]
    call mlkem_prf_eta2
    mov rsp, rbp
    pop rbp
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
