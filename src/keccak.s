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

keccak_pi_dest:
    .byte 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4
    .byte 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1

keccak_rho_rot:
    .byte 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14
    .byte 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44

.section .text

# ==============================================================================
# void keccak_f1600(uint64_t state[25] /*rdi*/)
# ==============================================================================
.global keccak_f1600
keccak_f1600:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48                 # [rsp+0..39] = C[0..4] (5 x uint64_t)

    mov r12, rdi                # r12 = state
    lea r13, [rip + keccak_rc]
    lea r14, [rip + keccak_pi_dest]
    lea r15, [rip + keccak_rho_rot]
    xor ebx, ebx                # round = 0..23

.Lk_round:
    # --- Theta step 1: C[x] = st[x] ^ st[x+5] ^ st[x+10] ^ st[x+15] ^ st[x+20] ---
    xor ecx, ecx
.Lk_th1:
    mov rax, qword ptr [r12 + rcx*8]
    xor rax, qword ptr [r12 + rcx*8 + 40]
    xor rax, qword ptr [r12 + rcx*8 + 80]
    xor rax, qword ptr [r12 + rcx*8 + 120]
    xor rax, qword ptr [r12 + rcx*8 + 160]
    mov qword ptr [rsp + rcx*8], rax
    inc ecx
    cmp ecx, 5
    jb .Lk_th1

    # --- Theta step 2: D[x] = C[(x+4)%5] ^ ROL64(C[(x+1)%5], 1), XOR into column ---
    # Unrolled for all 5 columns (zero modulo / zero branches)
    mov rax, qword ptr [rsp + 8]    # C[1]
    rol rax, 1
    xor rax, qword ptr [rsp + 32]   # C[4]
    xor qword ptr [r12 + 0], rax
    xor qword ptr [r12 + 40], rax
    xor qword ptr [r12 + 80], rax
    xor qword ptr [r12 + 120], rax
    xor qword ptr [r12 + 160], rax

    mov rax, qword ptr [rsp + 16]   # C[2]
    rol rax, 1
    xor rax, qword ptr [rsp + 0]    # C[0]
    xor qword ptr [r12 + 8], rax
    xor qword ptr [r12 + 48], rax
    xor qword ptr [r12 + 88], rax
    xor qword ptr [r12 + 128], rax
    xor qword ptr [r12 + 168], rax

    mov rax, qword ptr [rsp + 24]   # C[3]
    rol rax, 1
    xor rax, qword ptr [rsp + 8]    # C[1]
    xor qword ptr [r12 + 16], rax
    xor qword ptr [r12 + 56], rax
    xor qword ptr [r12 + 96], rax
    xor qword ptr [r12 + 136], rax
    xor qword ptr [r12 + 176], rax

    mov rax, qword ptr [rsp + 32]   # C[4]
    rol rax, 1
    xor rax, qword ptr [rsp + 16]   # C[2]
    xor qword ptr [r12 + 24], rax
    xor qword ptr [r12 + 64], rax
    xor qword ptr [r12 + 104], rax
    xor qword ptr [r12 + 144], rax
    xor qword ptr [r12 + 184], rax

    mov rax, qword ptr [rsp + 0]    # C[0]
    rol rax, 1
    xor rax, qword ptr [rsp + 24]   # C[3]
    xor qword ptr [r12 + 32], rax
    xor qword ptr [r12 + 72], rax
    xor qword ptr [r12 + 112], rax
    xor qword ptr [r12 + 152], rax
    xor qword ptr [r12 + 192], rax

    # --- Rho & Pi combined cycle (24 lanes) ---
    mov rax, qword ptr [r12 + 8]    # t = state[1]
    xor ebp, ebp                    # i = 0..23
.Lk_rhopi:
    movzx r8d, byte ptr [r14 + rbp] # j = pi_dest[i]
    movzx ecx, byte ptr [r15 + rbp] # rot = rho_rot[i]
    mov r9, qword ptr [r12 + r8*8]  # next = state[j]
    rol rax, cl
    mov qword ptr [r12 + r8*8], rax
    mov rax, r9
    inc ebp
    cmp ebp, 24
    jb .Lk_rhopi

    # --- Chi: 5 rows of 5 lanes ---
    xor ecx, ecx                    # row byte offset = 0, 40, 80, 120, 160
.Lk_chi:
    lea r11, [r12 + rcx]
    mov r8,  qword ptr [r11 + 0]
    mov r9,  qword ptr [r11 + 8]
    mov r10, qword ptr [r11 + 16]
    mov rax, qword ptr [r11 + 24]
    mov rdx, qword ptr [r11 + 32]

    mov rbp, r9
    not rbp
    and rbp, r10
    xor rbp, r8
    mov qword ptr [r11 + 0], rbp

    mov rbp, r10
    not rbp
    and rbp, rax
    xor rbp, r9
    mov qword ptr [r11 + 8], rbp

    mov rbp, rax
    not rbp
    and rbp, rdx
    xor rbp, r10
    mov qword ptr [r11 + 16], rbp

    mov rbp, rdx
    not rbp
    and rbp, r8
    xor rbp, rax
    mov qword ptr [r11 + 24], rbp

    mov rbp, r8
    not rbp
    and rbp, r9
    xor rbp, rdx
    mov qword ptr [r11 + 32], rbp

    add ecx, 40
    cmp ecx, 200
    jb .Lk_chi

    # --- Iota ---
    mov rax, qword ptr [r13 + rbx*8]
    xor qword ptr [r12 + 0], rax

    inc ebx
    cmp ebx, 24
    jb .Lk_round

    add rsp, 48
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

    mov r12, rdi                # state
    mov r13, rsi                # in
    mov r14, rdx                # inlen
    mov r15, rcx                # rate (72, 136, or 168)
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
    mov al, byte ptr [r13 + rcx]
    xor byte ptr [r12 + rcx], al
    inc rcx
    jmp .Lka_xor_blk
.Lka_perm_blk:
    mov rdi, r12
    call keccak_f1600
    add r13, r15
    sub r14, r15
    jmp .Lka_full

.Lka_tail:
    xor ecx, ecx
.Lka_xor_tail:
    cmp rcx, r14
    jae .Lka_pad
    mov al, byte ptr [r13 + rcx]
    xor byte ptr [r12 + rcx], al
    inc rcx
    jmp .Lka_xor_tail

.Lka_pad:
    xor byte ptr [r12 + r14], bl
    xor byte ptr [r12 + r15 - 1], 0x80
    mov rdi, r12
    call keccak_f1600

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

.section .note.GNU-stack,"",@progbits
