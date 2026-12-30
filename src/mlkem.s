.intel_syntax noprefix

# ==============================================================================
# src/mlkem.s — Complete NIST FIPS 203 ML-KEM-768 (k=3, n=256, q=3329, eta=2)
#               K-PKE.KeyGen / Encrypt / Decrypt + Constant-Time FO Transform
# ==============================================================================
# Exact FIPS 203 Sizes (ML-KEM-768):
#   Encapsulation Key (ek):  1184 bytes (3*384 + 32)
#   Decapsulation Key (dk):  2400 bytes (1152 dk_pke + 1184 ek + 32 H(ek) + 32 z)
#   Ciphertext (c):          1088 bytes (960 u_d10 + 128 v_d4)
#   Shared Secret (K):         32 bytes
#
# Security Invariants:
#   - Final FIPS 203 Alg 13 domain separation: G(d || 0x03)
#   - Mandatory FIPS 203 §7.2 encapsulation key modulus check (0 <= c < 3329)
#   - Constant-time Fujisaki-Okamoto implicit rejection (ct_mem_eq_mask + ct_cmov_bytes)
#   - Explicit stack secret zeroization via ct_zeroize before every return
#   - ZERO variable-time div/idiv instructions
# ==============================================================================

.section .text

# ==============================================================================
# K-PKE.KeyGen (FIPS 203 Algorithm 13)
# void kpke_keygen(uint8_t ek[1184] /*rdi*/, uint8_t dk_pke[1152] /*rsi*/,
#                  const uint8_t d[32] /*rdx*/)
# ==============================================================================
.global kpke_keygen
kpke_keygen:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 5752
    # Stack layout (total 5752 = 16*359 + 8 -> 16-byte aligned before calls!):
    #   [rsp +    0 .. 1535]: s_hat[3]     (1536 B)
    #   [rsp + 1536 .. 3071]: e_hat[3]     (1536 B)
    #   [rsp + 3072 .. 4607]: A_row[3]     (1536 B)
    #   [rsp + 4608 .. 5119]: t_poly       ( 512 B)
    #   [rsp + 5120 .. 5631]: prf_buf4     ( 512 B: 4 x 128B parallel AVX2 PRF!)
    #   [rsp + 5632 .. 5695]: g_out        (  64 B: rho=[5632..5663], sigma=[5664..5695])
    #   [rsp + 5696 .. 5728]: d_k          (  33 B: d || 0x03)

    mov r12, rdi                # ek[1184]
    mov r13, rsi                # dk_pke[1152]

    # 1. (rho, sigma) = SHA3-512(d || 3)  [Final NIST FIPS 203!]
    lea rdi, [rsp + 5696]
    mov rsi, rdx
    mov ecx, 32
    rep movsb
    mov byte ptr [rsp + 5728], 3

    lea rdi, [rsp + 5632]       # g_out
    lea rsi, [rsp + 5696]       # d || 3
    mov edx, 33
    call sha3_512

    # 2. Sample s[0..2] + e[0] via ONE 4-way AVX2 PRF(sigma, 0..3)
    lea rdi, [rsp + 5120]       # prf_buf4
    lea rsi, [rsp + 5664]       # sigma
    xor edx, edx                # base_nonce = 0 (nonces 0,1,2,3)
    call mlkem_prf_eta2_x4

    xor ebx, ebx                # i = 0..2 for s_hat[i]
.Lkg_s:
    mov eax, ebx
    shl eax, 9                  # i * 512
    lea r14, [rsp + rax]        # &s_hat[i]
    mov eax, ebx
    shl eax, 7                  # i * 128
    mov rdi, r14
    lea rsi, [rsp + 5120 + rax]
    call poly_cbd_eta2
    mov rdi, r14
    call poly_ntt

    # Encode s_hat[i] into dk_pke[i * 384]
    imul eax, ebx, 384
    lea rdi, [r13 + rax]
    mov rsi, r14
    call poly_tobytes_12

    inc ebx
    cmp ebx, 3
    jb .Lkg_s

    # e_hat[0] from prf_buf4[3*128] (nonce 3)
    lea r14, [rsp + 1536]
    mov rdi, r14
    lea rsi, [rsp + 5120 + 384]
    call poly_cbd_eta2
    mov rdi, r14
    call poly_ntt

    # 3. Sample e[1..2] via ONE 4-way AVX2 PRF(sigma, 4..7) (lanes 0,1 = nonces 4,5)
    lea rdi, [rsp + 5120]
    lea rsi, [rsp + 5664]
    mov edx, 4
    call mlkem_prf_eta2_x4

    lea r14, [rsp + 1536 + 512] # &e_hat[1]
    mov rdi, r14
    lea rsi, [rsp + 5120]
    call poly_cbd_eta2
    mov rdi, r14
    call poly_ntt

    lea r14, [rsp + 1536 + 1024] # &e_hat[2]
    mov rdi, r14
    lea rsi, [rsp + 5120 + 128]
    call poly_cbd_eta2
    mov rdi, r14
    call poly_ntt

    # 4. For each row i=0..2: sample A_hat[i][0..2] in parallel via AVX2 poly_sample_ntt_x3,
    #    t_hat[i] = tomont(A_hat[i] . s_hat) + e_hat[i], encode into ek[i*384]
    xor ebx, ebx                # i = 0..2
.Lkg_row:
    lea rdi, [rsp + 3072]       # &A_row[0..2]
    lea rsi, [rsp + 5632]       # rho
    mov edx, ebx                # row = i
    xor ecx, ecx                # transpose = 0 (b0=j, b1=i)
    call poly_sample_ntt_x3

    lea rdi, [rsp + 4608]       # t_poly
    lea rsi, [rsp + 3072]       # A_row[0..2]
    lea rdx, [rsp + 0]          # s_hat[0..2]
    call polyvec_pointwise_acc

    lea rdi, [rsp + 4608]
    call poly_tomont

    mov eax, ebx
    shl eax, 9
    lea rdx, [rsp + 1536 + rax] # &e_hat[i]
    lea rdi, [rsp + 4608]
    lea rsi, [rsp + 4608]
    call poly_add

    lea rdi, [rsp + 4608]
    call poly_reduce

    imul eax, ebx, 384
    lea rdi, [r12 + rax]        # &ek[i * 384]
    lea rsi, [rsp + 4608]
    call poly_tobytes_12

    inc ebx
    cmp ebx, 3
    jb .Lkg_row

    # 5. Append rho[0..31] to ek[1152..1183]
    lea rdi, [r12 + 1152]
    lea rsi, [rsp + 5632]
    mov ecx, 32
    rep movsb

    # 6. Zeroize all secret stack material & vector registers
    mov rdi, rsp
    mov esi, 5752
    call ct_zeroize
    call ct_zeroize_regs

    add rsp, 5752
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# K-PKE.Encrypt (FIPS 203 Algorithm 14 + §7.2 ek Modulus Validation)
# int kpke_encrypt(uint8_t c[1088] /*rdi*/, const uint8_t ek[1184] /*rsi*/,
#                  const uint8_t m[32] /*rdx*/, const uint8_t coins[32] /*rcx*/)
# Returns 0 on success, -1 if ek contains any coefficient >= 3329!
# ==============================================================================
.global kpke_encrypt
kpke_encrypt:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 9240
    # Stack layout (9240 = 16*577 + 8 -> 16-byte aligned!):
    #   [rsp +    0 .. 1535]: t_hat[3]     (1536 B)
    #   [rsp + 1536 .. 3071]: y_hat[3]     (1536 B)
    #   [rsp + 3072 .. 4607]: e1[3]        (1536 B)
    #   [rsp + 4608 .. 6143]: A_T_row[3]   (1536 B)
    #   [rsp + 6144 .. 7679]: u[3]         (1536 B)
    #   [rsp + 7680 .. 8191]: v            ( 512 B)
    #   [rsp + 8192 .. 8703]: e2 -> mu     ( 512 B)
    #   [rsp + 8704 .. 9215]: prf_buf4     ( 512 B: 4 x 128B parallel AVX2 PRF!)

    mov r12, rdi                # c[1088]
    mov r13, rsi                # ek[1184]
    mov r14, rdx                # m[32]
    mov r15, rcx                # coins[32]

    # 1. Decode & validate ek[0..1151] (FIPS 203 §7.2: reject if ANY coeff >= 3329)
    xor ebx, ebx                # i = 0..2
    xor ebp, ebp                # err_accum = 0
.Lenc_dec_ek:
    mov eax, ebx
    shl eax, 9
    lea rdi, [rsp + rax]        # &t_hat[i]
    imul eax, ebx, 384
    lea rsi, [r13 + rax]
    call poly_frombytes_12_checked
    or ebp, eax
    inc ebx
    cmp ebx, 3
    jb .Lenc_dec_ek

    test ebp, ebp
    jnz .Lenc_invalid_ek

    # 2. Sample y[0..2] + e1[0] via ONE 4-way AVX2 PRF(coins, 0..3)
    lea rdi, [rsp + 8704]
    mov rsi, r15                # coins
    xor edx, edx                # base_nonce = 0
    call mlkem_prf_eta2_x4

    xor ebx, ebx
.Lenc_y:
    mov eax, ebx
    shl eax, 9
    lea rbp, [rsp + 1536 + rax] # &y_hat[i]
    mov eax, ebx
    shl eax, 7
    mov rdi, rbp
    lea rsi, [rsp + 8704 + rax]
    call poly_cbd_eta2
    mov rdi, rbp
    call poly_ntt
    inc ebx
    cmp ebx, 3
    jb .Lenc_y

    # e1[0] from prf_buf4[3*128] (nonce 3)
    lea rdi, [rsp + 3072]
    lea rsi, [rsp + 8704 + 384]
    call poly_cbd_eta2

    # 3. Sample e1[1..2] + e2 via ONE 4-way AVX2 PRF(coins, 4..7) (lanes 0,1,2 = nonces 4,5,6)
    lea rdi, [rsp + 8704]
    mov rsi, r15
    mov edx, 4
    call mlkem_prf_eta2_x4

    lea rdi, [rsp + 3072 + 512] # e1[1]
    lea rsi, [rsp + 8704]
    call poly_cbd_eta2

    lea rdi, [rsp + 3072 + 1024] # e1[2]
    lea rsi, [rsp + 8704 + 128]
    call poly_cbd_eta2

    lea rdi, [rsp + 8192]       # e2 (saved in [rsp+8192] until step 5!)
    lea rsi, [rsp + 8704 + 256]
    call poly_cbd_eta2

    # 4. u[i] = invntt(A_hat^T[i] . y_hat) + e1[i] using 3-way AVX2 poly_sample_ntt_x3!
    xor ebx, ebx                # i = 0..2
.Lenc_u_row:
    lea rdi, [rsp + 4608]       # &A_T_row[0..2]
    lea rsi, [r13 + 1152]       # rho = &ek[1152]
    mov edx, ebx                # row = i
    mov ecx, 1                  # transpose = 1 (b0=i, b1=j)
    call poly_sample_ntt_x3

    mov eax, ebx
    shl eax, 9
    lea rbp, [rsp + 6144 + rax] # &u[i]
    mov rdi, rbp
    lea rsi, [rsp + 4608]
    lea rdx, [rsp + 1536]
    call polyvec_pointwise_acc

    mov rdi, rbp
    call poly_invntt

    mov eax, ebx
    shl eax, 9
    lea rdx, [rsp + 3072 + rax] # &e1[i]
    mov rdi, rbp
    mov rsi, rbp
    call poly_add

    mov rdi, rbp
    call poly_reduce

    inc ebx
    cmp ebx, 3
    jb .Lenc_u_row

    # 5. v = invntt(t_hat . y_hat) + e2 + Decompress_1(m)
    lea rdi, [rsp + 7680]       # v
    lea rsi, [rsp + 0]          # t_hat
    lea rdx, [rsp + 1536]       # y_hat
    call polyvec_pointwise_acc

    lea rdi, [rsp + 7680]
    call poly_invntt

    # Add pre-sampled e2 ([rsp+8192]) to v
    lea rdi, [rsp + 7680]
    lea rsi, [rsp + 7680]
    lea rdx, [rsp + 8192]
    call poly_add

    # Decode message m -> mu (reusing [rsp+8192]), add to v
    lea rdi, [rsp + 8192]
    mov rsi, r14
    call poly_frommsg

    lea rdi, [rsp + 7680]
    lea rsi, [rsp + 7680]
    lea rdx, [rsp + 8192]
    call poly_add

    lea rdi, [rsp + 7680]
    call poly_reduce

    # 6. Compress u[0..2] -> c[0..959] (d=10) & v -> c[960..1087] (d=4)
    mov rdi, r12
    lea rsi, [rsp + 6144]
    call polyvec_compress_d10

    lea rdi, [r12 + 960]
    lea rsi, [rsp + 7680]
    call poly_compress_d4

    # 7. Zeroize secrets & vector registers, return 0
    mov rdi, rsp
    mov esi, 9240
    call ct_zeroize
    call ct_zeroize_regs

    xor eax, eax
    add rsp, 9240
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lenc_invalid_ek:
    mov rdi, rsp
    mov esi, 9240
    call ct_zeroize
    call ct_zeroize_regs
    mov eax, -1
    add rsp, 9240
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# K-PKE.Decrypt (FIPS 203 Algorithm 15)
# void kpke_decrypt(uint8_t m[32] /*rdi*/, const uint8_t dk_pke[1152] /*rsi*/,
#                   const uint8_t c[1088] /*rdx*/)
# ==============================================================================
.global kpke_decrypt
kpke_decrypt:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 4104
    # Stack layout (4104 = 16*256 + 8 -> 16-byte aligned!):
    #   [rsp +    0 .. 1535]: u[3]      (1536 B)
    #   [rsp + 1536 .. 3071]: s_hat[3]  (1536 B)
    #   [rsp + 3072 .. 3583]: v         ( 512 B)
    #   [rsp + 3584 .. 4095]: mp        ( 512 B)

    mov r12, rdi                # m[32]
    mov r13, rsi                # dk_pke[1152]
    mov r14, rdx                # c[1088]

    # 1. Decompress u[0..2] (d=10) and v (d=4)
    lea rdi, [rsp + 0]
    mov rsi, r14
    call polyvec_decompress_d10

    lea rdi, [rsp + 3072]
    lea rsi, [r14 + 960]
    call poly_decompress_d4

    # 2. Decode s_hat[0..2] (recording modulus validity in ebp) and transform u[0..2] -> NTT
    xor ebx, ebx
    xor ebp, ebp                # err_accum = 0 iff all 768 s_hat coeffs < 3329
.Ldec_loop:
    mov eax, ebx
    shl eax, 9
    lea rdi, [rsp + 1536 + rax] # &s_hat[i]
    imul eax, ebx, 384
    lea rsi, [r13 + rax]
    call poly_frombytes_12_checked
    or ebp, eax

    mov eax, ebx
    shl eax, 9
    lea rdi, [rsp + rax]        # &u[i]
    call poly_ntt

    inc ebx
    cmp ebx, 3
    jb .Ldec_loop

    # 3. mp = v - invntt(s_hat . u_hat)
    lea rdi, [rsp + 3584]       # mp
    lea rsi, [rsp + 1536]       # s_hat
    lea rdx, [rsp + 0]          # u_hat
    call polyvec_pointwise_acc

    lea rdi, [rsp + 3584]
    call poly_invntt

    lea rdi, [rsp + 3584]
    lea rsi, [rsp + 3072]       # v
    lea rdx, [rsp + 3584]       # invntt(s . u)
    call poly_sub

    lea rdi, [rsp + 3584]
    call poly_reduce

    # 4. Compress_1(mp) -> m[32]
    mov rdi, r12
    lea rsi, [rsp + 3584]
    call poly_tomsg

    # 5. Zeroize secret stack & vector registers; return s_hat validity status
    mov rdi, rsp
    mov esi, 4104
    call ct_zeroize
    call ct_zeroize_regs

    mov eax, ebp
    add rsp, 4104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# FIPS 203 §7.2 Encapsulation Key Check & §7.3 Decapsulation Key Check
# int mlkem768_check_ek(const uint8_t ek[1184] /*rdi*/) -> 0 valid, -1 invalid
# int mlkem768_check_dk(const uint8_t dk[2400] /*rdi*/) -> 0 valid, -1 invalid
# ==============================================================================
.global mlkem768_check_ek
mlkem768_check_ek:
    push rbx
    push r12
    push r13
    sub rsp, 512                # 3 pushes + 512 = 536 -> 16-byte aligned; scratch poly
    mov r12, rdi                # ek[1184]
    xor ebx, ebx                # i = 0..2
    xor r13d, r13d              # err_accum = 0
.Lcek_loop:
    mov rdi, rsp
    imul eax, ebx, 384
    lea rsi, [r12 + rax]
    call poly_frombytes_12_checked
    or r13d, eax
    inc ebx
    cmp ebx, 3
    jb .Lcek_loop
    mov rdi, rsp
    mov esi, 512
    call ct_zeroize
    mov eax, r13d
    add rsp, 512
    pop r13
    pop r12
    pop rbx
    ret

.global mlkem768_check_dk
mlkem768_check_dk:
    push rbx
    push r12
    push r13
    sub rsp, 560                # 3 pushes + 560 = 584 -> 16-byte aligned
                                # [rsp+0..511]=poly scratch, [rsp+512..543]=H(ek)
    mov r12, rdi                # dk[2400]
    xor r13d, r13d              # err_accum = 0 (non-zero -> invalid)

    # 1. Verify dk_pke[0..1151] (768 coeffs < 3329) & embedded ek = dk[1152..2335] (< 3329)
    xor ebx, ebx                # i = 0..5 (first 3 = dk_pke, next 3 = ek)
.Lcdk_loop:
    mov rdi, rsp
    imul eax, ebx, 384
    lea rsi, [r12 + rax]
    call poly_frombytes_12_checked
    or r13d, eax
    inc ebx
    cmp ebx, 6
    jb .Lcdk_loop

    # 2. Verify FIPS 203 §7.3 Hash Check: SHA3-256(dk[1152..2335]) == dk[2336..2367]
    lea rdi, [rsp + 512]
    lea rsi, [r12 + 1152]
    mov edx, 1184
    call sha3_256

    lea rdi, [rsp + 512]
    lea rsi, [r12 + 2336]
    mov edx, 32
    call ct_mem_eq_mask         # 0xFF if match, 0x00 if mismatch
    xor eax, 0xFF               # 0 if match, 0xFF if mismatch
    or r13d, eax

    # Zeroize scratch buffer containing decoded dk_pke secret coefficients!
    mov rdi, rsp
    mov esi, 560
    call ct_zeroize

    # Return 0 iff r13d == 0, else -1 (branchless)
    mov eax, r13d
    neg eax
    or eax, r13d
    sar eax, 31                 # 0 if valid, -1 if invalid
    add rsp, 560
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# ML-KEM-768.KeyGen_internal (FIPS 203 Algorithm 16)
# void mlkem768_keygen_derand(uint8_t ek[1184] /*rdi*/, uint8_t dk[2400] /*rsi*/,
#                             const uint8_t seed64[64] /*rdx*/)  [d || z]
# ==============================================================================
.global mlkem768_keygen_derand
mlkem768_keygen_derand:
    push r12
    push r13
    push r14
    mov r12, rdi                # ek[1184]
    mov r13, rsi                # dk[2400]
    mov r14, rdx                # seed64 = d[0..31] || z[32..63]

    # dk_pke = dk[0..1151], ek = ek[0..1183]
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    call kpke_keygen

    # dk[1152..2335] = ek
    lea rdi, [r13 + 1152]
    mov rsi, r12
    mov ecx, 1184
    rep movsb

    # dk[2336..2367] = H(ek) = SHA3-256(ek, 1184)
    lea rdi, [r13 + 2336]
    mov rsi, r12
    mov edx, 1184
    call sha3_256

    # dk[2368..2399] = z = seed64[32..63]
    lea rdi, [r13 + 2368]
    lea rsi, [r14 + 32]
    mov ecx, 32
    rep movsb

    pop r14
    pop r13
    pop r12
    ret

# ==============================================================================
# ML-KEM-768.KeyGen (Randomized via Linux SYS_getrandom)
# int mlkem768_keygen(uint8_t ek[1184] /*rdi*/, uint8_t dk[2400] /*rsi*/)
# ==============================================================================
.global mlkem768_keygen
mlkem768_keygen:
    push r12
    push r13
    sub rsp, 72                 # 64B seed + align (2 pushes + 72 -> rsp%16==0!)
    mov r12, rdi
    mov r13, rsi

    mov rdi, rsp
    mov esi, 64
    call getrandom_full
    test eax, eax
    jnz .Lkg_r_err

    mov rdi, r12
    mov rsi, r13
    mov rdx, rsp
    call mlkem768_keygen_derand

    mov rdi, rsp
    mov esi, 64
    call ct_zeroize
    xor eax, eax
    add rsp, 72
    pop r13
    pop r12
    ret
.Lkg_r_err:
    mov rdi, rsp
    mov esi, 64
    call ct_zeroize
    mov eax, -1
    add rsp, 72
    pop r13
    pop r12
    ret

# ==============================================================================
# ML-KEM-768.Encaps_internal (FIPS 203 Algorithm 17)
# int mlkem768_encaps_derand(uint8_t ct[1088] /*rdi*/, uint8_t ss[32] /*rsi*/,
#                            const uint8_t ek[1184] /*rdx*/, const uint8_t m[32] /*rcx*/)
# Returns 0 on success, -1 if ek fails FIPS 203 §7.2 modulus validation!
# ==============================================================================
.global mlkem768_encaps_derand
mlkem768_encaps_derand:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 136                # [rsp+0..63]=m||H(ek), [rsp+64..127]=(K, r)
    mov r12, rdi                # ct[1088]
    mov r13, rsi                # ss[32]
    mov r14, rdx                # ek[1184]
    mov r15, rcx                # m[32]

    # buf[0..31] = m
    mov rdi, rsp
    mov rsi, r15
    mov ecx, 32
    rep movsb

    # buf[32..63] = H(ek)
    lea rdi, [rsp + 32]
    mov rsi, r14
    mov edx, 1184
    call sha3_256

    # (K, r) = G(m || H(ek)) = SHA3-512(buf, 64)
    lea rdi, [rsp + 64]
    mov rsi, rsp
    mov edx, 64
    call sha3_512

    # c = K-PKE.Encrypt(ek, m, r)  [validates ek §7.2!]
    mov rdi, r12
    mov rsi, r14
    mov rdx, rsp                # m
    lea rcx, [rsp + 96]         # r
    call kpke_encrypt
    test eax, eax
    jnz .Lencd_err

    # Copy K[0..31] -> ss
    mov rdi, r13
    lea rsi, [rsp + 64]
    mov ecx, 32
    rep movsb

    mov rdi, rsp
    mov esi, 136
    call ct_zeroize
    xor eax, eax
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    ret

.Lencd_err:
    mov rdi, rsp
    mov esi, 136
    call ct_zeroize
    mov eax, -1
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# ==============================================================================
# ML-KEM-768.Encaps (Randomized via Linux SYS_getrandom)
# int mlkem768_encaps(uint8_t ct[1088] /*rdi*/, uint8_t ss[32] /*rsi*/,
#                     const uint8_t ek[1184] /*rdx*/)
# ==============================================================================
.global mlkem768_encaps
mlkem768_encaps:
    push r12
    push r13
    push r14
    sub rsp, 32                 # 32B random m (3 pushes + 32 -> rsp%16==0!)
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx

    mov rdi, rsp
    mov esi, 32
    call getrandom_full
    test eax, eax
    jnz .Lenc_r_err

    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov rcx, rsp
    call mlkem768_encaps_derand
    mov r12d, eax

    mov rdi, rsp
    mov esi, 32
    call ct_zeroize
    mov eax, r12d
    add rsp, 32
    pop r14
    pop r13
    pop r12
    ret
.Lenc_r_err:
    mov rdi, rsp
    mov esi, 32
    call ct_zeroize
    mov eax, -1
    add rsp, 32
    pop r14
    pop r13
    pop r12
    ret

# ==============================================================================
# ML-KEM-768.Decaps (FIPS 203 Algorithm 18 — Constant-Time FO Implicit Rejection!)
# void mlkem768_decaps(uint8_t ss[32] /*rdi*/, const uint8_t ct[1088] /*rsi*/,
#                      const uint8_t dk[2400] /*rdx*/)
# ZERO secret branches! Always computes BOTH K' and K_bar, re-encrypts c',
# compares ct == c' via branchless ct_mem_eq_mask, selects via ct_cmov_bytes!
# ==============================================================================
.global mlkem768_decaps
mlkem768_decaps:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 2376
    # Stack layout (4 pushes + 2376 = 2408; 2408 + 8 = 2416 = 16*151 -> aligned!):
    #   [rsp +    0 ..   63]: m' || h          (  64 B)
    #   [rsp +   64 ..  127]: K' || r'         (  64 B)
    #   [rsp +  128 ..  159]: K_bar            (  32 B)
    #   [rsp +  160 .. 1247]: c' (re-enc)      (1088 B)
    #   [rsp + 1248 .. 2367]: z || ct          (1120 B = 32 + 1088)

    mov r12, rdi                # ss[32]
    mov r13, rsi                # ct[1088]
    mov r14, rdx                # dk[2400]

    # 1. m' = K-PKE.Decrypt(dk[0..1151], ct); record s_hat validity in r15d
    lea rdi, [rsp + 0]
    mov rsi, r14                # dk_pke
    mov rdx, r13                # ct
    call kpke_decrypt
    mov r15d, eax

    # 2. Append h = dk[2336..2367] -> (K', r') = G(m' || h)
    lea rdi, [rsp + 32]
    lea rsi, [r14 + 2336]
    mov ecx, 32
    rep movsb

    lea rdi, [rsp + 64]         # K' || r'
    lea rsi, [rsp + 0]          # m' || h
    mov edx, 64
    call sha3_512

    # 3. K_bar = J(z || ct) = SHAKE256(dk[2368..2399] || ct[0..1087], 32)
    lea rdi, [rsp + 1248]
    lea rsi, [r14 + 2368]       # z
    mov ecx, 32
    rep movsb
    lea rdi, [rsp + 1280]
    mov rsi, r13                # ct
    mov ecx, 1088
    rep movsb

    lea rdi, [rsp + 128]        # K_bar
    mov esi, 32
    lea rdx, [rsp + 1248]       # z || ct
    mov ecx, 1120
    call shake256

    # 4. Pre-zeroize c' so malformed embedded ek can never compare uninitialized stack bytes,
    #    then compute c' = K-PKE.Encrypt(ek = dk[1152..2335], m', r') and record validity!
    lea rdi, [rsp + 160]
    mov esi, 1088
    call ct_zeroize

    lea rdi, [rsp + 160]        # c'
    lea rsi, [r14 + 1152]       # ek
    lea rdx, [rsp + 0]          # m'
    lea rcx, [rsp + 96]         # r'
    call kpke_encrypt
    or r15d, eax                # 0 iff BOTH dk_pke & embedded ek had all coeffs < 3329

    # Branchless validity mask: r15d = (r15d == 0) ? 0xFF : 0x00
    mov ecx, r15d
    neg ecx
    or ecx, r15d
    sar ecx, 31
    not ecx
    and ecx, 0xFF
    mov r15d, ecx

    # 5. Constant-time comparison ct == c' AND validity mask (ZERO branches!)
    mov rdi, r13                # ct
    lea rsi, [rsp + 160]        # c'
    mov edx, 1088
    call ct_mem_eq_mask         # al = 0xFF if equal, 0x00 if tampered!
    and eax, r15d               # force 0x00 (K_bar) if embedded ek/dk_pke was malformed!

    # 6. Constant-time select ss = eq ? K' : K_bar (ZERO branches!)
    mov rdi, r12                # ss
    lea rsi, [rsp + 64]         # K' (if equal)
    lea rdx, [rsp + 128]        # K_bar (if tampered)
    mov ecx, 32
    mov r8d, eax                # mask
    call ct_cmov_bytes

    # 7. Zeroize entire secret stack frame & vector registers
    mov rdi, rsp
    mov esi, 2376
    call ct_zeroize
    call ct_zeroize_regs

    add rsp, 2376
    pop r15
    pop r14
    pop r13
    pop r12
    ret

.section .note.GNU-stack,"",@progbits
