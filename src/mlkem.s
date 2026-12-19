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
    sub rsp, 5368
    # Stack layout (total 5368 = 16*335 + 8 -> 16-byte aligned before calls!):
    #   [rsp +    0 .. 1535]: s_hat[3]     (1536 B)
    #   [rsp + 1536 .. 3071]: e_hat[3]     (1536 B)
    #   [rsp + 3072 .. 4607]: A_row[3]     (1536 B)
    #   [rsp + 4608 .. 5119]: t_poly       ( 512 B)
    #   [rsp + 5120 .. 5247]: prf_buf      ( 128 B)
    #   [rsp + 5248 .. 5311]: g_out        (  64 B: rho=[5248..5279], sigma=[5280..5311])
    #   [rsp + 5312 .. 5344]: d_k          (  33 B: d || 0x03)

    mov r12, rdi                # ek[1184]
    mov r13, rsi                # dk_pke[1152]

    # 1. (rho, sigma) = SHA3-512(d || 3)  [Final NIST FIPS 203!]
    lea rdi, [rsp + 5312]
    mov rsi, rdx
    mov ecx, 32
    rep movsb
    mov byte ptr [rsp + 5344], 3

    lea rdi, [rsp + 5248]       # g_out
    lea rsi, [rsp + 5312]       # d || 3
    mov edx, 33
    call sha3_512

    # 2. Sample s[0..2] (nonces 0,1,2) -> NTT -> encode dk_pke[0..1151]
    xor ebx, ebx                # i = 0..2
.Lkg_s:
    lea rdi, [rsp + 5120]       # prf_buf
    lea rsi, [rsp + 5280]       # sigma
    mov edx, ebx                # nonce = i
    call mlkem_prf_eta2

    mov eax, ebx
    shl eax, 9                  # i * 512
    lea r14, [rsp + rax]        # &s_hat[i]
    mov rdi, r14
    lea rsi, [rsp + 5120]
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

    # 3. Sample e[0..2] (nonces 3,4,5) -> NTT
    xor ebx, ebx
.Lkg_e:
    lea rdi, [rsp + 5120]
    lea rsi, [rsp + 5280]
    lea edx, [ebx + 3]          # nonce = i + 3
    call mlkem_prf_eta2

    mov eax, ebx
    shl eax, 9
    lea r14, [rsp + 1536 + rax] # &e_hat[i]
    mov rdi, r14
    lea rsi, [rsp + 5120]
    call poly_cbd_eta2
    mov rdi, r14
    call poly_ntt

    inc ebx
    cmp ebx, 3
    jb .Lkg_e

    # 4. For each row i=0..2: sample A_hat[i][j] = SampleNTT(rho, j, i),
    #    t_hat[i] = tomont(A_hat[i] . s_hat) + e_hat[i], encode into ek[i*384]
    xor ebx, ebx                # i = 0..2
.Lkg_row:
    xor ebp, ebp                # j = 0..2
.Lkg_col:
    mov eax, ebp
    shl eax, 9
    lea rdi, [rsp + 3072 + rax] # &A_row[j]
    lea rsi, [rsp + 5248]       # rho
    mov edx, ebp                # b0 = j (FIPS 203 Alg 13 line 7!)
    mov ecx, ebx                # b1 = i
    call poly_sample_ntt
    inc ebp
    cmp ebp, 3
    jb .Lkg_col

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
    lea rsi, [rsp + 5248]
    mov ecx, 32
    rep movsb

    # 6. Zeroize all secret stack material
    mov rdi, rsp
    mov esi, 5368
    call ct_zeroize

    add rsp, 5368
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
    sub rsp, 8856
    # Stack layout (8856 = 16*553 + 8 -> 16-byte aligned!):
    #   [rsp +    0 .. 1535]: t_hat[3]     (1536 B)
    #   [rsp + 1536 .. 3071]: y_hat[3]     (1536 B)
    #   [rsp + 3072 .. 4607]: e1[3]        (1536 B)
    #   [rsp + 4608 .. 6143]: A_T_row[3]   (1536 B)
    #   [rsp + 6144 .. 7679]: u[3]         (1536 B)
    #   [rsp + 7680 .. 8191]: v / e2       ( 512 B)
    #   [rsp + 8192 .. 8703]: mu           ( 512 B)
    #   [rsp + 8704 .. 8831]: prf_buf      ( 128 B)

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

    # 2. Sample y[0..2] (nonces 0,1,2) -> NTT
    xor ebx, ebx
.Lenc_y:
    lea rdi, [rsp + 8704]
    mov rsi, r15                # coins
    mov edx, ebx
    call mlkem_prf_eta2

    mov eax, ebx
    shl eax, 9
    lea rbp, [rsp + 1536 + rax] # &y_hat[i]
    mov rdi, rbp
    lea rsi, [rsp + 8704]
    call poly_cbd_eta2
    mov rdi, rbp
    call poly_ntt
    inc ebx
    cmp ebx, 3
    jb .Lenc_y

    # 3. Sample e1[0..2] (nonces 3,4,5)
    xor ebx, ebx
.Lenc_e1:
    lea rdi, [rsp + 8704]
    mov rsi, r15
    lea edx, [ebx + 3]
    call mlkem_prf_eta2

    mov eax, ebx
    shl eax, 9
    lea rdi, [rsp + 3072 + rax] # &e1[i]
    lea rsi, [rsp + 8704]
    call poly_cbd_eta2
    inc ebx
    cmp ebx, 3
    jb .Lenc_e1

    # 4. u[i] = invntt(A_hat^T[i] . y_hat) + e1[i]  (Note: A_hat^T[i][j] = SampleNTT(rho, i, j)!)
    xor ebx, ebx                # i = 0..2
.Lenc_u_row:
    xor ebp, ebp                # j = 0..2
.Lenc_u_col:
    mov eax, ebp
    shl eax, 9
    lea rdi, [rsp + 4608 + rax] # &A_T_row[j]
    lea rsi, [r13 + 1152]       # rho = &ek[1152]
    mov edx, ebx                # b0 = i (TRANSPOSE!)
    mov ecx, ebp                # b1 = j
    call poly_sample_ntt
    inc ebp
    cmp ebp, 3
    jb .Lenc_u_col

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

    # Sample e2 (nonce 6) into mu slot temporarily, add to v
    lea rdi, [rsp + 8704]
    mov rsi, r15
    mov edx, 6
    call mlkem_prf_eta2

    lea rdi, [rsp + 8192]       # e2
    lea rsi, [rsp + 8704]
    call poly_cbd_eta2

    lea rdi, [rsp + 7680]
    lea rsi, [rsp + 7680]
    lea rdx, [rsp + 8192]
    call poly_add

    # Decode message m -> mu, add to v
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

    # 7. Zeroize secrets & return 0
    mov rdi, rsp
    mov esi, 8856
    call ct_zeroize

    xor eax, eax
    add rsp, 8856
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lenc_invalid_ek:
    mov rdi, rsp
    mov esi, 8856
    call ct_zeroize
    mov eax, -1
    add rsp, 8856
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

    # 2. Decode s_hat[0..2] and transform u[0..2] -> NTT
    xor ebx, ebx
.Ldec_loop:
    mov eax, ebx
    shl eax, 9
    lea rdi, [rsp + 1536 + rax] # &s_hat[i]
    imul eax, ebx, 384
    lea rsi, [r13 + rax]
    call poly_frombytes_12_checked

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

    # 5. Zeroize secret stack
    mov rdi, rsp
    mov esi, 4104
    call ct_zeroize

    add rsp, 4104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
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
    mov esi, 128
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
    mov esi, 128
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

    # 1. m' = K-PKE.Decrypt(dk[0..1151], ct)
    lea rdi, [rsp + 0]
    mov rsi, r14                # dk_pke
    mov rdx, r13                # ct
    call kpke_decrypt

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

    # 4. c' = K-PKE.Encrypt(ek = dk[1152..2335], m', r')
    lea rdi, [rsp + 160]        # c'
    lea rsi, [r14 + 1152]       # ek
    lea rdx, [rsp + 0]          # m'
    lea rcx, [rsp + 96]         # r'
    call kpke_encrypt

    # 5. Constant-time comparison ct == c' (ZERO branches!)
    mov rdi, r13                # ct
    lea rsi, [rsp + 160]        # c'
    mov edx, 1088
    call ct_mem_eq_mask         # al = 0xFF if equal, 0x00 if tampered!

    # 6. Constant-time select ss = eq ? K' : K_bar (ZERO branches!)
    mov rdi, r12                # ss
    lea rsi, [rsp + 64]         # K' (if equal)
    lea rdx, [rsp + 128]        # K_bar (if tampered)
    mov ecx, 32
    mov r8d, eax                # mask
    call ct_cmov_bytes

    # 7. Zeroize all secret stack material
    mov rdi, rsp
    mov esi, 2368
    call ct_zeroize

    add rsp, 2376
    pop r15
    pop r14
    pop r13
    pop r12
    ret

.section .note.GNU-stack,"",@progbits
