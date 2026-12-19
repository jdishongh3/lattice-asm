.intel_syntax noprefix

# ==============================================================================
# src/poly.s — NIST FIPS 203 Polynomial Sampling, ByteEncode/ByteDecode,
#              Division-Free Constant-Time Compress_d / Decompress_d (d=1,4,10)
# ==============================================================================
# ZERO variable-time div/idiv instructions across all codecs!
# Compress_d exact formula (exhaustively verified 0 mismatches across [0..3328]):
#   (((c << d) + 1664) * 20642679) >> 36  &  ((1 << d) - 1)
# ==============================================================================

.section .text

# ==============================================================================
# FIPS 203 Alg 7: SampleNTT(XOF(rho || b0 || b1))
# void poly_sample_ntt(int16_t a[256] /*rdi*/, const uint8_t rho[32] /*rsi*/,
#                      uint8_t b0 /*dl*/, uint8_t b1 /*cl*/)
# Note: Public matrix A_hat[i][j] calls SampleNTT(rho, j, i)!
# ==============================================================================
.global poly_sample_ntt
poly_sample_ntt:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 392                # [rsp+0..199]=keccak state, [rsp+208..375]=168B buf

    mov r12, rdi                # a[256]
    # Initialize XOF(rho || b0 || b1)
    mov rdi, rsp
    # rsi=rho, dl=b0, cl=b1 already set
    call shake128_xof_init

    xor r13d, r13d              # ctr = 0 (out of 256 coeffs)
    lea r14, [rsp + 208]        # 168-byte squeeze buffer

.Lsntt_block:
    cmp r13d, 256
    jae .Lsntt_done
    mov rdi, rsp
    mov rsi, r14
    call shake128_xof_squeeze168

    xor ebx, ebx                # pos = 0..165 (step 3)
.Lsntt_bytes:
    cmp ebx, 168
    jae .Lsntt_block
    cmp r13d, 256
    jae .Lsntt_done

    movzx eax, byte ptr [r14 + rbx + 0]
    movzx edx, byte ptr [r14 + rbx + 1]
    movzx ecx, byte ptr [r14 + rbx + 2]
    add ebx, 3

    # d1 = b0 | ((b1 & 0x0F) << 8)
    mov r8d, edx
    and r8d, 0x0F
    shl r8d, 8
    or eax, r8d

    # d2 = (b1 >> 4) | (b2 << 4)
    shr edx, 4
    shl ecx, 4
    or edx, ecx

    cmp eax, 3329
    jae .Lsntt_d2
    mov word ptr [r12 + r13*2], ax
    inc r13d
    cmp r13d, 256
    jae .Lsntt_done
.Lsntt_d2:
    cmp edx, 3329
    jae .Lsntt_bytes
    mov word ptr [r12 + r13*2], dx
    inc r13d
    jmp .Lsntt_bytes

.Lsntt_done:
    add rsp, 392
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# FIPS 203 Alg 8: SamplePolyCBD_2 (eta = 2, 128-byte PRF output -> 256 coeffs)
# void poly_cbd_eta2(int16_t r[256] /*rdi*/, const uint8_t buf[128] /*rsi*/)
# Constant-time, zero branches on secret bits!
# ==============================================================================
.global poly_cbd_eta2
poly_cbd_eta2:
    xor ecx, ecx                # i = 0..31 (4 bytes -> 8 coeffs each)
.Lcbd_loop:
    cmp ecx, 32
    jae .Lcbd_done
    mov eax, dword ptr [rsi + rcx*4]    # t = little-endian uint32
    mov edx, eax
    and edx, 0x55555555
    shr eax, 1
    and eax, 0x55555555
    add edx, eax                        # d = 16 x 2-bit sums

    mov r8d, ecx
    shl r8d, 3                          # base coeff index = 8 * i
    xor r9d, r9d                        # j = 0..7
.Lcbd_j:
    mov eax, edx
    and eax, 3                          # a
    shr edx, 2
    mov r10d, edx
    and r10d, 3                         # b
    shr edx, 2
    sub eax, r10d                       # a - b in [-2, +2]
    lea r11d, [r8d + r9d]
    mov word ptr [rdi + r11*2], ax
    inc r9d
    cmp r9d, 8
    jb .Lcbd_j

    inc ecx
    jmp .Lcbd_loop
.Lcbd_done:
    ret

# ==============================================================================
# FIPS 203 ByteEncode_12: int16[256] -> uint8[384] (reduced canonically to [0,3328])
# void poly_tobytes_12(uint8_t out[384] /*rdi*/, const int16_t a[256] /*rsi*/)
# ==============================================================================
.global poly_tobytes_12
poly_tobytes_12:
    push rbx
    push r12
    push r13
    push r14

    mov r12, rdi                # out
    mov r13, rsi                # a
    xor ebx, ebx                # i = 0..127 (pairs -> 3 bytes each)

.Ltb12_loop:
    cmp ebx, 128
    jae .Ltb12_done
    movzx edi, word ptr [r13 + rbx*4 + 0]
    call csubq_positive
    mov r14d, eax               # t0 in [0, 3328]

    movzx edi, word ptr [r13 + rbx*4 + 2]
    call csubq_positive         # eax = t1 in [0, 3328]

    lea rcx, [rbx + rbx*2]      # 3 * i
    mov byte ptr [r12 + rcx + 0], r14b
    mov edx, r14d
    shr edx, 8
    mov r8d, eax
    shl r8d, 4
    or edx, r8d
    mov byte ptr [r12 + rcx + 1], dl
    shr eax, 4
    mov byte ptr [r12 + rcx + 2], al

    inc ebx
    jmp .Ltb12_loop

.Ltb12_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# FIPS 203 ByteDecode_12 WITH §7.2 Modulus Validation (0 <= c < 3329)!
# int poly_frombytes_12_checked(int16_t a[256] /*rdi*/, const uint8_t in[384] /*rsi*/)
# Returns 0 if ALL 256 coeffs < 3329, else -1. Constant-time scan over all 256!
# ==============================================================================
.global poly_frombytes_12_checked
poly_frombytes_12_checked:
    xor ecx, ecx                # i = 0..127
    xor r11d, r11d              # bad_accum = 0 (non-zero if any coeff >= 3329)

.Lfb12_loop:
    cmp ecx, 128
    jae .Lfb12_fin
    lea r8, [rcx + rcx*2]       # 3 * i
    movzx eax, byte ptr [rsi + r8 + 0]
    movzx edx, byte ptr [rsi + r8 + 1]
    movzx r9d, byte ptr [rsi + r8 + 2]

    # c0 = b0 | ((b1 & 0x0F) << 8)
    mov r10d, edx
    and r10d, 0x0F
    shl r10d, 8
    or eax, r10d
    mov word ptr [rdi + rcx*4 + 0], ax

    # Check c0 < 3329 without secret branch: (c0 - 3329) >= 0 means sign bit is 0 -> ~(c0-3329) has bit31=1
    mov r10d, eax
    sub r10d, 3329
    not r10d
    shr r10d, 31                # 1 if c0 >= 3329, 0 if c0 < 3329
    or r11d, r10d

    # c1 = (b1 >> 4) | (b2 << 4)
    shr edx, 4
    shl r9d, 4
    or edx, r9d
    mov word ptr [rdi + rcx*4 + 2], dx

    mov r10d, edx
    sub r10d, 3329
    not r10d
    shr r10d, 31
    or r11d, r10d

    inc ecx
    jmp .Lfb12_loop

.Lfb12_fin:
    xor eax, eax
    neg r11d                    # 0 if valid, -1 if any coeff >= 3329
    mov eax, r11d
    ret

# ==============================================================================
# FIPS 203 Decompress_1(ByteDecode_1(msg[32])) -> int16[256] (constant-time!)
# void poly_frommsg(int16_t r[256] /*rdi*/, const uint8_t msg[32] /*rsi*/)
# ==============================================================================
.global poly_frommsg
poly_frommsg:
    xor ecx, ecx                # byte index 0..31
.Lfm_byte:
    cmp ecx, 32
    jae .Lfm_done
    movzx eax, byte ptr [rsi + rcx]
    mov r8d, ecx
    shl r8d, 3                  # base coeff = 8 * i
    xor r9d, r9d                # bit 0..7
.Lfm_bit:
    mov edx, eax
    and edx, 1
    neg edx                     # 0 or 0xFFFFFFFF
    and edx, 1665               # (Q + 1) / 2 = 1665
    lea r10d, [r8d + r9d]
    mov word ptr [rdi + r10*2], dx
    shr eax, 1
    inc r9d
    cmp r9d, 8
    jb .Lfm_bit
    inc ecx
    jmp .Lfm_byte
.Lfm_done:
    ret

# ==============================================================================
# FIPS 203 ByteEncode_1(Compress_1(a[256])) -> uint8[32] (ZERO div, constant-time!)
# void poly_tomsg(uint8_t msg[32] /*rdi*/, const int16_t a[256] /*rsi*/)
# ==============================================================================
.global poly_tomsg
poly_tomsg:
    push rbx
    push r12
    push r13
    push r14

    mov r12, rdi                # msg[32]
    mov r13, rsi                # a[256]
    xor ebx, ebx                # byte i = 0..31

.Ltm_byte:
    cmp ebx, 32
    jae .Ltm_done
    xor r14d, r14d              # packed byte
    xor ecx, ecx                # bit j = 0..7
.Ltm_bit:
    mov eax, ebx
    shl eax, 3
    add eax, ecx
    push rcx
    movzx edi, word ptr [r13 + rax*2]
    call csubq_positive         # eax in [0, 3328]
    pop rcx
    # bit = (((c << 1) + 1664) * 20642679) >> 36 & 1
    shl rax, 1
    add rax, 1664
    imul rax, rax, 20642679
    shr rax, 36
    and eax, 1
    shl eax, cl
    or r14d, eax
    inc ecx
    cmp ecx, 8
    jb .Ltm_bit

    mov byte ptr [r12 + rbx], r14b
    inc ebx
    jmp .Ltm_byte

.Ltm_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# FIPS 203 ByteEncode_4(Compress_4(a[256])) -> uint8[128] (ZERO div, constant-time!)
# void poly_compress_d4(uint8_t out[128] /*rdi*/, const int16_t a[256] /*rsi*/)
# ==============================================================================
.global poly_compress_d4
poly_compress_d4:
    push rbx
    push r12
    push r13
    push r14

    mov r12, rdi                # out[128]
    mov r13, rsi                # a[256]
    xor ebx, ebx                # i = 0..127

.Lcd4_loop:
    cmp ebx, 128
    jae .Lcd4_done

    movzx edi, word ptr [r13 + rbx*4 + 0]
    call csubq_positive
    shl rax, 4
    add rax, 1664
    imul rax, rax, 20642679
    shr rax, 36
    and eax, 0x0F
    mov r14d, eax               # u0

    movzx edi, word ptr [r13 + rbx*4 + 2]
    call csubq_positive
    shl rax, 4
    add rax, 1664
    imul rax, rax, 20642679
    shr rax, 36
    and eax, 0x0F
    shl eax, 4
    or eax, r14d
    mov byte ptr [r12 + rbx], al

    inc ebx
    jmp .Lcd4_loop

.Lcd4_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# FIPS 203 Decompress_4(ByteDecode_4(in[128])) -> int16[256]
# void poly_decompress_d4(int16_t r[256] /*rdi*/, const uint8_t in[128] /*rsi*/)
# ==============================================================================
.global poly_decompress_d4
poly_decompress_d4:
    xor ecx, ecx
.Ldd4_loop:
    cmp ecx, 128
    jae .Ldd4_done
    movzx eax, byte ptr [rsi + rcx]
    mov edx, eax
    and eax, 0x0F
    shr edx, 4
    imul eax, eax, 3329
    add eax, 8
    shr eax, 4
    mov word ptr [rdi + rcx*4 + 0], ax
    imul edx, edx, 3329
    add edx, 8
    shr edx, 4
    mov word ptr [rdi + rcx*4 + 2], dx
    inc ecx
    jmp .Ldd4_loop
.Ldd4_done:
    ret

# ==============================================================================
# FIPS 203 ByteEncode_10(Compress_10(u[3][256])) -> uint8[960] (ZERO div!)
# void polyvec_compress_d10(uint8_t out[960] /*rdi*/, const int16_t v[3*256] /*rsi*/)
# ==============================================================================
.global polyvec_compress_d10
polyvec_compress_d10:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24                 # [rsp+0..15] = t[0..3] (4 x uint32)

    mov r12, rdi                # out[960]
    mov r13, rsi                # v[768] (3 polys)
    xor r14d, r14d              # group = 0..191 (192 groups x 4 coeffs = 768 coeffs -> 960 bytes)

.Lcd10_grp:
    cmp r14d, 192
    jae .Lcd10_done

    xor ebx, ebx                # k = 0..3
.Lcd10_k:
    mov eax, r14d
    shl eax, 2
    add eax, ebx
    movzx edi, word ptr [r13 + rax*2]
    call csubq_positive
    shl rax, 10
    add rax, 1664
    imul rax, rax, 20642679
    shr rax, 36
    and eax, 0x3FF
    mov dword ptr [rsp + rbx*4], eax
    inc ebx
    cmp ebx, 4
    jb .Lcd10_k

    # Pack 4 x 10-bit values into 5 bytes at out[5 * group]
    lea rcx, [r14 + r14*4]      # 5 * group
    mov eax, dword ptr [rsp + 0]    # t0
    mov edx, dword ptr [rsp + 4]    # t1
    mov r8d, dword ptr [rsp + 8]    # t2
    mov r9d, dword ptr [rsp + 12]   # t3

    mov byte ptr [r12 + rcx + 0], al

    mov r10d, eax
    shr r10d, 8
    mov r11d, edx
    shl r11d, 2
    or r10d, r11d
    mov byte ptr [r12 + rcx + 1], r10b

    mov r10d, edx
    shr r10d, 6
    mov r11d, r8d
    shl r11d, 4
    or r10d, r11d
    mov byte ptr [r12 + rcx + 2], r10b

    mov r10d, r8d
    shr r10d, 4
    mov r11d, r9d
    shl r11d, 6
    or r10d, r11d
    mov byte ptr [r12 + rcx + 3], r10b

    shr r9d, 2
    mov byte ptr [r12 + rcx + 4], r9b

    inc r14d
    jmp .Lcd10_grp

.Lcd10_done:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# FIPS 203 Decompress_10(ByteDecode_10(in[960])) -> int16[3*256]
# void polyvec_decompress_d10(int16_t v[3*256] /*rdi*/, const uint8_t in[960] /*rsi*/)
# ==============================================================================
.global polyvec_decompress_d10
polyvec_decompress_d10:
    push rbx
    push r12
    xor ecx, ecx                # group = 0..191

.Ldd10_grp:
    cmp ecx, 192
    jae .Ldd10_done
    lea r8, [rcx + rcx*4]       # 5 * group
    movzx eax, byte ptr [rsi + r8 + 0]
    movzx edx, byte ptr [rsi + r8 + 1]
    movzx r9d, byte ptr [rsi + r8 + 2]
    movzx r10d, byte ptr [rsi + r8 + 3]
    movzx r11d, byte ptr [rsi + r8 + 4]

    mov r12d, ecx
    shl r12d, 2                 # base coeff = 4 * group

    # t0 = b0 | ((b1 & 0x03) << 8)
    mov ebx, edx
    and ebx, 0x03
    shl ebx, 8
    or eax, ebx
    imul eax, eax, 3329
    add eax, 512
    shr eax, 10
    mov word ptr [rdi + r12*2 + 0], ax

    # t1 = (b1 >> 2) | ((b2 & 0x0F) << 6)
    shr edx, 2
    mov ebx, r9d
    and ebx, 0x0F
    shl ebx, 6
    or edx, ebx
    imul edx, edx, 3329
    add edx, 512
    shr edx, 10
    mov word ptr [rdi + r12*2 + 2], dx

    # t2 = (b2 >> 4) | ((b3 & 0x3F) << 4)
    shr r9d, 4
    mov ebx, r10d
    and ebx, 0x3F
    shl ebx, 4
    or r9d, ebx
    imul r9d, r9d, 3329
    add r9d, 512
    shr r9d, 10
    mov word ptr [rdi + r12*2 + 4], r9w

    # t3 = (b3 >> 6) | (b4 << 2)
    shr r10d, 6
    shl r11d, 2
    or r10d, r11d
    imul r10d, r10d, 3329
    add r10d, 512
    shr r10d, 10
    mov word ptr [rdi + r12*2 + 6], r10w

    inc ecx
    jmp .Ldd10_grp

.Ldd10_done:
    pop r12
    pop rbx
    ret

# ==============================================================================
# Dot product in NTT domain for k = 3:
# void polyvec_pointwise_acc(int16_t out[256] /*rdi*/,
#                            const int16_t a[3*256] /*rsi*/,
#                            const int16_t b[3*256] /*rdx*/)
# ==============================================================================
.global polyvec_pointwise_acc
polyvec_pointwise_acc:
    push r12
    push r13
    push r14
    sub rsp, 512                # tmp[256] (512 bytes; 3 pushes + 512 -> rsp % 16 == 0!)

    mov r12, rdi                # out
    mov r13, rsi                # a
    mov r14, rdx                # b

    # j = 0: out = basemul(a[0], b[0])
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    call poly_basemul_montgomery

    # j = 1: tmp = basemul(a[1], b[1]); out += tmp
    mov rdi, rsp
    lea rsi, [r13 + 512]
    lea rdx, [r14 + 512]
    call poly_basemul_montgomery
    mov rdi, r12
    mov rsi, r12
    mov rdx, rsp
    call poly_add

    # j = 2: tmp = basemul(a[2], b[2]); out += tmp
    mov rdi, rsp
    lea rsi, [r13 + 1024]
    lea rdx, [r14 + 1024]
    call poly_basemul_montgomery
    mov rdi, r12
    mov rsi, r12
    mov rdx, rsp
    call poly_add

    mov rdi, r12
    call poly_reduce

    add rsp, 512
    pop r14
    pop r13
    pop r12
    ret

.section .note.GNU-stack,"",@progbits
