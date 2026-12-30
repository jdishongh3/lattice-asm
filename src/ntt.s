.intel_syntax noprefix

# ==============================================================================
# src/ntt.s — Dual-ISA Scalar & 256-Bit AVX2 Number Theoretic Transform (NTT)
#             over Z_3329[X]/(X^256 + 1) with Constant-Time Montgomery & Barrett
# ==============================================================================
# Constants:
#   Q     = 3329
#   QINV  = -3327 (0xF301)  [Q * QINV === 1 mod 2^16]
#   V     = 20159           [Barrett floor(2^26 / Q + 0.5)]
#   F_INV = 1441            [R^2 / 128 mod Q for InvNTT scaling]
#   R2    = 1353            [R^2 mod Q for poly_tomont]
#
# AVX2 16-wide Montgomery multiplication (5 instructions for 16 int16 lanes!):
#   vpmullw ymm_lo, ymm_a, ymm_b
#   vpmulhw ymm_hi, ymm_a, ymm_b
#   vpmullw ymm_t,  ymm_lo, ymm_qinv
#   vpmulhw ymm_tq, ymm_t,  ymm_q
#   vpsubw  ymm_res, ymm_hi, ymm_tq
#
# Both Scalar and 256-bit AVX2 NTT / InvNTT produce BIT-FOR-BIT IDENTICAL
# int16_t outputs on all 256 polynomial coefficients! Zero div/idiv instructions.
# ==============================================================================

.section .rodata
.balign 32
.global ntt_zetas
ntt_zetas:
    .word -1044, -758, -359, -1517, 1493, 1422, 287, 202
    .word -171, 622, 1577, 182, 962, -1202, -1474, 1468
    .word 573, -1325, 264, 383, -829, 1458, -1602, -130
    .word -681, 1017, 732, 608, -1542, 411, -205, -1571
    .word 1223, 652, -552, 1015, -1293, 1491, -282, -1544
    .word 516, -8, -320, -666, -1618, -1162, 126, 1469
    .word -853, -90, -271, 830, 107, -1421, -247, -951
    .word -398, 961, -1508, -725, 448, -1065, 677, -1275
    .word -1103, 430, 555, 843, -1251, 871, 1550, 105
    .word 422, 587, 177, -235, -291, -460, 1574, 1653
    .word -246, 778, 1159, -147, -777, 1483, -602, 1119
    .word -1590, 644, -872, 349, 418, 329, -156, -75
    .word 817, 1097, 603, 610, 1322, -1285, -1465, 384
    .word -1215, -136, 1218, -1335, -874, 220, -1187, -1659
    .word -1185, -1530, -1278, 794, -1510, -854, -870, 478
    .word -108, -308, 996, 991, 958, -1460, 1522, 1628

.balign 32
vec_q:      .fill 16, 2, 3329
vec_qinv:   .fill 16, 2, -3327
vec_v:      .fill 16, 2, 20159
vec_512:    .fill 16, 2, 512
vec_f1441:  .fill 16, 2, 1441
vec_r2:     .fill 16, 2, 1353

.balign 32
avx2_fwd_z8:
    .word 573, 573, 573, 573, 573, 573, 573, 573, -1325, -1325, -1325, -1325, -1325, -1325, -1325, -1325
    .word 264, 264, 264, 264, 264, 264, 264, 264, 383, 383, 383, 383, 383, 383, 383, 383
    .word -829, -829, -829, -829, -829, -829, -829, -829, 1458, 1458, 1458, 1458, 1458, 1458, 1458, 1458
    .word -1602, -1602, -1602, -1602, -1602, -1602, -1602, -1602, -130, -130, -130, -130, -130, -130, -130, -130
    .word -681, -681, -681, -681, -681, -681, -681, -681, 1017, 1017, 1017, 1017, 1017, 1017, 1017, 1017
    .word 732, 732, 732, 732, 732, 732, 732, 732, 608, 608, 608, 608, 608, 608, 608, 608
    .word -1542, -1542, -1542, -1542, -1542, -1542, -1542, -1542, 411, 411, 411, 411, 411, 411, 411, 411
    .word -205, -205, -205, -205, -205, -205, -205, -205, -1571, -1571, -1571, -1571, -1571, -1571, -1571, -1571

.balign 32
avx2_fwd_z4:
    .word 1223, 1223, 1223, 1223, -552, -552, -552, -552, 652, 652, 652, 652, 1015, 1015, 1015, 1015
    .word -1293, -1293, -1293, -1293, -282, -282, -282, -282, 1491, 1491, 1491, 1491, -1544, -1544, -1544, -1544
    .word 516, 516, 516, 516, -320, -320, -320, -320, -8, -8, -8, -8, -666, -666, -666, -666
    .word -1618, -1618, -1618, -1618, 126, 126, 126, 126, -1162, -1162, -1162, -1162, 1469, 1469, 1469, 1469
    .word -853, -853, -853, -853, -271, -271, -271, -271, -90, -90, -90, -90, 830, 830, 830, 830
    .word 107, 107, 107, 107, -247, -247, -247, -247, -1421, -1421, -1421, -1421, -951, -951, -951, -951
    .word -398, -398, -398, -398, -1508, -1508, -1508, -1508, 961, 961, 961, 961, -725, -725, -725, -725
    .word 448, 448, 448, 448, 677, 677, 677, 677, -1065, -1065, -1065, -1065, -1275, -1275, -1275, -1275

.balign 32
avx2_fwd_z2:
    .word -1103, -1103, 430, 430, -1251, -1251, 871, 871, 555, 555, 843, 843, 1550, 1550, 105, 105
    .word 422, 422, 587, 587, -291, -291, -460, -460, 177, 177, -235, -235, 1574, 1574, 1653, 1653
    .word -246, -246, 778, 778, -777, -777, 1483, 1483, 1159, 1159, -147, -147, -602, -602, 1119, 1119
    .word -1590, -1590, 644, 644, 418, 418, 329, 329, -872, -872, 349, 349, -156, -156, -75, -75
    .word 817, 817, 1097, 1097, 1322, 1322, -1285, -1285, 603, 603, 610, 610, -1465, -1465, 384, 384
    .word -1215, -1215, -136, -136, -874, -874, 220, 220, 1218, 1218, -1335, -1335, -1187, -1187, -1659, -1659
    .word -1185, -1185, -1530, -1530, -1510, -1510, -854, -854, -1278, -1278, 794, 794, -870, -870, 478, 478
    .word -108, -108, -308, -308, 958, 958, -1460, -1460, 996, 996, 991, 991, 1522, 1522, 1628, 1628

.balign 32
avx2_inv_z2:
    .word 1628, 1628, 1522, 1522, 991, 991, 996, 996, -1460, -1460, 958, 958, -308, -308, -108, -108
    .word 478, 478, -870, -870, 794, 794, -1278, -1278, -854, -854, -1510, -1510, -1530, -1530, -1185, -1185
    .word -1659, -1659, -1187, -1187, -1335, -1335, 1218, 1218, 220, 220, -874, -874, -136, -136, -1215, -1215
    .word 384, 384, -1465, -1465, 610, 610, 603, 603, -1285, -1285, 1322, 1322, 1097, 1097, 817, 817
    .word -75, -75, -156, -156, 349, 349, -872, -872, 329, 329, 418, 418, 644, 644, -1590, -1590
    .word 1119, 1119, -602, -602, -147, -147, 1159, 1159, 1483, 1483, -777, -777, 778, 778, -246, -246
    .word 1653, 1653, 1574, 1574, -235, -235, 177, 177, -460, -460, -291, -291, 587, 587, 422, 422
    .word 105, 105, 1550, 1550, 843, 843, 555, 555, 871, 871, -1251, -1251, 430, 430, -1103, -1103

.balign 32
avx2_inv_z4:
    .word -1275, -1275, -1275, -1275, -1065, -1065, -1065, -1065, 677, 677, 677, 677, 448, 448, 448, 448
    .word -725, -725, -725, -725, 961, 961, 961, 961, -1508, -1508, -1508, -1508, -398, -398, -398, -398
    .word -951, -951, -951, -951, -1421, -1421, -1421, -1421, -247, -247, -247, -247, 107, 107, 107, 107
    .word 830, 830, 830, 830, -90, -90, -90, -90, -271, -271, -271, -271, -853, -853, -853, -853
    .word 1469, 1469, 1469, 1469, -1162, -1162, -1162, -1162, 126, 126, 126, 126, -1618, -1618, -1618, -1618
    .word -666, -666, -666, -666, -8, -8, -8, -8, -320, -320, -320, -320, 516, 516, 516, 516
    .word -1544, -1544, -1544, -1544, 1491, 1491, 1491, 1491, -282, -282, -282, -282, -1293, -1293, -1293, -1293
    .word 1015, 1015, 1015, 1015, 652, 652, 652, 652, -552, -552, -552, -552, 1223, 1223, 1223, 1223

.balign 32
avx2_inv_z8:
    .word -1571, -1571, -1571, -1571, -1571, -1571, -1571, -1571, -205, -205, -205, -205, -205, -205, -205, -205
    .word 411, 411, 411, 411, 411, 411, 411, 411, -1542, -1542, -1542, -1542, -1542, -1542, -1542, -1542
    .word 608, 608, 608, 608, 608, 608, 608, 608, 732, 732, 732, 732, 732, 732, 732, 732
    .word 1017, 1017, 1017, 1017, 1017, 1017, 1017, 1017, -681, -681, -681, -681, -681, -681, -681, -681
    .word -130, -130, -130, -130, -130, -130, -130, -130, -1602, -1602, -1602, -1602, -1602, -1602, -1602, -1602
    .word 1458, 1458, 1458, 1458, 1458, 1458, 1458, 1458, -829, -829, -829, -829, -829, -829, -829, -829
    .word 383, 383, 383, 383, 383, 383, 383, 383, 264, 264, 264, 264, 264, 264, 264, 264
    .word -1325, -1325, -1325, -1325, -1325, -1325, -1325, -1325, 573, 573, 573, 573, 573, 573, 573, 573

.balign 32
avx2_bm_zetas:
    .word -1103, 1103, 430, -430, -1251, 1251, 871, -871, 555, -555, 843, -843, 1550, -1550, 105, -105
    .word 422, -422, 587, -587, -291, 291, -460, 460, 177, -177, -235, 235, 1574, -1574, 1653, -1653
    .word -246, 246, 778, -778, -777, 777, 1483, -1483, 1159, -1159, -147, 147, -602, 602, 1119, -1119
    .word -1590, 1590, 644, -644, 418, -418, 329, -329, -872, 872, 349, -349, -156, 156, -75, 75
    .word 817, -817, 1097, -1097, 1322, -1322, -1285, 1285, 603, -603, 610, -610, -1465, 1465, 384, -384
    .word -1215, 1215, -136, 136, -874, 874, 220, -220, 1218, -1218, -1335, 1335, -1187, 1187, -1659, 1659
    .word -1185, 1185, -1530, 1530, -1510, 1510, -854, 854, -1278, 1278, 794, -794, -870, 870, 478, -478
    .word -108, 108, -308, 308, 958, -958, -1460, 1460, 996, -996, 991, -991, 1522, -1522, 1628, -1628

.balign 32
avx2_shuf_eo:
    .byte 0, 1, 4, 5, 8, 9, 12, 13, 2, 3, 6, 7, 10, 11, 14, 15
    .byte 0, 1, 4, 5, 8, 9, 12, 13, 2, 3, 6, 7, 10, 11, 14, 15

.balign 32
avx2_shuf_il:
    .byte 0, 1, 8, 9, 2, 3, 10, 11, 4, 5, 12, 13, 6, 7, 14, 15
    .byte 0, 1, 8, 9, 2, 3, 10, 11, 4, 5, 12, 13, 6, 7, 14, 15

.section .text

# ==============================================================================
# Scalar Constant-Time Field Primitives
# ==============================================================================

# int16_t fqmul_scalar(int16_t a /*edi*/, int16_t b /*esi*/) -> eax (sign-extended int16)
.global fqmul_scalar
fqmul_scalar:
    movsx eax, di
    movsx edx, si
    imul eax, edx               # a * b (int32)
    movsx edx, ax               # low 16 bits signed
    imul edx, edx, -3327        # t = (int16)(a*b) * QINV
    movsx edx, dx               # sign-extend 16-bit t
    imul edx, edx, 3329         # t * Q
    sub eax, edx
    sar eax, 16
    ret

# int16_t barrett_scalar(int16_t a /*edi*/) -> eax (bit-exact with AVX2 vpmulhw!)
.global barrett_scalar
barrett_scalar:
    movsx ecx, di
    imul eax, ecx, 20159
    sar eax, 16                 # matches vpmulhw(a, 20159)
    add eax, 512
    sar eax, 10                 # matches vpaddw+vpsraw 10
    imul eax, eax, 3329
    sub ecx, eax
    movsx eax, cx
    ret

# uint16_t csubq_positive(int16_t a /*edi*/) -> eax in [0, 3328], ZERO branches!
# Inlined Barrett reduces all int16_t strictly into [-1664, +1664]; conditional +Q maps to [0, 3328].
.global csubq_positive
csubq_positive:
    movsx ecx, di
    imul eax, ecx, 20159
    sar eax, 16
    add eax, 512
    sar eax, 10
    imul eax, eax, 3329
    sub ecx, eax
    movsx eax, cx               # exhaustively verified in [-1664, +1664] for all int16_t
    mov edx, eax
    sar edx, 31
    and edx, 3329
    add eax, edx                # guaranteed in [0, 3328]!
    ret

# ==============================================================================
# 1. Scalar Forward NTT (Cooley-Tukey, 7 layers + final Barrett reduce)
# void ntt_scalar(int16_t r[256] /*rdi*/)
# ==============================================================================
.global ntt_scalar
ntt_scalar:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                # r
    lea r13, [rip + ntt_zetas]
    mov r14d, 1                 # k = 1
    mov r15d, 128               # len = 128

.Lntts_len:
    cmp r15d, 2
    jb .Lntts_barrett
    xor ebx, ebx                # start = 0
.Lntts_start:
    cmp ebx, 256
    jae .Lntts_next_len
    movsx ebp, word ptr [r13 + r14*2]   # zeta = zetas[k]
    inc r14d
    mov ecx, ebx                # j = start
    lea r8d, [rbx + r15]        # end = start + len
.Lntts_j:
    cmp ecx, r8d
    jae .Lntts_next_start
    lea r9d, [rcx + r15]        # j + len
    movsx eax, word ptr [r12 + r9*2]    # r[j+len]
    imul eax, ebp               # zeta * r[j+len]
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16                 # t = fqmul(zeta, r[j+len])

    movsx edx, word ptr [r12 + rcx*2]   # r[j]
    mov r10d, edx
    sub r10d, eax
    mov word ptr [r12 + r9*2], r10w     # r[j+len] = r[j] - t
    add edx, eax
    mov word ptr [r12 + rcx*2], dx      # r[j] = r[j] + t
    inc ecx
    jmp .Lntts_j
.Lntts_next_start:
    lea ebx, [rbx + r15*2]
    jmp .Lntts_start
.Lntts_next_len:
    shr r15d, 1
    jmp .Lntts_len

.Lntts_barrett:
    xor ecx, ecx
.Lntts_bloop:
    cmp ecx, 256
    jae .Lntts_done
    movsx r8d, word ptr [r12 + rcx*2]
    imul eax, r8d, 20159
    sar eax, 16
    add eax, 512
    sar eax, 10
    imul eax, eax, 3329
    sub r8d, eax
    mov word ptr [r12 + rcx*2], r8w
    inc ecx
    jmp .Lntts_bloop

.Lntts_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# 2. Scalar Inverse NTT (Gentleman-Sande, 7 layers + final fqmul(1441))
# void invntt_scalar(int16_t r[256] /*rdi*/)
# ==============================================================================
.global invntt_scalar
invntt_scalar:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi
    lea r13, [rip + ntt_zetas]
    mov r14d, 127               # k = 127
    mov r15d, 2                 # len = 2

.Lintts_len:
    cmp r15d, 128
    ja .Lintts_scale
    xor ebx, ebx                # start = 0
.Lintts_start:
    cmp ebx, 256
    jae .Lintts_next_len
    movsx ebp, word ptr [r13 + r14*2]
    dec r14d
    mov ecx, ebx
    lea r8d, [rbx + r15]
.Lintts_j:
    cmp ecx, r8d
    jae .Lintts_next_start
    lea r9d, [rcx + r15]
    movsx r10d, word ptr [r12 + rcx*2]  # t = r[j]
    movsx r11d, word ptr [r12 + r9*2]   # r[j+len]

    # r[j] = barrett(t + r[j+len])
    lea edx, [r10d + r11d]
    movsx edx, dx               # wrap 16-bit signed exactly as AVX2 vpaddw!
    imul eax, edx, 20159
    sar eax, 16
    add eax, 512
    sar eax, 10
    imul eax, eax, 3329
    sub edx, eax
    mov word ptr [r12 + rcx*2], dx

    # r[j+len] = fqmul(zeta, r[j+len] - t)
    sub r11d, r10d
    movsx eax, r11w
    imul eax, ebp
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    mov word ptr [r12 + r9*2], ax

    inc ecx
    jmp .Lintts_j
.Lintts_next_start:
    lea ebx, [rbx + r15*2]
    jmp .Lintts_start
.Lintts_next_len:
    shl r15d, 1
    jmp .Lintts_len

.Lintts_scale:
    xor ecx, ecx
.Lintts_sloop:
    cmp ecx, 256
    jae .Lintts_done
    movsx eax, word ptr [r12 + rcx*2]
    imul eax, eax, 1441
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    mov word ptr [r12 + rcx*2], ax
    inc ecx
    jmp .Lintts_sloop

.Lintts_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# 3. 256-Bit AVX2 Forward NTT — ALL 7 LAYERS 16-WIDE IN YMM REGISTERS!
# void ntt_avx2(int16_t r[256] /*rdi*/)
# Register plan:
#   ymm0 = vec_q (3329), ymm1 = vec_qinv (-3327), ymm2 = vec_v (20159), ymm3 = vec_512 (512)
#   5-insn AVX2 Montgomery butterfly on (ymm6=lo, ymm7=hi, ymm8=zeta):
#     vpmullw ymm9,  ymm7, ymm8
#     vpmulhw ymm10, ymm7, ymm8
#     vpmullw ymm9,  ymm9, ymm1
#     vpmulhw ymm9,  ymm9, ymm0
#     vpsubw  ymm9,  ymm10, ymm9      # t = fqmul(hi, zeta)
#     vpsubw  ymm7,  ymm6, ymm9       # hi' = lo - t
#     vpaddw  ymm6,  ymm6, ymm9       # lo' = lo + t
# ==============================================================================
.macro AVX2_CT_BFLY lo, hi, zeta
    vpmullw ymm9,  \hi, \zeta
    vpmulhw ymm10, \hi, \zeta
    vpmullw ymm9,  ymm9, ymm1
    vpmulhw ymm9,  ymm9, ymm0
    vpsubw  ymm9,  ymm10, ymm9
    vpsubw  \hi,   \lo, ymm9
    vpaddw  \lo,   \lo, ymm9
.endm

.macro AVX2_GS_BFLY lo, hi, zeta
    # lo' = barrett(lo + hi); hi' = fqmul(hi - lo, zeta)
    vpaddw  ymm11, \lo, \hi
    vpsubw  ymm12, \hi, \lo
    # Barrett on ymm11:
    vpmulhw ymm9,  ymm11, ymm2
    vpaddw  ymm9,  ymm9,  ymm3
    vpsraw  ymm9,  ymm9,  10
    vpmullw ymm9,  ymm9,  ymm0
    vpsubw  \lo,   ymm11, ymm9
    # fqmul(ymm12, zeta):
    vpmullw ymm9,  ymm12, \zeta
    vpmulhw ymm10, ymm12, \zeta
    vpmullw ymm9,  ymm9,  ymm1
    vpmulhw ymm9,  ymm9,  ymm0
    vpsubw  \hi,   ymm10, ymm9
.endm

.p2align 4
.global ntt_avx2
ntt_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_qinv]
    vmovdqa ymm2, ymmword ptr [rip + vec_v]
    vmovdqa ymm3, ymmword ptr [rip + vec_512]
    lea rsi, [rip + ntt_zetas]

    # --- Layer 1 (len=128, 1 block, 8 AVX2 pairs, zeta=zetas[1]) ---
    vpbroadcastw ymm8, word ptr [rsi + 2]
    xor ecx, ecx
.Lavx_f128:
    vmovdqu ymm6, ymmword ptr [rdi + rcx]
    vmovdqu ymm7, ymmword ptr [rdi + rcx + 256]
    AVX2_CT_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [rdi + rcx], ymm6
    vmovdqu ymmword ptr [rdi + rcx + 256], ymm7
    add ecx, 32
    cmp ecx, 256
    jb .Lavx_f128

    # --- Layer 2 (len=64, 2 blocks, k=2..3) ---
    mov r8d, 2                  # k
    xor r9d, r9d                # start byte offset = 0, 256
.Lavx_f64_blk:
    vpbroadcastw ymm8, word ptr [rsi + r8*2]
    inc r8d
    xor ecx, ecx
    lea r10, [rdi + r9]
.Lavx_f64_j:
    vmovdqu ymm6, ymmword ptr [r10 + rcx]
    vmovdqu ymm7, ymmword ptr [r10 + rcx + 128]
    AVX2_CT_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + rcx], ymm6
    vmovdqu ymmword ptr [r10 + rcx + 128], ymm7
    add ecx, 32
    cmp ecx, 128
    jb .Lavx_f64_j
    add r9d, 256
    cmp r9d, 512
    jb .Lavx_f64_blk

    # --- Layer 3 (len=32, 4 blocks, k=4..7) ---
    xor r9d, r9d                # start byte offset = 0, 128, 256, 384
.Lavx_f32_blk:
    vpbroadcastw ymm8, word ptr [rsi + r8*2]
    inc r8d
    lea r10, [rdi + r9]
    vmovdqu ymm6, ymmword ptr [r10 + 0]
    vmovdqu ymm7, ymmword ptr [r10 + 64]
    AVX2_CT_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 0], ymm6
    vmovdqu ymmword ptr [r10 + 64], ymm7
    vmovdqu ymm6, ymmword ptr [r10 + 32]
    vmovdqu ymm7, ymmword ptr [r10 + 96]
    AVX2_CT_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 32], ymm6
    vmovdqu ymmword ptr [r10 + 96], ymm7
    add r9d, 128
    cmp r9d, 512
    jb .Lavx_f32_blk

    # --- Layer 4 (len=16, 8 blocks, k=8..15) ---
    xor r9d, r9d                # start byte offset = 0, 64, ..., 448
.Lavx_f16_blk:
    vpbroadcastw ymm8, word ptr [rsi + r8*2]
    inc r8d
    lea r10, [rdi + r9]
    vmovdqu ymm6, ymmword ptr [r10 + 0]
    vmovdqu ymm7, ymmword ptr [r10 + 32]
    AVX2_CT_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 0], ymm6
    vmovdqu ymmword ptr [r10 + 32], ymm7
    add r9d, 64
    cmp r9d, 512
    jb .Lavx_f16_blk

    # --- Layer 5 (len=8, 8 groups of 64B using vperm2i128) ---
    lea rdx, [rip + avx2_fwd_z8]
    xor ecx, ecx                # group = 0..7
.Lavx_f8:
    mov r9d, ecx
    shl r9d, 6                  # byte offset = group * 64
    mov r10d, ecx
    shl r10d, 5                 # zeta offset = group * 32
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vperm2i128 ymm6, ymm4, ymm5, 0x20
    vperm2i128 ymm7, ymm4, ymm5, 0x31
    AVX2_CT_BFLY ymm6, ymm7, ymm8
    vperm2i128 ymm4, ymm6, ymm7, 0x20
    vperm2i128 ymm5, ymm6, ymm7, 0x31
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 8
    jb .Lavx_f8

    # --- Layer 6 (len=4, 8 groups of 64B using vpunpcklqdq/hqdq) ---
    lea rdx, [rip + avx2_fwd_z4]
    xor ecx, ecx
.Lavx_f4:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vpunpcklqdq ymm6, ymm4, ymm5
    vpunpckhqdq ymm7, ymm4, ymm5
    AVX2_CT_BFLY ymm6, ymm7, ymm8
    vpunpcklqdq ymm4, ymm6, ymm7
    vpunpckhqdq ymm5, ymm6, ymm7
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 8
    jb .Lavx_f4

    # --- Layer 7 (len=2, 8 groups of 64B using vpshufd 0xD8 + vpunpcklqdq/hqdq) ---
    lea rdx, [rip + avx2_fwd_z2]
    xor ecx, ecx
.Lavx_f2:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vpshufd ymm4, ymm4, 0xD8
    vpshufd ymm5, ymm5, 0xD8
    vpunpcklqdq ymm6, ymm4, ymm5
    vpunpckhqdq ymm7, ymm4, ymm5
    AVX2_CT_BFLY ymm6, ymm7, ymm8
    vpunpcklqdq ymm4, ymm6, ymm7
    vpunpckhqdq ymm5, ymm6, ymm7
    vpshufd ymm4, ymm4, 0xD8
    vpshufd ymm5, ymm5, 0xD8
    # Final Barrett reduce on both 16-lane vectors before storing!
    vpmulhw ymm9,  ymm4, ymm2
    vpaddw  ymm9,  ymm9, ymm3
    vpsraw  ymm9,  ymm9, 10
    vpmullw ymm9,  ymm9, ymm0
    vpsubw  ymm4,  ymm4, ymm9
    vpmulhw ymm9,  ymm5, ymm2
    vpaddw  ymm9,  ymm9, ymm3
    vpsraw  ymm9,  ymm9, 10
    vpmullw ymm9,  ymm9, ymm0
    vpsubw  ymm5,  ymm5, ymm9
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 8
    jb .Lavx_f2

    vzeroupper
    ret

# ==============================================================================
# 4. 256-Bit AVX2 Inverse NTT — ALL 7 LAYERS + FINAL F=1441 SCALE IN YMM!
# void invntt_avx2(int16_t r[256] /*rdi*/)
# ==============================================================================
.p2align 4
.global invntt_avx2
invntt_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_qinv]
    vmovdqa ymm2, ymmword ptr [rip + vec_v]
    vmovdqa ymm3, ymmword ptr [rip + vec_512]
    lea rsi, [rip + ntt_zetas]

    # --- Layer 1 (len=2) ---
    lea rdx, [rip + avx2_inv_z2]
    xor ecx, ecx
.Lavx_i2:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vpshufd ymm4, ymm4, 0xD8
    vpshufd ymm5, ymm5, 0xD8
    vpunpcklqdq ymm6, ymm4, ymm5
    vpunpckhqdq ymm7, ymm4, ymm5
    AVX2_GS_BFLY ymm6, ymm7, ymm8
    vpunpcklqdq ymm4, ymm6, ymm7
    vpunpckhqdq ymm5, ymm6, ymm7
    vpshufd ymm4, ymm4, 0xD8
    vpshufd ymm5, ymm5, 0xD8
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 8
    jb .Lavx_i2

    # --- Layer 2 (len=4) ---
    lea rdx, [rip + avx2_inv_z4]
    xor ecx, ecx
.Lavx_i4:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vpunpcklqdq ymm6, ymm4, ymm5
    vpunpckhqdq ymm7, ymm4, ymm5
    AVX2_GS_BFLY ymm6, ymm7, ymm8
    vpunpcklqdq ymm4, ymm6, ymm7
    vpunpckhqdq ymm5, ymm6, ymm7
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 8
    jb .Lavx_i4

    # --- Layer 3 (len=8) ---
    lea rdx, [rip + avx2_inv_z8]
    xor ecx, ecx
.Lavx_i8:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vperm2i128 ymm6, ymm4, ymm5, 0x20
    vperm2i128 ymm7, ymm4, ymm5, 0x31
    AVX2_GS_BFLY ymm6, ymm7, ymm8
    vperm2i128 ymm4, ymm6, ymm7, 0x20
    vperm2i128 ymm5, ymm6, ymm7, 0x31
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 8
    jb .Lavx_i8

    # --- Layer 4 (len=16, k=15 down to 8) ---
    mov r8d, 15
    xor r9d, r9d
.Lavx_i16:
    vpbroadcastw ymm8, word ptr [rsi + r8*2]
    dec r8d
    lea r10, [rdi + r9]
    vmovdqu ymm6, ymmword ptr [r10 + 0]
    vmovdqu ymm7, ymmword ptr [r10 + 32]
    AVX2_GS_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 0], ymm6
    vmovdqu ymmword ptr [r10 + 32], ymm7
    add r9d, 64
    cmp r9d, 512
    jb .Lavx_i16

    # --- Layer 5 (len=32, k=7 down to 4) ---
    xor r9d, r9d
.Lavx_i32:
    vpbroadcastw ymm8, word ptr [rsi + r8*2]
    dec r8d
    lea r10, [rdi + r9]
    vmovdqu ymm6, ymmword ptr [r10 + 0]
    vmovdqu ymm7, ymmword ptr [r10 + 64]
    AVX2_GS_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 0], ymm6
    vmovdqu ymmword ptr [r10 + 64], ymm7
    vmovdqu ymm6, ymmword ptr [r10 + 32]
    vmovdqu ymm7, ymmword ptr [r10 + 96]
    AVX2_GS_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 32], ymm6
    vmovdqu ymmword ptr [r10 + 96], ymm7
    add r9d, 128
    cmp r9d, 512
    jb .Lavx_i32

    # --- Layer 6 (len=64, k=3 down to 2) ---
    xor r9d, r9d
.Lavx_i64_blk:
    vpbroadcastw ymm8, word ptr [rsi + r8*2]
    dec r8d
    xor ecx, ecx
    lea r10, [rdi + r9]
.Lavx_i64_j:
    vmovdqu ymm6, ymmword ptr [r10 + rcx]
    vmovdqu ymm7, ymmword ptr [r10 + rcx + 128]
    AVX2_GS_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + rcx], ymm6
    vmovdqu ymmword ptr [r10 + rcx + 128], ymm7
    add ecx, 32
    cmp ecx, 128
    jb .Lavx_i64_j
    add r9d, 256
    cmp r9d, 512
    jb .Lavx_i64_blk

    # --- Layer 7 (len=128, k=1) fused with final fqmul(1441)! ---
    vpbroadcastw ymm8, word ptr [rsi + 2]
    vmovdqa ymm13, ymmword ptr [rip + vec_f1441]
    xor ecx, ecx
.Lavx_i128:
    vmovdqu ymm6, ymmword ptr [rdi + rcx]
    vmovdqu ymm7, ymmword ptr [rdi + rcx + 256]
    AVX2_GS_BFLY ymm6, ymm7, ymm8
    # Scale both ymm6 and ymm7 by f=1441 in Montgomery form!
    vpmullw ymm9,  ymm6, ymm13
    vpmulhw ymm10, ymm6, ymm13
    vpmullw ymm9,  ymm9, ymm1
    vpmulhw ymm9,  ymm9, ymm0
    vpsubw  ymm6,  ymm10, ymm9
    vpmullw ymm9,  ymm7, ymm13
    vpmulhw ymm10, ymm7, ymm13
    vpmullw ymm9,  ymm9, ymm1
    vpmulhw ymm9,  ymm9, ymm0
    vpsubw  ymm7,  ymm10, ymm9
    vmovdqu ymmword ptr [rdi + rcx], ymm6
    vmovdqu ymmword ptr [rdi + rcx + 256], ymm7
    add ecx, 32
    cmp ecx, 256
    jb .Lavx_i128

    vzeroupper
    ret

# ==============================================================================
# CPUID-Dispatched NTT / InvNTT + BaseMul + Poly Vector Helpers
# ==============================================================================

.global poly_ntt
poly_ntt:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz ntt_avx2
    jmp ntt_scalar

.global poly_invntt
poly_invntt:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz invntt_avx2
    jmp invntt_scalar

.macro AVX2_FQMUL dst, src1, src2
    vpmullw ymm14, \src1, \src2
    vpmulhw ymm15, \src1, \src2
    vpmullw ymm14, ymm14, ymm1
    vpmulhw ymm14, ymm14, ymm0
    vpsubw  \dst,  ymm15, ymm14
.endm

# void poly_basemul_avx2(int16_t r[256] /*rdi*/, const int16_t a[256] /*rsi*/, const int16_t b[256] /*rdx*/)
# 16-lane AVX2 Montgomery BaseMul (bit-exact with poly_basemul_scalar; aliasing-safe!).
.p2align 4
.global poly_basemul_avx2
poly_basemul_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_qinv]
    vmovdqa ymm2, ymmword ptr [rip + avx2_shuf_eo]
    vmovdqa ymm3, ymmword ptr [rip + avx2_shuf_il]
    lea r8, [rip + avx2_bm_zetas]
    xor ecx, ecx                # blk = 0..7 (32 coeffs / 64 bytes per iteration)
.Lbma_loop:
    mov r9d, ecx
    shl r9d, 6                  # byte offset = blk * 64
    mov r10d, ecx
    shl r10d, 5                 # zeta offset = blk * 32

    vmovdqu ymm4, ymmword ptr [rsi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rsi + r9 + 32]
    vpshufb ymm4, ymm4, ymm2
    vpshufb ymm5, ymm5, ymm2
    vpunpcklqdq ymm6, ymm4, ymm5    # a0
    vpunpckhqdq ymm7, ymm4, ymm5    # a1

    vmovdqu ymm4, ymmword ptr [rdx + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdx + r9 + 32]
    vpshufb ymm4, ymm4, ymm2
    vpshufb ymm5, ymm5, ymm2
    vpunpcklqdq ymm8, ymm4, ymm5    # b0
    vpunpckhqdq ymm9, ymm4, ymm5    # b1

    vmovdqa ymm10, ymmword ptr [r8 + r10]

    # r0 = fqmul(fqmul(a1, b1), zeta) + fqmul(a0, b0)
    AVX2_FQMUL ymm11, ymm7, ymm9
    AVX2_FQMUL ymm11, ymm11, ymm10
    AVX2_FQMUL ymm12, ymm6, ymm8
    vpaddw ymm11, ymm11, ymm12

    # r1 = fqmul(a0, b1) + fqmul(a1, b0)
    AVX2_FQMUL ymm12, ymm6, ymm9
    AVX2_FQMUL ymm13, ymm7, ymm8
    vpaddw ymm12, ymm12, ymm13

    # Re-interleave (r0, r1) back to memory order
    vpunpcklqdq ymm4, ymm11, ymm12
    vpunpckhqdq ymm5, ymm11, ymm12
    vpshufb ymm4, ymm4, ymm3
    vpshufb ymm5, ymm5, ymm3
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5

    inc ecx
    cmp ecx, 8
    jb .Lbma_loop

    vzeroupper
    ret

.global poly_basemul_montgomery
poly_basemul_montgomery:
    push rdi
    push rsi
    push rdx
    call cpuid_detect_isa
    pop rdx
    pop rsi
    pop rdi
    test eax, 4
    jnz poly_basemul_avx2
    jmp poly_basemul_scalar

# void poly_basemul_scalar(int16_t r[256] /*rdi*/, const int16_t a[256] /*rsi*/, const int16_t b[256] /*rdx*/)
.global poly_basemul_scalar
poly_basemul_scalar:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                # r
    mov r13, rsi                # a
    mov r14, rdx                # b
    lea r15, [rip + ntt_zetas + 128]    # &zetas[64]
    xor ebx, ebx                # i = 0..63

.Lbm_loop:
    cmp ebx, 64
    jae .Lbm_done
    movsx ebp, word ptr [r15 + rbx*2]   # +zeta
    mov ecx, ebx
    shl ecx, 2                          # idx = 4*i

    # --- Half 0: (a[idx], a[idx+1]) * (b[idx], b[idx+1]) mod (X^2 - zeta) ---
    movsx r8d, word ptr [r13 + rcx*2]       # a0
    movsx r9d, word ptr [r13 + rcx*2 + 2]   # a1
    movsx r10d, word ptr [r14 + rcx*2]      # b0
    movsx r11d, word ptr [r14 + rcx*2 + 2]  # b1

    # r0 = fqmul(fqmul(a1, b1), +zeta) + fqmul(a0, b0)
    mov eax, r9d
    imul eax, r11d
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    imul eax, ebp
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    push rax                    # save fqmul(fqmul(a1,b1), +z)

    mov eax, r8d
    imul eax, r10d
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    pop rdx
    add eax, edx
    mov word ptr [r12 + rcx*2], ax

    # r1 = fqmul(a0, b1) + fqmul(a1, b0)
    mov eax, r8d
    imul eax, r11d
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    push rax

    mov eax, r9d
    imul eax, r10d
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    pop rdx
    add eax, edx
    mov word ptr [r12 + rcx*2 + 2], ax

    # --- Half 1: indices idx+2, idx+3 with -zeta ---
    neg ebp
    add ecx, 2
    movsx r8d, word ptr [r13 + rcx*2]
    movsx r9d, word ptr [r13 + rcx*2 + 2]
    movsx r10d, word ptr [r14 + rcx*2]
    movsx r11d, word ptr [r14 + rcx*2 + 2]

    mov eax, r9d
    imul eax, r11d
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    imul eax, ebp
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    push rax

    mov eax, r8d
    imul eax, r10d
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    pop rdx
    add eax, edx
    mov word ptr [r12 + rcx*2], ax

    mov eax, r8d
    imul eax, r11d
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    push rax

    mov eax, r9d
    imul eax, r10d
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    pop rdx
    add eax, edx
    mov word ptr [r12 + rcx*2 + 2], ax

    inc ebx
    jmp .Lbm_loop

.Lbm_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# void poly_reduce_avx2(int16_t r[256] /*rdi*/) — 16-lane AVX2 Barrett reduce (bit-exact!)
.global poly_reduce_avx2
poly_reduce_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm2, ymmword ptr [rip + vec_v]
    vmovdqa ymm3, ymmword ptr [rip + vec_512]
    xor ecx, ecx
.Lpra_loop:
    vmovdqu ymm4, ymmword ptr [rdi + rcx]
    vpmulhw ymm5, ymm4, ymm2
    vpaddw  ymm5, ymm5, ymm3
    vpsraw  ymm5, ymm5, 10
    vpmullw ymm5, ymm5, ymm0
    vpsubw  ymm4, ymm4, ymm5
    vmovdqu ymmword ptr [rdi + rcx], ymm4
    add ecx, 32
    cmp ecx, 512
    jb .Lpra_loop
    vzeroupper
    ret

# void poly_reduce(int16_t r[256] /*rdi*/) — CPUID-dispatched Barrett reduce
.global poly_reduce
poly_reduce:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz poly_reduce_avx2
    jmp poly_reduce_scalar

.global poly_reduce_scalar
poly_reduce_scalar:
    xor ecx, ecx
.Lpr_loop:
    cmp ecx, 256
    jae .Lpr_done
    movsx r8d, word ptr [rdi + rcx*2]
    imul eax, r8d, 20159
    sar eax, 16
    add eax, 512
    sar eax, 10
    imul eax, eax, 3329
    sub r8d, eax
    mov word ptr [rdi + rcx*2], r8w
    inc ecx
    jmp .Lpr_loop
.Lpr_done:
    ret

# void poly_tomont_avx2(int16_t r[256] /*rdi*/) — 16-lane AVX2 multiply by R^2 mod Q = 1353
.global poly_tomont_avx2
poly_tomont_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_qinv]
    vmovdqa ymm2, ymmword ptr [rip + vec_r2]
    xor ecx, ecx
.Lptma_loop:
    vmovdqu ymm4, ymmword ptr [rdi + rcx]
    vpmullw ymm5, ymm4, ymm2
    vpmulhw ymm6, ymm4, ymm2
    vpmullw ymm5, ymm5, ymm1
    vpmulhw ymm5, ymm5, ymm0
    vpsubw  ymm4, ymm6, ymm5
    vmovdqu ymmword ptr [rdi + rcx], ymm4
    add ecx, 32
    cmp ecx, 512
    jb .Lptma_loop
    vzeroupper
    ret

# void poly_tomont(int16_t r[256] /*rdi*/) — CPUID-dispatched Montgomery R^2 scale
.global poly_tomont
poly_tomont:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz poly_tomont_avx2
    jmp poly_tomont_scalar

.global poly_tomont_scalar
poly_tomont_scalar:
    xor ecx, ecx
.Lptm_loop:
    cmp ecx, 256
    jae .Lptm_done
    movsx eax, word ptr [rdi + rcx*2]
    imul eax, eax, 1353
    movsx edx, ax
    imul edx, edx, -3327
    movsx edx, dx
    imul edx, edx, 3329
    sub eax, edx
    sar eax, 16
    mov word ptr [rdi + rcx*2], ax
    inc ecx
    jmp .Lptm_loop
.Lptm_done:
    ret

.global poly_add_avx2
poly_add_avx2:
    xor ecx, ecx
.Lpaa_loop:
    vmovdqu ymm4, ymmword ptr [rsi + rcx]
    vmovdqu ymm5, ymmword ptr [rdx + rcx]
    vpaddw  ymm4, ymm4, ymm5
    vmovdqu ymmword ptr [rdi + rcx], ymm4
    add ecx, 32
    cmp ecx, 512
    jb .Lpaa_loop
    vzeroupper
    ret

# void poly_add(int16_t r[256] /*rdi*/, const int16_t a[256] /*rsi*/, const int16_t b[256] /*rdx*/)
.global poly_add
poly_add:
    push rdi
    push rsi
    push rdx
    call cpuid_detect_isa
    pop rdx
    pop rsi
    pop rdi
    test eax, 4
    jnz poly_add_avx2
    jmp poly_add_scalar

.global poly_add_scalar
poly_add_scalar:
    xor ecx, ecx
.Lpa_loop:
    cmp ecx, 256
    jae .Lpa_done
    mov ax, word ptr [rsi + rcx*2]
    add ax, word ptr [rdx + rcx*2]
    mov word ptr [rdi + rcx*2], ax
    inc ecx
    jmp .Lpa_loop
.Lpa_done:
    ret

.global poly_sub_avx2
poly_sub_avx2:
    xor ecx, ecx
.Lpsa_loop:
    vmovdqu ymm4, ymmword ptr [rsi + rcx]
    vmovdqu ymm5, ymmword ptr [rdx + rcx]
    vpsubw  ymm4, ymm4, ymm5
    vmovdqu ymmword ptr [rdi + rcx], ymm4
    add ecx, 32
    cmp ecx, 512
    jb .Lpsa_loop
    vzeroupper
    ret

# void poly_sub(int16_t r[256] /*rdi*/, const int16_t a[256] /*rsi*/, const int16_t b[256] /*rdx*/)
.global poly_sub
poly_sub:
    push rdi
    push rsi
    push rdx
    call cpuid_detect_isa
    pop rdx
    pop rsi
    pop rdi
    test eax, 4
    jnz poly_sub_avx2
    jmp poly_sub_scalar

.global poly_sub_scalar
poly_sub_scalar:
    xor ecx, ecx
.Lps_loop:
    cmp ecx, 256
    jae .Lps_done
    mov ax, word ptr [rsi + rcx*2]
    sub ax, word ptr [rdx + rcx*2]
    mov word ptr [rdi + rcx*2], ax
    inc ecx
    jmp .Lps_loop
.Lps_done:
    ret

.section .note.GNU-stack,"",@progbits
