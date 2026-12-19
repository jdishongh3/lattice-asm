.intel_syntax noprefix

# ==============================================================================
# src/sys.s — Zero-Libc Linux x86-64 Syscall ABI, Constant-Time Primitives,
#             RAM Vault Syscalls (mlock/madvise/prctl), CPUID & I/O
# ==============================================================================

.section .rodata
hex_digits: .ascii "0123456789abcdef"
s_dot:      .asciz "."
s_zero:     .asciz "0"

.section .text

.global sys_read
sys_read:
    xor eax, eax                # SYS_read (0)
    syscall
    ret

.global sys_write
sys_write:
    mov eax, 1                  # SYS_write (1)
    syscall
    ret

.global sys_close
sys_close:
    mov eax, 3                  # SYS_close (3)
    syscall
    ret

.global sys_mmap
sys_mmap:
    mov eax, 9                  # SYS_mmap (9)
    mov r10, rcx
    syscall
    ret

.global sys_munmap
sys_munmap:
    mov eax, 11                 # SYS_munmap (11)
    syscall
    ret

.global sys_madvise
sys_madvise:
    mov eax, 28                 # SYS_madvise (28)
    syscall
    ret

.global sys_mlock
sys_mlock:
    mov eax, 149                # SYS_mlock (149)
    syscall
    ret

.global sys_munlock
sys_munlock:
    mov eax, 150                # SYS_munlock (150)
    syscall
    ret

.global sys_prctl
sys_prctl:
    mov eax, 157                # SYS_prctl (157)
    mov r10, rcx
    syscall
    ret

.global sys_clock_gettime
sys_clock_gettime:
    mov eax, 228                # SYS_clock_gettime (228)
    syscall
    ret

.global sys_exit_group
sys_exit_group:
    mov eax, 231                # SYS_exit_group (231)
    syscall
    ud2

.global sys_openat
sys_openat:
    mov eax, 257                # SYS_openat (257)
    mov r10, rcx
    syscall
    ret

.global sys_getrandom
sys_getrandom:
    mov eax, 318                # SYS_getrandom (318)
    syscall
    ret

# ==============================================================================
# int getrandom_full(uint8_t *buf /*rdi*/, size_t len /*rsi*/)
# Fills buf with OS CSPRNG entropy via SYS_getrandom, retrying partial/EINTR.
# ==============================================================================
.global getrandom_full
getrandom_full:
    push rbx
    push r12
    mov rbx, rdi
    mov r12, rsi
.Lgr_loop:
    test r12, r12
    jz .Lgr_ok
    mov rdi, rbx
    mov rsi, r12
    xor edx, edx                # flags = 0
    call sys_getrandom
    cmp rax, -4                 # -EINTR
    je .Lgr_loop
    test rax, rax
    jle .Lgr_err
    add rbx, rax
    sub r12, rax
    jmp .Lgr_loop
.Lgr_ok:
    xor eax, eax
    pop r12
    pop rbx
    ret
.Lgr_err:
    mov eax, -1
    pop r12
    pop rbx
    ret

# ==============================================================================
# int read_exact_file(const char *path /*rdi*/, uint8_t *buf /*rsi*/, size_t n /*rdx*/)
# ==============================================================================
.global read_exact_file
read_exact_file:
    push rbx
    push r12
    push r13
    push r14
    mov r14, rdi                # path
    mov r12, rsi                # buf
    mov r13, rdx                # remaining

    mov rdi, -100               # AT_FDCWD
    mov rsi, r14
    xor edx, edx                # O_RDONLY
    xor ecx, ecx
    call sys_openat
    test rax, rax
    js .Lref_err
    mov rbx, rax                # fd

.Lref_loop:
    test r13, r13
    jz .Lref_ok
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call sys_read
    cmp rax, -4
    je .Lref_loop
    test rax, rax
    jle .Lref_close_err
    add r12, rax
    sub r13, rax
    jmp .Lref_loop

.Lref_ok:
    mov rdi, rbx
    call sys_close
    xor eax, eax
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.Lref_close_err:
    mov rdi, rbx
    call sys_close
.Lref_err:
    mov eax, -1
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# int write_exact_file(const char *path /*rdi*/, const uint8_t *buf /*rsi*/, size_t n /*rdx*/)
# Creates/truncates with mode 0600 (owner rw only) for safe key material writes.
# ==============================================================================
.global write_exact_file
write_exact_file:
    push rbx
    push r12
    push r13
    push r14
    mov r14, rdi                # path
    mov r12, rsi                # buf
    mov r13, rdx                # remaining

    mov rdi, -100               # AT_FDCWD
    mov rsi, r14
    mov edx, 0x241              # O_WRONLY (1) | O_CREAT (0x40) | O_TRUNC (0x200)
    mov ecx, 0600               # mode 0600
    call sys_openat
    test rax, rax
    js .Lwef_err
    mov rbx, rax                # fd

.Lwef_loop:
    test r13, r13
    jz .Lwef_ok
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call sys_write
    cmp rax, -4
    je .Lwef_loop
    test rax, rax
    jle .Lwef_close_err
    add r12, rax
    sub r13, rax
    jmp .Lwef_loop

.Lwef_ok:
    mov rdi, rbx
    call sys_close
    xor eax, eax
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.Lwef_close_err:
    mov rdi, rbx
    call sys_close
.Lwef_err:
    mov eax, -1
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# Constant-Time Cryptographic Hygiene Primitives (ZERO Secret Branches!)
# ==============================================================================

# void ct_zeroize(void *buf /*rdi*/, size_t len /*rsi*/)
.global ct_zeroize
ct_zeroize:
    xor eax, eax
    mov rcx, rsi
    rep stosb
    mfence
    ret

# uint8_t ct_mem_eq_mask(const uint8_t *a /*rdi*/, const uint8_t *b /*rsi*/, size_t len /*rdx*/)
# Returns 0xFF if a[0..len-1] == b[0..len-1], else 0x00. ZERO secret branches!
.global ct_mem_eq_mask
ct_mem_eq_mask:
    xor eax, eax                # diff accumulator
    xor rcx, rcx
.Lcteq_loop:
    cmp rcx, rdx
    jae .Lcteq_fin
    movzx r8d, byte ptr [rdi + rcx]
    movzx r9d, byte ptr [rsi + rcx]
    xor r8d, r9d
    or eax, r8d
    inc rcx
    jmp .Lcteq_loop
.Lcteq_fin:
    # diff == 0 -> (0 | -0) = 0 -> sar 63 = 0 -> not = -1 -> 0xFF
    # diff != 0 -> (d | -d) has bit 63 set -> sar 63 = -1 -> not = 0 -> 0x00
    mov rcx, rax
    neg rcx
    or rax, rcx
    sar rax, 63
    not rax
    and eax, 0xFF
    ret

# void ct_cmov_bytes(dst /*rdi*/, src_eq /*rsi*/, src_ne /*rdx*/, len /*rcx*/, uint8_t mask /*r8b*/)
# dst[i] = (src_eq[i] & mask) | (src_ne[i] & ~mask). ZERO secret branches!
.global ct_cmov_bytes
ct_cmov_bytes:
    movzx r8d, r8b              # mask (0xFF or 0x00)
    mov r9d, r8d
    not r9d
    and r9d, 0xFF               # ~mask
    xor r10, r10
.Lctcm_loop:
    cmp r10, rcx
    jae .Lctcm_done
    movzx eax, byte ptr [rsi + r10]
    and eax, r8d
    movzx r11d, byte ptr [rdx + r10]
    and r11d, r9d
    or eax, r11d
    mov byte ptr [rdi + r10], al
    inc r10
    jmp .Lctcm_loop
.Lctcm_done:
    ret

# ==============================================================================
# Hardware Timing & CPUID + XGETBV Feature Detection
# ==============================================================================

# uint64_t rdtsc_serialized(void)
.global rdtsc_serialized
rdtsc_serialized:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    lfence
    ret

# uint64_t cpuid_detect_isa(void)
#   bit 0 (0x01): SSE2
#   bit 1 (0x02): SSE4.2 + POPCNT
#   bit 2 (0x04): AVX2 (verified BOTH CPUID leaf 7 EBX.5 AND OS XGETBV YMM state!)
.global cpuid_detect_isa
cpuid_detect_isa:
    push rbx
    xor r8, r8
    xor eax, eax
    cpuid
    mov r9d, eax
    cmp r9d, 1
    jb .Lcp_done
    mov eax, 1
    xor ecx, ecx
    cpuid
    test edx, (1 << 26)
    jz .Lcp_sse42
    or r8, 1
.Lcp_sse42:
    mov r10d, ecx
    test r10d, (1 << 20)
    jz .Lcp_avx2
    test r10d, (1 << 23)
    jz .Lcp_avx2
    or r8, 2
.Lcp_avx2:
    cmp r9d, 7
    jb .Lcp_done
    test r10d, (1 << 27)        # OSXSAVE
    jz .Lcp_done
    test r10d, (1 << 28)        # AVX
    jz .Lcp_done
    xor ecx, ecx
    xgetbv
    and eax, 6                  # XMM + YMM enabled by OS
    cmp eax, 6
    jne .Lcp_done
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, (1 << 5)          # AVX2
    jz .Lcp_done
    or r8, 4
.Lcp_done:
    mov rax, r8
    pop rbx
    ret

# ==============================================================================
# String & Formatting Helpers
# ==============================================================================

.global cstr_len
cstr_len:
    xor rax, rax
.Lcsl_loop:
    cmp byte ptr [rdi + rax], 0
    je .Lcsl_done
    inc rax
    jmp .Lcsl_loop
.Lcsl_done:
    ret

.global cstr_eq
cstr_eq:
    xor rcx, rcx
.Lcse_loop:
    mov al, byte ptr [rdi + rcx]
    mov dl, byte ptr [rsi + rcx]
    cmp al, dl
    jne .Lcse_no
    test al, al
    jz .Lcse_yes
    inc rcx
    jmp .Lcse_loop
.Lcse_yes:
    mov eax, 1
    ret
.Lcse_no:
    xor eax, eax
    ret

.global print_cstr
print_cstr:
    push rdi
    call cstr_len
    pop rsi
    mov rdx, rax
    mov edi, 1
    jmp sys_write

.global print_u64
print_u64:
    sub rsp, 40
    mov rax, rdi
    lea r8, [rsp + 31]
    xor ecx, ecx
    mov r9, 10
    test rax, rax
    jnz .Lpu_loop
    mov byte ptr [r8], '0'
    mov rsi, r8
    mov edx, 1
    mov edi, 1
    call sys_write
    add rsp, 40
    ret
.Lpu_loop:
    test rax, rax
    jz .Lpu_emit
    xor edx, edx
    div r9
    add dl, '0'
    dec r8
    mov byte ptr [r8], dl
    inc rcx
    jmp .Lpu_loop
.Lpu_emit:
    mov rsi, r8
    mov rdx, rcx
    mov edi, 1
    call sys_write
    add rsp, 40
    ret

# void print_fixed2(uint64_t val_x100) -> prints "X.YY"
.global print_fixed2
print_fixed2:
    push rbx
    mov rax, rdi
    xor edx, edx
    mov ecx, 100
    div rcx
    mov rbx, rdx
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_dot]
    call print_cstr
    cmp rbx, 10
    jae .Lpf_f
    lea rdi, [rip + s_zero]
    call print_cstr
.Lpf_f:
    mov rdi, rbx
    call print_u64
    pop rbx
    ret

# void print_hex_bytes(const uint8_t *buf /*rdi*/, size_t len /*rsi*/)
.global print_hex_bytes
print_hex_bytes:
    push rbx
    push r12
    push r13
    sub rsp, 16
    mov r12, rdi
    mov r13, rsi
    xor ebx, ebx
.Lphb_loop:
    cmp rbx, r13
    jae .Lphb_done
    movzx eax, byte ptr [r12 + rbx]
    lea r8, [rip + hex_digits]
    mov ecx, eax
    shr ecx, 4
    mov dl, byte ptr [r8 + rcx]
    mov byte ptr [rsp + 0], dl
    and eax, 0xF
    mov dl, byte ptr [r8 + rax]
    mov byte ptr [rsp + 1], dl
    mov edi, 1
    mov rsi, rsp
    mov edx, 2
    call sys_write
    inc rbx
    jmp .Lphb_loop
.Lphb_done:
    add rsp, 16
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
