.intel_syntax noprefix

# ==============================================================================
# src/sys.s — Zero-Libc Linux x86-64 Syscall ABI, Constant-Time Primitives,
#             RAM Vault Syscalls (mlock/madvise/prctl), CPUID & I/O
# ==============================================================================

.section .rodata
hex_digits: .ascii "0123456789abcdef"
s_dot:      .asciz "."
s_zero:     .asciz "0"

.section .bss
.balign 4
g_isa_cache: .skip 4            # bit 31 = initialized sentinel; bits 0..2 = SSE2/SSE4.2/AVX2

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

.global sys_fstat
sys_fstat:
    mov eax, 5                  # SYS_fstat (5)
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

.global sys_ftruncate
sys_ftruncate:
    mov eax, 77                 # SYS_ftruncate (77)
    syscall
    ret

.global sys_fchmod
sys_fchmod:
    mov eax, 91                 # SYS_fchmod (91)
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
    sub rsp, 8                  # 2 pushes + 8 -> 16-byte aligned before call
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
    add rsp, 8
    pop r12
    pop rbx
    ret
.Lgr_err:
    mov eax, -1
    add rsp, 8
    pop r12
    pop rbx
    ret

# ==============================================================================
# int read_exact_file(const char *path /*rdi*/, uint8_t *buf /*rsi*/, size_t n /*rdx*/)
# Strictly enforces exact byte length (rejects truncated & oversized files),
# opens with O_CLOEXEC, and zeroizes buf on partial/oversized read error!
# ==============================================================================
.global read_exact_file
read_exact_file:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                  # 6 pushes + 8 = 56 -> 16-byte aligned; [rsp] = 1B EOF probe
    mov r14, rdi                # path
    mov r12, rsi                # cursor
    mov r15, rsi                # orig buf (for error zeroization)
    mov r13, rdx                # remaining
    mov rbp, rdx                # orig len (for error zeroization)

    mov rdi, -100               # AT_FDCWD
    mov rsi, r14
    mov edx, 0x80000            # O_RDONLY | O_CLOEXEC
    xor ecx, ecx
    call sys_openat
    test rax, rax
    js .Lref_err
    mov rbx, rax                # fd

.Lref_loop:
    test r13, r13
    jz .Lref_eof_chk
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call sys_read
    cmp rax, -4                 # -EINTR
    je .Lref_loop
    test rax, rax
    jle .Lref_close_err
    add r12, rax
    sub r13, rax
    jmp .Lref_loop

.Lref_eof_chk:
    # Verify exact EOF (no trailing bytes beyond n, enforcing FIPS 203 s7.2/s7.3 exact sizes!)
    mov rdi, rbx
    mov rsi, rsp
    mov edx, 1
    call sys_read
    cmp rax, -4                 # -EINTR
    je .Lref_eof_chk
    mov byte ptr [rsp], 0       # scrub 1B probe
    test rax, rax
    jnz .Lref_close_err         # >0: oversized trailing data; <0: I/O error

.Lref_ok:
    mov rdi, rbx
    call sys_close
    xor eax, eax
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.Lref_close_err:
    mov rdi, rbx
    call sys_close
    mov rdi, r15
    mov rsi, rbp
    call ct_zeroize             # wipe any partial secret bytes on error!
.Lref_err:
    mov eax, -1
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# int write_exact_file(const char *path /*rdi*/, const uint8_t *buf /*rsi*/, size_t n /*rdx*/)
# Hardened secret-safe write:
#   - O_NOFOLLOW | O_CLOEXEC (blocks symlink clobber attacks)
#   - fstat + fchmod(fd, 0600) on regular files (hardens pre-existing 0644 files!)
#   - ftruncate(fd, 0) on mid-write failure (no partial key files left on disk!)
#   - checks sys_close return for delayed flush / ENOSPC errors
# ==============================================================================
.global write_exact_file
write_exact_file:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 152                # 4 pushes + 152 = 184 -> 16-byte aligned; [rsp+0..143]=struct stat
    mov r14, rdi                # path
    mov r12, rsi                # buf
    mov r13, rdx                # remaining

    mov rdi, -100               # AT_FDCWD
    mov rsi, r14
    mov edx, 0xA0241            # O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC
    mov ecx, 0600               # mode 0600 on creation
    call sys_openat
    test rax, rax
    js .Lwef_err
    mov rbx, rax                # fd

    # Enforce mode 0600 even if overwriting a pre-existing regular file (e.g. 0644)!
    mov rdi, rbx
    mov rsi, rsp
    call sys_fstat
    test rax, rax
    js .Lwef_close_err
    mov eax, dword ptr [rsp + 24]   # st_mode (Linux x86-64 offset 24)
    and eax, 0xF000                 # S_IFMT
    cmp eax, 0x8000                 # S_IFREG
    jne .Lwef_loop                  # allow non-regular targets like /dev/null
    mov rdi, rbx
    mov esi, 0600
    call sys_fchmod
    test rax, rax
    js .Lwef_close_err              # fail-closed if regular file cannot be restricted to 0600!

.Lwef_loop:
    test r13, r13
    jz .Lwef_ok
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call sys_write
    cmp rax, -4                 # -EINTR
    je .Lwef_loop
    test rax, rax
    jle .Lwef_close_err
    add r12, rax
    sub r13, rax
    jmp .Lwef_loop

.Lwef_ok:
    mov rdi, rbx
    call sys_close
    test rax, rax               # check delayed flush / ENOSPC on close
    js .Lwef_err
    xor eax, eax
    add rsp, 152
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.Lwef_close_err:
    mov rdi, rbx
    xor esi, esi
    call sys_ftruncate          # best-effort wipe partial write on disk
    mov rdi, rbx
    call sys_close
.Lwef_err:
    mov eax, -1
    add rsp, 152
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
    cld
    xor eax, eax
    mov rcx, rsi
    rep stosb
    mfence
    ret

# void ct_zeroize_regs(void) — Scrubs all 16 SSE2/XMM vector registers (low 128b of YMM0..15)
.global ct_zeroize_regs
ct_zeroize_regs:
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm4, xmm4
    pxor xmm5, xmm5
    pxor xmm6, xmm6
    pxor xmm7, xmm7
    pxor xmm8, xmm8
    pxor xmm9, xmm9
    pxor xmm10, xmm10
    pxor xmm11, xmm11
    pxor xmm12, xmm12
    pxor xmm13, xmm13
    pxor xmm14, xmm14
    pxor xmm15, xmm15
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
    mov eax, dword ptr [rip + g_isa_cache]
    test eax, eax
    js .Lcp_cached
    push rbx
    xor r8d, r8d
    xor eax, eax
    cpuid
    mov r9d, eax
    cmp r9d, 1
    jb .Lcp_store
    mov eax, 1
    xor ecx, ecx
    cpuid
    test edx, (1 << 26)
    jz .Lcp_sse42
    or r8d, 1
.Lcp_sse42:
    mov r10d, ecx
    test r10d, (1 << 20)
    jz .Lcp_avx2
    test r10d, (1 << 23)
    jz .Lcp_avx2
    or r8d, 2
.Lcp_avx2:
    cmp r9d, 7
    jb .Lcp_store
    test r10d, (1 << 27)        # OSXSAVE
    jz .Lcp_store
    test r10d, (1 << 28)        # AVX
    jz .Lcp_store
    xor ecx, ecx
    xgetbv
    and eax, 6                  # XMM + YMM enabled by OS
    cmp eax, 6
    jne .Lcp_store
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, (1 << 5)          # AVX2
    jz .Lcp_store
    or r8d, 4
.Lcp_store:
    mov eax, r8d
    or eax, 0x80000000
    mov dword ptr [rip + g_isa_cache], eax
    mov eax, r8d
    pop rbx
    ret
.Lcp_cached:
    and eax, 0x7FFFFFFF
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

# int write_all_fd(int fd /*edi*/, const uint8_t *buf /*rsi*/, size_t len /*rdx*/)
.global write_all_fd
write_all_fd:
    push rbx
    push r12
    push r13
    mov ebx, edi
    mov r12, rsi
    mov r13, rdx
.Lwaf_loop:
    test r13, r13
    jz .Lwaf_ok
    mov edi, ebx
    mov rsi, r12
    mov rdx, r13
    call sys_write
    cmp rax, -4                 # -EINTR
    je .Lwaf_loop
    test rax, rax
    jle .Lwaf_err
    add r12, rax
    sub r13, rax
    jmp .Lwaf_loop
.Lwaf_ok:
    xor eax, eax
    pop r13
    pop r12
    pop rbx
    ret
.Lwaf_err:
    mov eax, -1
    pop r13
    pop r12
    pop rbx
    ret

.global print_cstr
print_cstr:
    push rdi
    call cstr_len
    pop rsi
    mov rdx, rax
    mov edi, 1
    jmp write_all_fd

.global print_cstr_stderr
print_cstr_stderr:
    push rdi
    call cstr_len
    pop rsi
    mov rdx, rax
    mov edi, 2
    jmp write_all_fd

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
    call write_all_fd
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
    call write_all_fd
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
# Buffered 64-char chunks (32 bytes per write_all_fd) instead of 1 syscall/byte.
.global print_hex_bytes
print_hex_bytes:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 72                 # 4 pushes + 72 = 104 -> 16-byte aligned; [rsp+0..63] hex buf
    mov r12, rdi
    mov r13, rsi
    xor ebx, ebx
    lea r14, [rip + hex_digits]
.Lphb_chunk:
    cmp rbx, r13
    jae .Lphb_done
    xor ecx, ecx                # chunk byte count (up to 32)
.Lphb_fmt:
    cmp ecx, 32
    jae .Lphb_flush
    lea r8, [rbx + rcx]
    cmp r8, r13
    jae .Lphb_flush
    movzx eax, byte ptr [r12 + r8]
    mov edx, eax
    shr edx, 4
    mov r9b, byte ptr [r14 + rdx]
    mov byte ptr [rsp + rcx*2], r9b
    and eax, 0xF
    mov r9b, byte ptr [r14 + rax]
    mov byte ptr [rsp + rcx*2 + 1], r9b
    inc ecx
    jmp .Lphb_fmt
.Lphb_flush:
    add rbx, rcx
    lea rdx, [rcx*2]
    mov edi, 1
    mov rsi, rsp
    call write_all_fd
    jmp .Lphb_chunk
.Lphb_done:
    add rsp, 72
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
