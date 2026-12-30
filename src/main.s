.intel_syntax noprefix

# ==============================================================================
# src/main.s — LATTICE-ASM Zero-Libc Post-Quantum CLI Entrypoint (_start)
# ==============================================================================
# Commands:
#   ./lattice keygen <ek_out> <dk_out>         Generate live ML-KEM-768 keypair
#   ./lattice encaps <ek_in> <ct_out> <ss_out> Encapsulate shared secret (s7.2 checked)
#   ./lattice decaps <dk_in> <ct_in> <ss_out>  Constant-time FO decapsulation
#   ./lattice kat                              Verify official NIST FIPS 203 KAT
#   ./lattice chaos | selftest                 Run all 10 live verification checks
#   ./lattice bench                            Scalar vs 256-Bit AVX2 NTT & ML-KEM bench
#   ./lattice dudect                           Hardware RDTSC Welch's t-test audit
#   ./lattice cpuid                            Display CPUID + XGETBV ISA dispatch
#   ./lattice help                             Show usage
# ==============================================================================

.section .rodata
cmd_keygen:    .asciz "keygen"
cmd_encaps:    .asciz "encaps"
cmd_decaps:    .asciz "decaps"
cmd_kat:       .asciz "kat"
cmd_chaos:     .asciz "chaos"
cmd_selftest:  .asciz "selftest"
cmd_bench:     .asciz "bench"
cmd_dudect:    .asciz "dudect"
cmd_cpuid:     .asciz "cpuid"
cmd_help:      .asciz "help"
cmd_h:         .asciz "-h"
cmd_help2:     .asciz "--help"

msg_usage:
    .ascii "LATTICE-ASM v1.0.0 — 100% Pure x86-64 Assembly NIST FIPS 203 ML-KEM-768 + 256-Bit AVX2 NTT\n"
    .ascii "Author: Jacob William Dishongh (@jdishongh3) | Zero libc | Static ELF64 | Constant-Time FO\n\n"
    .ascii "Usage:\n"
    .ascii "  ./lattice keygen <ek_out> <dk_out>          Generate ML-KEM-768 keypair (1184B ek, 2400B dk)\n"
    .ascii "  ./lattice encaps <ek_in> <ct_out> <ss_out>  Encapsulate to ek (1088B ct, 32B ss, FIPS 203 s7.2)\n"
    .ascii "  ./lattice decaps <dk_in> <ct_in> <ss_out>   Constant-time FO decapsulation (32B ss)\n"
    .ascii "  ./lattice kat                               Verify NIST FIPS 203 KAT (OpenSSL/Go bit-exact)\n"
    .ascii "  ./lattice chaos                             Run all 10 live verification scenarios (LAT-01..10)\n"
    .ascii "  ./lattice bench                             Benchmark Scalar vs 256-Bit AVX2 NTT & ML-KEM-768\n"
    .ascii "  ./lattice dudect                            Hardware RDTSC Welch's t-test side-channel audit\n"
    .ascii "  ./lattice cpuid                             Inspect CPUID + XGETBV AVX2 ISA dispatch\n"
    .asciz "  ./lattice help                              Show this help\n"

msg_err_args:  .asciz "ERROR: Invalid argument count. Run './lattice help'.\n"
msg_err_cmd:   .asciz "ERROR: Unknown command. Run './lattice help'.\n"
msg_err_io:    .asciz "ERROR: File I/O or ML-KEM-768 validation failed.\n"
msg_ok_kg:     .asciz "OK: ML-KEM-768 keypair generated (1184B ek, 2400B dk, mode 0600).\n"
msg_ok_en:     .asciz "OK: ML-KEM-768 encapsulation complete (1088B ct, 32B ss).\n"
msg_ok_de:     .asciz "OK: ML-KEM-768 constant-time FO decapsulation complete (32B ss).\n"

.section .bss
.balign 64
cli_ek:  .skip 1184
cli_ct:  .skip 1088
.balign 4096
cli_secret_vault:
cli_dk:  .skip 2400
cli_ss:  .skip 32
         .skip (4096 - 2432)    # dedicated 4096B page for madvise(MADV_DONTDUMP) + mlock!

.section .text

# Harden process & secret key page: PR_SET_DUMPABLE=0, MADV_DONTDUMP, best-effort mlock
harden_process_vault:
    sub rsp, 8                  # 16-byte stack alignment
    mov edi, 4                  # PR_SET_DUMPABLE
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call sys_prctl
    lea rdi, [rip + cli_secret_vault]
    mov esi, 4096
    mov edx, 16                 # MADV_DONTDUMP
    call sys_madvise
    lea rdi, [rip + cli_secret_vault]
    mov esi, 4096
    call sys_mlock              # best-effort RAM pin (respects RLIMIT_MEMLOCK)
    add rsp, 8
    ret

# Zeroize full 4096B secret vault page, scrub vector regs, & release mlock
teardown_process_vault:
    sub rsp, 8
    lea rdi, [rip + cli_secret_vault]
    mov esi, 4096
    call ct_zeroize
    call ct_zeroize_regs
    lea rdi, [rip + cli_secret_vault]
    mov esi, 4096
    call sys_munlock
    add rsp, 8
    ret

.global _start
_start:
    mov r12, qword ptr [rsp + 0]    # argc
    lea r13, [rsp + 8]              # argv
    and rsp, -16                    # 16-byte stack alignment

    cmp r12, 2
    jb .Lrun_chaos                  # default command: chaos

    mov r14, qword ptr [r13 + 8]    # argv[1]

    mov rdi, r14
    lea rsi, [rip + cmd_keygen]
    call cstr_eq
    test eax, eax
    jnz .Ldo_keygen

    mov rdi, r14
    lea rsi, [rip + cmd_encaps]
    call cstr_eq
    test eax, eax
    jnz .Ldo_encaps

    mov rdi, r14
    lea rsi, [rip + cmd_decaps]
    call cstr_eq
    test eax, eax
    jnz .Ldo_decaps

    mov rdi, r14
    lea rsi, [rip + cmd_kat]
    call cstr_eq
    test eax, eax
    jnz .Lrun_kat

    mov rdi, r14
    lea rsi, [rip + cmd_chaos]
    call cstr_eq
    test eax, eax
    jnz .Lrun_chaos

    mov rdi, r14
    lea rsi, [rip + cmd_selftest]
    call cstr_eq
    test eax, eax
    jnz .Lrun_chaos

    mov rdi, r14
    lea rsi, [rip + cmd_bench]
    call cstr_eq
    test eax, eax
    jnz .Lrun_bench

    mov rdi, r14
    lea rsi, [rip + cmd_dudect]
    call cstr_eq
    test eax, eax
    jnz .Lrun_dudect

    mov rdi, r14
    lea rsi, [rip + cmd_cpuid]
    call cstr_eq
    test eax, eax
    jnz .Lrun_cpuid

    mov rdi, r14
    lea rsi, [rip + cmd_help]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    mov rdi, r14
    lea rsi, [rip + cmd_h]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    mov rdi, r14
    lea rsi, [rip + cmd_help2]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    # Fail-closed on unknown subcommands (exit 2, stderr!)
    lea rdi, [rip + msg_err_cmd]
    call print_cstr_stderr
    mov edi, 2
    call sys_exit_group

.Lshow_help:
    lea rdi, [rip + msg_usage]
    call print_cstr
    xor edi, edi
    call sys_exit_group

.Ldo_keygen:
    cmp r12, 4
    jne .Lerr_args
    # Reject colliding output paths (ek_out == dk_out would silently destroy ek!)
    mov rdi, qword ptr [r13 + 16]
    mov rsi, qword ptr [r13 + 24]
    call cstr_eq
    test eax, eax
    jnz .Lerr_args
    call harden_process_vault
    lea rdi, [rip + cli_ek]
    lea rsi, [rip + cli_dk]
    call mlkem768_keygen
    test eax, eax
    jnz .Lerr_io
    mov rdi, qword ptr [r13 + 16]   # ek_out
    lea rsi, [rip + cli_ek]
    mov edx, 1184
    call write_exact_file
    test eax, eax
    jnz .Lerr_io
    mov rdi, qword ptr [r13 + 24]   # dk_out
    lea rsi, [rip + cli_dk]
    mov edx, 2400
    call write_exact_file
    test eax, eax
    jnz .Lerr_io
    call teardown_process_vault
    lea rdi, [rip + msg_ok_kg]
    call print_cstr
    xor edi, edi
    call sys_exit_group

.Ldo_encaps:
    cmp r12, 5
    jne .Lerr_args
    # Reject colliding output paths (ct_out == ss_out would silently destroy ct!)
    mov rdi, qword ptr [r13 + 24]
    mov rsi, qword ptr [r13 + 32]
    call cstr_eq
    test eax, eax
    jnz .Lerr_args
    call harden_process_vault
    mov rdi, qword ptr [r13 + 16]   # ek_in
    lea rsi, [rip + cli_ek]
    mov edx, 1184
    call read_exact_file
    test eax, eax
    jnz .Lerr_io
    lea rdi, [rip + cli_ct]
    lea rsi, [rip + cli_ss]
    lea rdx, [rip + cli_ek]
    call mlkem768_encaps
    test eax, eax
    jnz .Lerr_io
    mov rdi, qword ptr [r13 + 24]   # ct_out
    lea rsi, [rip + cli_ct]
    mov edx, 1088
    call write_exact_file
    test eax, eax
    jnz .Lerr_io
    mov rdi, qword ptr [r13 + 32]   # ss_out
    lea rsi, [rip + cli_ss]
    mov edx, 32
    call write_exact_file
    test eax, eax
    jnz .Lerr_io
    call teardown_process_vault
    lea rdi, [rip + msg_ok_en]
    call print_cstr
    xor edi, edi
    call sys_exit_group

.Ldo_decaps:
    cmp r12, 5
    jne .Lerr_args
    call harden_process_vault
    mov rdi, qword ptr [r13 + 16]   # dk_in
    lea rsi, [rip + cli_dk]
    mov edx, 2400
    call read_exact_file
    test eax, eax
    jnz .Lerr_io
    # Mandatory NIST FIPS 203 §7.3 Decapsulation Key Validation (H(ek)==h & coeffs < 3329)
    lea rdi, [rip + cli_dk]
    call mlkem768_check_dk
    test eax, eax
    jnz .Lerr_io
    mov rdi, qword ptr [r13 + 24]   # ct_in
    lea rsi, [rip + cli_ct]
    mov edx, 1088
    call read_exact_file
    test eax, eax
    jnz .Lerr_io
    lea rdi, [rip + cli_ss]
    lea rsi, [rip + cli_ct]
    lea rdx, [rip + cli_dk]
    call mlkem768_decaps
    mov rdi, qword ptr [r13 + 32]   # ss_out
    lea rsi, [rip + cli_ss]
    mov edx, 32
    call write_exact_file
    test eax, eax
    jnz .Lerr_io
    call teardown_process_vault
    lea rdi, [rip + msg_ok_de]
    call print_cstr
    xor edi, edi
    call sys_exit_group

.Lrun_kat:
    mov edi, 1
    call lattice_run_kat
    mov rdi, rax
    call sys_exit_group

.Lrun_chaos:
    call lattice_run_chaos
    mov rdi, rax
    call sys_exit_group

.Lrun_bench:
    call lattice_run_bench
    mov rdi, rax
    call sys_exit_group

.Lrun_dudect:
    mov edi, 1
    call lattice_run_dudect
    xor edi, edi
    cmp rax, 450
    setae dil
    call sys_exit_group

.Lrun_cpuid:
    call lattice_print_cpuid
    xor edi, edi
    call sys_exit_group

.Lerr_args:
    lea rdi, [rip + msg_err_args]
    call print_cstr_stderr
    mov edi, 2
    call sys_exit_group

.Lerr_io:
    call teardown_process_vault
    lea rdi, [rip + msg_err_io]
    call print_cstr_stderr
    mov edi, 1
    call sys_exit_group

.section .note.GNU-stack,"",@progbits
