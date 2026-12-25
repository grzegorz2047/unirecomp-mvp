    .intel_syntax noprefix
    .section .rodata
msg:
    .ascii "UniRecomp Linux-ELF folder payload OK\n"
.set msg_len, . - msg

    .text
    .global _start
_start:
    # Deterministic arithmetic checksum loop
    xor     eax, eax
    mov     ecx, 1
.sum_loop:
    cmp     ecx, 11
    jae     .done_sum
    add     eax, ecx
    inc     ecx
    jmp     .sum_loop

.done_sum:
    # Store checksum in rbx (expected: 55 = 0x37)
    mov     rbx, rax

    # Linux SysV sys_write (rax=1, rdi=1, rsi=msg, rdx=msg_len)
    mov     eax, 1
    mov     edi, 1
    lea     rsi, [rip + msg]
    mov     edx, 38               # len("UniRecomp Linux-ELF folder payload OK\n")
    syscall

    # Linux SysV sys_exit (rax=60, rdi=0)
    mov     eax, 60
    xor     edi, edi
    syscall
