    .intel_syntax noprefix
    .section .rodata
msg:
    .ascii "UniRecomp Orbis-HLE eboot online\n"
.set msg_len, . - msg

    .section .bss
    .align 16
fb_buf:
    .space 128 * 96 * 3

    .text
    .global _start
_start:
    # FreeBSD/Orbis sys_write (rax=4, rdi=1, rsi=msg, rdx=msg_len)
    mov     eax, 4
    mov     edi, 1
    lea     rsi, [rip + msg]
    mov     edx, 33               # len("UniRecomp Orbis-HLE eboot online\n")
    syscall

    # Fill 128x96 RGB24 framebuffer with diagonal gradient + center box
    lea     r10, [rip + fb_buf]
    xor     r8d, r8d              # y = 0
.loop_y:
    cmp     r8d, 96
    jae     .present
    xor     r9d, r9d              # x = 0
.loop_x:
    cmp     r9d, 128
    jae     .next_y

    # Check center box: 40 <= x < 88 && 28 <= y < 68
    cmp     r9d, 40
    jb      .gradient
    cmp     r9d, 88
    jae     .gradient
    cmp     r8d, 28
    jb      .gradient
    cmp     r8d, 68
    jae     .gradient

    # Warm gold center box (245, 195, 66)
    mov     byte ptr [r10], 245
    mov     byte ptr [r10 + 1], 195
    mov     byte ptr [r10 + 2], 66
    jmp     .advance

.gradient:
    # R = x * 2
    mov     eax, r9d
    shl     eax, 1
    mov     byte ptr [r10], al
    # G = y * 2
    mov     eax, r8d
    shl     eax, 1
    mov     byte ptr [r10 + 1], al
    # B = ((x ^ y) << 1) & 0xFF
    mov     eax, r9d
    xor     eax, r8d
    shl     eax, 1
    mov     byte ptr [r10 + 2], al

.advance:
    add     r10, 3
    inc     r9d
    jmp     .loop_x

.next_y:
    inc     r8d
    jmp     .loop_y

.present:
    # UniRecomp HLE virtual framebuffer present syscall (rax=0x2000)
    mov     eax, 0x2000
    lea     rdi, [rip + fb_buf]
    mov     esi, 128
    mov     edx, 96
    syscall

    # Deliberately invoke an unimplemented Orbis-style syscall (532)
    mov     eax, 532
    mov     edi, 0x1337
    mov     esi, 0x42
    syscall

    # FreeBSD/Orbis sys_exit (rax=1, rdi=0)
    mov     eax, 1
    xor     edi, edi
    syscall
