    .text
    .arm
    .global _start
_start:
    @ Set DISPCNT (0x04000000) = 0x0403 (Mode 3 + BG2 enable)
    ldr     r0, =0x04000000
    ldr     r1, =0x0403
    strh    r1, [r0]

    @ Draw a top gold/crimson banner (first 24 rows = 240*24 pixels)
    ldr     r4, =0x06000000
    ldr     r5, =5760
    ldr     r2, =0x03DF
.banner_loop:
    cmp     r5, #0
    beq     .trigger_traps
    strh    r2, [r4], #2
    sub     r5, r5, #1
    b       .banner_loop

.trigger_traps:
    @ Intentionally touch synthetic test-only trap MMIO registers (no real hardware dependency)
    ldr     r0, =0x040003F0     @ UR_TEST_TRAP_0
    ldr     r1, =0x0040
    strh    r1, [r0]

    ldr     r0, =0x040003F4     @ UR_TEST_TRAP_1
    ldr     r1, =0x12345678
    str     r1, [r0]

    @ Intentionally call a synthetic test-only unimplemented SWI
    mov     r0, #0x42
    swi     #0xFE

    @ Present rendered banner frame
    swi     #0x05
.done:
    swi     #0x05
    b       .done

    .ltorg
