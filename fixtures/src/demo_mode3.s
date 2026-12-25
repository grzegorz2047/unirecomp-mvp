    .text
    .arm
    .global _start
_start:
    @ Set DISPCNT (0x04000000) = 0x0403 (Mode 3 + BG2 enable)
    ldr     r0, =0x04000000
    ldr     r1, =0x0403
    strh    r1, [r0]

    @ r4 = VRAM base (0x06000000)
    ldr     r4, =0x06000000
    @ y = 0..159
    mov     r5, #0
.loop_y:
    cmp     r5, #160
    bge     .frame_done
    @ x = 0..239
    mov     r6, #0
.loop_x:
    cmp     r6, #240
    bge     .next_y

    @ Border check (4px border)
    cmp     r6, #4
    blt     .border
    cmp     r6, #236
    bge     .border
    cmp     r5, #4
    blt     .border
    cmp     r5, #156
    bge     .border

    @ RGB555 gradient + subtle checkerboard
    @ r = x >> 3 (0..29)
    mov     r0, r6, lsr #3
    @ g = y >> 3 (0..19)
    mov     r1, r5, lsr #3
    @ b = ((x + y) >> 4) & 31
    add     r2, r6, r5
    mov     r2, r2, lsr #4
    and     r2, r2, #31

    @ Checkerboard toggle on 16x16 tiles
    mov     r7, r6, lsr #4
    eor     r7, r7, r5, lsr #4
    tst     r7, #1
    beq     .pack_color
    add     r1, r1, #8
    and     r1, r1, #31
    eor     r2, r2, #15
    and     r2, r2, #31

.pack_color:
    @ color = r | (g << 5) | (b << 10)
    orr     r3, r0, r1, lsl #5
    orr     r3, r3, r2, lsl #10
    b       .store_px

.border:
    @ Bright cyan-white border: RGB555(10, 28, 31)
    ldr     r3, =0x7F8A

.store_px:
    strh    r3, [r4], #2
    add     r6, r6, #1
    b       .loop_x

.next_y:
    add     r5, r5, #1
    b       .loop_y

.frame_done:
    @ BIOS VBlankIntrWait (SWI 0x05)
    swi     #0x05
.wait_loop:
    swi     #0x05
    b       .wait_loop

    .ltorg
