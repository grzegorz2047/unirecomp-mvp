    .syntax unified
    .text
    .arm
    .global _start
_start:
    @ 1. crt0: switch CPU modes via MSR/MRS and set banked IRQ & SYS stack pointers
    mov     r0, #0x12          @ IRQ mode
    msr     cpsr_c, r0
    ldr     sp, =0x03007FA0
    mrs     r1, cpsr
    teq     r1, #0x12

    mov     r0, #0x1F          @ SYS mode
    msr     cpsr_c, r0
    ldr     sp, =0x03007F00

    @ 2. Exercise ARMv4T UMULL, ADC, SBC, and SWP in IWRAM scratch slot
    mov     r4, #0x00010000
    ldr     r5, =0x00020001
    umull   r6, r7, r4, r5
    adds    r6, r6, #1
    adc     r7, r7, #0
    subs    r6, r6, #1
    sbc     r7, r7, #0
    ldr     r0, =0x03000104
    swp     r8, r6, [r0]

    @ 3. Install ARM IRQ handler at GBA BIOS mirror vector (0x03007FFC)
    adr     r1, irq_handler
    ldr     r0, =0x03007FFC
    str     r1, [r0]

    @ 4. Enter Thumb main via BX
    adr     r1, thumb_main
    orr     r1, r1, #1
    bx      r1

    .balign 4
irq_handler:
    @ Write-1-to-clear VBlank bit in IF (0x04000202) and BIOS IRQ flags (0x03007FF8)
    ldr     r0, =0x04000202
    mov     r1, #1
    strh    r1, [r0]
    ldr     r0, =0x03007FF8
    ldrh    r2, [r0]
    orr     r2, r2, #1
    strh    r2, [r0]
    @ Increment VBlank IRQ counter at 0x03000100
    ldr     r0, =0x03000100
    ldr     r2, [r0]
    add     r2, r2, #1
    str     r2, [r0]
    bx      lr

    .ltorg

    .balign 4
    .thumb
    .thumb_func
thumb_main:
    sub     sp, #8
    movs    r0, #0x1F
    str     r0, [sp, #0]
    ldr     r1, [sp, #0]
    add     sp, #8

    @ Clear EWRAM/PAL/VRAM/OAM via RegisterRamReset (SWI 0x01)
    movs    r0, #0x1D
    swi     #0x01

    @ Decompress two 4bpp tiles via LZ77UnCompWram (SWI 0x11) and copy to VRAM via DMA3
    adr     r0, lz77_tile_data
    ldr     r1, =0x02000000
    swi     #0x11

    @ Call Thumb helper using fused 32-bit BL
    bl      setup_mode0_and_obj

    @ Enable VBlank IRQ: DISPSTAT |= 0x08, IE = 1, IME = 1
    ldr     r0, =0x04000004
    movs    r1, #0x08
    strh    r1, [r0]
    ldr     r0, =0x04000200
    movs    r1, #1
    strh    r1, [r0]
    ldr     r0, =0x04000208
    strh    r1, [r0]

.frame_loop:
    swi     #0x05              @ VBlankIntrWait
    b       .frame_loop

    .balign 4
    .thumb_func
setup_mode0_and_obj:
    push    {r4, r5, lr}

    @ DMA3: copy 64 bytes (16 words) from EWRAM 0x02000000 -> BG char VRAM 0x06000000
    ldr     r0, =0x040000D4
    ldr     r1, =0x02000000
    str     r1, [r0, #0]       @ DMA3SAD
    ldr     r2, =0x06000000
    str     r2, [r0, #4]       @ DMA3DAD
    movs    r3, #16
    strh    r3, [r0, #8]       @ DMA3CNT_L = 16 words
    ldr     r3, =0x8400
    strh    r3, [r0, #10]      @ DMA3CNT_H = enable | 32-bit

    @ DMA3: also copy Tile 1 (32 bytes = 8 words) to OBJ VRAM 0x06010020
    ldr     r1, =0x02000020
    str     r1, [r0, #0]
    ldr     r2, =0x06010020
    str     r2, [r0, #4]
    movs    r3, #8
    strh    r3, [r0, #8]
    ldr     r3, =0x8400
    strh    r3, [r0, #10]

    @ Palette: BG[0]=dark navy, BG[1]=teal, BG[2]=amber, BG[3]=white; OBJ pal mirrored
    ldr     r0, =0x05000000
    ldr     r1, =0x2420
    strh    r1, [r0, #0]
    ldr     r1, =0x6F04
    strh    r1, [r0, #2]
    ldr     r1, =0x02DF
    strh    r1, [r0, #4]
    ldr     r1, =0x7FFF
    strh    r1, [r0, #6]
    ldr     r0, =0x05000200
    ldr     r1, =0x03FF
    strh    r1, [r0, #4]
    ldr     r1, =0x7C1F
    strh    r1, [r0, #6]

    @ Fill BG0 tilemap (screen block 31 @ 0x0600F800) with checkerboard of tiles 0 and 1
    ldr     r4, =0x0600F800
    movs    r2, #0
.row_loop:
    cmp     r2, #20
    bge     .map_done
    movs    r3, #0
.col_loop:
    cmp     r3, #30
    bge     .next_row
    movs    r5, r2
    adds    r5, r5, r3
    movs    r1, #1
    ands    r5, r1
    strh    r5, [r4]
    adds    r4, #2
    adds    r3, #1
    b       .col_loop
.next_row:
    adds    r4, #4             @ skip off-screen columns 30..31
    adds    r2, #1
    b       .row_loop
.map_done:

    @ Place 8x8 OBJ sprite at (116, 76) using tile 1
    ldr     r0, =0x07000000
    movs    r1, #76            @ attr0: y=76, square, 4bpp
    strh    r1, [r0, #0]
    movs    r1, #116           @ attr1: x=116, size 8x8
    strh    r1, [r0, #2]
    movs    r1, #1             @ attr2: tile 1, prio 0
    strh    r1, [r0, #4]

    @ BG0CNT = screen base 31 (31 << 8 = 0x1F00), char base 0, 4bpp
    ldr     r0, =0x04000008
    ldr     r1, =0x1F00
    strh    r1, [r0]

    @ DISPCNT = Mode 0 | BG0 | OBJ | 1D OBJ mapping (0x1140)
    ldr     r0, =0x04000000
    ldr     r1, =0x1140
    strh    r1, [r0]

    pop     {r4, r5, pc}

    .balign 4
    .ltorg

    .balign 4
lz77_tile_data:
    @ GBA BIOS LZ77 Type 0x10 header: 64 bytes decompressed
    .byte 0x10, 0x40, 0x00, 0x00
    @ Flag 1 (0x6B = 0b01101011):
    .byte 0x6B
    .byte 0x11                 @ lit 0x11 (total 1)
    .byte 0xF0, 0x00           @ backref len=18 disp=1 (total 19)
    .byte 0xA0, 0x00           @ backref len=13 disp=1 (total 32 -> Tile 0)
    .byte 0x23                 @ lit 0x23 (total 33)
    .byte 0x00, 0x00           @ backref len=3 disp=1 (total 36)
    .byte 0x32                 @ lit 0x32 (total 37)
    .byte 0x00, 0x00           @ backref len=3 disp=1 (total 40)
    .byte 0xF0, 0x07           @ backref len=18 disp=8 (total 58)
    @ Flag 2 (0x80 = 0b10000000):
    .byte 0x80
    .byte 0x30, 0x07           @ backref len=6 disp=8 (total 64 -> Tile 1)
    .balign 4
