//! Self-contained, 100% portable ISO C11 runtime header (`ur_aot_rt.h`) for AOT-recompiled binaries.

pub const UR_AOT_RT_H: &str = r#"#ifndef UR_AOT_RT_H
#define UR_AOT_RT_H

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS 1
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Architecture, Width, Condition, ALU --- */

typedef enum {
    UR_ARCH_ARM7TDMI = 0,
    UR_ARCH_X86_64 = 1
} UrArch;

typedef enum {
    UR_W8 = 8,
    UR_W16 = 16,
    UR_W32 = 32,
    UR_W64 = 64
} UrWidth;

typedef enum {
    UR_COND_AL = 0,
    UR_COND_EQ,
    UR_COND_NE,
    UR_COND_CS,
    UR_COND_CC,
    UR_COND_MI,
    UR_COND_PL,
    UR_COND_VS,
    UR_COND_VC,
    UR_COND_HI,
    UR_COND_LS,
    UR_COND_GE,
    UR_COND_LT,
    UR_COND_GT,
    UR_COND_LE
} UrCond;

typedef enum {
    UR_ALU_ADD = 0,
    UR_ALU_SUB,
    UR_ALU_RSB,
    UR_ALU_MUL,
    UR_ALU_AND,
    UR_ALU_ORR,
    UR_ALU_XOR,
    UR_ALU_BIC,
    UR_ALU_SHL,
    UR_ALU_SHR,
    UR_ALU_SAR,
    UR_ALU_ROR,
    UR_ALU_CMP,
    UR_ALU_TST,
    UR_ALU_NOT
} UrAluOp;

typedef struct {
    bool z;
    bool n;
    bool v;
    bool c; /* add carry-out; sub/cmp no-borrow (lhs >= rhs unsigned) */
} UrFlags;

typedef struct {
    UrArch arch;
    uint64_t gpr[16];
    uint64_t temp[4];
    uint64_t pc;
    bool thumb;
    UrFlags flags;
    bool halted;
    bool has_exit_code;
    int64_t exit_code;
    const char *halt_reason;
} UrCpu;

static inline uint64_t ur_mask(UrWidth w) {
    switch (w) {
        case UR_W8:  return 0xFFULL;
        case UR_W16: return 0xFFFFULL;
        case UR_W32: return 0xFFFFFFFFULL;
        case UR_W64: return 0xFFFFFFFFFFFFFFFFULL;
    }
    return 0xFFFFFFFFFFFFFFFFULL;
}

static inline uint64_t ur_sign_bit(UrWidth w) {
    return 1ULL << ((uint32_t)w - 1u);
}

static inline int64_t ur_sign_extend(uint64_t val, UrWidth w) {
    switch (w) {
        case UR_W8:  return (int64_t)(int8_t)(uint8_t)val;
        case UR_W16: return (int64_t)(int16_t)(uint16_t)val;
        case UR_W32: return (int64_t)(int32_t)(uint32_t)val;
        case UR_W64: return (int64_t)val;
    }
    return (int64_t)val;
}

static inline void ur_cpu_init(UrCpu *cpu, UrArch arch, uint64_t entry_pc) {
    memset(cpu, 0, sizeof(*cpu));
    cpu->arch = arch;
    cpu->pc = entry_pc;
    cpu->halt_reason = "";
}

static inline void ur_write_gpr(UrCpu *cpu, uint8_t idx, UrWidth w, uint64_t val) {
    uint64_t masked = val & ur_mask(w);
    uint8_t i = idx & 15u;
    if (cpu->arch == UR_ARCH_X86_64) {
        if (w == UR_W32 || w == UR_W64) {
            /* x86-64: 32-bit writes zero-extend to full 64-bit register. */
            cpu->gpr[i] = masked;
        } else {
            /* x86-64: 8/16-bit writes preserve upper bits. */
            cpu->gpr[i] = (cpu->gpr[i] & ~ur_mask(w)) | masked;
        }
    } else {
        cpu->gpr[i] = masked & 0xFFFFFFFFULL;
    }
}

static inline void ur_write_temp(UrCpu *cpu, uint8_t idx, UrWidth w, uint64_t val) {
    cpu->temp[idx & 3u] = val & ur_mask(w);
}

static inline bool ur_eval_cond(const UrCpu *cpu, UrCond cond) {
    UrFlags f = cpu->flags;
    switch (cond) {
        case UR_COND_AL: return true;
        case UR_COND_EQ: return f.z;
        case UR_COND_NE: return !f.z;
        case UR_COND_CS: return f.c;
        case UR_COND_CC: return !f.c;
        case UR_COND_MI: return f.n;
        case UR_COND_PL: return !f.n;
        case UR_COND_VS: return f.v;
        case UR_COND_VC: return !f.v;
        case UR_COND_HI: return f.c && !f.z;
        case UR_COND_LS: return !f.c || f.z;
        case UR_COND_GE: return f.n == f.v;
        case UR_COND_LT: return f.n != f.v;
        case UR_COND_GT: return !f.z && (f.n == f.v);
        case UR_COND_LE: return f.z || (f.n != f.v);
    }
    return true;
}

static inline uint64_t ur_alu(UrCpu *cpu, UrAluOp op, UrWidth w, uint64_t lhs, uint64_t rhs, bool set_flags) {
    uint64_t mask = ur_mask(w);
    uint64_t sign = ur_sign_bit(w);
    uint32_t bits = (uint32_t)w;
    uint64_t a = lhs & mask;
    uint64_t b = rhs & mask;
    uint64_t r = 0;
    bool c = cpu->flags.c;
    bool v = cpu->flags.v;

    switch (op) {
        case UR_ALU_ADD: {
            r = (a + b) & mask;
            if (w == UR_W64) {
                c = (r < a);
            } else {
                c = ((a + b) >> bits) != 0;
            }
            v = ((~(a ^ b)) & (a ^ r) & sign) != 0;
            break;
        }
        case UR_ALU_SUB:
        case UR_ALU_CMP: {
            r = (a - b) & mask;
            c = (a >= b);
            v = ((a ^ b) & (a ^ r) & sign) != 0;
            break;
        }
        case UR_ALU_RSB: {
            r = (b - a) & mask;
            c = (b >= a);
            v = ((b ^ a) & (b ^ r) & sign) != 0;
            break;
        }
        case UR_ALU_MUL:
            r = (a * b) & mask;
            break;
        case UR_ALU_AND:
        case UR_ALU_TST:
            r = a & b;
            break;
        case UR_ALU_ORR:
            r = a | b;
            break;
        case UR_ALU_XOR:
            r = a ^ b;
            break;
        case UR_ALU_BIC:
            r = a & (~b & mask);
            break;
        case UR_ALU_NOT:
            r = (~a) & mask;
            break;
        case UR_ALU_SHL: {
            uint64_t sh = b;
            if (sh == 0) {
                r = a;
            } else if (sh >= bits) {
                r = 0;
                c = (sh == bits) && ((a & 1ULL) != 0);
            } else {
                r = (a << sh) & mask;
                c = ((a >> (bits - sh)) & 1ULL) != 0;
            }
            break;
        }
        case UR_ALU_SHR: {
            uint64_t sh = b;
            if (sh == 0) {
                r = a;
            } else if (sh >= bits) {
                r = 0;
                c = (sh == bits) && ((a & sign) != 0);
            } else {
                r = a >> sh;
                c = ((a >> (sh - 1u)) & 1ULL) != 0;
            }
            break;
        }
        case UR_ALU_SAR: {
            uint32_t sh = (b >= bits) ? bits : (uint32_t)b;
            bool neg = (a & sign) != 0;
            if (sh == 0) {
                r = a;
            } else if (sh >= bits) {
                r = neg ? mask : 0ULL;
            } else {
                uint64_t shifted = a >> sh;
                if (neg) {
                    uint64_t fill = (mask << (bits - sh)) & mask;
                    shifted |= fill;
                }
                r = shifted & mask;
            }
            break;
        }
        case UR_ALU_ROR: {
            uint32_t sh = (uint32_t)(b % bits);
            if (sh == 0) {
                r = a;
            } else {
                r = ((a >> sh) | (a << (bits - sh))) & mask;
            }
            break;
        }
    }

    if (set_flags) {
        cpu->flags.z = (r == 0);
        cpu->flags.n = (r & sign) != 0;
        cpu->flags.c = c;
        cpu->flags.v = v;
    }
    return r;
}

/* --- FIPS 180-4 SHA-256 --- */

static inline uint32_t ur_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static inline void ur_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    size_t padded = len + 1u;
    while ((padded % 64u) != 56u) {
        padded++;
    }
    padded += 8u;
    uint8_t *msg = (uint8_t *)calloc(padded, 1u);
    if (!msg) {
        out_hex[0] = '\0';
        return;
    }
    if (len > 0) {
        memcpy(msg, data, len);
    }
    msg[len] = 0x80u;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        msg[padded - 1u - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xFFu);
    }
    uint32_t w[64];
    for (size_t off = 0; off < padded; off += 64u) {
        for (int i = 0; i < 16; i++) {
            const uint8_t *p = msg + off + (size_t)i * 4u;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ur_rotr32(w[i - 15], 7) ^ ur_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ur_rotr32(w[i - 2], 17) ^ ur_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t s1 = ur_rotr32(e, 6) ^ ur_rotr32(e, 11) ^ ur_rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + s1 + ch + K[i] + w[i];
            uint32_t s0 = ur_rotr32(a, 2) ^ ur_rotr32(a, 13) ^ ur_rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = s0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    free(msg);
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 4; j++) {
            uint8_t byte = (uint8_t)((h[i] >> (24 - j * 8)) & 0xFFu);
            out_hex[(i * 4 + j) * 2] = HEX[byte >> 4];
            out_hex[(i * 4 + j) * 2 + 1] = HEX[byte & 0xFu];
        }
    }
    out_hex[64] = '\0';
}

/* --- Framebuffer, BMP Writer & Metrics --- */

typedef struct {
    uint32_t width;
    uint32_t height;
    uint8_t *rgb;
    size_t non_black_pixels;
    size_t unique_colors;
    char sha256[65];
} UrFramebuffer;

static inline void ur_fb_compute_metrics(UrFramebuffer *fb) {
    if (!fb || !fb->rgb) return;
    size_t pixels = (size_t)fb->width * (size_t)fb->height;
    ur_sha256_hex(fb->rgb, pixels * 3u, fb->sha256);

    /* Open-addressing hash set for O(N) unique RGB24 color counting. */
    size_t cap = 64u;
    while (cap < pixels * 2u) {
        cap <<= 1u;
    }
    uint32_t *table = (uint32_t *)malloc(cap * sizeof(uint32_t));
    if (table) {
        memset(table, 0xFF, cap * sizeof(uint32_t)); /* 0xFFFFFFFF = empty sentinel */
    }
    size_t non_black = 0u;
    size_t unique = 0u;
    for (size_t i = 0; i < pixels; i++) {
        uint32_t r = fb->rgb[i * 3u];
        uint32_t g = fb->rgb[i * 3u + 1u];
        uint32_t b = fb->rgb[i * 3u + 2u];
        uint32_t color = (r << 16) | (g << 8) | b;
        if (color != 0u) non_black++;
        if (table) {
            size_t slot = ((size_t)(color * 2654435761u)) & (cap - 1u);
            while (table[slot] != 0xFFFFFFFFu && table[slot] != color) {
                slot = (slot + 1u) & (cap - 1u);
            }
            if (table[slot] == 0xFFFFFFFFu) {
                table[slot] = color;
                unique++;
            }
        }
    }
    free(table);
    fb->non_black_pixels = non_black;
    fb->unique_colors = unique;
}

static inline void ur_fb_free(UrFramebuffer *fb) {
    if (fb && fb->rgb) {
        free(fb->rgb);
        fb->rgb = NULL;
    }
}

static inline bool ur_write_bmp(const char *path, const UrFramebuffer *fb) {
    if (!path || !fb || !fb->rgb) return false;
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    uint32_t row_bytes = fb->width * 3u;
    uint32_t row_stride = (row_bytes + 3u) & ~3u;
    uint32_t px_size = row_stride * fb->height;
    uint32_t file_size = 54u + px_size;
    uint8_t hdr[54];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 'B'; hdr[1] = 'M';
    hdr[2] = (uint8_t)(file_size & 0xFFu);
    hdr[3] = (uint8_t)((file_size >> 8) & 0xFFu);
    hdr[4] = (uint8_t)((file_size >> 16) & 0xFFu);
    hdr[5] = (uint8_t)((file_size >> 24) & 0xFFu);
    hdr[10] = 54u;
    hdr[14] = 40u;
    hdr[18] = (uint8_t)(fb->width & 0xFFu);
    hdr[19] = (uint8_t)((fb->width >> 8) & 0xFFu);
    hdr[20] = (uint8_t)((fb->width >> 16) & 0xFFu);
    hdr[21] = (uint8_t)((fb->width >> 24) & 0xFFu);
    hdr[22] = (uint8_t)(fb->height & 0xFFu);
    hdr[23] = (uint8_t)((fb->height >> 8) & 0xFFu);
    hdr[24] = (uint8_t)((fb->height >> 16) & 0xFFu);
    hdr[25] = (uint8_t)((fb->height >> 24) & 0xFFu);
    hdr[26] = 1u;
    hdr[28] = 24u;
    hdr[34] = (uint8_t)(px_size & 0xFFu);
    hdr[35] = (uint8_t)((px_size >> 8) & 0xFFu);
    hdr[36] = (uint8_t)((px_size >> 16) & 0xFFu);
    hdr[37] = (uint8_t)((px_size >> 24) & 0xFFu);
    fwrite(hdr, 1u, 54u, fp);
    uint8_t pad[3] = {0, 0, 0};
    uint32_t pad_len = row_stride - row_bytes;
    for (int64_t y = (int64_t)fb->height - 1; y >= 0; y--) {
        size_t row = (size_t)y * (size_t)row_bytes;
        for (uint32_t x = 0; x < fb->width; x++) {
            size_t i = row + (size_t)x * 3u;
            uint8_t bgr[3] = { fb->rgb[i + 2u], fb->rgb[i + 1u], fb->rgb[i] };
            fwrite(bgr, 1u, 3u, fp);
        }
        if (pad_len > 0) fwrite(pad, 1u, pad_len, fp);
    }
    fclose(fp);
    return true;
}

/* --- Traps & Symbol Hints --- */

typedef struct {
    const char *kind;
    uint64_t guest_pc;
    uint64_t address_or_id;
    const char *access;
    const char *symbol_hint;
} UrTrap;

typedef struct {
    UrTrap *items;
    size_t len;
    size_t cap;
} UrTrapList;

static inline void ur_traps_push(UrTrapList *list, const char *kind, uint64_t pc, uint64_t id, const char *access, const char *hint) {
    if (list->len == list->cap) {
        size_t ncap = list->cap == 0 ? 16u : list->cap * 2u;
        UrTrap *nitems = (UrTrap *)realloc(list->items, ncap * sizeof(UrTrap));
        if (!nitems) return;
        list->items = nitems;
        list->cap = ncap;
    }
    list->items[list->len].kind = kind;
    list->items[list->len].guest_pc = pc;
    list->items[list->len].address_or_id = id;
    list->items[list->len].access = access;
    list->items[list->len].symbol_hint = hint;
    list->len++;
}

static inline void ur_traps_free(UrTrapList *list) {
    free(list->items);
    list->items = NULL;
    list->len = 0;
    list->cap = 0;
}

static inline const char *ur_gba_mmio_hint(uint64_t addr) {
    if (addr == 0x04000000ULL) return "DISPCNT (LCD Control)";
    if (addr == 0x04000004ULL) return "DISPSTAT (General LCD Status)";
    if (addr == 0x04000006ULL) return "VCOUNT (Vertical Counter)";
    if (addr >= 0x04000008ULL && addr <= 0x0400000FULL) return "BGxCNT (Background Control)";
    if (addr >= 0x04000060ULL && addr <= 0x0400007FULL) return "PSG Sound Channel 1-4";
    if (addr == 0x04000080ULL) return "SOUNDCNT_L (Sound Control L/R)";
    if (addr == 0x04000082ULL) return "SOUNDCNT_H (Direct Sound Control)";
    if (addr == 0x04000084ULL) return "SOUNDCNT_X (Master Sound Control)";
    if (addr >= 0x040000A0ULL && addr <= 0x040000A3ULL) return "FIFO_A (Direct Sound A FIFO)";
    if (addr >= 0x040000A4ULL && addr <= 0x040000A7ULL) return "FIFO_B (Direct Sound B FIFO)";
    if (addr >= 0x040000B0ULL && addr <= 0x040000DFULL) return "DMA0-DMA3 Registers";
    if (addr >= 0x04000100ULL && addr <= 0x0400010FULL) return "TM0-TM3 Timer Registers";
    if (addr == 0x04000130ULL) return "KEYINPUT (Button Status)";
    if (addr == 0x04000132ULL) return "KEYCNT (Keypad Interrupt Control)";
    if (addr == 0x04000200ULL) return "IE (Interrupt Enable)";
    if (addr == 0x04000202ULL) return "IF (Interrupt Request Flags)";
    if (addr == 0x04000208ULL) return "IME (Interrupt Master Enable)";
    return "Unknown GBA MMIO Register";
}

static inline const char *ur_gba_swi_hint(uint32_t id) {
    switch (id) {
        case 0x00: return "SoftReset";
        case 0x02: return "Halt";
        case 0x04: return "IntrWait";
        case 0x05: return "VBlankIntrWait";
        case 0x06: return "Div";
        case 0x08: return "Sqrt";
        case 0x0B: return "CpuSet";
        case 0x0C: return "CpuFastSet";
        case 0x11: return "LZ77UnCompWram";
        case 0x12: return "LZ77UnCompVram";
        case 0x1F: return "MidiKey2Freq (Audio BIOS)";
        default:   return "Unknown GBA BIOS SWI";
    }
}

static inline const char *ur_orbis_syscall_hint(uint64_t id) {
    switch (id) {
        case 1: return "sys_exit";
        case 3: return "sys_read";
        case 4: return "sys_write";
        case 5: return "sys_open";
        case 6: return "sys_close";
        case 20: return "sys_getpid";
        case 477: return "sys_mmap";
        case 532: return "sys_orbis_regmgr_call / custom homebrew extension";
        case 533: return "sys_orbis_dynlib_load_prx";
        case 589: return "sys_orbis_randomized_path";
        case 0x2000: return "unirecomp_fb_present (MVP virtual framebuffer)";
        default: return "Unknown FreeBSD/Orbis syscall";
    }
}

static inline const char *ur_linux_syscall_hint(uint64_t id) {
    switch (id) {
        case 0: return "sys_read";
        case 1: return "sys_write";
        case 2: return "sys_open";
        case 3: return "sys_close";
        case 9: return "sys_mmap";
        case 12: return "sys_brk";
        case 39: return "sys_getpid";
        case 60: return "sys_exit";
        case 231: return "sys_exit_group";
        default: return "Unknown Linux x86-64 syscall";
    }
}

static inline void ur_record_unimpl_opcode(UrCpu *cpu, UrTrapList *traps, uint64_t addr, const char *reason) {
    ur_traps_push(traps, "unimplemented_opcode", addr, addr, "decode", reason);
    cpu->halted = true;
    cpu->halt_reason = reason;
}

/* --- GBA Platform --- */

#define UR_GBA_EWRAM_BASE 0x02000000ULL
#define UR_GBA_IWRAM_BASE 0x03000000ULL
#define UR_GBA_IO_BASE    0x04000000ULL
#define UR_GBA_PAL_BASE   0x05000000ULL
#define UR_GBA_VRAM_BASE  0x06000000ULL
#define UR_GBA_OAM_BASE   0x07000000ULL
#define UR_GBA_ROM_BASE   0x08000000ULL

typedef struct {
    uint8_t ewram[256u * 1024u];
    uint8_t iwram[32u * 1024u];
    uint8_t io[0x400u];
    uint8_t pal[1024u];
    uint8_t vram[96u * 1024u];
    uint8_t oam[1024u];
    const uint8_t *rom;
    size_t rom_len;
    uint32_t frames_presented;
    uint16_t vcount;
    uint64_t step_accum;
    UrTrapList traps;
} UrGba;

static inline void ur_gba_init(UrGba *g, const uint8_t *rom, size_t rom_len) {
    memset(g, 0, sizeof(*g));
    g->rom = rom;
    g->rom_len = rom_len;
    g->io[0x130] = 0xFFu;
    g->io[0x131] = 0x03u;
}

static inline bool ur_gba_io_known(uint64_t off) {
    return (off <= 0x07ULL) || (off >= 0xD4ULL && off <= 0xDFULL) || (off >= 0x130ULL && off <= 0x131ULL);
}

static inline void ur_gba_record_mmio_trap(UrGba *g, uint64_t pc, uint64_t addr, const char *access) {
    for (size_t i = 0; i < g->traps.len; i++) {
        UrTrap *t = &g->traps.items[i];
        if (strcmp(t->kind, "unimplemented_mmio") == 0 && t->address_or_id == addr && strcmp(t->access, access) == 0) {
            return;
        }
    }
    ur_traps_push(&g->traps, "unimplemented_mmio", pc, addr, access, ur_gba_mmio_hint(addr));
}

static inline uint8_t ur_gba_read_byte_pure(const UrGba *g, uint64_t addr) {
    uint64_t a = addr & 0xFFFFFFFFULL;
    if (a >= UR_GBA_ROM_BASE && a < UR_GBA_ROM_BASE + 0x02000000ULL) {
        size_t off = (size_t)(a - UR_GBA_ROM_BASE);
        return (off < g->rom_len) ? g->rom[off] : 0u;
    } else if (a >= UR_GBA_EWRAM_BASE && a < UR_GBA_EWRAM_BASE + 0x40000ULL) {
        return g->ewram[a - UR_GBA_EWRAM_BASE];
    } else if (a >= UR_GBA_IWRAM_BASE && a < UR_GBA_IWRAM_BASE + 0x8000ULL) {
        return g->iwram[a - UR_GBA_IWRAM_BASE];
    } else if (a >= UR_GBA_IO_BASE && a < UR_GBA_IO_BASE + 0x400ULL) {
        return g->io[a - UR_GBA_IO_BASE];
    } else if (a >= UR_GBA_PAL_BASE && a < UR_GBA_PAL_BASE + 0x400ULL) {
        return g->pal[a - UR_GBA_PAL_BASE];
    } else if (a >= UR_GBA_VRAM_BASE && a < UR_GBA_VRAM_BASE + 0x18000ULL) {
        return g->vram[a - UR_GBA_VRAM_BASE];
    } else if (a >= UR_GBA_OAM_BASE && a < UR_GBA_OAM_BASE + 0x400ULL) {
        return g->oam[a - UR_GBA_OAM_BASE];
    }
    return 0u;
}

static inline void ur_gba_tick(UrGba *g, uint64_t steps) {
    g->step_accum += steps;
    uint16_t line = (uint16_t)((g->step_accum / 64ULL) % 228ULL);
    g->vcount = line;
    g->io[0x06] = (uint8_t)(line & 0xFFu);
    g->io[0x07] = (uint8_t)((line >> 8) & 0xFFu);
    if (line >= 160u) {
        g->io[0x04] |= 0x01u;
    } else {
        g->io[0x04] &= (uint8_t)~0x01u;
    }
}

static inline uint64_t ur_gba_read(UrGba *g, uint64_t pc, uint64_t addr, UrWidth w) {
    uint64_t a = addr & 0xFFFFFFFFULL;
    if (a >= UR_GBA_IO_BASE && a < UR_GBA_IO_BASE + 0x400ULL) {
        if (!ur_gba_io_known(a - UR_GBA_IO_BASE)) {
            ur_gba_record_mmio_trap(g, pc, a, "read");
        }
    }
    uint64_t val = 0;
    size_t n = (size_t)w / 8u;
    for (size_t i = 0; i < n; i++) {
        val |= ((uint64_t)ur_gba_read_byte_pure(g, a + i)) << (i * 8u);
    }
    return val;
}

static inline void ur_gba_write(UrGba *g, uint64_t pc, uint64_t addr, UrWidth w, uint64_t val);

static inline void ur_gba_maybe_dma3(UrGba *g) {
    uint32_t sad = (uint32_t)g->io[0xD4] | ((uint32_t)g->io[0xD5] << 8) | ((uint32_t)g->io[0xD6] << 16) | ((uint32_t)g->io[0xD7] << 24);
    uint32_t dad = (uint32_t)g->io[0xD8] | ((uint32_t)g->io[0xD9] << 8) | ((uint32_t)g->io[0xDA] << 16) | ((uint32_t)g->io[0xDB] << 24);
    uint32_t cnt_l = (uint32_t)g->io[0xDC] | ((uint32_t)g->io[0xDD] << 8);
    uint16_t cnt_h = (uint16_t)((uint16_t)g->io[0xDE] | ((uint16_t)g->io[0xDF] << 8));
    if ((cnt_h & 0x8000u) == 0u) return;
    uint32_t count = (cnt_l == 0u) ? 0x10000u : cnt_l;
    bool word32 = (cnt_h & 0x0400u) != 0u;
    uint64_t step = word32 ? 4ULL : 2ULL;
    UrWidth w = word32 ? UR_W32 : UR_W16;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t v = ur_gba_read(g, 0, (uint64_t)sad + (uint64_t)i * step, w);
        ur_gba_write(g, 0, (uint64_t)dad + (uint64_t)i * step, w, v);
    }
    g->io[0xDF] &= (uint8_t)~0x80u;
}

static inline void ur_gba_write(UrGba *g, uint64_t pc, uint64_t addr, UrWidth w, uint64_t val) {
    uint64_t a = addr & 0xFFFFFFFFULL;
    size_t n = (size_t)w / 8u;
    if (a >= UR_GBA_IO_BASE && a < UR_GBA_IO_BASE + 0x400ULL) {
        size_t off = (size_t)(a - UR_GBA_IO_BASE);
        if (!ur_gba_io_known((uint64_t)off)) {
            ur_gba_record_mmio_trap(g, pc, a, "write");
        }
        for (size_t i = 0; i < n; i++) {
            if (off + i < sizeof(g->io)) {
                g->io[off + i] = (uint8_t)((val >> (i * 8u)) & 0xFFu);
            }
        }
        if (off <= 0xDFu && off + n > 0xDEu) {
            ur_gba_maybe_dma3(g);
        }
        return;
    }
    for (size_t i = 0; i < n; i++) {
        uint64_t ea = (a + i) & 0xFFFFFFFFULL;
        uint8_t b = (uint8_t)((val >> (i * 8u)) & 0xFFu);
        if (ea >= UR_GBA_EWRAM_BASE && ea < UR_GBA_EWRAM_BASE + 0x40000ULL) {
            g->ewram[ea - UR_GBA_EWRAM_BASE] = b;
        } else if (ea >= UR_GBA_IWRAM_BASE && ea < UR_GBA_IWRAM_BASE + 0x8000ULL) {
            g->iwram[ea - UR_GBA_IWRAM_BASE] = b;
        } else if (ea >= UR_GBA_PAL_BASE && ea < UR_GBA_PAL_BASE + 0x400ULL) {
            g->pal[ea - UR_GBA_PAL_BASE] = b;
        } else if (ea >= UR_GBA_VRAM_BASE && ea < UR_GBA_VRAM_BASE + 0x18000ULL) {
            g->vram[ea - UR_GBA_VRAM_BASE] = b;
        } else if (ea >= UR_GBA_OAM_BASE && ea < UR_GBA_OAM_BASE + 0x400ULL) {
            g->oam[ea - UR_GBA_OAM_BASE] = b;
        } else if (i == 0u) {
            ur_traps_push(&g->traps, "unmapped_memory", pc, a, "write", "Unmapped GBA bus write");
        }
    }
}

static inline void ur_gba_swi(UrGba *g, uint64_t pc, uint32_t swi_num, UrCpu *cpu, uint32_t max_frames) {
    uint32_t num = swi_num & 0xFFu;
    switch (num) {
        case 0x05u:
            g->frames_presented++;
            g->vcount = 160u;
            g->io[0x06] = 160u;
            g->io[0x07] = 0u;
            g->io[0x04] |= 0x01u;
            if (g->frames_presented >= max_frames) {
                cpu->halted = true;
                cpu->has_exit_code = true;
                cpu->exit_code = 0;
                cpu->halt_reason = "reached max_frames";
            }
            break;
        case 0x06u: {
            int32_t n = (int32_t)(uint32_t)cpu->gpr[0];
            int32_t d = (int32_t)(uint32_t)cpu->gpr[1];
            if (d != 0) {
                int32_t q = (n == INT32_MIN && d == -1) ? INT32_MIN : (n / d);
                int32_t r = (n == INT32_MIN && d == -1) ? 0 : (n % d);
                uint32_t aq = (q < 0) ? (uint32_t)(-(int64_t)q) : (uint32_t)q;
                ur_write_gpr(cpu, 0, UR_W32, (uint32_t)q);
                ur_write_gpr(cpu, 1, UR_W32, (uint32_t)r);
                ur_write_gpr(cpu, 3, UR_W32, aq);
            }
            break;
        }
        case 0x08u: {
            uint32_t v = (uint32_t)cpu->gpr[0];
            uint32_t res = 0u, bit = 1u << 30;
            while (bit > v) bit >>= 2;
            while (bit != 0u) {
                if (v >= res + bit) {
                    v -= res + bit;
                    res = (res >> 1) + bit;
                } else {
                    res >>= 1;
                }
                bit >>= 2;
            }
            ur_write_gpr(cpu, 0, UR_W32, res);
            break;
        }
        case 0x0Bu:
        case 0x0Cu: {
            uint64_t src = cpu->gpr[0] & 0xFFFFFFFFULL;
            uint64_t dst = cpu->gpr[1] & 0xFFFFFFFFULL;
            uint32_t ctrl = (uint32_t)cpu->gpr[2];
            uint64_t count = (uint64_t)(ctrl & 0x001FFFFFu);
            bool fixed = (ctrl & (1u << 24)) != 0u;
            UrWidth w = (num == 0x0Cu || (ctrl & (1u << 26)) != 0u) ? UR_W32 : UR_W16;
            uint64_t step = (uint64_t)w / 8ULL;
            uint64_t fill = fixed ? ur_gba_read(g, pc, src, w) : 0ULL;
            for (uint64_t i = 0; i < count; i++) {
                uint64_t val = fixed ? fill : ur_gba_read(g, pc, src + i * step, w);
                ur_gba_write(g, pc, dst + i * step, w, val);
            }
            break;
        }
        default:
            ur_traps_push(&g->traps, "unimplemented_syscall", pc, (uint64_t)num, "swi", ur_gba_swi_hint(num));
            break;
    }
}

static inline void ur_gba_render_fb(const UrGba *g, UrFramebuffer *fb) {
    memset(fb, 0, sizeof(*fb));
    fb->width = 240u;
    fb->height = 160u;
    fb->rgb = (uint8_t *)calloc(240u * 160u * 3u, 1u);
    if (!fb->rgb) return;
    uint16_t dispcnt = (uint16_t)((uint16_t)g->io[0] | ((uint16_t)g->io[1] << 8));
    uint16_t mode = dispcnt & 7u;
    for (uint32_t y = 0; y < 160u; y++) {
        for (uint32_t x = 0; x < 240u; x++) {
            uint16_t c;
            if (mode == 4u) {
                size_t page_off = ((dispcnt & 0x10u) != 0u) ? 0xA000u : 0u;
                size_t idx = (size_t)g->vram[page_off + y * 240u + x];
                c = (uint16_t)((uint16_t)g->pal[idx * 2u] | ((uint16_t)g->pal[idx * 2u + 1u] << 8));
            } else {
                size_t off = ((size_t)(y * 240u + x)) * 2u;
                c = (uint16_t)((uint16_t)g->vram[off] | ((uint16_t)g->vram[off + 1u] << 8));
            }
            uint8_t r5 = (uint8_t)(c & 0x1Fu);
            uint8_t g5 = (uint8_t)((c >> 5) & 0x1Fu);
            uint8_t b5 = (uint8_t)((c >> 10) & 0x1Fu);
            size_t out = ((size_t)(y * 240u + x)) * 3u;
            fb->rgb[out]      = (uint8_t)((r5 << 3) | (r5 >> 2));
            fb->rgb[out + 1u] = (uint8_t)((g5 << 3) | (g5 >> 2));
            fb->rgb[out + 2u] = (uint8_t)((b5 << 3) | (b5 >> 2));
        }
    }
    ur_fb_compute_metrics(fb);
}

/* --- Sparse 64-bit POSIX / Orbis Platform --- */

#define UR_INITIAL_RSP 0x00007FFFFF000000ULL
#define UR_HEAP_START  0x0000000100000000ULL
#define UR_PAGE_SIZE   4096ULL

typedef enum {
    UR_ABI_LINUX_SYSV = 0,
    UR_ABI_ORBIS_FREEBSD = 1
} UrAbiMode;

typedef struct UrPage {
    uint64_t base;
    uint8_t data[4096];
    struct UrPage *next;
} UrPage;

typedef struct {
    UrAbiMode abi;
    UrPage *buckets[1024];
    uint64_t heap_cursor;
    uint8_t *stdout_buf;
    size_t stdout_len;
    size_t stdout_cap;
    bool has_fb;
    UrFramebuffer fb;
    UrTrapList traps;
} UrPosix;

static inline void ur_posix_init(UrPosix *p, UrAbiMode abi) {
    memset(p, 0, sizeof(*p));
    p->abi = abi;
    p->heap_cursor = UR_HEAP_START;
}

static inline UrPage *ur_posix_get_page(UrPosix *p, uint64_t addr, bool create) {
    uint64_t base = addr & ~(UR_PAGE_SIZE - 1ULL);
    size_t b = (size_t)((base >> 12) & 1023ULL);
    UrPage *node = p->buckets[b];
    while (node) {
        if (node->base == base) return node;
        node = node->next;
    }
    if (!create) return NULL;
    UrPage *np = (UrPage *)calloc(1u, sizeof(UrPage));
    if (!np) return NULL;
    np->base = base;
    np->next = p->buckets[b];
    p->buckets[b] = np;
    return np;
}

static inline void ur_posix_write_byte(UrPosix *p, uint64_t addr, uint8_t val) {
    UrPage *pg = ur_posix_get_page(p, addr, true);
    if (pg) pg->data[addr & (UR_PAGE_SIZE - 1ULL)] = val;
}

static inline uint8_t ur_posix_read_byte(const UrPosix *p, uint64_t addr) {
    uint64_t base = addr & ~(UR_PAGE_SIZE - 1ULL);
    size_t b = (size_t)((base >> 12) & 1023ULL);
    UrPage *node = p->buckets[b];
    while (node) {
        if (node->base == base) return node->data[addr & (UR_PAGE_SIZE - 1ULL)];
        node = node->next;
    }
    return 0u;
}

static inline void ur_posix_load_segment(UrPosix *p, uint64_t vaddr, const uint8_t *src, size_t filesz, uint64_t memsz) {
    for (size_t i = 0; i < filesz; i++) {
        ur_posix_write_byte(p, vaddr + (uint64_t)i, src[i]);
    }
    for (uint64_t i = (uint64_t)filesz; i < memsz; i++) {
        ur_posix_write_byte(p, vaddr + i, 0u);
    }
}

static inline void ur_posix_premap_stack(UrPosix *p) {
    for (uint64_t k = 0; k < 16ULL; k++) {
        (void)ur_posix_get_page(p, UR_INITIAL_RSP - (k + 1ULL) * UR_PAGE_SIZE, true);
    }
}

static inline uint64_t ur_posix_read(const UrPosix *p, uint64_t addr, UrWidth w) {
    uint64_t val = 0;
    size_t n = (size_t)w / 8u;
    for (size_t i = 0; i < n; i++) {
        val |= ((uint64_t)ur_posix_read_byte(p, addr + i)) << (i * 8u);
    }
    return val;
}

static inline void ur_posix_write(UrPosix *p, uint64_t addr, UrWidth w, uint64_t val) {
    size_t n = (size_t)w / 8u;
    for (size_t i = 0; i < n; i++) {
        ur_posix_write_byte(p, addr + i, (uint8_t)((val >> (i * 8u)) & 0xFFu));
    }
}

static inline void ur_posix_append_stdout(UrPosix *p, const uint8_t *buf, size_t len) {
    if (len == 0u) return;
    if (p->stdout_len + len + 1u > p->stdout_cap) {
        size_t ncap = p->stdout_cap == 0u ? 256u : p->stdout_cap * 2u;
        while (ncap < p->stdout_len + len + 1u) ncap *= 2u;
        uint8_t *nb = (uint8_t *)realloc(p->stdout_buf, ncap);
        if (!nb) return;
        p->stdout_buf = nb;
        p->stdout_cap = ncap;
    }
    memcpy(p->stdout_buf + p->stdout_len, buf, len);
    p->stdout_len += len;
    p->stdout_buf[p->stdout_len] = 0u;
}

static inline void ur_posix_syscall(UrPosix *p, uint64_t pc, uint64_t num, UrCpu *cpu) {
    uint64_t rdi = cpu->gpr[7];
    uint64_t rsi = cpu->gpr[6];
    uint64_t rdx = cpu->gpr[2];
    if (p->abi == UR_ABI_LINUX_SYSV) {
        if (num == 1ULL) {
            uint64_t cnt = (rdx > 65536ULL) ? 65536ULL : rdx;
            uint8_t *tmp = (uint8_t *)malloc((size_t)(cnt == 0 ? 1 : cnt));
            if (tmp) {
                for (uint64_t i = 0; i < cnt; i++) tmp[i] = ur_posix_read_byte(p, rsi + i);
                if (rdi == 1ULL || rdi == 2ULL) ur_posix_append_stdout(p, tmp, (size_t)cnt);
                free(tmp);
            }
            ur_write_gpr(cpu, 0, UR_W64, cnt);
        } else if (num == 9ULL) {
            uint64_t len = rsi < UR_PAGE_SIZE ? UR_PAGE_SIZE : rsi;
            len = (len + UR_PAGE_SIZE - 1ULL) & ~(UR_PAGE_SIZE - 1ULL);
            uint64_t base = p->heap_cursor;
            p->heap_cursor += len;
            ur_write_gpr(cpu, 0, UR_W64, base);
        } else if (num == 60ULL || num == 231ULL) {
            cpu->halted = true;
            cpu->has_exit_code = true;
            cpu->exit_code = (int64_t)rdi;
            cpu->halt_reason = "linux sys_exit";
        } else {
            ur_traps_push(&p->traps, "unimplemented_syscall", pc, num, "syscall(linux-sysv)", ur_linux_syscall_hint(num));
        }
    } else {
        if (num == 1ULL) {
            cpu->halted = true;
            cpu->has_exit_code = true;
            cpu->exit_code = (int64_t)rdi;
            cpu->halt_reason = "orbis sys_exit";
        } else if (num == 4ULL) {
            uint64_t cnt = (rdx > 65536ULL) ? 65536ULL : rdx;
            uint8_t *tmp = (uint8_t *)malloc((size_t)(cnt == 0 ? 1 : cnt));
            if (tmp) {
                for (uint64_t i = 0; i < cnt; i++) tmp[i] = ur_posix_read_byte(p, rsi + i);
                if (rdi == 1ULL || rdi == 2ULL) ur_posix_append_stdout(p, tmp, (size_t)cnt);
                free(tmp);
            }
            ur_write_gpr(cpu, 0, UR_W64, cnt);
        } else if (num == 477ULL) {
            uint64_t len = rsi < UR_PAGE_SIZE ? UR_PAGE_SIZE : rsi;
            len = (len + UR_PAGE_SIZE - 1ULL) & ~(UR_PAGE_SIZE - 1ULL);
            uint64_t base = p->heap_cursor;
            p->heap_cursor += len;
            ur_write_gpr(cpu, 0, UR_W64, base);
        } else if (num == 0x2000ULL) {
            uint32_t w = (uint32_t)((rsi > 1920ULL) ? 1920ULL : rsi);
            uint32_t h = (uint32_t)((rdx > 1080ULL) ? 1080ULL : rdx);
            size_t byte_len = (size_t)w * (size_t)h * 3u;
            ur_fb_free(&p->fb);
            memset(&p->fb, 0, sizeof(p->fb));
            p->fb.width = w;
            p->fb.height = h;
            p->fb.rgb = (uint8_t *)malloc(byte_len > 0 ? byte_len : 1u);
            if (p->fb.rgb) {
                for (size_t i = 0; i < byte_len; i++) {
                    p->fb.rgb[i] = ur_posix_read_byte(p, rdi + (uint64_t)i);
                }
                ur_fb_compute_metrics(&p->fb);
                p->has_fb = true;
            }
            ur_write_gpr(cpu, 0, UR_W64, 0ULL);
        } else {
            ur_traps_push(&p->traps, "unimplemented_syscall", pc, num, "syscall(orbis-freebsd)", ur_orbis_syscall_hint(num));
        }
    }
}

static inline void ur_posix_free(UrPosix *p) {
    for (size_t i = 0; i < 1024u; i++) {
        UrPage *node = p->buckets[i];
        while (node) {
            UrPage *next = node->next;
            free(node);
            node = next;
        }
        p->buckets[i] = NULL;
    }
    free(p->stdout_buf);
    p->stdout_buf = NULL;
    ur_fb_free(&p->fb);
    ur_traps_free(&p->traps);
}

/* --- CLI Args & JSON Reporting --- */

typedef struct {
    uint64_t max_steps;
    uint32_t max_frames;
    const char *out_fb;
    bool json;
    bool strict;
} UrCliArgs;

static inline UrCliArgs ur_parse_args(int argc, char **argv) {
    UrCliArgs args;
    args.max_steps = 2000000ULL;
    args.max_frames = 2u;
    args.out_fb = NULL;
    args.json = false;
    args.strict = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            args.json = true;
        } else if (strcmp(argv[i], "--strict") == 0) {
            args.strict = true;
        } else if (strcmp(argv[i], "--max-steps") == 0 && i + 1 < argc) {
            args.max_steps = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-frames") == 0 && i + 1 < argc) {
            args.max_frames = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--out-fb") == 0 && i + 1 < argc) {
            args.out_fb = argv[++i];
        }
    }
    return args;
}

static inline void ur_print_json_escaped(const char *s, size_t len) {
    putchar('"');
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') fputs("\\\"", stdout);
        else if (c == '\\') fputs("\\\\", stdout);
        else if (c == '\n') fputs("\\n", stdout);
        else if (c == '\r') fputs("\\r", stdout);
        else if (c == '\t') fputs("\\t", stdout);
        else if (c < 0x20u) printf("\\u%04x", (unsigned int)c);
        else putchar((int)c);
    }
    putchar('"');
}

static inline void ur_print_report_json(
    const char *arch,
    const char *abi,
    uint64_t steps,
    uint32_t frames,
    const UrCpu *cpu,
    const uint8_t *stdout_buf,
    size_t stdout_len,
    const UrFramebuffer *fb,
    const UrTrapList *traps
) {
    printf("{\n");
    printf("  \"mode\": \"aot-c11\",\n");
    printf("  \"arch\": \"%s\",\n", arch);
    printf("  \"abi\": \"%s\",\n", abi);
    printf("  \"steps_executed\": %llu,\n", (unsigned long long)steps);
    printf("  \"frames_rendered\": %u,\n", frames);
    if (cpu->has_exit_code) {
        printf("  \"exit_code\": %lld,\n", (long long)cpu->exit_code);
    } else {
        printf("  \"exit_code\": null,\n");
    }
    printf("  \"halt_reason\": ");
    ur_print_json_escaped(cpu->halt_reason ? cpu->halt_reason : "", cpu->halt_reason ? strlen(cpu->halt_reason) : 0u);
    printf(",\n  \"stdout\": ");
    ur_print_json_escaped(stdout_buf ? (const char *)stdout_buf : "", stdout_len);
    if (fb && fb->rgb) {
        printf(",\n  \"framebuffer\": {\n");
        printf("    \"width\": %u,\n", fb->width);
        printf("    \"height\": %u,\n", fb->height);
        printf("    \"sha256\": \"%s\",\n", fb->sha256);
        printf("    \"non_black_pixels\": %zu,\n", fb->non_black_pixels);
        printf("    \"unique_colors\": %zu\n", fb->unique_colors);
        printf("  },\n");
    } else {
        printf(",\n  \"framebuffer\": null,\n");
    }
    printf("  \"traps\": [");
    for (size_t i = 0; i < traps->len; i++) {
        const UrTrap *t = &traps->items[i];
        if (i > 0) printf(",");
        printf("\n    {\n");
        printf("      \"kind\": \"%s\",\n", t->kind);
        printf("      \"guest_pc\": \"0x%llx\",\n", (unsigned long long)t->guest_pc);
        printf("      \"address_or_id\": \"0x%llx\",\n", (unsigned long long)t->address_or_id);
        printf("      \"address_or_id_dec\": %llu,\n", (unsigned long long)t->address_or_id);
        printf("      \"access\": \"%s\",\n", t->access);
        printf("      \"symbol_hint\": ");
        ur_print_json_escaped(t->symbol_hint ? t->symbol_hint : "", t->symbol_hint ? strlen(t->symbol_hint) : 0u);
        printf("\n    }");
    }
    if (traps->len > 0) printf("\n  ");
    printf("]\n}\n");
}

#ifdef __cplusplus
}
#endif

#endif /* UR_AOT_RT_H */
"#;
