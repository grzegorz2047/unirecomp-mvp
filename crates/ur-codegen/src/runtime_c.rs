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
    UR_ALU_ADC,
    UR_ALU_SUB,
    UR_ALU_SBC,
    UR_ALU_RSB,
    UR_ALU_RSC,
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
    UR_ALU_TEQ,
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
    uint8_t cpsr_mode;
    bool cpsr_irq_disable;
    bool cpsr_fiq_disable;
    uint32_t spsr_irq;
    uint32_t spsr_svc;
    uint32_t banked_sp_usr;
    uint32_t banked_lr_usr;
    uint32_t banked_sp_irq;
    uint32_t banked_lr_irq;
    uint32_t banked_sp_svc;
    uint32_t banked_lr_svc;
    bool halted;
    bool has_exit_code;
    int64_t exit_code;
    const char *halt_reason;
    char halt_reason_buf[128];
} UrCpu;

static inline void ur_set_halt_reason_u64(UrCpu *cpu, const char *fmt, uint64_t v) {
    snprintf(cpu->halt_reason_buf, sizeof(cpu->halt_reason_buf), fmt, (unsigned long long)v);
    cpu->halt_reason = cpu->halt_reason_buf;
}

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
    cpu->cpsr_mode = 0x1Fu;
    cpu->spsr_irq = 0x1Fu;
    cpu->spsr_svc = 0x1Fu;
    cpu->banked_sp_usr = 0x03007F00u;
    cpu->banked_sp_irq = 0x03007FA0u;
    cpu->banked_sp_svc = 0x03007FE0u;
    cpu->halt_reason = "";
}

static inline uint32_t ur_cpu_read_cpsr(const UrCpu *cpu) {
    uint32_t v = (uint32_t)(cpu->cpsr_mode & 0x1Fu);
    if (cpu->thumb) v |= (1u << 5);
    if (cpu->cpsr_fiq_disable) v |= (1u << 6);
    if (cpu->cpsr_irq_disable) v |= (1u << 7);
    if (cpu->flags.v) v |= (1u << 28);
    if (cpu->flags.c) v |= (1u << 29);
    if (cpu->flags.z) v |= (1u << 30);
    if (cpu->flags.n) v |= (1u << 31);
    return v;
}

static inline uint32_t ur_cpu_read_psr(const UrCpu *cpu, bool spsr) {
    if (!spsr) return ur_cpu_read_cpsr(cpu);
    uint8_t m = (uint8_t)(cpu->cpsr_mode & 0x1Fu);
    if (m == 0x12u) return cpu->spsr_irq;
    if (m == 0x13u) return cpu->spsr_svc;
    return ur_cpu_read_cpsr(cpu);
}

static inline void ur_cpu_switch_mode(UrCpu *cpu, uint8_t new_mode) {
    uint8_t old_m = (uint8_t)(cpu->cpsr_mode & 0x1Fu);
    uint8_t dst_m = (uint8_t)(new_mode & 0x1Fu);
    if (old_m == dst_m) return;
    uint32_t sp = (uint32_t)cpu->gpr[13];
    uint32_t lr = (uint32_t)cpu->gpr[14];
    if (old_m == 0x12u) {
        cpu->banked_sp_irq = sp; cpu->banked_lr_irq = lr;
    } else if (old_m == 0x13u) {
        cpu->banked_sp_svc = sp; cpu->banked_lr_svc = lr;
    } else {
        cpu->banked_sp_usr = sp; cpu->banked_lr_usr = lr;
    }
    if (dst_m == 0x12u) {
        cpu->gpr[13] = (uint64_t)cpu->banked_sp_irq;
        cpu->gpr[14] = (uint64_t)cpu->banked_lr_irq;
    } else if (dst_m == 0x13u) {
        cpu->gpr[13] = (uint64_t)cpu->banked_sp_svc;
        cpu->gpr[14] = (uint64_t)cpu->banked_lr_svc;
    } else {
        cpu->gpr[13] = (uint64_t)cpu->banked_sp_usr;
        cpu->gpr[14] = (uint64_t)cpu->banked_lr_usr;
    }
    cpu->cpsr_mode = dst_m;
}

static inline void ur_cpu_write_psr(UrCpu *cpu, bool spsr, uint8_t field_mask, uint32_t val) {
    uint32_t mask = 0u;
    if ((field_mask & 0x01u) != 0u) mask |= 0x000000FFu;
    if ((field_mask & 0x02u) != 0u) mask |= 0x0000FF00u;
    if ((field_mask & 0x04u) != 0u) mask |= 0x00FF0000u;
    if ((field_mask & 0x08u) != 0u) mask |= 0xFF000000u;
    if (spsr) {
        uint8_t m = (uint8_t)(cpu->cpsr_mode & 0x1Fu);
        if (m == 0x12u) cpu->spsr_irq = (cpu->spsr_irq & ~mask) | (val & mask);
        else if (m == 0x13u) cpu->spsr_svc = (cpu->spsr_svc & ~mask) | (val & mask);
        return;
    }
    if ((field_mask & 0x01u) != 0u) {
        ur_cpu_switch_mode(cpu, (uint8_t)(val & 0x1Fu));
        cpu->cpsr_fiq_disable = (val & (1u << 6)) != 0u;
        cpu->cpsr_irq_disable = (val & (1u << 7)) != 0u;
        if ((field_mask & 0x10u) != 0u) {
            cpu->thumb = (val & (1u << 5)) != 0u;
        }
    }
    if ((field_mask & 0x08u) != 0u) {
        cpu->flags.v = (val & (1u << 28)) != 0u;
        cpu->flags.c = (val & (1u << 29)) != 0u;
        cpu->flags.z = (val & (1u << 30)) != 0u;
        cpu->flags.n = (val & (1u << 31)) != 0u;
    }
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
        case UR_ALU_ADC: {
            uint64_t cin = cpu->flags.c ? 1ULL : 0ULL;
            uint64_t s1 = (a + b) & mask;
            r = (s1 + cin) & mask;
            if (w == UR_W64) {
                c = (s1 < a) || (r < s1);
            } else {
                c = ((a + b + cin) >> bits) != 0;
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
        case UR_ALU_SBC: {
            uint64_t bin = cpu->flags.c ? 0ULL : 1ULL;
            r = (a - b - bin) & mask;
            c = (a > b) || (a == b && bin == 0ULL);
            v = ((a ^ b) & (a ^ r) & sign) != 0;
            break;
        }
        case UR_ALU_RSB: {
            r = (b - a) & mask;
            c = (b >= a);
            v = ((b ^ a) & (b ^ r) & sign) != 0;
            break;
        }
        case UR_ALU_RSC: {
            uint64_t bin = cpu->flags.c ? 0ULL : 1ULL;
            r = (b - a - bin) & mask;
            c = (b > a) || (b == a && bin == 0ULL);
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
        case UR_ALU_TEQ:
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
            uint64_t sh_raw = b;
            bool neg = (a & sign) != 0;
            if (sh_raw == 0) {
                r = a;
            } else if (sh_raw >= bits) {
                r = neg ? mask : 0ULL;
                c = neg;
            } else {
                uint32_t sh = (uint32_t)sh_raw;
                c = ((a >> (sh - 1u)) & 1ULL) != 0;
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
            if (b == 0) {
                r = a;
            } else {
                uint32_t sh = (uint32_t)(b % bits);
                if (sh == 0) {
                    r = a;
                } else {
                    r = ((a >> sh) | (a << (bits - sh))) & mask;
                }
                c = (r & sign) != 0;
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

typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    size_t buf_len;
    uint64_t total_bytes;
} UrSha256;

static inline void ur_sha256_init(UrSha256 *ctx) {
    ctx->h[0] = 0x6a09e667u; ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u; ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu; ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu; ctx->h[7] = 0x5be0cd19u;
    ctx->buf_len = 0u;
    ctx->total_bytes = 0ULL;
}

static inline void ur_sha256_compress(uint32_t h[8], const uint8_t block[64]) {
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
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        const uint8_t *p = block + (size_t)i * 4u;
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

static inline void ur_sha256_update(UrSha256 *ctx, const uint8_t *data, size_t len) {
    ctx->total_bytes += (uint64_t)len;
    size_t off = 0u;
    if (ctx->buf_len > 0u) {
        size_t need = 64u - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64u) {
            ur_sha256_compress(ctx->h, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (off + 64u <= len) {
        ur_sha256_compress(ctx->h, data + off);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

static inline void ur_sha256_finish_hex(UrSha256 *ctx, char out_hex[65]) {
    uint64_t bit_len = ctx->total_bytes * 8ULL;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        if (ctx->buf_len < 64u) {
            memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        }
        ur_sha256_compress(ctx->h, ctx->buf);
        ctx->buf_len = 0u;
    }
    if (ctx->buf_len < 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    }
    for (int i = 0; i < 8; i++) {
        ctx->buf[63 - i] = (uint8_t)((bit_len >> (i * 8)) & 0xFFu);
    }
    ur_sha256_compress(ctx->h, ctx->buf);
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 4; j++) {
            uint8_t byte = (uint8_t)((ctx->h[i] >> (24 - j * 8)) & 0xFFu);
            out_hex[(i * 4 + j) * 2] = HEX[byte >> 4];
            out_hex[(i * 4 + j) * 2 + 1] = HEX[byte & 0xFu];
        }
    }
    out_hex[64] = '\0';
}

static inline void ur_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    UrSha256 ctx;
    ur_sha256_init(&ctx);
    if (len > 0u) {
        ur_sha256_update(&ctx, data, len);
    }
    ur_sha256_finish_hex(&ctx, out_hex);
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

/* @@UR_GBA_MMIO_TABLE@@ */

static inline const UrGbaMmioSpec *ur_gba_mmio_lookup(uint64_t off) {
    if (off > 0x3FFULL) return NULL;
    uint16_t o = (uint16_t)off;
    for (size_t i = 0u; i < UR_GBA_MMIO_TABLE_LEN; i++) {
        if (o >= UR_GBA_MMIO_TABLE[i].start && o <= UR_GBA_MMIO_TABLE[i].end) {
            return &UR_GBA_MMIO_TABLE[i];
        }
    }
    return NULL;
}

static inline bool ur_gba_is_test_trap_mmio(uint64_t addr) {
    return addr >= UR_GBA_TEST_TRAP_MMIO_0 && addr <= UR_GBA_TEST_TRAP_MMIO_1 + 3ULL;
}

static inline const char *ur_gba_test_trap_hint(uint64_t addr) {
    if (addr >= UR_GBA_TEST_TRAP_MMIO_0 && addr <= UR_GBA_TEST_TRAP_MMIO_0 + 3ULL) {
        return "UR_TEST_TRAP_0 (Synthetic test-only trap register)";
    }
    if (addr >= UR_GBA_TEST_TRAP_MMIO_1 && addr <= UR_GBA_TEST_TRAP_MMIO_1 + 3ULL) {
        return "UR_TEST_TRAP_1 (Synthetic test-only trap register)";
    }
    return NULL;
}

static inline bool ur_gba_is_missing_mmio(uint64_t off) {
    const UrGbaMmioSpec *s = ur_gba_mmio_lookup(off);
    return !s || s->status == UR_MMIO_MISSING;
}

static inline const char *ur_gba_mmio_hint(uint64_t addr) {
    if (addr >= 0x04000000ULL && addr < 0x04000400ULL) {
        const UrGbaMmioSpec *s = ur_gba_mmio_lookup(addr - 0x04000000ULL);
        if (s) return s->name;
    }
    return "Unknown GBA MMIO Register (consult GBATEK)";
}

static inline const char *ur_read_width_access(UrWidth w) {
    switch (w) {
        case UR_W8:  return "read.i8";
        case UR_W16: return "read.i16";
        case UR_W32: return "read.i32";
        case UR_W64: return "read.i64";
    }
    return "read.i32";
}

static inline const char *ur_write_width_access(UrWidth w) {
    switch (w) {
        case UR_W8:  return "write.i8";
        case UR_W16: return "write.i16";
        case UR_W32: return "write.i32";
        case UR_W64: return "write.i64";
    }
    return "write.i32";
}

static inline const char *ur_dma_timing3_hint(size_t ch) {
    switch (ch) {
        case 0u: return "DMA0CNT_H (start timing 3: prohibited)";
        case 1u: return "DMA1CNT_H (start timing 3: non-FIFO destination)";
        case 2u: return "DMA2CNT_H (start timing 3: non-FIFO destination)";
        case 3u: return "DMA3CNT_H (start timing 3: Video Capture)";
        default: return "DMAxCNT_H (start timing 3: Special)";
    }
}

static inline const char *ur_gba_swi_hint(uint32_t id) {
    switch (id) {
        case 0x00: return "SoftReset";
        case 0x01: return "RegisterRamReset";
        case 0x02: return "Halt";
        case 0x04: return "IntrWait";
        case 0x05: return "VBlankIntrWait";
        case 0x06: return "Div";
        case 0x07: return "DivArm";
        case 0x08: return "Sqrt";
        case 0x0B: return "CpuSet";
        case 0x0C: return "CpuFastSet";
        case 0x0E: return "BgAffineSet";
        case 0x0F: return "ObjAffineSet";
        case 0x10: return "BitUnPack";
        case 0x11: return "LZ77UnCompWram";
        case 0x12: return "LZ77UnCompVram";
        case 0x14: return "RLUnCompWram";
        case 0x15: return "RLUnCompVram";
        case 0x19: return "SoundBias";
        case 0x1F: return "MidiKey2Freq (Audio BIOS)";
        case 0x25: return "MultiBoot";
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
    snprintf(cpu->halt_reason_buf, sizeof(cpu->halt_reason_buf), "unimplemented opcode at 0x%llx: %s", (unsigned long long)addr, reason);
    cpu->halt_reason = cpu->halt_reason_buf;
}

/* --- GBA Platform --- */

#define UR_GBA_EWRAM_BASE      0x02000000ULL
#define UR_GBA_IWRAM_BASE      0x03000000ULL
#define UR_GBA_IO_BASE         0x04000000ULL
#define UR_GBA_PAL_BASE        0x05000000ULL
#define UR_GBA_VRAM_BASE       0x06000000ULL
#define UR_GBA_OAM_BASE        0x07000000ULL
#define UR_GBA_ROM_BASE        0x08000000ULL
#define UR_GBA_SRAM_BASE       0x0E000000ULL
#define UR_GBA_BIOS_IRQ_RET    0x00000138ULL
/* @@UR_GBA_CLOCK_CONSTANTS@@ */

static inline int32_t ur_asr32(int32_t v, uint32_t sh) {
    if (sh == 0u) return v;
    if (sh >= 32u) return (v < 0) ? -1 : 0;
    uint32_t uv = (uint32_t)v;
    if (v < 0) {
        return (int32_t)((uv >> sh) | (0xFFFFFFFFu << (32u - sh)));
    }
    return (int32_t)(uv >> sh);
}

static inline int32_t ur_div_euclid(int32_t a, int32_t d) {
    int32_t q = a / d;
    int32_t r = a % d;
    if (r < 0) q -= 1;
    return q;
}

static inline int32_t ur_rem_euclid(int32_t a, int32_t d) {
    int32_t r = a % d;
    if (r < 0) r += d;
    return r;
}

static inline int32_t ur_gba_sin_q64_first(int32_t pos) {
    static const int16_t SIN_Q64[65] = {
        0, 402, 804, 1205, 1606, 2006, 2404, 2801, 3196, 3590, 3981, 4370, 4756, 5139, 5520, 5897,
        6270, 6639, 7005, 7366, 7723, 8076, 8423, 8765, 9102, 9434, 9760, 10080, 10394, 10702, 11003,
        11297, 11585, 11866, 12140, 12406, 12665, 12916, 13160, 13395, 13623, 13842, 14053, 14256,
        14449, 14635, 14811, 14978, 15137, 15286, 15426, 15557, 15679, 15791, 15893, 15986, 16069,
        16143, 16207, 16261, 16305, 16340, 16364, 16379, 16384
    };
    if (pos <= 0) return 0;
    size_t idx = (size_t)(pos >> 8);
    if (idx >= 64u) return (int32_t)SIN_Q64[64];
    int32_t frac = pos & 0xFF;
    int32_t a = (int32_t)SIN_Q64[idx];
    int32_t b = (int32_t)SIN_Q64[idx + 1u];
    return a + ur_asr32((b - a) * frac, 8u);
}

static inline int32_t ur_gba_sin_q14(uint16_t angle16) {
    uint16_t q = (uint16_t)((angle16 >> 14) & 3u);
    int32_t within = (int32_t)(angle16 & 0x3FFFu);
    if (q == 0u) return ur_gba_sin_q64_first(within);
    if (q == 1u) return ur_gba_sin_q64_first(16384 - within);
    if (q == 2u) return -ur_gba_sin_q64_first(within);
    return -ur_gba_sin_q64_first(16384 - within);
}

static inline int32_t ur_gba_cos_q14(uint16_t angle16) {
    return ur_gba_sin_q14((uint16_t)(angle16 + 0x4000u));
}

static inline uint16_t ur_gba_apply_bldy(uint16_t c, uint16_t layer_bit, uint16_t bldcnt, uint16_t evy) {
    uint16_t eff = (uint16_t)((bldcnt >> 6) & 3u);
    if ((eff != 2u && eff != 3u) || evy == 0u || (bldcnt & (uint16_t)(1u << layer_bit)) == 0u) {
        return c;
    }
    uint16_t r = (uint16_t)(c & 0x1Fu);
    uint16_t g = (uint16_t)((c >> 5) & 0x1Fu);
    uint16_t b = (uint16_t)((c >> 10) & 0x1Fu);
    if (eff == 2u) {
        r = (uint16_t)(r + ((31u - r) * evy) / 16u);
        g = (uint16_t)(g + ((31u - g) * evy) / 16u);
        b = (uint16_t)(b + ((31u - b) * evy) / 16u);
    } else {
        r = (uint16_t)(r - (r * evy) / 16u);
        g = (uint16_t)(g - (g * evy) / 16u);
        b = (uint16_t)(b - (b * evy) / 16u);
    }
    return (uint16_t)((r & 0x1Fu) | ((g & 0x1Fu) << 5) | ((b & 0x1Fu) << 10));
}

static inline uint16_t ur_gba_blend_alpha(uint16_t c1, uint16_t c2, uint16_t eva, uint16_t evb) {
    uint32_t r = ((uint32_t)(c1 & 0x1Fu) * eva + (uint32_t)(c2 & 0x1Fu) * evb) / 16u;
    uint32_t g = ((uint32_t)((c1 >> 5) & 0x1Fu) * eva + (uint32_t)((c2 >> 5) & 0x1Fu) * evb) / 16u;
    uint32_t b = ((uint32_t)((c1 >> 10) & 0x1Fu) * eva + (uint32_t)((c2 >> 10) & 0x1Fu) * evb) / 16u;
    if (r > 31u) r = 31u;
    if (g > 31u) g = 31u;
    if (b > 31u) b = 31u;
    return (uint16_t)(r | (g << 5) | (b << 10));
}

static inline void ur_gba_normalize_win_range(uint16_t reg, uint32_t limit, uint32_t *out_start, uint32_t *out_end) {
    uint32_t start = (uint32_t)((reg >> 8) & 0xFFu);
    uint32_t end = (uint32_t)(reg & 0xFFu);
    if (start > limit && start > end) start = 0u;
    if (end > limit) {
        end = limit;
        if (start > limit) start = limit;
    }
    *out_start = start;
    *out_end = end;
}

static inline bool ur_gba_in_win_range(uint32_t coord, uint32_t start, uint32_t end) {
    return (start <= end) ? (coord >= start && coord < end) : (coord >= start || coord < end);
}

typedef struct {
    uint16_t color;
    uint8_t prio;
    uint8_t semi_transparent;
} UrObjPixel;

typedef struct {
    uint8_t idx;
    uint8_t prio;
    uint8_t kind; /* 0=regular, 1=affine, 2=mode3, 3=mode4 */
    uint8_t is_8bpp;
    uint8_t mosaic;
    uint8_t wrap;
    size_t char_base;
    size_t screen_base;
    uint32_t w_px;
    uint32_t h_px;
    uint32_t hofs;
    uint32_t vofs;
    size_t size_tiles;
    int32_t size_px;
    int32_t pa, pb, pc, pd;
    int32_t ref_x, ref_y;
    size_t page_off;
} UrBgLayer;

typedef struct {
    uint32_t sample_rate_hz;
    uint64_t samples_generated;
    uint64_t non_silent_samples;
    uint16_t peak_abs;
    uint64_t dma_fifo_a_refills;
    uint64_t dma_fifo_b_refills;
    char pcm_sha256[65];
} UrGbaAudioSummary;

typedef struct {
    int8_t buf[32];
    uint8_t head;
    uint8_t len;
    int8_t latched;
    uint64_t pops;
    uint64_t dma_refills;
} UrDirectSoundFifo;

typedef struct {
    bool active;
    bool dac_enabled;
    uint8_t duty;
    uint8_t duty_pos;
    uint16_t freq;
    uint64_t period_sub;
    uint8_t len_counter;
    bool len_enable;
    uint8_t env_init;
    bool env_add;
    uint8_t env_period;
    uint8_t env_timer;
    uint8_t env_vol;
    uint8_t sweep_period;
    bool sweep_negate;
    uint8_t sweep_shift;
    uint8_t sweep_timer;
    uint16_t sweep_shadow;
    bool sweep_enabled;
    bool sweep_negated;
} UrPulseCh;

typedef struct {
    bool active;
    bool dac_enabled;
    bool dimension;
    uint8_t bank;
    uint8_t cur_bank;
    uint8_t pos;
    uint8_t vol_code;
    uint16_t rate;
    uint64_t period_sub;
    uint16_t len_counter;
    bool len_enable;
    uint8_t wave_ram[32];
} UrWaveCh;

typedef struct {
    bool active;
    bool dac_enabled;
    uint8_t len_counter;
    bool len_enable;
    uint8_t env_init;
    bool env_add;
    uint8_t env_period;
    uint8_t env_timer;
    uint8_t env_vol;
    uint8_t ratio;
    bool width_7;
    uint8_t shift;
    uint16_t lfsr;
    uint64_t period_sub;
} UrNoiseCh;

typedef struct {
    bool master_enable;
    UrPulseCh ch1;
    UrPulseCh ch2;
    UrWaveCh ch3;
    UrNoiseCh ch4;
    UrDirectSoundFifo fifo[2];
    uint64_t fs_sub;
    uint8_t fs_step;
    uint64_t samples_generated;
    uint64_t non_silent_samples;
    uint16_t peak_abs;
    UrSha256 pcm_sha;
} UrGbaAudio;

static inline void ur_gba_fifo_reset(UrDirectSoundFifo *f) {
    f->head = 0u;
    f->len = 0u;
    f->latched = 0;
}

static inline void ur_gba_fifo_push_byte(UrDirectSoundFifo *f, int8_t b) {
    if (f->len < 32u) {
        size_t idx = ((size_t)f->head + (size_t)f->len) & 31u;
        f->buf[idx] = b;
        f->len++;
    } else {
        f->buf[f->head] = b;
        f->head = (uint8_t)((f->head + 1u) & 31u);
    }
}

static inline void ur_gba_fifo_push_word(UrDirectSoundFifo *f, uint32_t word) {
    ur_gba_fifo_push_byte(f, (int8_t)(uint8_t)(word & 0xFFu));
    ur_gba_fifo_push_byte(f, (int8_t)(uint8_t)((word >> 8) & 0xFFu));
    ur_gba_fifo_push_byte(f, (int8_t)(uint8_t)((word >> 16) & 0xFFu));
    ur_gba_fifo_push_byte(f, (int8_t)(uint8_t)((word >> 24) & 0xFFu));
}

static inline bool ur_gba_fifo_pop(UrDirectSoundFifo *f) {
    if (f->len > 0u) {
        f->latched = f->buf[f->head];
        f->head = (uint8_t)((f->head + 1u) & 31u);
        f->len--;
    } else {
        f->latched = 0;
    }
    f->pops++;
    return f->len <= 16u;
}

static inline uint16_t ur_gba_pulse_calc_sweep(UrPulseCh *ch) {
    uint16_t delta = (uint16_t)(ch->sweep_shadow >> ch->sweep_shift);
    if (ch->sweep_negate) {
        ch->sweep_negated = true;
        return (delta > ch->sweep_shadow) ? 0u : (uint16_t)(ch->sweep_shadow - delta);
    }
    return (uint16_t)(ch->sweep_shadow + delta);
}

static inline void ur_gba_pulse_trigger(UrPulseCh *ch, bool has_sweep) {
    ch->active = ch->dac_enabled;
    if (ch->len_counter == 0u) ch->len_counter = 64u;
    ch->period_sub = 0ULL;
    ch->duty_pos = 0u;
    ch->env_vol = ch->env_init;
    ch->env_timer = (ch->env_period == 0u) ? 8u : ch->env_period;
    if (has_sweep) {
        ch->sweep_shadow = ch->freq;
        ch->sweep_timer = (ch->sweep_period == 0u) ? 8u : ch->sweep_period;
        ch->sweep_enabled = (ch->sweep_period != 0u || ch->sweep_shift != 0u);
        ch->sweep_negated = false;
        if (ch->sweep_shift != 0u) {
            uint16_t nf = ur_gba_pulse_calc_sweep(ch);
            if (nf > 2047u) ch->active = false;
        }
    }
}

static inline void ur_gba_pulse_tick_osc(UrPulseCh *ch, uint64_t cycles) {
    if (!ch->active) return;
    uint64_t diff = (ch->freq < 2048u) ? (2048ULL - (uint64_t)ch->freq) : 1ULL;
    uint64_t period = diff * 16ULL;
    uint64_t total = ch->period_sub + cycles;
    ch->period_sub = total % period;
    uint64_t steps = total / period;
    if (steps > 0ULL) ch->duty_pos = (uint8_t)(((uint64_t)ch->duty_pos + steps) & 7ULL);
}

static inline void ur_gba_pulse_tick_len(UrPulseCh *ch) {
    if (ch->len_enable && ch->len_counter > 0u) {
        ch->len_counter--;
        if (ch->len_counter == 0u) ch->active = false;
    }
}

static inline void ur_gba_pulse_tick_env(UrPulseCh *ch) {
    if (ch->env_period == 0u) return;
    if (ch->env_timer > 0u) ch->env_timer--;
    if (ch->env_timer == 0u) {
        ch->env_timer = ch->env_period;
        if (ch->env_add) {
            if (ch->env_vol < 15u) ch->env_vol++;
        } else {
            if (ch->env_vol > 0u) ch->env_vol--;
        }
    }
}

static inline void ur_gba_pulse_tick_sweep(UrPulseCh *ch) {
    if (ch->sweep_timer > 0u) ch->sweep_timer--;
    if (ch->sweep_timer == 0u) {
        ch->sweep_timer = (ch->sweep_period == 0u) ? 8u : ch->sweep_period;
        if (ch->sweep_enabled && ch->sweep_period != 0u) {
            uint16_t nf = ur_gba_pulse_calc_sweep(ch);
            if (nf > 2047u) {
                ch->active = false;
            } else if (ch->sweep_shift != 0u) {
                ch->sweep_shadow = nf;
                ch->freq = nf;
                uint16_t nf2 = ur_gba_pulse_calc_sweep(ch);
                if (nf2 > 2047u) ch->active = false;
            }
        }
    }
}

static inline int32_t ur_gba_pulse_sample(const UrPulseCh *ch) {
    static const uint8_t DUTY[4][8] = {
        { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u },
        { 1u, 0u, 0u, 0u, 0u, 0u, 0u, 1u },
        { 1u, 0u, 0u, 0u, 0u, 1u, 1u, 1u },
        { 0u, 1u, 1u, 1u, 1u, 1u, 1u, 0u }
    };
    if (!ch->active || !ch->dac_enabled) return 0;
    int32_t v = (int32_t)ch->env_vol;
    return DUTY[ch->duty & 3u][ch->duty_pos & 7u] ? v : -v;
}

static inline void ur_gba_wave_sync_io(const UrWaveCh *ch, uint8_t io[0x400u]) {
    size_t cpu_bank = (size_t)((ch->bank & 1u) ^ 1u);
    memcpy(io + 0x90, ch->wave_ram + cpu_bank * 16u, 16u);
}

static inline void ur_gba_wave_reset_keep_ram(UrWaveCh *ch) {
    uint8_t saved[32];
    memcpy(saved, ch->wave_ram, 32u);
    memset(ch, 0, sizeof(*ch));
    memcpy(ch->wave_ram, saved, 32u);
}

static inline void ur_gba_wave_trigger(UrWaveCh *ch) {
    ch->active = ch->dac_enabled;
    if (ch->len_counter == 0u) ch->len_counter = 256u;
    ch->period_sub = 0ULL;
    ch->pos = 0u;
    ch->cur_bank = ch->dimension ? 0u : (uint8_t)(ch->bank & 1u);
}

static inline void ur_gba_wave_tick_osc(UrWaveCh *ch, uint64_t cycles) {
    if (!ch->active) return;
    uint64_t diff = (ch->rate < 2048u) ? (2048ULL - (uint64_t)ch->rate) : 1ULL;
    uint64_t period = diff * 8ULL;
    uint64_t total = ch->period_sub + cycles;
    ch->period_sub = total % period;
    uint64_t steps = total / period;
    if (steps > 0ULL) {
        if (ch->dimension) {
            uint64_t next = ((uint64_t)ch->cur_bank * 32ULL + (uint64_t)ch->pos + steps) & 63ULL;
            ch->cur_bank = (uint8_t)(next >> 5);
            ch->pos = (uint8_t)(next & 31ULL);
        } else {
            ch->pos = (uint8_t)(((uint64_t)ch->pos + steps) & 31ULL);
            ch->cur_bank = (uint8_t)(ch->bank & 1u);
        }
    }
}

static inline void ur_gba_wave_tick_len(UrWaveCh *ch) {
    if (ch->len_enable && ch->len_counter > 0u) {
        ch->len_counter--;
        if (ch->len_counter == 0u) ch->active = false;
    }
}

static inline int32_t ur_gba_wave_sample(const UrWaveCh *ch) {
    if (!ch->active || !ch->dac_enabled) return 0;
    size_t idx = ((size_t)ch->cur_bank * 16u + (size_t)(ch->pos / 2u)) & 31u;
    uint8_t raw_byte = ch->wave_ram[idx];
    uint8_t nib = ((ch->pos & 1u) == 0u) ? (uint8_t)((raw_byte >> 4) & 0x0Fu) : (uint8_t)(raw_byte & 0x0Fu);
    int32_t raw = (int32_t)nib * 2 - 15;
    if ((ch->vol_code & 4u) != 0u) return (raw * 3) / 4;
    switch (ch->vol_code & 3u) {
        case 1u: return raw;
        case 2u: return raw / 2;
        case 3u: return raw / 4;
        default: return 0;
    }
}

static inline void ur_gba_noise_reset(UrNoiseCh *ch) {
    memset(ch, 0, sizeof(*ch));
    ch->lfsr = 0x7FFFu;
}

static inline void ur_gba_noise_trigger(UrNoiseCh *ch) {
    ch->active = ch->dac_enabled;
    if (ch->len_counter == 0u) ch->len_counter = 64u;
    ch->period_sub = 0ULL;
    ch->env_vol = ch->env_init;
    ch->env_timer = (ch->env_period == 0u) ? 8u : ch->env_period;
    ch->lfsr = ch->width_7 ? 0x7Fu : 0x7FFFu;
}

static inline void ur_gba_noise_tick_osc(UrNoiseCh *ch, uint64_t cycles) {
    if (!ch->active || ch->shift >= 14u) return;
    uint64_t base_period = (ch->ratio == 0u) ? 32ULL : (64ULL * (uint64_t)ch->ratio);
    uint64_t period = base_period << (uint32_t)ch->shift;
    uint64_t total = ch->period_sub + cycles;
    ch->period_sub = total % period;
    uint64_t steps = total / period;
    if (steps > 2048ULL) steps = 2048ULL;
    for (uint64_t i = 0ULL; i < steps; i++) {
        uint16_t bit = (uint16_t)((ch->lfsr & 1u) ^ ((ch->lfsr >> 1) & 1u));
        ch->lfsr = (uint16_t)((ch->lfsr >> 1) | (uint16_t)(bit << 14));
        if (ch->width_7) {
            ch->lfsr = (uint16_t)((ch->lfsr & (uint16_t)~(1u << 6)) | (uint16_t)(bit << 6));
        }
    }
}

static inline void ur_gba_noise_tick_len(UrNoiseCh *ch) {
    if (ch->len_enable && ch->len_counter > 0u) {
        ch->len_counter--;
        if (ch->len_counter == 0u) ch->active = false;
    }
}

static inline void ur_gba_noise_tick_env(UrNoiseCh *ch) {
    if (ch->env_period == 0u) return;
    if (ch->env_timer > 0u) ch->env_timer--;
    if (ch->env_timer == 0u) {
        ch->env_timer = ch->env_period;
        if (ch->env_add) {
            if (ch->env_vol < 15u) ch->env_vol++;
        } else {
            if (ch->env_vol > 0u) ch->env_vol--;
        }
    }
}

static inline int32_t ur_gba_noise_sample(const UrNoiseCh *ch) {
    if (!ch->active || !ch->dac_enabled) return 0;
    int32_t v = (int32_t)ch->env_vol;
    return ((ch->lfsr & 1u) == 0u) ? v : -v;
}

static inline void ur_gba_audio_sync_soundcnt_x(const UrGbaAudio *a, uint8_t io[0x400u]) {
    uint8_t val = 0u;
    if (a->master_enable) {
        val |= 0x80u;
        if (a->ch1.active) val |= 0x01u;
        if (a->ch2.active) val |= 0x02u;
        if (a->ch3.active) val |= 0x04u;
        if (a->ch4.active) val |= 0x08u;
    }
    io[0x84] = val;
    io[0x85] = 0u;
}

static inline void ur_gba_audio_reset_regs(UrGbaAudio *a, uint8_t io[0x400u]) {
    a->master_enable = false;
    memset(&a->ch1, 0, sizeof(a->ch1));
    memset(&a->ch2, 0, sizeof(a->ch2));
    memset(&a->ch3, 0, sizeof(a->ch3));
    ur_gba_noise_reset(&a->ch4);
    ur_gba_fifo_reset(&a->fifo[0]);
    ur_gba_fifo_reset(&a->fifo[1]);
    a->fs_sub = 0ULL;
    a->fs_step = 0u;
    memset(io + 0x60, 0, 0x48u);
    io[0x88] = 0x00u;
    io[0x89] = 0x02u;
}

static inline void ur_gba_audio_write_io(UrGbaAudio *a, uint8_t io[0x400u], size_t off, const uint8_t *bytes, size_t len) {
    for (size_t i = 0u; i < len; i++) {
        size_t idx = off + i;
        if (idx < 0x60u || idx >= 0xA8u) continue;
        uint8_t b = bytes[i];
        if (idx >= 0xA0u && idx <= 0xA3u) {
            ur_gba_fifo_push_byte(&a->fifo[0], (int8_t)b);
            io[idx] = 0u;
        } else if (idx >= 0xA4u && idx <= 0xA7u) {
            ur_gba_fifo_push_byte(&a->fifo[1], (int8_t)b);
            io[idx] = 0u;
        } else if (idx >= 0x90u && idx <= 0x9Fu) {
            size_t cpu_bank = (size_t)((a->ch3.bank & 1u) ^ 1u);
            a->ch3.wave_ram[cpu_bank * 16u + (idx - 0x90u)] = b;
            io[idx] = b;
        } else if (idx == 0x88u) {
            io[0x88] = (uint8_t)(b & 0xFEu);
        } else if (idx == 0x89u) {
            io[0x89] = (uint8_t)(b & 0xC3u);
        } else if (idx == 0x84u) {
            bool new_en = (b & 0x80u) != 0u;
            if (!new_en) {
                a->master_enable = false;
                memset(&a->ch1, 0, sizeof(a->ch1));
                memset(&a->ch2, 0, sizeof(a->ch2));
                ur_gba_wave_reset_keep_ram(&a->ch3);
                ur_gba_noise_reset(&a->ch4);
                a->fs_sub = 0ULL;
                a->fs_step = 0u;
                memset(io + 0x60, 0, 0x23u);
                ur_gba_wave_sync_io(&a->ch3, io);
            } else if (!a->master_enable) {
                a->master_enable = true;
                a->fs_sub = 0ULL;
                a->fs_step = 0u;
            }
        } else if (idx == 0x85u) {
            io[0x85] = 0u;
        } else if (idx == 0x82u) {
            io[0x82] = (uint8_t)(b & 0x0Fu);
        } else if (idx == 0x83u) {
            if ((b & 0x08u) != 0u) ur_gba_fifo_reset(&a->fifo[0]);
            if ((b & 0x80u) != 0u) ur_gba_fifo_reset(&a->fifo[1]);
            io[0x83] = (uint8_t)(b & 0x77u);
        } else if (idx >= 0x60u && idx <= 0x81u) {
            if (!a->master_enable) continue;
            switch (idx) {
                case 0x60u: {
                    bool new_neg = (b & 0x08u) != 0u;
                    a->ch1.sweep_shift = (uint8_t)(b & 0x07u);
                    a->ch1.sweep_negate = new_neg;
                    a->ch1.sweep_period = (uint8_t)((b >> 4) & 0x07u);
                    if (!new_neg && a->ch1.sweep_negated) a->ch1.active = false;
                    io[0x60] = (uint8_t)(b & 0x7Fu);
                    break;
                }
                case 0x61u: io[0x61] = 0u; break;
                case 0x62u:
                    a->ch1.len_counter = (uint8_t)(64u - (b & 0x3Fu));
                    a->ch1.duty = (uint8_t)((b >> 6) & 0x03u);
                    io[0x62] = b;
                    break;
                case 0x63u:
                    a->ch1.env_period = (uint8_t)(b & 0x07u);
                    a->ch1.env_add = (b & 0x08u) != 0u;
                    a->ch1.env_init = (uint8_t)((b >> 4) & 0x0Fu);
                    a->ch1.dac_enabled = (b & 0xF8u) != 0u;
                    if (!a->ch1.dac_enabled) a->ch1.active = false;
                    io[0x63] = b;
                    break;
                case 0x64u:
                    a->ch1.freq = (uint16_t)((a->ch1.freq & 0x0700u) | (uint16_t)b);
                    io[0x64] = b;
                    break;
                case 0x65u:
                    a->ch1.freq = (uint16_t)((a->ch1.freq & 0x00FFu) | (((uint16_t)(b & 0x07u)) << 8));
                    a->ch1.len_enable = (b & 0x40u) != 0u;
                    io[0x65] = (uint8_t)(b & 0x47u);
                    if ((b & 0x80u) != 0u) ur_gba_pulse_trigger(&a->ch1, true);
                    break;
                case 0x68u:
                    a->ch2.len_counter = (uint8_t)(64u - (b & 0x3Fu));
                    a->ch2.duty = (uint8_t)((b >> 6) & 0x03u);
                    io[0x68] = b;
                    break;
                case 0x69u:
                    a->ch2.env_period = (uint8_t)(b & 0x07u);
                    a->ch2.env_add = (b & 0x08u) != 0u;
                    a->ch2.env_init = (uint8_t)((b >> 4) & 0x0Fu);
                    a->ch2.dac_enabled = (b & 0xF8u) != 0u;
                    if (!a->ch2.dac_enabled) a->ch2.active = false;
                    io[0x69] = b;
                    break;
                case 0x6Cu:
                    a->ch2.freq = (uint16_t)((a->ch2.freq & 0x0700u) | (uint16_t)b);
                    io[0x6C] = b;
                    break;
                case 0x6Du:
                    a->ch2.freq = (uint16_t)((a->ch2.freq & 0x00FFu) | (((uint16_t)(b & 0x07u)) << 8));
                    a->ch2.len_enable = (b & 0x40u) != 0u;
                    io[0x6D] = (uint8_t)(b & 0x47u);
                    if ((b & 0x80u) != 0u) ur_gba_pulse_trigger(&a->ch2, false);
                    break;
                case 0x70u: {
                    uint8_t old_bank = a->ch3.bank;
                    a->ch3.dimension = (b & 0x20u) != 0u;
                    a->ch3.bank = (uint8_t)((b >> 6) & 1u);
                    a->ch3.dac_enabled = (b & 0x80u) != 0u;
                    if (!a->ch3.dac_enabled) a->ch3.active = false;
                    io[0x70] = (uint8_t)(b & 0xE0u);
                    if (a->ch3.bank != old_bank) ur_gba_wave_sync_io(&a->ch3, io);
                    break;
                }
                case 0x71u: io[0x71] = 0u; break;
                case 0x72u:
                    a->ch3.len_counter = (uint16_t)(256u - (uint16_t)b);
                    io[0x72] = b;
                    break;
                case 0x73u:
                    a->ch3.vol_code = (uint8_t)((b >> 5) & 0x07u);
                    io[0x73] = (uint8_t)(b & 0xE0u);
                    break;
                case 0x74u:
                    a->ch3.rate = (uint16_t)((a->ch3.rate & 0x0700u) | (uint16_t)b);
                    io[0x74] = b;
                    break;
                case 0x75u:
                    a->ch3.rate = (uint16_t)((a->ch3.rate & 0x00FFu) | (((uint16_t)(b & 0x07u)) << 8));
                    a->ch3.len_enable = (b & 0x40u) != 0u;
                    io[0x75] = (uint8_t)(b & 0x47u);
                    if ((b & 0x80u) != 0u) ur_gba_wave_trigger(&a->ch3);
                    break;
                case 0x78u:
                    a->ch4.len_counter = (uint8_t)(64u - (b & 0x3Fu));
                    io[0x78] = (uint8_t)(b & 0x3Fu);
                    break;
                case 0x79u:
                    a->ch4.env_period = (uint8_t)(b & 0x07u);
                    a->ch4.env_add = (b & 0x08u) != 0u;
                    a->ch4.env_init = (uint8_t)((b >> 4) & 0x0Fu);
                    a->ch4.dac_enabled = (b & 0xF8u) != 0u;
                    if (!a->ch4.dac_enabled) a->ch4.active = false;
                    io[0x79] = b;
                    break;
                case 0x7Cu:
                    a->ch4.ratio = (uint8_t)(b & 0x07u);
                    a->ch4.width_7 = (b & 0x08u) != 0u;
                    a->ch4.shift = (uint8_t)((b >> 4) & 0x0Fu);
                    io[0x7C] = b;
                    break;
                case 0x7Du:
                    a->ch4.len_enable = (b & 0x40u) != 0u;
                    io[0x7D] = (uint8_t)(b & 0x40u);
                    if ((b & 0x80u) != 0u) ur_gba_noise_trigger(&a->ch4);
                    break;
                case 0x80u: io[0x80] = (uint8_t)(b & 0x77u); break;
                case 0x81u: io[0x81] = b; break;
                default: io[idx] = 0u; break;
            }
        }
    }
    ur_gba_audio_sync_soundcnt_x(a, io);
}

static inline void ur_gba_audio_tick_psg(UrGbaAudio *a, uint8_t io[0x400u], uint64_t cycles) {
    if (!a->master_enable || cycles == 0ULL) return;
    ur_gba_pulse_tick_osc(&a->ch1, cycles);
    ur_gba_pulse_tick_osc(&a->ch2, cycles);
    ur_gba_wave_tick_osc(&a->ch3, cycles);
    ur_gba_noise_tick_osc(&a->ch4, cycles);
    uint64_t total = a->fs_sub + cycles;
    while (total >= UR_GBA_CYCLES_PER_FRAME_SEQ) {
        total -= UR_GBA_CYCLES_PER_FRAME_SEQ;
        uint8_t step = a->fs_step;
        a->fs_step = (uint8_t)((a->fs_step + 1u) & 7u);
        if ((step & 1u) == 0u) {
            ur_gba_pulse_tick_len(&a->ch1);
            ur_gba_pulse_tick_len(&a->ch2);
            ur_gba_wave_tick_len(&a->ch3);
            ur_gba_noise_tick_len(&a->ch4);
        }
        if (step == 2u || step == 6u) {
            ur_gba_pulse_tick_sweep(&a->ch1);
        }
        if (step == 7u) {
            ur_gba_pulse_tick_env(&a->ch1);
            ur_gba_pulse_tick_env(&a->ch2);
            ur_gba_noise_tick_env(&a->ch4);
        }
    }
    a->fs_sub = total;
    ur_gba_audio_sync_soundcnt_x(a, io);
}

static inline void ur_gba_audio_emit_sample(UrGbaAudio *a, const uint8_t io[0x400u]) {
    int16_t l = 0, r = 0;
    if (a->master_enable) {
        int32_t s1 = ur_gba_pulse_sample(&a->ch1);
        int32_t s2 = ur_gba_pulse_sample(&a->ch2);
        int32_t s3 = ur_gba_wave_sample(&a->ch3);
        int32_t s4 = ur_gba_noise_sample(&a->ch4);
        uint8_t nr51 = io[0x81];
        int32_t psg_r = 0, psg_l = 0;
        if ((nr51 & 0x01u) != 0u) psg_r += s1;
        if ((nr51 & 0x02u) != 0u) psg_r += s2;
        if ((nr51 & 0x04u) != 0u) psg_r += s3;
        if ((nr51 & 0x08u) != 0u) psg_r += s4;
        if ((nr51 & 0x10u) != 0u) psg_l += s1;
        if ((nr51 & 0x20u) != 0u) psg_l += s2;
        if ((nr51 & 0x40u) != 0u) psg_l += s3;
        if ((nr51 & 0x80u) != 0u) psg_l += s4;

        uint8_t nr50 = io[0x80];
        psg_r *= (int32_t)(nr50 & 7u) + 1;
        psg_l *= (int32_t)((nr50 >> 4) & 7u) + 1;

        uint8_t psg_ratio = (uint8_t)(io[0x82] & 3u);
        if (psg_ratio == 1u) { psg_l /= 2; psg_r /= 2; }
        else if (psg_ratio == 0u) { psg_l /= 4; psg_r /= 4; }
        else if (psg_ratio != 2u) { psg_l = 0; psg_r = 0; }
        psg_l /= 2;
        psg_r /= 2;

        uint8_t cnt_h_hi = io[0x83];
        int32_t dma_a = (int32_t)a->fifo[0].latched * (((io[0x82] & 0x04u) != 0u) ? 4 : 2);
        int32_t dma_b = (int32_t)a->fifo[1].latched * (((io[0x82] & 0x08u) != 0u) ? 4 : 2);
        int32_t left = psg_l;
        int32_t right = psg_r;
        if ((cnt_h_hi & 0x01u) != 0u) right += dma_a;
        if ((cnt_h_hi & 0x02u) != 0u) left += dma_a;
        if ((cnt_h_hi & 0x10u) != 0u) right += dma_b;
        if ((cnt_h_hi & 0x20u) != 0u) left += dma_b;

        int32_t bias = (int32_t)(((uint16_t)io[0x88] | ((uint16_t)io[0x89] << 8)) & 0x03FFu);
        left += bias;
        right += bias;
        if (left < 0) left = 0; else if (left > 0x03FF) left = 0x03FF;
        if (right < 0) right = 0; else if (right > 0x03FF) right = 0x03FF;
        l = (int16_t)((left - 512) * 64);
        r = (int16_t)((right - 512) * 64);
    }
    uint16_t ul = (uint16_t)l;
    uint16_t ur = (uint16_t)r;
    uint8_t frame[4] = {
        (uint8_t)(ul & 0xFFu),
        (uint8_t)((ul >> 8) & 0xFFu),
        (uint8_t)(ur & 0xFFu),
        (uint8_t)((ur >> 8) & 0xFFu)
    };
    ur_sha256_update(&a->pcm_sha, frame, 4u);
    a->samples_generated++;
    if (l != 0 || r != 0) {
        a->non_silent_samples++;
        uint16_t abs_l = (l < 0) ? (uint16_t)(-(int32_t)l) : (uint16_t)l;
        uint16_t abs_r = (r < 0) ? (uint16_t)(-(int32_t)r) : (uint16_t)r;
        uint16_t peak = (abs_l > abs_r) ? abs_l : abs_r;
        if (peak > a->peak_abs) a->peak_abs = peak;
    }
}

static inline void ur_gba_audio_emit_silent(UrGbaAudio *a, uint64_t count) {
    static const uint8_t ZEROS[64] = {0};
    if (count == 0ULL) return;
    uint64_t rem = count * 4ULL;
    while (rem >= 64ULL) {
        ur_sha256_update(&a->pcm_sha, ZEROS, 64u);
        rem -= 64ULL;
    }
    if (rem > 0ULL) {
        ur_sha256_update(&a->pcm_sha, ZEROS, (size_t)rem);
    }
    a->samples_generated += count;
}

static inline void ur_gba_audio_summary(const UrGbaAudio *a, UrGbaAudioSummary *out) {
    out->sample_rate_hz = (uint32_t)UR_GBA_AUDIO_SAMPLE_RATE_HZ;
    out->samples_generated = a->samples_generated;
    out->non_silent_samples = a->non_silent_samples;
    out->peak_abs = a->peak_abs;
    out->dma_fifo_a_refills = a->fifo[0].dma_refills;
    out->dma_fifo_b_refills = a->fifo[1].dma_refills;
    UrSha256 copy = a->pcm_sha;
    ur_sha256_finish_hex(&copy, out->pcm_sha256);
}

typedef struct {
    uint8_t ewram[256u * 1024u];
    uint8_t iwram[32u * 1024u];
    uint8_t io[0x400u];
    uint8_t pal[1024u];
    uint8_t vram[96u * 1024u];
    uint8_t oam[1024u];
    uint8_t flash[128u * 1024u];
    uint8_t flash_bank;
    uint8_t flash_state;
    bool flash_id_mode;
    const uint8_t *rom;
    size_t rom_len;
    uint16_t timer_reload[4];
    uint16_t timer_counter[4];
    uint16_t timer_ctrl[4];
    uint32_t timer_sub[4];
    uint32_t dma_sad_cur[4];
    uint32_t dma_dad_cur[4];
    uint32_t frames_presented;
    uint32_t vblank_frames;
    uint16_t vcount;
    uint64_t cycles;
    UrGbaAudio audio;
    bool enable_test_trap_mmio;
    UrTrapList traps;
} UrGba;

static inline void ur_gba_init(UrGba *g, const uint8_t *rom, size_t rom_len) {
    memset(g, 0, sizeof(*g));
    memset(g->flash, 0xFF, sizeof(g->flash));
    g->rom = rom;
    g->rom_len = rom_len;
    g->io[0x88] = 0x00u;
    g->io[0x89] = 0x02u;
    g->io[0x130] = 0xFFu;
    g->io[0x131] = 0x03u;
    g->audio.ch4.lfsr = 0x7FFFu;
    ur_sha256_init(&g->audio.pcm_sha);
}

static inline void ur_gba_ram_sha256(const UrGba *g, char out_hex[65]) {
    UrSha256 ctx;
    ur_sha256_init(&ctx);
    ur_sha256_update(&ctx, g->ewram, sizeof(g->ewram));
    ur_sha256_update(&ctx, g->iwram, sizeof(g->iwram));
    ur_sha256_update(&ctx, g->io, sizeof(g->io));
    ur_sha256_update(&ctx, g->pal, sizeof(g->pal));
    ur_sha256_update(&ctx, g->vram, sizeof(g->vram));
    ur_sha256_update(&ctx, g->oam, sizeof(g->oam));
    ur_sha256_update(&ctx, g->flash, sizeof(g->flash));
    ur_sha256_finish_hex(&ctx, out_hex);
}

static inline bool ur_gba_is_mapped(uint64_t a) {
    return (a < 0x4000ULL)
        || (a >= UR_GBA_EWRAM_BASE && a < 0x03000000ULL)
        || (a >= UR_GBA_IWRAM_BASE && a < 0x04000000ULL)
        || (a >= UR_GBA_IO_BASE && a < UR_GBA_IO_BASE + 0x400ULL)
        || (a >= UR_GBA_PAL_BASE && a < 0x06000000ULL)
        || (a >= UR_GBA_VRAM_BASE && a < 0x07000000ULL)
        || (a >= UR_GBA_OAM_BASE && a < 0x08000000ULL)
        || (a >= UR_GBA_ROM_BASE && a < 0x0E000000ULL)
        || (a >= UR_GBA_SRAM_BASE && a < 0x0E020000ULL);
}

static inline void ur_gba_record_mmio_trap(UrGba *g, uint64_t pc, uint64_t addr, const char *access, const char *hint) {
    for (size_t i = 0; i < g->traps.len; i++) {
        UrTrap *t = &g->traps.items[i];
        if (strcmp(t->kind, "unimplemented_mmio") == 0 && t->address_or_id == addr && strcmp(t->access, access) == 0) {
            return;
        }
    }
    const char *final_hint = hint ? hint : ur_gba_mmio_hint(addr);
    if (g->enable_test_trap_mmio) {
        const char *th = ur_gba_test_trap_hint(addr);
        if (th) final_hint = th;
    }
    ur_traps_push(&g->traps, "unimplemented_mmio", pc, addr, access, final_hint);
}

static inline void ur_gba_record_unmapped_trap(UrGba *g, uint64_t pc, uint64_t addr, const char *access, const char *hint) {
    for (size_t i = 0; i < g->traps.len; i++) {
        UrTrap *t = &g->traps.items[i];
        if (strcmp(t->kind, "unmapped_memory") == 0 && t->address_or_id == addr && strcmp(t->access, access) == 0) {
            return;
        }
    }
    ur_traps_push(&g->traps, "unmapped_memory", pc, addr, access, hint);
}

static inline uint8_t ur_gba_flash_read(const UrGba *g, size_t off) {
    if (g->flash_id_mode) {
        if (off == 0u) return 0x62u;
        if (off == 1u) return 0x13u;
        return 0xFFu;
    }
    size_t idx = (size_t)g->flash_bank * 0x10000u + (off & 0xFFFFu);
    return (idx < sizeof(g->flash)) ? g->flash[idx] : 0xFFu;
}

static inline void ur_gba_flash_write(UrGba *g, size_t off, uint8_t b) {
    off &= 0xFFFFu;
    switch (g->flash_state) {
        case 3: {
            size_t idx = (size_t)g->flash_bank * 0x10000u + off;
            if (idx < sizeof(g->flash)) g->flash[idx] = b;
            g->flash_state = 0u;
            break;
        }
        case 4:
            if (off == 0u) g->flash_bank = (uint8_t)(b & 1u);
            g->flash_state = 0u;
            break;
        case 0:
            if (off == 0x5555u && b == 0xAAu) g->flash_state = 1u;
            else if (b == 0xF0u) g->flash_id_mode = false;
            break;
        case 1:
            if (off == 0x2AAAu && b == 0x55u) g->flash_state = 2u;
            else g->flash_state = 0u;
            break;
        case 2:
            if (off == 0x5555u) {
                if (b == 0x90u) { g->flash_id_mode = true; g->flash_state = 0u; }
                else if (b == 0xF0u) { g->flash_id_mode = false; g->flash_state = 0u; }
                else if (b == 0x80u) g->flash_state = 5u;
                else if (b == 0xA0u) g->flash_state = 3u;
                else if (b == 0xB0u) g->flash_state = 4u;
                else g->flash_state = 0u;
            } else {
                g->flash_state = 0u;
            }
            break;
        case 5:
            if (off == 0x5555u && b == 0xAAu) g->flash_state = 6u;
            else g->flash_state = 0u;
            break;
        case 6:
            if (off == 0x2AAAu && b == 0x55u) g->flash_state = 7u;
            else g->flash_state = 0u;
            break;
        case 7:
            if (off == 0x5555u && b == 0x10u) {
                memset(g->flash, 0xFF, sizeof(g->flash));
            } else if ((off & 0x0FFFu) == 0u && b == 0x30u) {
                size_t base = (size_t)g->flash_bank * 0x10000u + (off & 0xF000u);
                if (base + 0x1000u <= sizeof(g->flash)) {
                    memset(g->flash + base, 0xFF, 0x1000u);
                }
            }
            g->flash_state = 0u;
            break;
        default:
            g->flash_state = 0u;
            break;
    }
}

static inline uint8_t ur_gba_read_byte_pure(const UrGba *g, uint64_t addr) {
    uint64_t a = addr & 0xFFFFFFFFULL;
    if (a < 0x4000ULL) {
        return 0u;
    } else if (a >= UR_GBA_EWRAM_BASE && a < 0x03000000ULL) {
        return g->ewram[(a - UR_GBA_EWRAM_BASE) & 0x3FFFFULL];
    } else if (a >= UR_GBA_IWRAM_BASE && a < 0x04000000ULL) {
        return g->iwram[(a - UR_GBA_IWRAM_BASE) & 0x7FFFULL];
    } else if (a >= UR_GBA_IO_BASE && a < UR_GBA_IO_BASE + 0x400ULL) {
        return g->io[a - UR_GBA_IO_BASE];
    } else if (a >= UR_GBA_PAL_BASE && a < 0x06000000ULL) {
        return g->pal[(a - UR_GBA_PAL_BASE) & 0x3FFULL];
    } else if (a >= UR_GBA_VRAM_BASE && a < 0x07000000ULL) {
        size_t off = (size_t)((a - UR_GBA_VRAM_BASE) & 0x1FFFFULL);
        if (off >= 0x18000u) off -= 0x8000u;
        return g->vram[off];
    } else if (a >= UR_GBA_OAM_BASE && a < 0x08000000ULL) {
        return g->oam[(a - UR_GBA_OAM_BASE) & 0x3FFULL];
    } else if (a >= UR_GBA_ROM_BASE && a < 0x0E000000ULL) {
        size_t off = (size_t)((a - UR_GBA_ROM_BASE) & 0x01FFFFFFULL);
        return (off < g->rom_len) ? g->rom[off] : 0u;
    } else if (a >= UR_GBA_SRAM_BASE && a < 0x0E020000ULL) {
        return ur_gba_flash_read(g, (size_t)((a - UR_GBA_SRAM_BASE) & 0xFFFFULL));
    }
    return 0u;
}

static inline uint32_t ur_gba_read_u32_pure(const UrGba *g, uint64_t addr) {
    return (uint32_t)ur_gba_read_byte_pure(g, addr)
        | ((uint32_t)ur_gba_read_byte_pure(g, addr + 1ULL) << 8)
        | ((uint32_t)ur_gba_read_byte_pure(g, addr + 2ULL) << 16)
        | ((uint32_t)ur_gba_read_byte_pure(g, addr + 3ULL) << 24);
}

static inline void ur_gba_sync_timer_io(UrGba *g, size_t ch) {
    size_t off = 0x100u + ch * 4u;
    g->io[off] = (uint8_t)(g->timer_counter[ch] & 0xFFu);
    g->io[off + 1u] = (uint8_t)((g->timer_counter[ch] >> 8) & 0xFFu);
}

static inline uint64_t ur_gba_read(UrGba *g, uint64_t pc, uint64_t addr, UrWidth w);

static inline bool ur_gba_run_sound_fifo_dma(UrGba *g, size_t fifo_idx, uint32_t fifo_addr) {
    bool fired = false;
    for (size_t ch = 1u; ch <= 2u; ch++) {
        size_t base = 0xB0u + ch * 12u;
        uint16_t cnt_h = (uint16_t)((uint16_t)g->io[base + 10u] | ((uint16_t)g->io[base + 11u] << 8));
        if ((cnt_h & 0x8000u) == 0u || ((cnt_h >> 12) & 3u) != 3u) continue;
        if ((g->dma_dad_cur[ch] & ~3u) != fifo_addr) continue;
        uint16_t src_ctrl = (uint16_t)((cnt_h >> 7) & 3u);
        int64_t src_delta = (src_ctrl == 1u) ? -4 : ((src_ctrl == 2u) ? 0 : 4);
        uint64_t s_addr = (uint64_t)g->dma_sad_cur[ch];
        for (int i = 0; i < 4; i++) {
            uint32_t word = (uint32_t)ur_gba_read(g, 0ULL, s_addr & ~3ULL, UR_W32);
            ur_gba_fifo_push_word(&g->audio.fifo[fifo_idx], word);
            s_addr = (uint64_t)(uint32_t)((int64_t)s_addr + src_delta);
        }
        g->dma_sad_cur[ch] = (uint32_t)s_addr;
        g->audio.fifo[fifo_idx].dma_refills++;
        if ((cnt_h & 0x4000u) != 0u) {
            g->io[0x203] |= (uint8_t)(1u << ch);
        }
        if ((cnt_h & 0x0200u) == 0u) {
            g->io[base + 11u] &= (uint8_t)~0x80u;
        }
        fired = true;
    }
    return fired;
}

static inline void ur_gba_on_timer_overflow_audio(UrGba *g, size_t timer_ch, uint64_t overflows) {
    if (!g->audio.master_enable || overflows == 0ULL) return;
    size_t timers[2] = { (size_t)((g->io[0x83] >> 2) & 1u), (size_t)((g->io[0x83] >> 6) & 1u) };
    uint32_t addrs[2] = { 0x040000A0u, 0x040000A4u };
    for (size_t fi = 0u; fi < 2u; fi++) {
        if (timers[fi] != timer_ch) continue;
        for (uint64_t k = 0ULL; k < overflows; k++) {
            bool need_dma = ur_gba_fifo_pop(&g->audio.fifo[fi]);
            bool ran_dma = false;
            if (need_dma) {
                ran_dma = ur_gba_run_sound_fifo_dma(g, fi, addrs[fi]);
            }
            if (!ran_dma && g->audio.fifo[fi].len == 0u) break;
        }
    }
}

static inline void ur_gba_tick_timers(UrGba *g, uint64_t cycles) {
    uint64_t prev_overflows = 0ULL;
    for (size_t ch = 0u; ch < 4u; ch++) {
        uint16_t ctrl = g->timer_ctrl[ch];
        if ((ctrl & 0x80u) == 0u) {
            prev_overflows = 0ULL;
            continue;
        }
        uint64_t inc = 0ULL;
        if (ch > 0u && (ctrl & 0x04u) != 0u) {
            inc = prev_overflows;
        } else {
            uint64_t prescaler = UR_GBA_TIMER_PRESCALERS[ctrl & 3u];
            uint64_t total = (uint64_t)g->timer_sub[ch] + cycles;
            g->timer_sub[ch] = (uint32_t)(total % prescaler);
            inc = total / prescaler;
        }
        if (inc == 0ULL) {
            prev_overflows = 0ULL;
            continue;
        }
        uint64_t cur = (uint64_t)g->timer_counter[ch];
        uint64_t sum = cur + inc;
        if (sum < 0x10000ULL) {
            g->timer_counter[ch] = (uint16_t)sum;
            prev_overflows = 0ULL;
        } else {
            uint64_t first = 0x10000ULL - cur;
            uint64_t rem = inc - first;
            uint64_t reload = (uint64_t)g->timer_reload[ch];
            uint64_t period = 0x10000ULL - reload;
            if (period == 0ULL) period = 1ULL;
            uint64_t ov = 1ULL + (rem / period);
            g->timer_counter[ch] = (uint16_t)(reload + (rem % period));
            prev_overflows = ov;
            if ((ctrl & 0x40u) != 0u) {
                g->io[0x202] |= (uint8_t)(1u << (3u + ch));
            }
            if (ch == 0u || ch == 1u) {
                ur_gba_on_timer_overflow_audio(g, ch, ov);
            }
        }
        ur_gba_sync_timer_io(g, ch);
    }
}

static inline uint64_t ur_gba_read(UrGba *g, uint64_t pc, uint64_t addr, UrWidth w) {
    uint64_t raw_a = addr & 0xFFFFFFFFULL;
    uint64_t a = raw_a;
    if (w == UR_W32) a &= ~3ULL;
    else if (w == UR_W16) a &= ~1ULL;
    if (a >= UR_GBA_IO_BASE && a < UR_GBA_IO_BASE + 0x400ULL) {
        if (g->enable_test_trap_mmio && ur_gba_is_test_trap_mmio(a)) {
            ur_gba_record_mmio_trap(g, pc, a, "read", ur_gba_test_trap_hint(a));
        } else if (ur_gba_is_missing_mmio(a - UR_GBA_IO_BASE)) {
            ur_gba_record_mmio_trap(g, pc, a, "read", NULL);
        }
    } else if (!ur_gba_is_mapped(a)) {
        ur_gba_record_unmapped_trap(g, pc, a, ur_read_width_access(w), "Unmapped GBA bus read");
    }
    uint64_t val = 0;
    size_t n = (size_t)w / 8u;
    for (size_t i = 0; i < n; i++) {
        val |= ((uint64_t)ur_gba_read_byte_pure(g, a + i)) << (i * 8u);
    }
    uint32_t rot = 0u;
    if (w == UR_W32) rot = (uint32_t)((raw_a & 3ULL) * 8ULL);
    else if (w == UR_W16) rot = (uint32_t)((raw_a & 1ULL) * 8ULL);
    if (rot != 0u) {
        val = (uint64_t)ur_rotr32((uint32_t)val, rot);
    }
    return val;
}

static inline void ur_gba_write(UrGba *g, uint64_t pc, uint64_t addr, UrWidth w, uint64_t val);

static inline void ur_gba_run_dma_ch(UrGba *g, size_t ch, uint16_t expected_timing) {
    size_t base = 0xB0u + ch * 12u;
    uint32_t cnt_l = (uint32_t)g->io[base + 8] | ((uint32_t)g->io[base + 9] << 8);
    uint16_t cnt_h = (uint16_t)((uint16_t)g->io[base + 10] | ((uint16_t)g->io[base + 11] << 8));
    if ((cnt_h & 0x8000u) == 0u) return;
    if (((cnt_h >> 12) & 3u) != expected_timing) return;
    uint32_t max_cnt = (ch == 3u) ? 0x10000u : 0x4000u;
    uint32_t count = (cnt_l == 0u) ? max_cnt : (cnt_l & (max_cnt - 1u));
    if (count == 0u) count = max_cnt;
    bool word32 = (cnt_h & 0x0400u) != 0u;
    int64_t step = word32 ? 4 : 2;
    UrWidth w = word32 ? UR_W32 : UR_W16;
    uint64_t align_mask = word32 ? ~3ULL : ~1ULL;
    uint16_t dst_ctrl = (uint16_t)((cnt_h >> 5) & 3u);
    uint16_t src_ctrl = (uint16_t)((cnt_h >> 7) & 3u);
    int64_t src_delta = (src_ctrl == 1u) ? -step : ((src_ctrl == 2u) ? 0 : step);
    int64_t dst_delta = (dst_ctrl == 1u) ? -step : ((dst_ctrl == 2u) ? 0 : step);
    uint64_t s_addr = (uint64_t)g->dma_sad_cur[ch];
    uint64_t d_addr = (uint64_t)g->dma_dad_cur[ch];
    for (uint32_t i = 0; i < count; i++) {
        uint64_t v = ur_gba_read(g, 0, s_addr & align_mask, w);
        ur_gba_write(g, 0, d_addr, w, v);
        s_addr = (uint64_t)(uint32_t)((int64_t)s_addr + src_delta);
        d_addr = (uint64_t)(uint32_t)((int64_t)d_addr + dst_delta);
    }
    g->dma_sad_cur[ch] = (uint32_t)s_addr;
    if (dst_ctrl == 3u) {
        g->dma_dad_cur[ch] = (uint32_t)g->io[base + 4] | ((uint32_t)g->io[base + 5] << 8)
            | ((uint32_t)g->io[base + 6] << 16) | ((uint32_t)g->io[base + 7] << 24);
    } else {
        g->dma_dad_cur[ch] = (uint32_t)d_addr;
    }
    if ((cnt_h & 0x4000u) != 0u) {
        g->io[0x203] |= (uint8_t)(1u << ch);
    }
    if (expected_timing == 0u || (cnt_h & 0x0200u) == 0u) {
        g->io[base + 11] &= (uint8_t)~0x80u;
    }
}

static inline void ur_gba_run_dma_timing(UrGba *g, uint16_t expected_timing) {
    for (size_t ch = 0u; ch < 4u; ch++) {
        ur_gba_run_dma_ch(g, ch, expected_timing);
    }
}

static inline uint64_t ur_gba_audio_samples_elapsed(const UrGba *g) {
    return g->cycles / UR_GBA_CYCLES_PER_AUDIO_SAMPLE;
}

static inline bool ur_gba_has_active_dma_timing(const UrGba *g, uint16_t expected_timing) {
    for (size_t ch = 0u; ch < 4u; ch++) {
        size_t base = 0xB0u + ch * 12u;
        uint16_t cnt_h = (uint16_t)((uint16_t)g->io[base + 10] | ((uint16_t)g->io[base + 11] << 8));
        if ((cnt_h & 0x8000u) != 0u && ((cnt_h >> 12) & 3u) == expected_timing) {
            return true;
        }
    }
    return false;
}

static inline void ur_gba_advance_cycles(UrGba *g, uint64_t delta) {
    if (delta == 0ULL) return;
    uint64_t prev = g->cycles;
    uint64_t next = prev + delta;
    g->cycles = next;

    uint64_t prev_total_lines = prev / UR_GBA_CYCLES_PER_SCANLINE;
    uint64_t next_total_lines = next / UR_GBA_CYCLES_PER_SCANLINE;
    uint64_t lines_crossed = (next_total_lines >= prev_total_lines) ? (next_total_lines - prev_total_lines) : 0ULL;
    uint16_t prev_line = (uint16_t)(prev_total_lines % UR_GBA_TOTAL_SCANLINES);
    uint16_t new_line = (uint16_t)(next_total_lines % UR_GBA_TOTAL_SCANLINES);

    uint64_t prev_vb = (UINT64_MAX - prev < UR_GBA_VBLANK_OFFSET ? UINT64_MAX : prev + UR_GBA_VBLANK_OFFSET) / UR_GBA_CYCLES_PER_FRAME;
    uint64_t next_vb = (UINT64_MAX - next < UR_GBA_VBLANK_OFFSET ? UINT64_MAX : next + UR_GBA_VBLANK_OFFSET) / UR_GBA_CYCLES_PER_FRAME;
    uint64_t vblanks_crossed = (next_vb >= prev_vb) ? (next_vb - prev_vb) : 0ULL;
    g->vblank_frames += (uint32_t)vblanks_crossed;

    g->vcount = new_line;
    g->io[0x06] = (uint8_t)(new_line & 0xFFu);
    g->io[0x07] = (uint8_t)((new_line >> 8) & 0xFFu);

    uint16_t lyc = (uint16_t)g->io[0x05];
    if (new_line >= (uint16_t)UR_GBA_VISIBLE_SCANLINES) {
        g->io[0x04] |= 0x01u;
    } else {
        g->io[0x04] &= (uint8_t)~0x01u;
    }
    if (new_line == lyc) {
        g->io[0x04] |= 0x04u;
    } else {
        g->io[0x04] &= (uint8_t)~0x04u;
    }

    if (lines_crossed > 0ULL && lyc < (uint16_t)UR_GBA_TOTAL_SCANLINES && (g->io[0x04] & 0x20u) != 0u) {
        uint64_t dist = ((uint64_t)lyc + UR_GBA_TOTAL_SCANLINES - (uint64_t)prev_line) % UR_GBA_TOTAL_SCANLINES;
        if (lines_crossed >= UR_GBA_TOTAL_SCANLINES || (dist > 0ULL && dist <= lines_crossed)) {
            g->io[0x202] |= 0x04u;
        }
    }

    uint64_t prev_hb = (UINT64_MAX - prev < UR_GBA_CYCLES_PER_HBLANK ? UINT64_MAX : prev + UR_GBA_CYCLES_PER_HBLANK) / UR_GBA_CYCLES_PER_SCANLINE;
    uint64_t next_hb = (UINT64_MAX - next < UR_GBA_CYCLES_PER_HBLANK ? UINT64_MAX : next + UR_GBA_CYCLES_PER_HBLANK) / UR_GBA_CYCLES_PER_SCANLINE;
    if (next_hb > prev_hb && ur_gba_has_active_dma_timing(g, 2u)) {
        uint64_t end_hb = prev_hb + UR_GBA_TOTAL_SCANLINES;
        if (next_hb < end_hb) end_hb = next_hb;
        for (uint64_t hb = prev_hb + 1ULL; hb <= end_hb; hb++) {
            if (((hb - 1ULL) % UR_GBA_TOTAL_SCANLINES) < UR_GBA_VISIBLE_SCANLINES) {
                ur_gba_run_dma_timing(g, 2u);
                if (!ur_gba_has_active_dma_timing(g, 2u)) break;
            }
        }
    }

    if (vblanks_crossed > 0ULL) {
        uint64_t n = (vblanks_crossed < 4ULL) ? vblanks_crossed : 4ULL;
        for (uint64_t i = 0ULL; i < n; i++) {
            ur_gba_run_dma_timing(g, 1u);
        }
        if ((g->io[0x04] & 0x08u) != 0u) {
            g->io[0x202] |= 0x01u;
        }
    }

    if (g->audio.master_enable) {
        uint64_t cur = prev;
        uint64_t rem = delta;
        while (rem > 0ULL) {
            uint64_t to_sample = UR_GBA_CYCLES_PER_AUDIO_SAMPLE - (cur % UR_GBA_CYCLES_PER_AUDIO_SAMPLE);
            uint64_t step = (rem < to_sample) ? rem : to_sample;
            ur_gba_tick_timers(g, step);
            ur_gba_audio_tick_psg(&g->audio, g->io, step);
            cur += step;
            rem -= step;
            if ((cur % UR_GBA_CYCLES_PER_AUDIO_SAMPLE) == 0ULL) {
                ur_gba_audio_emit_sample(&g->audio, g->io);
            }
        }
    } else {
        ur_gba_tick_timers(g, delta);
        uint64_t prev_samples = prev / UR_GBA_CYCLES_PER_AUDIO_SAMPLE;
        uint64_t next_samples = next / UR_GBA_CYCLES_PER_AUDIO_SAMPLE;
        uint64_t sc = (next_samples >= prev_samples) ? (next_samples - prev_samples) : 0ULL;
        if (sc > 0ULL) {
            ur_gba_audio_emit_silent(&g->audio, sc);
        }
    }
}

static inline void ur_gba_tick(UrGba *g, uint64_t steps) {
    ur_gba_advance_cycles(g, steps * UR_GBA_CYCLES_PER_STEP);
}

static inline void ur_gba_write(UrGba *g, uint64_t pc, uint64_t addr, UrWidth w, uint64_t val) {
    uint64_t a = addr & 0xFFFFFFFFULL;
    if (w == UR_W32) a &= ~3ULL;
    else if (w == UR_W16) a &= ~1ULL;
    size_t n = (size_t)w / 8u;
    if (a >= UR_GBA_IO_BASE && a < UR_GBA_IO_BASE + 0x400ULL) {
        size_t off = (size_t)(a - UR_GBA_IO_BASE);
        if ((g->enable_test_trap_mmio && ur_gba_is_test_trap_mmio(a)) || ur_gba_is_missing_mmio((uint64_t)off)) {
            ur_gba_record_mmio_trap(g, pc, a, "write", NULL);
        }
        if (w == UR_W32 && off + 2u < 0x400u) {
            uint64_t a2 = a + 2ULL;
            bool t1 = g->enable_test_trap_mmio && ur_gba_is_test_trap_mmio(a);
            bool t2 = g->enable_test_trap_mmio && ur_gba_is_test_trap_mmio(a2);
            bool same_test = t1 && t2 && (strcmp(ur_gba_test_trap_hint(a), ur_gba_test_trap_hint(a2)) == 0);
            const UrGbaMmioSpec *s1 = ur_gba_mmio_lookup((uint64_t)off);
            const UrGbaMmioSpec *s2 = ur_gba_mmio_lookup((uint64_t)(off + 2u));
            bool same_non_partial = !t1 && !t2 && (
                (s1 && s2 && s1->start == s2->start && s1->status != UR_MMIO_PARTIAL)
                || (!s1 && !s2)
            );
            if (!same_test && !same_non_partial && (t2 || ur_gba_is_missing_mmio((uint64_t)(off + 2u)))) {
                ur_gba_record_mmio_trap(g, pc, a2, "write", NULL);
            }
        }
        bool old_timer_en[4];
        bool old_dma_en[4];
        for (size_t ch = 0u; ch < 4u; ch++) {
            old_timer_en[ch] = (g->timer_ctrl[ch] & 0x80u) != 0u;
            old_dma_en[ch] = (g->io[0xB0u + ch * 12u + 11u] & 0x80u) != 0u;
        }
        size_t write_end = off + n;
        if (write_end > sizeof(g->io)) write_end = sizeof(g->io);
        if (off < 0xA8u && write_end > 0x60u) {
            uint8_t tmp[8];
            for (size_t i = 0u; i < n && i < 8u; i++) tmp[i] = (uint8_t)((val >> (i * 8u)) & 0xFFu);
            size_t lo = (off > 0x60u) ? off : 0x60u;
            size_t hi = (write_end < 0xA8u) ? write_end : 0xA8u;
            ur_gba_audio_write_io(&g->audio, g->io, lo, tmp + (lo - off), hi - lo);
        }
        for (size_t i = 0; i < n; i++) {
            size_t idx = off + i;
            if (idx >= sizeof(g->io) || (idx >= 0x60u && idx < 0xA8u)) continue;
            uint8_t b = (uint8_t)((val >> (i * 8u)) & 0xFFu);
            if (idx == 0x04u) {
                g->io[0x04] = (uint8_t)((g->io[0x04] & 0x07u) | (b & 0xF8u));
            } else if (idx == 0x202u || idx == 0x203u) {
                g->io[idx] &= (uint8_t)~b;
            } else if (idx >= 0x100u && idx < 0x110u) {
                size_t ch = (idx - 0x100u) / 4u;
                size_t lane = (idx - 0x100u) % 4u;
                if (lane == 0u) g->timer_reload[ch] = (uint16_t)((g->timer_reload[ch] & 0xFF00u) | b);
                else if (lane == 1u) g->timer_reload[ch] = (uint16_t)((g->timer_reload[ch] & 0x00FFu) | ((uint16_t)b << 8));
                else if (lane == 2u) { g->timer_ctrl[ch] = (uint16_t)((g->timer_ctrl[ch] & 0xFF00u) | b); g->io[idx] = b; }
                else { g->timer_ctrl[ch] = (uint16_t)((g->timer_ctrl[ch] & 0x00FFu) | ((uint16_t)b << 8)); g->io[idx] = b; }
            } else {
                g->io[idx] = b;
            }
        }
        for (size_t ch = 0u; ch < 4u; ch++) {
            if (!old_timer_en[ch] && (g->timer_ctrl[ch] & 0x80u) != 0u) {
                g->timer_counter[ch] = g->timer_reload[ch];
                g->timer_sub[ch] = 0u;
                ur_gba_sync_timer_io(g, ch);
            }
        }
        if (off <= 0x129u && off + n > 0x128u && (g->io[0x128] & 0x80u) != 0u && (g->io[0x135] & 0x80u) == 0u) {
            g->io[0x128] &= (uint8_t)~0x80u;
            memset(g->io + 0x120, 0xFF, 8u);
            g->io[0x12A] = 0xFFu;
            if ((g->io[0x129] & 0x40u) != 0u) {
                g->io[0x202] |= 0x80u;
            }
        }
        for (size_t ch = 0u; ch < 4u; ch++) {
            size_t base = 0xB0u + ch * 12u;
            bool now_en = (g->io[base + 11u] & 0x80u) != 0u;
            if (!old_dma_en[ch] && now_en) {
                g->dma_sad_cur[ch] = (uint32_t)g->io[base] | ((uint32_t)g->io[base + 1] << 8)
                    | ((uint32_t)g->io[base + 2] << 16) | ((uint32_t)g->io[base + 3] << 24);
                g->dma_dad_cur[ch] = (uint32_t)g->io[base + 4] | ((uint32_t)g->io[base + 5] << 8)
                    | ((uint32_t)g->io[base + 6] << 16) | ((uint32_t)g->io[base + 7] << 24);
                uint8_t timing = (uint8_t)((g->io[base + 11u] >> 4) & 3u);
                if (timing == 0u) {
                    ur_gba_run_dma_ch(g, ch, 0u);
                } else if (timing == 3u) {
                    uint32_t dad_aligned = g->dma_dad_cur[ch] & ~3u;
                    bool is_fifo_dst = (ch == 1u || ch == 2u)
                        && (dad_aligned == 0x040000A0u || dad_aligned == 0x040000A4u);
                    if (is_fifo_dst) {
                        g->io[base + 10u] = (uint8_t)((g->io[base + 10u] & ~0x60u) | 0x40u);
                        g->io[base + 11u] |= 0x04u;
                    } else {
                        ur_gba_record_mmio_trap(g, pc, UR_GBA_IO_BASE + (uint64_t)base + 10ULL, "dma_timing_3", ur_dma_timing3_hint(ch));
                    }
                }
            }
        }
        return;
    }
    for (size_t i = 0; i < n; i++) {
        uint64_t ea = (a + i) & 0xFFFFFFFFULL;
        uint8_t b = (uint8_t)((val >> (i * 8u)) & 0xFFu);
        if (ea >= UR_GBA_EWRAM_BASE && ea < 0x03000000ULL) {
            g->ewram[(ea - UR_GBA_EWRAM_BASE) & 0x3FFFFULL] = b;
        } else if (ea >= UR_GBA_IWRAM_BASE && ea < 0x04000000ULL) {
            g->iwram[(ea - UR_GBA_IWRAM_BASE) & 0x7FFFULL] = b;
        } else if (ea >= UR_GBA_PAL_BASE && ea < 0x06000000ULL) {
            g->pal[(ea - UR_GBA_PAL_BASE) & 0x3FFULL] = b;
        } else if (ea >= UR_GBA_VRAM_BASE && ea < 0x07000000ULL) {
            size_t voff = (size_t)((ea - UR_GBA_VRAM_BASE) & 0x1FFFFULL);
            if (voff >= 0x18000u) voff -= 0x8000u;
            g->vram[voff] = b;
        } else if (ea >= UR_GBA_OAM_BASE && ea < 0x08000000ULL) {
            g->oam[(ea - UR_GBA_OAM_BASE) & 0x3FFULL] = b;
        } else if (ea >= UR_GBA_SRAM_BASE && ea < 0x0E020000ULL) {
            ur_gba_flash_write(g, (size_t)((ea - UR_GBA_SRAM_BASE) & 0xFFFFULL), b);
        } else if (i == 0u && !ur_gba_is_agbprint(a)) {
            const char *h = (a >= UR_GBA_ROM_BASE && a < 0x0E000000ULL)
                ? "Cartridge ROM-space write (GPIO/RTC or read-only ROM)"
                : "Unmapped GBA bus write";
            ur_gba_record_unmapped_trap(g, pc, a, ur_write_width_access(w), h);
        }
    }
}

static inline void ur_gba_decomp_write(UrGba *g, uint64_t dst, size_t off, uint8_t b, bool vram_mode, bool *has_pending, uint8_t *pending) {
    if (!vram_mode) {
        ur_gba_write(g, 0, dst + (uint64_t)off, UR_W8, (uint64_t)b);
    } else if (*has_pending) {
        uint64_t hw = (uint64_t)(*pending) | ((uint64_t)b << 8);
        ur_gba_write(g, 0, dst + (uint64_t)(off - 1u), UR_W16, hw);
        *has_pending = false;
    } else {
        *pending = b;
        *has_pending = true;
    }
}

static inline void ur_gba_swi_lz77(UrGba *g, uint64_t src, uint64_t dst, bool vram_mode) {
    uint32_t hdr = ur_gba_read_u32_pure(g, src);
    size_t decomp_len = (size_t)(hdr >> 8);
    if (decomp_len == 0u || decomp_len > 256u * 1024u) return;
    uint8_t *out = (uint8_t *)calloc(decomp_len, 1u);
    if (!out) return;
    uint64_t s = src + 4ULL;
    size_t written = 0u;
    bool has_pending = false;
    uint8_t pending = 0u;
    while (written < decomp_len) {
        uint8_t flags = ur_gba_read_byte_pure(g, s++);
        for (int bit = 0; bit < 8 && written < decomp_len; bit++) {
            if ((flags & (0x80u >> bit)) == 0u) {
                uint8_t b = ur_gba_read_byte_pure(g, s++);
                out[written] = b;
                ur_gba_decomp_write(g, dst, written, b, vram_mode, &has_pending, &pending);
                written++;
            } else {
                size_t b1 = (size_t)ur_gba_read_byte_pure(g, s++);
                size_t b2 = (size_t)ur_gba_read_byte_pure(g, s++);
                size_t len = (b1 >> 4) + 3u;
                size_t disp = (((b1 & 0x0Fu) << 8) | b2) + 1u;
                for (size_t k = 0; k < len && written < decomp_len; k++) {
                    uint8_t b = (disp <= written) ? out[written - disp] : 0u;
                    out[written] = b;
                    ur_gba_decomp_write(g, dst, written, b, vram_mode, &has_pending, &pending);
                    written++;
                }
            }
        }
    }
    free(out);
}

static inline void ur_gba_swi_rl(UrGba *g, uint64_t src, uint64_t dst, bool vram_mode) {
    uint32_t hdr = ur_gba_read_u32_pure(g, src);
    size_t decomp_len = (size_t)(hdr >> 8);
    if (decomp_len == 0u || decomp_len > 256u * 1024u) return;
    uint64_t s = src + 4ULL;
    size_t written = 0u;
    bool has_pending = false;
    uint8_t pending = 0u;
    while (written < decomp_len) {
        uint8_t flag = ur_gba_read_byte_pure(g, s++);
        if ((flag & 0x80u) == 0u) {
            size_t len = (size_t)(flag & 0x7Fu) + 1u;
            for (size_t k = 0; k < len && written < decomp_len; k++) {
                uint8_t b = ur_gba_read_byte_pure(g, s++);
                ur_gba_decomp_write(g, dst, written, b, vram_mode, &has_pending, &pending);
                written++;
            }
        } else {
            size_t len = (size_t)(flag & 0x7Fu) + 3u;
            uint8_t b = ur_gba_read_byte_pure(g, s++);
            for (size_t k = 0; k < len && written < decomp_len; k++) {
                ur_gba_decomp_write(g, dst, written, b, vram_mode, &has_pending, &pending);
                written++;
            }
        }
    }
}

static inline void ur_gba_swi_bg_affine(UrGba *g, uint64_t pc, uint64_t src, uint64_t dst, uint32_t count) {
    for (uint32_t i = 0u; i < count; i++) {
        int32_t orig_x = (int32_t)ur_gba_read_u32_pure(g, src);
        int32_t orig_y = (int32_t)ur_gba_read_u32_pure(g, src + 4ULL);
        int32_t disp_x = (int32_t)(int16_t)(uint16_t)ur_gba_read(g, pc, (src + 8ULL) & ~1ULL, UR_W16);
        int32_t disp_y = (int32_t)(int16_t)(uint16_t)ur_gba_read(g, pc, (src + 10ULL) & ~1ULL, UR_W16);
        int32_t sx = (int32_t)(int16_t)(uint16_t)ur_gba_read(g, pc, (src + 12ULL) & ~1ULL, UR_W16);
        int32_t sy = (int32_t)(int16_t)(uint16_t)ur_gba_read(g, pc, (src + 14ULL) & ~1ULL, UR_W16);
        uint16_t angle = (uint16_t)ur_gba_read(g, pc, (src + 16ULL) & ~1ULL, UR_W16);
        int32_t s = ur_gba_sin_q14(angle);
        int32_t c = ur_gba_cos_q14(angle);
        int32_t pa = ur_asr32(c * sx, 14u);
        int32_t pb = ur_asr32((-s) * sx, 14u);
        int32_t p_c = ur_asr32(s * sy, 14u);
        int32_t pd = ur_asr32(c * sy, 14u);
        int32_t start_x = (int32_t)((uint32_t)orig_x - (uint32_t)(pa * disp_x) - (uint32_t)(pb * disp_y));
        int32_t start_y = (int32_t)((uint32_t)orig_y - (uint32_t)(p_c * disp_x) - (uint32_t)(pd * disp_y));
        ur_gba_write(g, pc, dst, UR_W16, (uint64_t)(uint16_t)pa);
        ur_gba_write(g, pc, dst + 2ULL, UR_W16, (uint64_t)(uint16_t)pb);
        ur_gba_write(g, pc, dst + 4ULL, UR_W16, (uint64_t)(uint16_t)p_c);
        ur_gba_write(g, pc, dst + 6ULL, UR_W16, (uint64_t)(uint16_t)pd);
        ur_gba_write(g, pc, dst + 8ULL, UR_W32, (uint64_t)(uint32_t)start_x);
        ur_gba_write(g, pc, dst + 12ULL, UR_W32, (uint64_t)(uint32_t)start_y);
        src += 20ULL;
        dst += 16ULL;
    }
}

static inline void ur_gba_swi_obj_affine(UrGba *g, uint64_t pc, uint64_t src, uint64_t dst, uint32_t count, uint32_t stride) {
    uint64_t step = (uint64_t)stride;
    for (uint32_t i = 0u; i < count; i++) {
        int32_t sx = (int32_t)(int16_t)(uint16_t)ur_gba_read(g, pc, src & ~1ULL, UR_W16);
        int32_t sy = (int32_t)(int16_t)(uint16_t)ur_gba_read(g, pc, (src + 2ULL) & ~1ULL, UR_W16);
        uint16_t angle = (uint16_t)ur_gba_read(g, pc, (src + 4ULL) & ~1ULL, UR_W16);
        int32_t s = ur_gba_sin_q14(angle);
        int32_t c = ur_gba_cos_q14(angle);
        int32_t pa = ur_asr32(c * sx, 14u);
        int32_t pb = ur_asr32((-s) * sx, 14u);
        int32_t p_c = ur_asr32(s * sy, 14u);
        int32_t pd = ur_asr32(c * sy, 14u);
        ur_gba_write(g, pc, dst, UR_W16, (uint64_t)(uint16_t)pa);
        ur_gba_write(g, pc, dst + step, UR_W16, (uint64_t)(uint16_t)pb);
        ur_gba_write(g, pc, dst + step * 2ULL, UR_W16, (uint64_t)(uint16_t)p_c);
        ur_gba_write(g, pc, dst + step * 3ULL, UR_W16, (uint64_t)(uint16_t)pd);
        src += 8ULL;
        dst += step * 4ULL;
    }
}

static inline void ur_gba_swi_bit_unpack(UrGba *g, uint64_t pc, uint64_t src, uint64_t dst, uint64_t info_ptr) {
    uint16_t len = (uint16_t)ur_gba_read_byte_pure(g, info_ptr)
        | ((uint16_t)ur_gba_read_byte_pure(g, info_ptr + 1ULL) << 8);
    uint8_t src_w = ur_gba_read_byte_pure(g, info_ptr + 2ULL);
    uint8_t dst_w = ur_gba_read_byte_pure(g, info_ptr + 3ULL);
    uint32_t raw_off = ur_gba_read_u32_pure(g, info_ptr + 4ULL);
    if (len == 0u) return;
    if (src_w != 1u && src_w != 2u && src_w != 4u && src_w != 8u) return;
    if (dst_w != 1u && dst_w != 2u && dst_w != 4u && dst_w != 8u && dst_w != 16u && dst_w != 32u) return;
    uint32_t data_off = raw_off & 0x7FFFFFFFu;
    bool zero_flag = (raw_off & 0x80000000u) != 0u;
    uint32_t src_mask = (1u << src_w) - 1u;
    uint32_t dst_mask = (dst_w == 32u) ? 0xFFFFFFFFu : ((1u << dst_w) - 1u);
    uint32_t out_word = 0u;
    uint32_t out_bits = 0u;
    uint64_t dst_off = 0ULL;
    for (uint32_t i = 0u; i < (uint32_t)len; i++) {
        uint32_t b = (uint32_t)ur_gba_read_byte_pure(g, src + (uint64_t)i);
        for (uint32_t bit = 0u; bit < 8u; bit += (uint32_t)src_w) {
            uint32_t val = (b >> bit) & src_mask;
            if (val != 0u || zero_flag) val += data_off;
            out_word |= (val & dst_mask) << out_bits;
            out_bits += (uint32_t)dst_w;
            if (out_bits >= 32u) {
                ur_gba_write(g, pc, dst + dst_off, UR_W32, (uint64_t)out_word);
                dst_off += 4ULL;
                out_word = 0u;
                out_bits = 0u;
            }
        }
    }
    if (out_bits > 0u) {
        ur_gba_write(g, pc, dst + dst_off, UR_W32, (uint64_t)out_word);
    }
}

static inline void ur_gba_trigger_vblank(UrGba *g) {
    uint64_t pos = g->cycles % UR_GBA_CYCLES_PER_FRAME;
    uint64_t delta = (pos < UR_GBA_VBLANK_START_CYCLE)
        ? (UR_GBA_VBLANK_START_CYCLE - pos)
        : (UR_GBA_CYCLES_PER_FRAME - pos + UR_GBA_VBLANK_START_CYCLE);
    ur_gba_advance_cycles(g, delta);
    g->io[0x202] |= 0x01u;
}

static inline void ur_gba_swi(UrGba *g, uint64_t pc, uint32_t swi_num, UrCpu *cpu, uint32_t max_frames) {
    static const uint32_t INV_SEMITONE_Q16[13] = {
        65536u, 61858u, 58386u, 55109u, 52016u, 49097u, 46341u, 43740u, 41285u, 38968u, 36781u, 34716u, 32768u
    };
    uint32_t num = ((swi_num & 0xFFu) == 0u && ((swi_num >> 16) & 0xFFu) != 0u)
        ? ((swi_num >> 16) & 0xFFu)
        : (swi_num & 0xFFu);
    switch (num) {
        case 0x00u:
            cpu->halted = true;
            cpu->has_exit_code = true;
            cpu->exit_code = 0;
            cpu->halt_reason = "SoftReset (SWI 0x00)";
            break;
        case 0x01u: {
            uint8_t flags = (uint8_t)cpu->gpr[0];
            if ((flags & 0x01u) != 0u) memset(g->ewram, 0, sizeof(g->ewram));
            if ((flags & 0x02u) != 0u) memset(g->iwram, 0, 0x7E00u);
            if ((flags & 0x04u) != 0u) memset(g->pal, 0, sizeof(g->pal));
            if ((flags & 0x08u) != 0u) memset(g->vram, 0, sizeof(g->vram));
            if ((flags & 0x10u) != 0u) memset(g->oam, 0, sizeof(g->oam));
            if ((flags & 0x20u) != 0u) memset(g->io + 0x120, 0, 0x10u);
            if ((flags & 0x40u) != 0u) {
                ur_gba_audio_reset_regs(&g->audio, g->io);
            }
            if ((flags & 0x80u) != 0u) {
                memset(g->io, 0, 0x60u);
                memset(g->io + 0xB0, 0, 0x70u);
                memset(g->io + 0x200, 0, 0x0Au);
                memset(g->timer_reload, 0, sizeof(g->timer_reload));
                memset(g->timer_counter, 0, sizeof(g->timer_counter));
                memset(g->timer_ctrl, 0, sizeof(g->timer_ctrl));
                memset(g->timer_sub, 0, sizeof(g->timer_sub));
                memset(g->dma_sad_cur, 0, sizeof(g->dma_sad_cur));
                memset(g->dma_dad_cur, 0, sizeof(g->dma_dad_cur));
            }
            break;
        }
        case 0x02u: {
            ur_gba_trigger_vblank(g);
            uint16_t ie = (uint16_t)((uint16_t)g->io[0x200] | ((uint16_t)g->io[0x201] << 8));
            uint16_t iff = (uint16_t)((uint16_t)g->io[0x202] | ((uint16_t)g->io[0x203] << 8));
            if ((ie & iff) == 0u && ie != 0u) {
                uint16_t bit = 1u;
                while ((ie & bit) == 0u && bit != 0u) bit <<= 1u;
                g->io[0x202] |= (uint8_t)(bit & 0xFFu);
                g->io[0x203] |= (uint8_t)((bit >> 8) & 0xFFu);
            }
            break;
        }
        case 0x04u: {
            uint16_t flags = (uint16_t)cpu->gpr[1];
            uint8_t lo = (uint8_t)(flags & 0xFFu);
            uint8_t hi = (uint8_t)((flags >> 8) & 0xFFu);
            g->iwram[0x7FF8] |= lo;
            g->iwram[0x7FF9] |= hi;
            g->io[0x202] |= lo;
            g->io[0x203] |= hi;
            if ((flags & 1u) != 0u) {
                ur_gba_trigger_vblank(g);
                g->frames_presented++;
            }
            if (g->frames_presented >= max_frames) {
                cpu->halted = true;
                cpu->has_exit_code = true;
                cpu->exit_code = 0;
                ur_set_halt_reason_u64(cpu, "reached max_frames (%llu)", (uint64_t)max_frames);
            }
            break;
        }
        case 0x05u:
            g->frames_presented++;
            ur_gba_trigger_vblank(g);
            g->iwram[0x7FF8] |= 0x01u;
            if (g->frames_presented >= max_frames) {
                cpu->halted = true;
                cpu->has_exit_code = true;
                cpu->exit_code = 0;
                ur_set_halt_reason_u64(cpu, "reached max_frames (%llu)", (uint64_t)max_frames);
            }
            break;
        case 0x06u:
        case 0x07u: {
            int32_t n = (num == 0x07u) ? (int32_t)(uint32_t)cpu->gpr[1] : (int32_t)(uint32_t)cpu->gpr[0];
            int32_t d = (num == 0x07u) ? (int32_t)(uint32_t)cpu->gpr[0] : (int32_t)(uint32_t)cpu->gpr[1];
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
            uint64_t align_mask = (w == UR_W32) ? ~3ULL : ~1ULL;
            uint64_t fill = fixed ? ur_gba_read(g, pc, src & align_mask, w) : 0ULL;
            for (uint64_t i = 0; i < count; i++) {
                uint64_t val = fixed ? fill : ur_gba_read(g, pc, (src + i * step) & align_mask, w);
                ur_gba_write(g, pc, dst + i * step, w, val);
            }
            break;
        }
        case 0x0Eu:
            ur_gba_swi_bg_affine(g, pc, cpu->gpr[0] & 0xFFFFFFFFULL, cpu->gpr[1] & 0xFFFFFFFFULL, (uint32_t)cpu->gpr[2]);
            break;
        case 0x0Fu:
            ur_gba_swi_obj_affine(g, pc, cpu->gpr[0] & 0xFFFFFFFFULL, cpu->gpr[1] & 0xFFFFFFFFULL, (uint32_t)cpu->gpr[2], (uint32_t)cpu->gpr[3]);
            break;
        case 0x10u:
            ur_gba_swi_bit_unpack(g, pc, cpu->gpr[0] & 0xFFFFFFFFULL, cpu->gpr[1] & 0xFFFFFFFFULL, cpu->gpr[2] & 0xFFFFFFFFULL);
            break;
        case 0x11u:
        case 0x12u:
            ur_gba_swi_lz77(g, cpu->gpr[0] & 0xFFFFFFFFULL, cpu->gpr[1] & 0xFFFFFFFFULL, num == 0x12u);
            break;
        case 0x14u:
        case 0x15u:
            ur_gba_swi_rl(g, cpu->gpr[0] & 0xFFFFFFFFULL, cpu->gpr[1] & 0xFFFFFFFFULL, num == 0x15u);
            break;
        case 0x19u: {
            uint16_t val = (cpu->gpr[0] != 0ULL) ? 0x0200u : 0x0000u;
            g->io[0x88] = (uint8_t)(val & 0xFFu);
            g->io[0x89] = (uint8_t)((val >> 8) & 0xFFu);
            break;
        }
        case 0x1Fu: {
            uint64_t wave_ptr = cpu->gpr[0] & 0xFFFFFFFFULL;
            uint8_t mk = (uint8_t)cpu->gpr[1];
            uint8_t fp = (uint8_t)cpu->gpr[2];
            uint64_t base = (uint64_t)ur_gba_read_u32_pure(g, wave_ptr + 4ULL);
            int32_t diff_256 = (180 - (int32_t)mk) * 256 - (int32_t)fp;
            int32_t octaves = ur_div_euclid(diff_256, 3072);
            int32_t rem = ur_rem_euclid(diff_256, 3072);
            size_t semi = (size_t)(rem / 256);
            uint64_t frac = (uint64_t)(rem % 256);
            uint64_t a = (uint64_t)INV_SEMITONE_Q16[semi];
            uint64_t b = (uint64_t)INV_SEMITONE_Q16[semi + 1u];
            uint64_t scale_q16 = a - ((a - b) * frac) / 256ULL;
            uint64_t freq = (base * scale_q16) >> 16;
            if (octaves >= 0) {
                freq = (octaves >= 64) ? 0ULL : (freq >> (uint32_t)octaves);
            } else {
                int32_t neg = -octaves;
                freq = (neg >= 32) ? 0ULL : (freq << (uint32_t)neg);
            }
            ur_write_gpr(cpu, 0, UR_W32, (uint64_t)(uint32_t)freq);
            break;
        }
        default: {
            const char *hint = (g->enable_test_trap_mmio && num == UR_GBA_TEST_TRAP_SWI)
                ? "UR_TEST_TRAP_SWI (Synthetic test-only SWI)"
                : ur_gba_swi_hint(num);
            ur_traps_push(&g->traps, "unimplemented_syscall", pc, (uint64_t)num, "swi", hint);
            break;
        }
    }
}

static inline void ur_gba_irq_hook(UrGba *g, UrCpu *cpu) {
    if (cpu->pc == UR_GBA_BIOS_IRQ_RET) {
        uint64_t sp = cpu->gpr[13];
        cpu->gpr[0] = (uint64_t)ur_gba_read_u32_pure(g, sp);
        cpu->gpr[1] = (uint64_t)ur_gba_read_u32_pure(g, sp + 4ULL);
        cpu->gpr[2] = (uint64_t)ur_gba_read_u32_pure(g, sp + 8ULL);
        cpu->gpr[3] = (uint64_t)ur_gba_read_u32_pure(g, sp + 12ULL);
        cpu->gpr[12] = (uint64_t)ur_gba_read_u32_pure(g, sp + 16ULL);
        uint64_t orig_pc = (uint64_t)ur_gba_read_u32_pure(g, sp + 20ULL);
        cpu->gpr[13] = (sp + 24ULL) & 0xFFFFFFFFULL;
        uint32_t spsr = cpu->spsr_irq;
        ur_cpu_write_psr(cpu, false, 0x19u, spsr);
        cpu->pc = orig_pc;
        return;
    }
    if (!cpu->halted && !cpu->cpsr_irq_disable && (g->io[0x208] & 1u) != 0u) {
        uint16_t ie = (uint16_t)((uint16_t)g->io[0x200] | ((uint16_t)g->io[0x201] << 8));
        uint16_t iff = (uint16_t)((uint16_t)g->io[0x202] | ((uint16_t)g->io[0x203] << 8));
        if ((ie & iff) != 0u) {
            uint32_t handler = ur_gba_read_u32_pure(g, 0x03007FFCu);
            if (handler != 0u) {
                uint32_t saved_cpsr = ur_cpu_read_cpsr(cpu);
                uint64_t orig_pc = cpu->pc;
                ur_cpu_switch_mode(cpu, 0x12u);
                cpu->spsr_irq = saved_cpsr;
                cpu->cpsr_irq_disable = true;
                cpu->thumb = false;
                uint64_t sp = (cpu->gpr[13] - 24ULL) & 0xFFFFFFFFULL;
                cpu->gpr[13] = sp;
                ur_gba_write(g, 0, sp, UR_W32, cpu->gpr[0]);
                ur_gba_write(g, 0, sp + 4ULL, UR_W32, cpu->gpr[1]);
                ur_gba_write(g, 0, sp + 8ULL, UR_W32, cpu->gpr[2]);
                ur_gba_write(g, 0, sp + 12ULL, UR_W32, cpu->gpr[3]);
                ur_gba_write(g, 0, sp + 16ULL, UR_W32, cpu->gpr[12]);
                ur_gba_write(g, 0, sp + 20ULL, UR_W32, orig_pc);
                cpu->gpr[14] = UR_GBA_BIOS_IRQ_RET;
                cpu->pc = (uint64_t)(handler & ~3u);
            }
        }
    }
}

static inline void ur_gba_set_px(UrFramebuffer *fb, uint32_t x, uint32_t y, uint16_t c) {
    uint8_t r5 = (uint8_t)(c & 0x1Fu);
    uint8_t g5 = (uint8_t)((c >> 5) & 0x1Fu);
    uint8_t b5 = (uint8_t)((c >> 10) & 0x1Fu);
    size_t out = ((size_t)(y * 240u + x)) * 3u;
    fb->rgb[out]      = (uint8_t)((r5 << 3) | (r5 >> 2));
    fb->rgb[out + 1u] = (uint8_t)((g5 << 3) | (g5 >> 2));
    fb->rgb[out + 2u] = (uint8_t)((b5 << 3) | (b5 >> 2));
}

static inline void ur_gba_build_obj_layers(
    const UrGba *g,
    uint16_t dispcnt,
    uint16_t mode,
    UrObjPixel *obj_layer,
    uint8_t *objwin_mask,
    int32_t obj_mh,
    int32_t obj_mv
) {
    if (!obj_layer) return;
    for (size_t k = 0; k < 240u * 160u; k++) {
        obj_layer[k].color = 0u;
        obj_layer[k].prio = 0xFFu;
        obj_layer[k].semi_transparent = 0u;
    }
    bool map_1d = (dispcnt & 0x0040u) != 0u;
    size_t obj_char_base = 0x10000u;
    for (int i = 0; i < 128; i++) {
        size_t base = (size_t)i * 8u;
        uint16_t attr0 = (uint16_t)((uint16_t)g->oam[base] | ((uint16_t)g->oam[base + 1u] << 8));
        uint16_t attr1 = (uint16_t)((uint16_t)g->oam[base + 2u] | ((uint16_t)g->oam[base + 3u] << 8));
        uint16_t attr2 = (uint16_t)((uint16_t)g->oam[base + 4u] | ((uint16_t)g->oam[base + 5u] << 8));
        if (((attr0 >> 8) & 3u) == 2u) continue;
        uint16_t obj_mode = (uint16_t)((attr0 >> 10) & 3u);
        if (obj_mode == 3u || (obj_mode == 2u && !objwin_mask)) continue;
        size_t base_tile = (size_t)(attr2 & 0x03FFu);
        if (mode >= 3u && base_tile < 512u) continue;
        uint16_t shape = (uint16_t)((attr0 >> 14) & 3u);
        uint16_t size = (uint16_t)((attr1 >> 14) & 3u);
        int32_t sw = 8, sh = 8;
        if (shape == 0u) {
            sw = sh = (int32_t)(8u << size);
        } else if (shape == 1u) {
            static const int32_t W[4] = {16, 32, 32, 64};
            static const int32_t H[4] = {8, 8, 16, 32};
            sw = W[size]; sh = H[size];
        } else if (shape == 2u) {
            static const int32_t W[4] = {8, 8, 16, 32};
            static const int32_t H[4] = {16, 32, 32, 64};
            sw = W[size]; sh = H[size];
        } else {
            continue;
        }
        bool is_mosaic = (attr0 & 0x1000u) != 0u;
        bool is_8bpp = (attr0 & 0x2000u) != 0u;
        int32_t obj_y = (int32_t)(attr0 & 0xFFu);
        if (obj_y >= 160) obj_y -= 256;
        int32_t obj_x = (int32_t)(attr1 & 0x1FFu);
        if (obj_x >= 240) obj_x -= 512;
        bool hflip = (attr1 & 0x1000u) != 0u;
        bool vflip = (attr1 & 0x2000u) != 0u;
        uint8_t prio = (uint8_t)((attr2 >> 10) & 3u);
        size_t pal_bank = (size_t)((attr2 >> 12) & 0xFu);
        size_t tpr = (size_t)(sw / 8);

        int32_t y_min = (obj_y > 0) ? obj_y : 0;
        int32_t y_max = (obj_y + sh - 1 < 159) ? (obj_y + sh - 1) : 159;
        int32_t x_min = (obj_x > 0) ? obj_x : 0;
        int32_t x_max = (obj_x + sw - 1 < 239) ? (obj_x + sw - 1) : 239;
        if (y_min > y_max || x_min > x_max) continue;

        for (int32_t dy = y_min; dy <= y_max; dy++) {
            int32_t sample_y = dy;
            if (is_mosaic && obj_mv > 1) {
                sample_y = dy - (dy % obj_mv);
                if (sample_y < y_min) sample_y = y_min;
                if (sample_y > y_max) sample_y = y_max;
            }
            int32_t py = sample_y - obj_y;
            int32_t sy_all = vflip ? (sh - 1 - py) : py;
            size_t ty = (size_t)(sy_all / 8);
            size_t sy = (size_t)(sy_all % 8);
            size_t row_off = (size_t)dy * 240u;

            for (int32_t dx = x_min; dx <= x_max; dx++) {
                size_t idx = row_off + (size_t)dx;
                if (obj_mode != 2u && prio >= obj_layer[idx].prio) continue;
                int32_t sample_x = dx;
                if (is_mosaic && obj_mh > 1) {
                    sample_x = dx - (dx % obj_mh);
                    if (sample_x < x_min) sample_x = x_min;
                    if (sample_x > x_max) sample_x = x_max;
                }
                int32_t px = sample_x - obj_x;
                int32_t sx_all = hflip ? (sw - 1 - px) : px;
                size_t tx = (size_t)(sx_all / 8);
                size_t sx = (size_t)(sx_all % 8);
                size_t color_idx = 0u;
                if (is_8bpp) {
                    size_t t = map_1d ? (base_tile + (ty * tpr + tx) * 2u) : (base_tile + ty * 32u + tx * 2u);
                    size_t off = obj_char_base + t * 32u + sy * 8u + sx;
                    if (off >= sizeof(g->vram)) continue;
                    size_t ci = (size_t)g->vram[off];
                    if (ci != 0u) color_idx = 256u + ci;
                } else {
                    size_t t = map_1d ? (base_tile + ty * tpr + tx) : (base_tile + ty * 32u + tx);
                    size_t off = obj_char_base + t * 32u + sy * 4u + (sx / 2u);
                    if (off >= sizeof(g->vram)) continue;
                    uint8_t raw = g->vram[off];
                    size_t nib = (size_t)(((sx & 1u) == 0u) ? (raw & 0xFu) : (raw >> 4));
                    if (nib != 0u) color_idx = 256u + pal_bank * 16u + nib;
                }
                if (color_idx == 0u) continue;
                if (obj_mode == 2u) {
                    objwin_mask[idx] = 1u;
                } else {
                    obj_layer[idx].color = (uint16_t)((uint16_t)g->pal[color_idx * 2u] | ((uint16_t)g->pal[color_idx * 2u + 1u] << 8));
                    obj_layer[idx].prio = prio;
                    obj_layer[idx].semi_transparent = (obj_mode == 1u) ? 1u : 0u;
                }
            }
        }
    }
}

static inline size_t ur_gba_collect_active_bgs(const UrGba *g, uint16_t dispcnt, uint16_t mode, UrBgLayer bgs[4]) {
    size_t count = 0u;
    size_t page_off = ((dispcnt & 0x10u) != 0u) ? 0xA000u : 0u;
    for (size_t bg = 0u; bg < 4u; bg++) {
        if ((dispcnt & (uint16_t)(1u << (8u + bg))) == 0u) continue;
        uint8_t kind = 255u;
        if (mode == 0u || (mode == 1u && bg <= 1u)) kind = 0u;
        else if ((mode == 1u && bg == 2u) || (mode == 2u && (bg == 2u || bg == 3u))) kind = 1u;
        else if ((mode == 3u || mode == 5u) && bg == 2u) kind = 2u;
        else if (mode == 4u && bg == 2u) kind = 3u;
        if (kind == 255u) continue;

        size_t bgcnt_off = 0x08u + bg * 2u;
        uint16_t bgcnt = (uint16_t)((uint16_t)g->io[bgcnt_off] | ((uint16_t)g->io[bgcnt_off + 1u] << 8));
        uint16_t screen_size = (uint16_t)((bgcnt >> 14) & 3u);
        size_t hofs_off = 0x10u + bg * 4u;
        UrBgLayer l;
        memset(&l, 0, sizeof(l));
        l.idx = (uint8_t)bg;
        l.prio = (uint8_t)(bgcnt & 3u);
        l.kind = kind;
        l.is_8bpp = ((bgcnt & 0x0080u) != 0u) ? 1u : 0u;
        l.mosaic = ((bgcnt & 0x0040u) != 0u) ? 1u : 0u;
        l.wrap = ((bgcnt & 0x2000u) != 0u) ? 1u : 0u;
        l.char_base = (size_t)((bgcnt >> 2) & 3u) * 0x4000u;
        l.screen_base = (size_t)((bgcnt >> 8) & 0x1Fu) * 0x0800u;
        l.w_px = (screen_size == 1u || screen_size == 3u) ? 512u : 256u;
        l.h_px = (screen_size == 2u || screen_size == 3u) ? 512u : 256u;
        l.hofs = (uint32_t)g->io[hofs_off] | ((uint32_t)g->io[hofs_off + 1u] << 8);
        l.vofs = (uint32_t)g->io[hofs_off + 2u] | ((uint32_t)g->io[hofs_off + 3u] << 8);
        l.size_tiles = (size_t)16u << screen_size;
        l.size_px = (int32_t)(l.size_tiles * 8u);
        l.page_off = page_off;
        if (bg >= 2u) {
            size_t aff_off = 0x20u + (bg - 2u) * 16u;
            l.pa = (int32_t)(int16_t)(uint16_t)((uint16_t)g->io[aff_off] | ((uint16_t)g->io[aff_off + 1u] << 8));
            l.pb = (int32_t)(int16_t)(uint16_t)((uint16_t)g->io[aff_off + 2u] | ((uint16_t)g->io[aff_off + 3u] << 8));
            l.pc = (int32_t)(int16_t)(uint16_t)((uint16_t)g->io[aff_off + 4u] | ((uint16_t)g->io[aff_off + 5u] << 8));
            l.pd = (int32_t)(int16_t)(uint16_t)((uint16_t)g->io[aff_off + 6u] | ((uint16_t)g->io[aff_off + 7u] << 8));
            uint32_t raw_x = (uint32_t)g->io[aff_off + 8u] | ((uint32_t)g->io[aff_off + 9u] << 8)
                | ((uint32_t)g->io[aff_off + 10u] << 16) | ((uint32_t)g->io[aff_off + 11u] << 24);
            uint32_t raw_y = (uint32_t)g->io[aff_off + 12u] | ((uint32_t)g->io[aff_off + 13u] << 8)
                | ((uint32_t)g->io[aff_off + 14u] << 16) | ((uint32_t)g->io[aff_off + 15u] << 24);
            l.ref_x = ur_asr32((int32_t)(raw_x << 4), 4u);
            l.ref_y = ur_asr32((int32_t)(raw_y << 4), 4u);
        }
        bgs[count++] = l;
    }
    for (size_t i = 0u; i < count; i++) {
        for (size_t j = i + 1u; j < count; j++) {
            if (bgs[j].prio < bgs[i].prio || (bgs[j].prio == bgs[i].prio && bgs[j].idx < bgs[i].idx)) {
                UrBgLayer tmp = bgs[i];
                bgs[i] = bgs[j];
                bgs[j] = tmp;
            }
        }
    }
    return count;
}

static inline bool ur_gba_sample_bg(const UrGba *g, const UrBgLayer *bg, uint32_t x, uint32_t y, uint16_t *out_c) {
    if (bg->kind == 2u) {
        size_t off = ((size_t)(y * 240u + x)) * 2u;
        *out_c = (uint16_t)((uint16_t)g->vram[off] | ((uint16_t)g->vram[off + 1u] << 8));
        return true;
    }
    if (bg->kind == 3u) {
        size_t idx = (size_t)g->vram[bg->page_off + (size_t)(y * 240u + x)];
        if (idx == 0u) return false;
        *out_c = (uint16_t)((uint16_t)g->pal[idx * 2u] | ((uint16_t)g->pal[idx * 2u + 1u] << 8));
        return true;
    }
    if (bg->kind == 0u) {
        uint32_t wy = (y + bg->vofs) % bg->h_px;
        uint32_t wx = (x + bg->hofs) % bg->w_px;
        uint32_t ty_g = wy / 8u, py = wy % 8u;
        uint32_t tx_g = wx / 8u, px = wx % 8u;
        size_t block = 0u;
        if (tx_g >= 32u) block += 1u;
        if (ty_g >= 32u) block += (bg->w_px == 512u) ? 2u : 1u;
        size_t eoff = bg->screen_base + block * 0x800u + (size_t)((ty_g % 32u) * 32u + (tx_g % 32u)) * 2u;
        if (eoff + 1u >= sizeof(g->vram)) return false;
        uint16_t entry = (uint16_t)((uint16_t)g->vram[eoff] | ((uint16_t)g->vram[eoff + 1u] << 8));
        size_t tile_idx = (size_t)(entry & 0x03FFu);
        size_t sx = (size_t)(((entry & 0x0400u) != 0u) ? (7u - px) : px);
        size_t sy = (size_t)(((entry & 0x0800u) != 0u) ? (7u - py) : py);
        size_t color_idx = 0u;
        if (bg->is_8bpp) {
            size_t off = bg->char_base + tile_idx * 64u + sy * 8u + sx;
            if (off >= sizeof(g->vram)) return false;
            color_idx = (size_t)g->vram[off];
        } else {
            size_t pal_bank = (size_t)((entry >> 12) & 0xFu);
            size_t off = bg->char_base + tile_idx * 32u + sy * 4u + (sx / 2u);
            if (off >= sizeof(g->vram)) return false;
            uint8_t raw = g->vram[off];
            size_t nib = (size_t)(((sx & 1u) == 0u) ? (raw & 0xFu) : (raw >> 4));
            if (nib != 0u) color_idx = pal_bank * 16u + nib;
        }
        if (color_idx == 0u) return false;
        *out_c = (uint16_t)((uint16_t)g->pal[color_idx * 2u] | ((uint16_t)g->pal[color_idx * 2u + 1u] << 8));
        return true;
    }
    int32_t xi = (int32_t)x, yi = (int32_t)y;
    int32_t tx_fp = (int32_t)((uint32_t)bg->ref_x + (uint32_t)(bg->pa * xi) + (uint32_t)(bg->pb * yi));
    int32_t ty_fp = (int32_t)((uint32_t)bg->ref_y + (uint32_t)(bg->pc * xi) + (uint32_t)(bg->pd * yi));
    int32_t px = ur_asr32(tx_fp, 8u);
    int32_t py = ur_asr32(ty_fp, 8u);
    if (bg->wrap) {
        px = ur_rem_euclid(px, bg->size_px);
        py = ur_rem_euclid(py, bg->size_px);
    } else if (px < 0 || py < 0 || px >= bg->size_px || py >= bg->size_px) {
        return false;
    }
    size_t tile_off = bg->screen_base + (size_t)(py / 8) * bg->size_tiles + (size_t)(px / 8);
    if (tile_off >= sizeof(g->vram)) return false;
    size_t tile_idx = (size_t)g->vram[tile_off];
    size_t pix_off = bg->char_base + tile_idx * 64u + (size_t)(py % 8) * 8u + (size_t)(px % 8);
    if (pix_off >= sizeof(g->vram)) return false;
    size_t color_idx = (size_t)g->vram[pix_off];
    if (color_idx == 0u) return false;
    *out_c = (uint16_t)((uint16_t)g->pal[color_idx * 2u] | ((uint16_t)g->pal[color_idx * 2u + 1u] << 8));
    return true;
}

static inline void ur_gba_render_fb(const UrGba *g, UrFramebuffer *fb) {
    memset(fb, 0, sizeof(*fb));
    fb->width = 240u;
    fb->height = 160u;
    fb->rgb = (uint8_t *)calloc(240u * 160u * 3u, 1u);
    if (!fb->rgb) return;
    uint16_t dispcnt = (uint16_t)((uint16_t)g->io[0] | ((uint16_t)g->io[1] << 8));
    if ((dispcnt & 0x0080u) != 0u) {
        memset(fb->rgb, 0xFF, 240u * 160u * 3u);
        ur_fb_compute_metrics(fb);
        return;
    }

    uint16_t mode = (uint16_t)(dispcnt & 7u);
    uint16_t bldcnt = (uint16_t)((uint16_t)g->io[0x50] | ((uint16_t)g->io[0x51] << 8));
    uint16_t eff = (uint16_t)((bldcnt >> 6) & 3u);
    uint16_t bldalpha = (uint16_t)((uint16_t)g->io[0x52] | ((uint16_t)g->io[0x53] << 8));
    uint16_t eva = (uint16_t)(bldalpha & 0x1Fu);
    if (eva > 16u) eva = 16u;
    uint16_t evb = (uint16_t)((bldalpha >> 8) & 0x1Fu);
    if (evb > 16u) evb = 16u;
    uint16_t evy = (uint16_t)(g->io[0x54] & 0x1Fu);
    if (evy > 16u) evy = 16u;

    uint16_t mosaic_reg = (uint16_t)((uint16_t)g->io[0x4C] | ((uint16_t)g->io[0x4D] << 8));
    uint32_t bg_mh = (uint32_t)(mosaic_reg & 0xFu) + 1u;
    uint32_t bg_mv = (uint32_t)((mosaic_reg >> 4) & 0xFu) + 1u;
    int32_t obj_mh = (int32_t)((mosaic_reg >> 8) & 0xFu) + 1;
    int32_t obj_mv = (int32_t)((mosaic_reg >> 12) & 0xFu) + 1;

    bool win_enabled = (dispcnt & 0xE000u) != 0u;
    bool win0_on = (dispcnt & 0x2000u) != 0u;
    bool win1_on = (dispcnt & 0x4000u) != 0u;
    bool objwin_on = (dispcnt & 0x8000u) != 0u;
    uint32_t win0_x1 = 0u, win0_x2 = 0u, win1_x1 = 0u, win1_x2 = 0u;
    uint32_t win0_y1 = 0u, win0_y2 = 0u, win1_y1 = 0u, win1_y2 = 0u;
    ur_gba_normalize_win_range((uint16_t)((uint16_t)g->io[0x40] | ((uint16_t)g->io[0x41] << 8)), 240u, &win0_x1, &win0_x2);
    ur_gba_normalize_win_range((uint16_t)((uint16_t)g->io[0x42] | ((uint16_t)g->io[0x43] << 8)), 240u, &win1_x1, &win1_x2);
    ur_gba_normalize_win_range((uint16_t)((uint16_t)g->io[0x44] | ((uint16_t)g->io[0x45] << 8)), 160u, &win0_y1, &win0_y2);
    ur_gba_normalize_win_range((uint16_t)((uint16_t)g->io[0x46] | ((uint16_t)g->io[0x47] << 8)), 160u, &win1_y1, &win1_y2);
    uint8_t win0_ctrl = (uint8_t)(g->io[0x48] & 0x3Fu);
    uint8_t win1_ctrl = (uint8_t)(g->io[0x49] & 0x3Fu);
    uint8_t winout_ctrl = (uint8_t)(g->io[0x4A] & 0x3Fu);
    uint8_t objwin_ctrl = (uint8_t)(g->io[0x4B] & 0x3Fu);

    bool obj_enabled = (dispcnt & 0x1000u) != 0u;
    UrObjPixel *obj_layer = NULL;
    uint8_t *objwin_mask = NULL;
    if (obj_enabled) {
        obj_layer = (UrObjPixel *)calloc(240u * 160u, sizeof(UrObjPixel));
        if (objwin_on) {
            objwin_mask = (uint8_t *)calloc(240u * 160u, 1u);
        }
        ur_gba_build_obj_layers(g, dispcnt, mode, obj_layer, objwin_mask, obj_mh, obj_mv);
    }

    UrBgLayer bgs[4];
    size_t bg_count = ur_gba_collect_active_bgs(g, dispcnt, mode, bgs);
    uint16_t backdrop = (uint16_t)((uint16_t)g->pal[0] | ((uint16_t)g->pal[1] << 8));

    for (uint32_t y = 0u; y < 160u; y++) {
        bool y_in_win0 = win0_on && ur_gba_in_win_range(y, win0_y1, win0_y2);
        bool y_in_win1 = win1_on && ur_gba_in_win_range(y, win1_y1, win1_y2);
        uint32_t bg_mos_y = y - (y % bg_mv);
        size_t row_off = (size_t)y * 240u;
        for (uint32_t x = 0u; x < 240u; x++) {
            size_t idx = row_off + (size_t)x;
            uint8_t win_ctrl = 0x3Fu;
            if (win_enabled) {
                if (y_in_win0 && ur_gba_in_win_range(x, win0_x1, win0_x2)) {
                    win_ctrl = win0_ctrl;
                } else if (y_in_win1 && ur_gba_in_win_range(x, win1_x1, win1_x2)) {
                    win_ctrl = win1_ctrl;
                } else if (objwin_on && objwin_mask && objwin_mask[idx]) {
                    win_ctrl = objwin_ctrl;
                } else {
                    win_ctrl = winout_ctrl;
                }
            }
            bool win_sfx = (win_ctrl & 0x20u) != 0u;
            uint32_t bg_mos_x = x - (x % bg_mh);

            bool has_top = false, has_bot = false;
            uint16_t top_layer = 5u, bot_layer = 5u;
            uint16_t top_color = backdrop, bot_color = backdrop;
            uint8_t top_semi = 0u;

            bool has_obj = obj_enabled && obj_layer && ((win_ctrl & 0x10u) != 0u) && obj_layer[idx].prio < 4u;
            for (uint8_t prio = 0u; prio < 4u && !has_bot; prio++) {
                if (has_obj && obj_layer[idx].prio == prio) {
                    if (!has_top) {
                        has_top = true;
                        top_layer = 4u;
                        top_color = obj_layer[idx].color;
                        top_semi = obj_layer[idx].semi_transparent;
                    } else {
                        has_bot = true;
                        bot_layer = 4u;
                        bot_color = obj_layer[idx].color;
                        break;
                    }
                }
                for (size_t b = 0u; b < bg_count; b++) {
                    if (bgs[b].prio != prio || ((win_ctrl & (uint8_t)(1u << bgs[b].idx)) == 0u)) continue;
                    uint32_t sx = bgs[b].mosaic ? bg_mos_x : x;
                    uint32_t sy = bgs[b].mosaic ? bg_mos_y : y;
                    uint16_t c = 0u;
                    if (ur_gba_sample_bg(g, &bgs[b], sx, sy, &c)) {
                        if (!has_top) {
                            has_top = true;
                            top_layer = (uint16_t)bgs[b].idx;
                            top_color = c;
                            top_semi = 0u;
                        } else {
                            has_bot = true;
                            bot_layer = (uint16_t)bgs[b].idx;
                            bot_color = c;
                            break;
                        }
                    }
                }
            }

            bool t1 = (bldcnt & (uint16_t)(1u << top_layer)) != 0u;
            bool t2 = (bldcnt & (uint16_t)(1u << (8u + bot_layer))) != 0u;
            uint16_t final_c = top_color;
            if (top_layer == 4u && top_semi && t2) {
                final_c = ur_gba_blend_alpha(top_color, bot_color, eva, evb);
            } else if (win_sfx && eff == 1u && t1 && t2) {
                final_c = ur_gba_blend_alpha(top_color, bot_color, eva, evb);
            } else if (win_sfx && (eff == 2u || eff == 3u) && t1) {
                final_c = ur_gba_apply_bldy(top_color, top_layer, bldcnt, evy);
            }
            ur_gba_set_px(fb, x, y, final_c);
        }
    }
    free(obj_layer);
    free(objwin_mask);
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

static inline void ur_posix_ram_sha256(const UrPosix *p, char out_hex[65]) {
    size_t count = 0u;
    for (size_t b = 0u; b < 1024u; b++) {
        const UrPage *node = p->buckets[b];
        while (node) {
            bool any = false;
            for (size_t i = 0u; i < 4096u; i++) {
                if (node->data[i] != 0u) { any = true; break; }
            }
            if (any) count++;
            node = node->next;
        }
    }
    const UrPage **pages = NULL;
    if (count > 0u) {
        pages = (const UrPage **)malloc(count * sizeof(const UrPage *));
    }
    size_t idx = 0u;
    if (pages) {
        for (size_t b = 0u; b < 1024u; b++) {
            const UrPage *node = p->buckets[b];
            while (node) {
                bool any = false;
                for (size_t i = 0u; i < 4096u; i++) {
                    if (node->data[i] != 0u) { any = true; break; }
                }
                if (any && idx < count) {
                    pages[idx++] = node;
                }
                node = node->next;
            }
        }
        /* Inline insertion sort ascending by page base (avoids unused qsort helper on GBA builds). */
        for (size_t i = 1u; i < idx; i++) {
            const UrPage *key = pages[i];
            size_t j = i;
            while (j > 0u && pages[j - 1u]->base > key->base) {
                pages[j] = pages[j - 1u];
                j--;
            }
            pages[j] = key;
        }
    }
    UrSha256 ctx;
    ur_sha256_init(&ctx);
    for (size_t i = 0u; i < idx; i++) {
        uint8_t base_le[8];
        uint64_t base = pages[i]->base;
        for (int k = 0; k < 8; k++) {
            base_le[k] = (uint8_t)((base >> (k * 8)) & 0xFFu);
        }
        ur_sha256_update(&ctx, base_le, 8u);
        ur_sha256_update(&ctx, pages[i]->data, 4096u);
    }
    free((void *)pages);
    ur_sha256_finish_hex(&ctx, out_hex);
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
            ur_set_halt_reason_u64(cpu, "linux sys_exit(%llu)", rdi);
        } else {
            ur_traps_push(&p->traps, "unimplemented_syscall", pc, num, "syscall(linux-sysv)", ur_linux_syscall_hint(num));
        }
    } else {
        if (num == 1ULL) {
            cpu->halted = true;
            cpu->has_exit_code = true;
            cpu->exit_code = (int64_t)rdi;
            ur_set_halt_reason_u64(cpu, "orbis sys_exit(%llu)", rdi);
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
    bool enable_test_traps;
} UrCliArgs;

static inline UrCliArgs ur_parse_args(int argc, char **argv) {
    UrCliArgs args;
    args.max_steps = 20000000ULL;
    args.max_frames = 2u;
    args.out_fb = NULL;
    args.json = false;
    args.strict = false;
    args.enable_test_traps = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            args.json = true;
        } else if (strcmp(argv[i], "--strict") == 0) {
            args.strict = true;
        } else if (strcmp(argv[i], "--enable-test-traps") == 0) {
            args.enable_test_traps = true;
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
    uint32_t vblank_frames,
    const UrCpu *cpu,
    const char *ram_sha256,
    const uint8_t *stdout_buf,
    size_t stdout_len,
    const UrFramebuffer *fb,
    const UrGbaAudioSummary *audio,
    const UrTrapList *traps
) {
    printf("{\n");
    printf("  \"mode\": \"aot-c11\",\n");
    printf("  \"arch\": \"%s\",\n", arch);
    printf("  \"abi\": \"%s\",\n", abi);
    printf("  \"steps_executed\": %llu,\n", (unsigned long long)steps);
    printf("  \"frames_rendered\": %u,\n", frames);
    printf("  \"vblank_frames\": %u,\n", vblank_frames);
    printf("  \"vblank_intr_wait_calls\": %u,\n", frames);
    printf("  \"pc\": \"0x%llx\",\n", (unsigned long long)cpu->pc);
    printf("  \"ram_sha256\": \"%s\",\n", ram_sha256 ? ram_sha256 : "");
    if (cpu->has_exit_code) {
        printf("  \"exit_code\": %lld,\n", (long long)cpu->exit_code);
    } else {
        printf("  \"exit_code\": null,\n");
    }
    printf("  \"halt_reason\": ");
    ur_print_json_escaped(cpu->halt_reason ? cpu->halt_reason : "", cpu->halt_reason ? strlen(cpu->halt_reason) : 0u);
    printf(",\n  \"stdout\": ");
    ur_print_json_escaped(stdout_buf ? (const char *)stdout_buf : "", stdout_len);
    printf(",\n  \"final_regs\": {\n");
    if (cpu->arch == UR_ARCH_ARM7TDMI) {
        for (int i = 0; i < 13; i++) {
            printf("    \"r%d\": \"0x%llx\",\n", i, (unsigned long long)cpu->gpr[i]);
        }
        printf("    \"sp\": \"0x%llx\",\n", (unsigned long long)cpu->gpr[13]);
        printf("    \"lr\": \"0x%llx\",\n", (unsigned long long)cpu->gpr[14]);
        printf("    \"pc\": \"0x%llx\",\n", (unsigned long long)cpu->pc);
    } else {
        static const char *X86_NAMES[16] = {
            "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
            "r8","r9","r10","r11","r12","r13","r14","r15"
        };
        for (int i = 0; i < 16; i++) {
            printf("    \"%s\": \"0x%llx\",\n", X86_NAMES[i], (unsigned long long)cpu->gpr[i]);
        }
        printf("    \"rip\": \"0x%llx\",\n", (unsigned long long)cpu->pc);
    }
    printf(
        "    \"flags\": \"Z=%u N=%u C=%u V=%u\"\n  }",
        cpu->flags.z ? 1u : 0u,
        cpu->flags.n ? 1u : 0u,
        cpu->flags.c ? 1u : 0u,
        cpu->flags.v ? 1u : 0u
    );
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
    if (audio) {
        printf("  \"audio\": {\n");
        printf("    \"sample_rate_hz\": %u,\n", audio->sample_rate_hz);
        printf("    \"samples_generated\": %llu,\n", (unsigned long long)audio->samples_generated);
        printf("    \"non_silent_samples\": %llu,\n", (unsigned long long)audio->non_silent_samples);
        printf("    \"peak_abs\": %u,\n", (unsigned int)audio->peak_abs);
        printf("    \"dma_fifo_a_refills\": %llu,\n", (unsigned long long)audio->dma_fifo_a_refills);
        printf("    \"dma_fifo_b_refills\": %llu,\n", (unsigned long long)audio->dma_fifo_b_refills);
        printf("    \"pcm_sha256\": \"%s\"\n", audio->pcm_sha256);
        printf("  },\n");
    } else {
        printf("  \"audio\": null,\n");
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
