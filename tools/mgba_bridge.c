/* Headless libmgba 0.10.x oracle bridge for UniRecomp (pure C11, line-based stdio protocol).
 *
 * Usage:
 *   mgba_bridge <rom.gba>
 *
 * Commands on stdin (each reply ends with '\n' and is flushed immediately):
 *   STATE
 *   STEP <count>
 *   READ <addr_hex> <len_dec>
 *   DUMP_REGION <ewram|iwram|pal|vram|oam> <out_path>
 *   RUN_TO_PC <target_pc_hex> <target_hit_dec> <max_steps_dec>
 *   RUN_FRAMES <count_dec>
 *   DUMP_FB <out_rgb_path>
 *   QUIT
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mgba-util/vfs.h>
#include <mgba/core/config.h>
#include <mgba/core/core.h>
#include <mgba/core/interface.h>
#include <mgba/core/log.h>
#include <mgba/core/version.h>
#include <mgba/internal/arm/arm.h>
#include <mgba/internal/gba/gba.h>
#include <mgba/internal/gba/memory.h>

#define GBA_FB_WIDTH 240u
#define GBA_FB_HEIGHT 160u
#define GBA_FB_PIXELS (GBA_FB_WIDTH * GBA_FB_HEIGHT)

static void silent_log(
    struct mLogger* logger,
    int category,
    enum mLogLevel level,
    const char* format,
    va_list args) {
    (void)logger;
    (void)category;
    (void)level;
    (void)format;
    (void)args;
}

static struct mLogger g_silent_logger = {
    .log = silent_log,
    .filter = NULL,
};

static color_t g_fb[GBA_FB_PIXELS];

static uint32_t current_arch_pc(struct mCore* core) {
    struct ARMCore* cpu = (struct ARMCore*)core->cpu;
    uint32_t offset = cpu->cpsr.t ? 2u : 4u;
    return (uint32_t)(cpu->gprs[ARM_PC] - offset);
}

static uint32_t current_cpsr(struct mCore* core) {
    struct ARMCore* cpu = (struct ARMCore*)core->cpu;
    return (uint32_t)(cpu->cpsr.packed & 0xF00000FFu);
}

static uint64_t read_le64(const uint8_t* p) {
    return ((uint64_t)p[0])
        | ((uint64_t)p[1] << 8)
        | ((uint64_t)p[2] << 16)
        | ((uint64_t)p[3] << 24)
        | ((uint64_t)p[4] << 32)
        | ((uint64_t)p[5] << 40)
        | ((uint64_t)p[6] << 48)
        | ((uint64_t)p[7] << 56);
}

static uint64_t fnv1a64_words(const uint8_t* data, size_t len) {
    uint64_t hash = 0xcbf29ce484222325ULL;
    const uint64_t prime = 0x100000001b3ULL;
    size_t i = 0;
    while (i + 8 <= len) {
        hash ^= read_le64(data + i);
        hash *= prime;
        i += 8;
    }
    while (i < len) {
        hash ^= (uint64_t)data[i];
        hash *= prime;
        i++;
    }
    return hash;
}

static const uint8_t* get_region_ptr(struct mCore* core, const char* name, size_t* size_out) {
    size_t region_id;
    size_t expected_len;
    if (strcmp(name, "ewram") == 0) {
        region_id = REGION_WORKING_RAM;
        expected_len = SIZE_WORKING_RAM;
    } else if (strcmp(name, "iwram") == 0) {
        region_id = REGION_WORKING_IRAM;
        expected_len = SIZE_WORKING_IRAM;
    } else if (strcmp(name, "pal") == 0) {
        region_id = REGION_PALETTE_RAM;
        expected_len = SIZE_PALETTE_RAM;
    } else if (strcmp(name, "vram") == 0) {
        region_id = REGION_VRAM;
        expected_len = SIZE_VRAM;
    } else if (strcmp(name, "oam") == 0) {
        region_id = REGION_OAM;
        expected_len = SIZE_OAM;
    } else {
        *size_out = 0;
        return NULL;
    }
    size_t sz = 0;
    const void* ptr = core->getMemoryBlock(core, region_id, &sz);
    if (!ptr) {
        *size_out = 0;
        return NULL;
    }
    *size_out = sz < expected_len ? sz : expected_len;
    return (const uint8_t*)ptr;
}

static uint64_t region_fp(struct mCore* core, const char* name) {
    size_t sz = 0;
    const uint8_t* ptr = get_region_ptr(core, name, &sz);
    if (!ptr) {
        return 0;
    }
    return fnv1a64_words(ptr, sz);
}

static void color_to_rgb24(color_t c, uint8_t out[3]) {
#ifdef COLOR_16_BIT
#ifdef COLOR_5_6_5
    uint8_t r5 = (uint8_t)((c >> 11) & 0x1Fu);
    uint8_t g5 = (uint8_t)((c >> 6) & 0x1Fu);
    uint8_t b5 = (uint8_t)(c & 0x1Fu);
#else
    uint8_t r5 = (uint8_t)(c & 0x1Fu);
    uint8_t g5 = (uint8_t)((c >> 5) & 0x1Fu);
    uint8_t b5 = (uint8_t)((c >> 10) & 0x1Fu);
#endif
    out[0] = (uint8_t)((r5 << 3) | (r5 >> 2));
    out[1] = (uint8_t)((g5 << 3) | (g5 >> 2));
    out[2] = (uint8_t)((b5 << 3) | (b5 >> 2));
#else
    out[0] = (uint8_t)(c & 0xFFu);
    out[1] = (uint8_t)((c >> 8) & 0xFFu);
    out[2] = (uint8_t)((c >> 16) & 0xFFu);
#endif
}

static void print_regs_and_fps(struct mCore* core) {
    struct ARMCore* cpu = (struct ARMCore*)core->cpu;
    uint32_t pc = current_arch_pc(core);
    uint32_t cpsr = current_cpsr(core);
    printf(" %08x %08x", pc, cpsr);
    for (int i = 0; i < 15; i++) {
        printf(" %08x", (uint32_t)cpu->gprs[i]);
    }
    printf(" %08x", pc);
    printf(" %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %016" PRIx64,
        region_fp(core, "ewram"),
        region_fp(core, "iwram"),
        region_fp(core, "pal"),
        region_fp(core, "vram"),
        region_fp(core, "oam"));
}

static void print_state_line(struct mCore* core) {
    struct ARMCore* cpu = (struct ARMCore*)core->cpu;
    uint32_t pc = current_arch_pc(core);
    uint32_t cpsr = current_cpsr(core);
    uint32_t frames = core->frameCounter(core);
    printf("STATE %08x %08x", pc, cpsr);
    for (int i = 0; i < 15; i++) {
        printf(" %08x", (uint32_t)cpu->gprs[i]);
    }
    printf(" %08x %u", pc, frames);
    printf(" %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\n",
        region_fp(core, "ewram"),
        region_fp(core, "iwram"),
        region_fp(core, "pal"),
        region_fp(core, "vram"),
        region_fp(core, "oam"));
    fflush(stdout);
}

static void print_checkpoint_line(struct mCore* core, int reached, uint32_t hits, uint64_t steps) {
    uint32_t frames = core->frameCounter(core);
    printf("CHECKPOINT %d %u %" PRIu64 " %u", reached, hits, steps, frames);
    print_regs_and_fps(core);
    putchar('\n');
    fflush(stdout);
}

static int write_all_bytes(const char* path, const uint8_t* data, size_t len) {
    FILE* f = fopen(path, "wb");
    if (!f) {
        return -1;
    }
    size_t written = fwrite(data, 1, len, f);
    int close_rc = fclose(f);
    if (written != len || close_rc != 0) {
        return -1;
    }
    return 0;
}

static void strip_newline(char* line) {
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
        line[--len] = '\0';
    }
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <rom.gba>\n", argc > 0 ? argv[0] : "mgba_bridge");
        return 2;
    }
    const char* rom_path = argv[1];

    mLogSetDefaultLogger(&g_silent_logger);

    struct mCore* core = mCoreCreate(mPLATFORM_GBA);
    if (!core || !core->init(core)) {
        printf("ERR failed to initialize libmgba core\n");
        fflush(stdout);
        return 1;
    }

    mCoreInitConfig(core, NULL);
    mCoreConfigSetOverrideIntValue(&core->config, "useBios", 0);
    mCoreConfigSetOverrideIntValue(&core->config, "skipBios", 1);
    mCoreConfigSetOverrideValue(&core->config, "idleOptimization", "ignore");
    mCoreLoadConfig(core);
    core->opts.useBios = false;
    core->opts.skipBios = true;

    struct VFile* rom_vf = VFileOpen(rom_path, O_RDONLY);
    if (!rom_vf || !GBALoadROM((struct GBA*)core->board, rom_vf)) {
        if (rom_vf) {
            rom_vf->close(rom_vf);
        }
        printf("ERR failed to load GBA cartridge ROM %s\n", rom_path);
        fflush(stdout);
        mCoreConfigDeinit(&core->config);
        core->deinit(core);
        return 1;
    }

    memset(g_fb, 0, sizeof(g_fb));
    core->setVideoBuffer(core, g_fb, GBA_FB_WIDTH);
    core->reset(core);
    ((struct GBA*)core->board)->idleOptimization = IDLE_LOOP_IGNORE;

    printf("READY mgba %s\n", projectVersion ? projectVersion : "unknown");
    fflush(stdout);

    char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        strip_newline(line);
        if (line[0] == '\0') {
            continue;
        }
        if (strcmp(line, "QUIT") == 0) {
            break;
        } else if (strcmp(line, "STATE") == 0) {
            print_state_line(core);
        } else if (strncmp(line, "STEP ", 5) == 0) {
            unsigned long count = strtoul(line + 5, NULL, 10);
            for (unsigned long i = 0; i < count; i++) {
                core->step(core);
            }
            print_state_line(core);
        } else if (strncmp(line, "READ ", 5) == 0) {
            unsigned long addr = 0;
            unsigned long len = 0;
            if (sscanf(line + 5, "%lx %lu", &addr, &len) != 2) {
                printf("ERR invalid READ arguments\n");
                fflush(stdout);
                continue;
            }
            printf("DATA ");
            for (unsigned long i = 0; i < len; i++) {
                uint8_t b = (uint8_t)core->rawRead8(core, (uint32_t)(addr + i), -1);
                printf("%02x", b);
            }
            putchar('\n');
            fflush(stdout);
        } else if (strncmp(line, "DUMP_REGION ", 12) == 0) {
            char region[32];
            char out_path[3800];
            if (sscanf(line + 12, "%31s %3799[^\n]", region, out_path) != 2) {
                printf("ERR invalid DUMP_REGION arguments\n");
                fflush(stdout);
                continue;
            }
            size_t sz = 0;
            const uint8_t* ptr = get_region_ptr(core, region, &sz);
            if (!ptr || sz == 0) {
                printf("ERR unknown or unavailable region %s\n", region);
                fflush(stdout);
                continue;
            }
            if (write_all_bytes(out_path, ptr, sz) != 0) {
                printf("ERR failed writing region %s to %s\n", region, out_path);
                fflush(stdout);
                continue;
            }
            printf("OK %zu\n", sz);
            fflush(stdout);
        } else if (strncmp(line, "RUN_TO_PC ", 10) == 0) {
            uint32_t target_pc = 0;
            uint32_t target_hit = 1;
            uint64_t max_steps = 0;
            if (sscanf(line + 10, "%x %u %" SCNu64, &target_pc, &target_hit, &max_steps) != 3) {
                printf("ERR invalid RUN_TO_PC arguments\n");
                fflush(stdout);
                continue;
            }
            if (target_hit == 0) {
                target_hit = 1;
            }
            int reached = 0;
            uint32_t hits = 0;
            uint64_t steps = 0;
            while (steps < max_steps) {
                if (current_arch_pc(core) == target_pc) {
                    hits++;
                    if (hits >= target_hit) {
                        reached = 1;
                        break;
                    }
                }
                core->step(core);
                steps++;
            }
            if (!reached && current_arch_pc(core) == target_pc) {
                hits++;
                if (hits >= target_hit) {
                    reached = 1;
                }
            }
            print_checkpoint_line(core, reached, hits, steps);
        } else if (strncmp(line, "RUN_FRAMES ", 11) == 0) {
            unsigned long count = strtoul(line + 11, NULL, 10);
            for (unsigned long i = 0; i < count; i++) {
                core->runFrame(core);
            }
            print_checkpoint_line(core, 1, (uint32_t)count, 0);
        } else if (strncmp(line, "DUMP_FB ", 8) == 0) {
            const char* out_path = line + 8;
            static uint8_t rgb[GBA_FB_PIXELS * 3u];
            for (size_t i = 0; i < GBA_FB_PIXELS; i++) {
                color_to_rgb24(g_fb[i], &rgb[i * 3u]);
            }
            if (write_all_bytes(out_path, rgb, sizeof(rgb)) != 0) {
                printf("ERR failed writing framebuffer to %s\n", out_path);
                fflush(stdout);
                continue;
            }
            printf("OK %zu\n", sizeof(rgb));
            fflush(stdout);
        } else {
            printf("ERR unknown command\n");
            fflush(stdout);
        }
    }

    core->unloadROM(core);
    mCoreConfigDeinit(&core->config);
    core->deinit(core);
    return 0;
}
