# UniRecomp Architecture (v0.5.0)

UniRecomp uses a **neuro-symbolic** design rather than attempting to emulate CPU cycles inside neural network weights:

```text
Input (.gba / unencrypted .pkg / .elf / .exe / folder)
        │
        ▼
[1. ur-core] Format Detection + VFS Normalization
        │  - GBA header & complement checksum
        │  - PKG (\x7fCNT) + param.sfo (\0PSF) (rejects encrypted flags)
        │  - ELF64 (Linux SysV / FreeBSD-Orbis) & PE/COFF inspection
        │  - Framebuffer 4x4 RGB grid & 24x8 ASCII preview
        ▼
[2. ur-lifter] Guest Machine Code → Shared UniIR (ur-ir)
        │  - ARMv4T (MRS/MSR, SWP, UMULL/SMULL/UMLAL/SMLAL, ADC/SBC/RSC/TEQ,
        │    LDM/STM S-bit, rd==rn WB guards, 8-bit shift mask, PC=addr+8/12)
        │    + ALL 19 Thumb formats (incl. fused BL, ARMv4T POP {pc})
        │  - Static CFG constant propagation (ARM→Thumb BX & IRQ vector discovery)
        │  - x86-64 (REX, ModR/M, SIB, RIP-relative, 32-bit zero-extend)
        ├──────────────────────────────┬────────────────────────────────┐
        ▼                              ▼                                ▼
[3a. ur-runtime] Interpreter    [3b. ur-codegen] AOT C11         [3c. ur-codegen] Native x86-64 JIT
  - CPSR/SPSR & banked SP/LR      - Per-block ur_blk_* functions   - Pure-Rust machine-code emitter
  - TM0-3 Timers & cascade        - Trace-guided CFG+IWRAM merge   - W^X (VirtualAlloc / mmap)
  - DMA0-3 (Imm/VBlank/HBlank)    - Portable ISO C11 (ur_aot_rt.h) - SysV & Win64 ABI (<=4-arg CBs)
  - Generic IE&IF + VCount IRQ    - Auto-discovers gcc/clang/zig/  - Zero-compiler UNIRECOMP_AOT_V1
  - SIO/RCNT, Audio, Flash 128K     tcc/MSYS2/LLVM/VS vswhere      standalone bundled executables
  - SWIs 0x00..0x1F (pure int)    - CRLF .cmd wrapper for MSVC
  - Mode 0-4 + OBJ + Blank/BLDY
  - POSIX/Orbis sparse 64-bit
        └──────────────────────────────┴────────────────────────────────┘
                                       ▼
     Bit-for-bit Differential Verifier (exit, stdout, FB SHA-256, traps, regs/flags)
                                       │
                                       ▼
[4. ur-ai] Deep Diagnostic Pack (`unirecomp.diagnostic.v2`) for Local AI Sessions
  - INDEX.md, summary.json, per-target REPORT.md, diagnostic_bundle.json,
    lifted_ir.txt, framebuffer.bmp, optional aot/ (plus legacy HTTP review alias)
```

## Key Design Decisions

1. **Zero external crates:** Reproducible offline builds on Linux and Windows PCs with no crates.io cache or OpenSSL/TLS setup.
2. **Works on clean Windows PCs without a C compiler (`v0.2.1`+):**
   - `driver.rs` searches bundled `tcc`, `PATH`, MSYS2 (`ucrt64`/`mingw64`/`clang64`), MinGW, Strawberry, LLVM, Scoop, Chocolatey, WinGet packages, and Visual Studio `vswhere.exe` (`vcvars64.bat` via temp CRLF `.cmd` wrapper fixed in `v0.2.2`).
   - When `--backend auto` finds no C11 compiler (or when `--backend jit` is passed), `bundle_exe.rs` appends the guest payload + metadata (`UNIRECOMP_AOT_V1`) to a clean copy of `unirecomp(.exe)`, producing a self-contained executable powered by `x86_64_jit.rs`.
3. **Portable SysV & Win64 JIT ABI:** Every runtime callback takes at most 4 integer arguments (pure register passing on both ABIs), with 5 callee-saved pushes + `sub rsp, 48` (16-byte aligned + 32-byte Win64 shadow space). Flag-setting ALU ops and PSR/banking ops delegate to `ur_runtime::cpu::CpuState` for guaranteed bit-exact parity.
4. **Canonical comparison flags across ISAs:** `Flags.c` is unsigned carry-out for addition (`ADD`/`ADC`), `lhs >= rhs` (no borrow) for subtraction (`SUB`/`CMP`/`SBC`/`RSB`/`RSC`), and bit-accurate shift/rotate carry-out (`SHL`/`SHR`/`SAR`/`ROR`) across interpreter, C11 AOT, and x86-64 JIT.
5. **Trace-guided per-block AOT C11 (`v0.5.0`+):** `run_target_with_trace` captures every executed block (including DMA-copied IWRAM routines and indirect `BX` targets). `merge_ir_programs` prioritizes trace blocks over static CFG guesses, and `emit_c.rs` emits each block as a standalone non-split `ur_blk_<addr>` function so `ur_gba_tick` and `ur_gba_irq_hook` fire on identical boundaries to the interpreter and JIT.
6. **File-first diagnostics for local AI sessions (`v0.3.0`+):** `unirecomp diagnose` writes self-contained Markdown + JSON packs with host `doctor` info, full register/flag JIT parity checks, exercised MMIO/BIOS/IRQ/syscall `PlatformEvent` counters, tail traces, hot blocks, unsupported opcode offsets, and RGB/ASCII framebuffer previews. Incomplete static CFG in AOT mode reports `WARN` instead of a misleading parity `FAIL`.
7. **Legal clean-room boundary:** Zeroed GBA logo region (`0x04..0x9F`), encrypted retail `.pkg` rejection (`EncryptedUnsupported`), and isolated HAL keeping open PC/cloud development decoupled from Sony DevKit tooling.

## Roadmap (`v0.5.0` → `v1.0.0`)

- **`v0.4.0`: ARMv4T + Thumb 1–19 + GBA Boot/IRQ/Mode-0 Core**
  - `MRS`/`MSR`, banked `SP`/`LR`, `ADC`/`SBC`/`RSC`/`TEQ`, `SWP`, `UMULL`/`UMLAL`/`SMULL`/`SMLAL`, `LDM`/`STM` `S`-bit, all 19 Thumb formats (including fused 32-bit `BL`), GBA mirrors, immediate DMA0–3, VBlank IRQ hook, `LZ77`/`RL`/`RegisterRamReset` SWIs, and Mode 0 + OBJ rendering.
- **`v0.5.0` (current): GBA Hardware Timers, Full IRQ/DMA, SIO/RCNT, Audio MMIO, Flash 128 KB, Extra SWIs, Mode 1/2/Fade & Trace-Guided AOT**
  - Hardware Timers `TM0..TM3` (separate reload vs counter, prescalers `1/64/256/1024`, cascade, overflow IRQs, O(1) stepping), generic level-triggered `IME && (IE & IF) != 0` IRQ dispatch with `DISPSTAT` `LYC` VCount Match IRQs, VBlank/HBlank DMA with repeat & `dst_ctrl == 3` reload.
  - `SIO`/`RCNT` disconnected serial mode + Serial IRQ, Audio MMIO (`0x60..=0xA7`) + `SOUNDBIAS` (`0x0200`), Flash 128 KB JEDEC state machine (Sanyo `0x1362`, bank switching, byte write, 4 KB sector/chip erase).
  - Pure-integer bit-identical SWIs (`BgAffineSet`, `ObjAffineSet`, `BitUnPack`, `SoundBias`, `MidiKey2Freq` via Q16 LUT, ARM high-byte SWI decoding), PPU Forced Blank, Mode 1/2 affine backgrounds, and `BLDCNT`/`BLDY` brighten/darken fades.
  - Trace-guided AOT C11 (`--trace-guided`) with standalone per-block functions preserving tick/IRQ boundary parity across Interpreter, JIT, and MSVC/GCC/Clang C11; `demo_trap.gba` updated to Joy Bus (`0x0400_0140`, `0x0400_0150`) & `SWI 0x25`.
- **`v0.6.0`: Audio Synthesis, Windows/Alpha Blending, EEPROM & Local AI Shim-Synthesis Loop**
  - PSG/Direct Sound FIFO audio mixing, `WIN0`/`WIN1`/`OBJWIN` & `BLDALPHA` PPU blending, EEPROM save support, and structured patch proposals generated from `diagnostic_bundle.json` traps verified against clean-room golden traces.
- **`v0.7.0`: Expanded x86-64 Lifting & OS/ABI HLE (Orbis/Linux)**
  - Broader x86-64 instruction set (string ops, SSE/scalar FP basics, indirect jump tables, PIC/PIE relocation) and expanded POSIX/FreeBSD-Orbis VFS/threading/dynlib HLE stubs for unencrypted homebrew `.pkg` and Linux ELF bundles.
- **`v0.8.0`: Win32 PE/COFF Execution MVP & Plug-in Target Registry**
  - Minimal clean-room PE32+ loader (imports/relocations) + stub `kernel32` HLE for small console/diagnostic `.exe` binaries, plus clean trait-based target plugin registry for adding future non-encrypted formats (e.g., Game Boy/NES/WASM/CHIP-8).
- **`v0.9.0`: JIT Performance & Tiered Optimization**
  - Direct block chaining, inline x86-64 ALU/flag fast paths (dropping `cb_alu_op` call overhead), register caching, and AOT C11 profile-guided block ordering.
- **`v1.0.0`: Hardened Universal Recompilation Toolchain**
  - Frozen `UniIR` v1 & `unirecomp.diagnostic.v2` schemas, reproducible signed release builds, full differential test matrix across Windows/Linux/macOS, and comprehensive clean-room compatibility scorecard.
