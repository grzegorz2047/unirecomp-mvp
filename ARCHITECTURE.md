# UniRecomp Architecture (v0.4.0)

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
        │    LDM/STM S-bit, PC=addr+8/12) + ALL 19 Thumb formats (incl. fused BL)
        │  - Static CFG constant propagation (ARM→Thumb BX & IRQ vector discovery)
        │  - x86-64 (REX, ModR/M, SIB, RIP-relative, 32-bit zero-extend)
        ├──────────────────────────────┬────────────────────────────────┐
        ▼                              ▼                                ▼
[3a. ur-runtime] Interpreter    [3b. ur-codegen] AOT C11         [3c. ur-codegen] Native x86-64 JIT
  - CPSR/SPSR & banked SP/LR      - Leader-based CFG split         - Pure-Rust machine-code emitter
  - GBA mirrors / SRAM / DMA0-3   - Portable ISO C11 (ur_aot_rt.h) - W^X (VirtualAlloc / mmap)
  - VBlank IRQ hook & IF W1C      - Auto-discovers gcc/clang/zig/  - SysV & Win64 ABI (<=4-arg CBs)
  - BIOS SWIs (LZ77/RL/Reset/…)     tcc/MSYS2/LLVM/VS vswhere      - Zero-compiler UNIRECOMP_AOT_V1
  - Mode 0 + OBJ / Mode 3 / 4     - CRLF .cmd wrapper for MSVC       standalone bundled executables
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
4. **Canonical comparison flags across ISAs:** `Flags.c` is unsigned carry-out for addition (`ADD`/`ADC`) and `lhs >= rhs` (no borrow) for subtraction (`SUB`/`CMP`/`SBC`/`RSB`/`RSC`) across interpreter, C11 AOT, and x86-64 JIT.
5. **File-first diagnostics for local AI sessions (`v0.3.0`+):** `unirecomp diagnose` writes self-contained Markdown + JSON packs with host `doctor` info, full register/flag JIT parity checks, exercised MMIO/BIOS/IRQ/syscall `PlatformEvent` counters, tail traces, hot blocks, unsupported opcode offsets, and RGB/ASCII framebuffer previews. Incomplete static CFG in AOT mode reports `WARN` instead of a misleading parity `FAIL`.
6. **Legal clean-room boundary:** Zeroed GBA logo region (`0x04..0x9F`), encrypted retail `.pkg` rejection (`EncryptedUnsupported`), and isolated HAL keeping open PC/cloud development decoupled from Sony DevKit tooling.

## Roadmap (`v0.4.0` → `v1.0.0`)

- **`v0.4.0` (current): ARMv4T + Thumb 1–19 + GBA Boot/IRQ/Mode-0 Core**
  - `MRS`/`MSR`, banked `SP`/`LR` (`USR`/`SYS`, `IRQ`, `SVC`), `ADC`/`SBC`/`RSC`/`TEQ`, `SWP`, `UMULL`/`UMLAL`/`SMULL`/`SMLAL`, `LDM`/`STM` `S`-bit, all 19 Thumb formats (including fused 32-bit `BL`).
  - GBA memory mirrors, SRAM, DMA0–3 immediate transfers, `IF` write-1-to-clear, BIOS IRQ dispatch/return hook, SWIs (`SoftReset`, `RegisterRamReset`, `Halt`, `IntrWait`, `VBlankIntrWait`, `Div`/`DivArm`, `Sqrt`, `CpuSet`/`CpuFastSet`, `LZ77UnComp*`, `RLUnComp*`), and Mode 0 + OBJ rendering.
  - Constant-tracking static CFG discovery for indirect `BX` and IRQ vector stores; `demo_crt0_thumb.gba` clean-room test ROM.
- **`v0.5.0`: GBA PPU/Timers/Save/Audio & Hybrid Static+Dynamic AOT**
  - Mode 1/2/5 affine backgrounds, Windows (`WIN0`/`WIN1`/`OBJWIN`), Blending (`BLDCNT`/`BLDALPHA`/`BLDY`), HBlank/VBlank/DMA timing & Timers (`TM0..TM3`), EEPROM/Flash save detection, and basic PSG/Direct Sound FIFO audio (`SOUNDCNT_*`, `FIFO_A`/`B`).
  - Hybrid AOT C11 fallback to JIT/interpreter for unlifted indirect jump tables so complex commercial ROMs never halt with `no lifted AOT block at target PC`.
  - Automated multi-frame regression snapshots & interactive window/input runner (SDL2-free Win32 GDI / X11 or headless input script).
- **`v0.6.0`: Local AI Shim-Synthesis Feedback Loop**
  - Structured patch proposals generated from `diagnostic_bundle.json` traps (`ShimTrap` + `hot_blocks` + `tail_trace`), differential test harness verifying proposed shims against clean-room golden traces, and automatic trap-coverage progress tracking across builds.
- **`v0.7.0`: Expanded x86-64 Lifting & OS/ABI HLE (Orbis/Linux)**
  - Broader x86-64 instruction set (string ops, SSE/scalar FP basics, indirect jump tables, PIC/PIE relocation) and expanded POSIX/FreeBSD-Orbis VFS/threading/dynlib HLE stubs for unencrypted homebrew `.pkg` and Linux ELF bundles.
- **`v0.8.0`: Win32 PE/COFF Execution MVP & Plug-in Target Registry**
  - Minimal clean-room PE32+ loader (imports/relocations) + stub `kernel32` HLE for small console/diagnostic `.exe` binaries, plus clean trait-based target plugin registry for adding future non-encrypted formats (e.g., Game Boy/NES/WASM/CHIP-8).
- **`v0.9.0`: JIT Performance & Tiered Optimization**
  - Direct block chaining, inline x86-64 ALU/flag fast paths (dropping `cb_alu_op` call overhead), register caching, and AOT C11 profile-guided block ordering.
- **`v1.0.0`: Hardened Universal Recompilation Toolchain**
  - Frozen `UniIR` v1 & `unirecomp.diagnostic.v2` schemas, reproducible signed release builds, full differential test matrix across Windows/Linux/macOS, and comprehensive clean-room compatibility scorecard.
