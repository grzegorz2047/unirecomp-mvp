# UniRecomp Architecture (v0.2.0)

UniRecomp uses a **neuro-symbolic** design rather than attempting to emulate CPU cycles inside neural network weights:

```text
Input (.gba / unencrypted .pkg / .elf / .exe / folder)
        │
        ▼
[1. ur-core] Format Detection + VFS Normalization
        │  - GBA header & complement checksum
        │  - PKG (\x7fCNT) + param.sfo (\0PSF) (rejects encrypted flags)
        │  - ELF64 (Linux SysV / FreeBSD-Orbis) & PE/COFF inspection
        ▼
[2. ur-lifter] Guest Machine Code → Shared UniIR (ur-ir)
        │  - ARM7TDMI (ARMv4T + core Thumb, PC=addr+8/4)
        │  - x86-64 (REX, ModR/M, SIB, RIP-relative, 32-bit zero-extend)
        ├──────────────────────────────┐
        ▼                              ▼
[3a. ur-runtime] UniIR Interpreter   [3b. ur-codegen] AOT C11 Recompiler
  - Canonical flags & block cache      - Leader-based CFG block splitting
  - GBA bus / DMA3 / Mode 3-4 / SWI    - Portable ISO C11 (no GNU extensions)
  - POSIX/Orbis sparse 64-bit HLE      - Embedded ur_aot_rt.h runtime + SHA-256
  - Structured ShimTrap telemetry      - Compiles via clang / gcc / cc / cl
        └──────────────┬───────────────┘
                       ▼
        Bit-for-bit Differential Verifier (exit, stdout, FB SHA-256, traps)
                       │
                       ▼
[4. ur-ai] Review Bundle & Local-AI Shim Synthesis Loop
           - Emits structured bundle.json + prompt.md + Rust shim skeletons
           - Optional HTTP/1.1 POST to local Ollama / LM Studio / llama.cpp
```

## Key Design Decisions

1. **Zero external crates:** Guarantees instant reproducible offline builds on Linux and Windows PCs without needing crates.io caches or OpenSSL/TLS setup.
2. **100% portable ISO C11 AOT backend (`ur-codegen`):**
   - Avoids `__uint128_t`, GNU statement expressions, and UB shifts so generated `recomp.c` compiles cleanly with Clang, GCC, MinGW, and MSVC.
   - Splits overlapping static CFG blocks using leader sets (`BTreeSet<u64>`) so guest instructions are never duplicated across switch cases.
   - Emits unreachable `IrOp::Unimplemented` blocks as clean runtime traps rather than compile errors.
3. **Canonical comparison flags across ISAs:** `Flags.c` is defined as unsigned carry-out for addition and `lhs >= rhs` (no borrow) for subtraction. Both ARM `CS/CC/HI/LS` and x86-64 `JAE/JB/JA/JBE` map identically in Rust and C11.
4. **Structured traps instead of silent stubs:** Unknown GBA MMIO registers (`SOUNDCNT_H`, `FIFO_A`), unknown BIOS SWIs (`0x1F`), and unknown Orbis/Linux syscalls (`532`) emit `ShimTrap` entries containing the guest PC, register snapshot, symbol hint, and ready-to-paste Rust match-arm stub.
5. **Legal clean-room boundary:**
   - All `.gba` fixtures zero out the logo region (`0x04..0x9F`).
   - Retail encrypted `.pkg` files return `CoreError::EncryptedUnsupported`.
   - PS5 target execution requires official Sony DevKit tooling outside this open repository; keeping the runtime HAL isolated ensures PC and cloud CI remain unblocked.

## Roadmap Beyond v0.2.0

- **Phase 3 (Differential CI against reference emulators):** Run `mGBA` headlessly in cloud sandboxes and compare register traces and framebuffer SSIM/SHA-256 automatically.
- **Phase 4 (Broader ISA & Win32 PE HLE):** Expand Thumb/ARM7 and x86-64 coverage, add `AArch64`/`MIPS` lifters and clean-room `kernel32`/`user32`/`d3d` shims.
- **Phase 5 (Self-healing AI & LoRA/RLVR):** Feed CI-verified `(binary + trace + trap → passing shim patch)` pairs into a specialized local coding model.
