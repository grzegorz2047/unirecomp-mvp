# UniRecomp MVP Architecture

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
        ▼
[3. ur-runtime] Deterministic UniIR Execution Engine + Platform Shims
        │  - Canonical flags: c = carry (add) / no-borrow lhs >= rhs (sub)
        │  - GBA bus: EWRAM, IWRAM, IO, Palette, VRAM, DMA3, Mode 3/4 PPU, SWI HLE
        │  - POSIX/Orbis bus: sparse 64-bit pages, stdout, virtual FB present, syscalls
        │  - Captures ShimTrap records (MMIO, SWI/syscall, unimplemented opcode)
        ▼
[4. ur-ai] Review Bundle & Local-AI Shim Synthesis Loop
           - Emits structured bundle.json + prompt.md + Rust shim skeletons
           - Optional HTTP/1.1 POST to local Ollama / LM Studio / llama.cpp
```

## Key Design Decisions

1. **Zero external crates in MVP:** Guarantees instant reproducible offline builds on Linux and Windows PCs without needing crates.io caches or OpenSSL/TLS setup.
2. **Canonical comparison flags across ISAs:** `Flags.c` is defined as unsigned carry-out for addition and `lhs >= rhs` (no borrow) for subtraction. Both ARM `CS/CC/HI/LS` and x86-64 `JAE/JB/JA/JBE` map directly to the same predicate logic.
3. **Structured traps instead of silent stubs:** Unknown GBA MMIO registers (`SOUNDCNT_H`, `FIFO_A`), unknown BIOS SWIs (`0x1F`), and unknown Orbis/Linux syscalls (`532`) emit `ShimTrap` entries containing the guest PC, register snapshot, symbol hint, and ready-to-paste Rust match-arm stub.
4. **Legal clean-room boundary:**
   - All `.gba` fixtures zero out the logo region (`0x04..0x9F`).
   - Retail encrypted `.pkg` files return `CoreError::EncryptedUnsupported`.
   - PS5 target execution requires official Sony DevKit tooling outside this open repository; keeping the runtime HAL isolated ensures PC and cloud CI remain unblocked.

## Roadmap Beyond MVP

- **Phase 2 (JIT / AOT backend):** Lower `UniIR` blocks to Cranelift or LLVM IR + `wgpu`/Vulkan presenter for real-time speed.
- **Phase 3 (Differential CI):** Run reference emulators (e.g., `mGBA`) headlessly in cloud sandboxes and compare register traces and framebuffer SSIM/SHA-256 automatically.
- **Phase 4 (Win32 PE & more ISAs):** Add `x86`/`AArch64`/`MIPS` lifters and clean-room `kernel32`/`user32`/`d3d` shims.
- **Phase 5 (LoRA / RLVR fine-tuning):** Train a compact coding model on verified `(binary + trace + trap → passing Rust shim)` pairs collected from CI.
