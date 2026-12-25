# UniRecomp Architecture (v0.2.1)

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
        ├──────────────────────────────┬────────────────────────────────┐
        ▼                              ▼                                ▼
[3a. ur-runtime] Interpreter    [3b. ur-codegen] AOT C11         [3c. ur-codegen] Native x86-64 JIT
  - Canonical flags & cache       - Leader-based CFG split         - Pure-Rust machine-code emitter
  - GBA bus / DMA3 / Mode 3-4     - Portable ISO C11 (ur_aot_rt.h) - W^X (VirtualAlloc / mmap)
  - POSIX/Orbis sparse 64-bit     - Auto-discovers gcc/clang/zig/  - SysV & Win64 ABI (<=4-arg CBs)
  - Structured ShimTrap hints       tcc/MSYS2/LLVM/VS vswhere      - Zero-compiler UNIRECOMP_AOT_V1
                                                                     standalone bundled executables
        └──────────────────────────────┴────────────────────────────────┘
                                       ▼
          Bit-for-bit Differential Verifier (exit, stdout, FB SHA-256, traps)
                                       │
                                       ▼
[4. ur-ai] Review Bundle & Local-AI Shim Synthesis Loop
```

## Key Design Decisions

1. **Zero external crates:** Reproducible offline builds on Linux and Windows PCs with no crates.io cache or OpenSSL/TLS setup.
2. **Works on clean Windows PCs without a C compiler (`v0.2.1`):**
   - `driver.rs` searches bundled `tcc`, `PATH`, MSYS2 (`ucrt64`/`mingw64`/`clang64`), MinGW, Strawberry, LLVM, Scoop, Chocolatey, WinGet packages, and Visual Studio `vswhere.exe` (`vcvars64.bat`).
   - When `--backend auto` finds no C11 compiler (or when `--backend jit` is passed), `bundle_exe.rs` appends the guest payload + metadata (`UNIRECOMP_AOT_V1`) to a clean copy of `unirecomp(.exe)`, producing a self-contained executable powered by `x86_64_jit.rs`.
3. **Portable SysV & Win64 JIT ABI:** Every runtime callback takes at most 4 integer arguments (pure register passing on both ABIs), with 5 callee-saved pushes + `sub rsp, 48` (16-byte aligned + 32-byte Win64 shadow space). Flag-setting ALU ops delegate to `ur_runtime::cpu::CpuState::exec_alu` for guaranteed bit-exact flag parity.
4. **Canonical comparison flags across ISAs:** `Flags.c` is unsigned carry-out for addition and `lhs >= rhs` (no borrow) for subtraction across interpreter, C11 AOT, and x86-64 JIT.
5. **Legal clean-room boundary:** Zeroed GBA logo region (`0x04..0x9F`), encrypted retail `.pkg` rejection (`EncryptedUnsupported`), and isolated HAL keeping open PC/cloud development decoupled from Sony DevKit tooling.
