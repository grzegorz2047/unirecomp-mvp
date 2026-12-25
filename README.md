# UniRecomp (`unirecomp`)

Universal multi-format binary lifting, shared **UniIR** deterministic runtime, **AOT C11 native recompiler**, **built-in pure-Rust native x86-64 JIT** (works on clean Windows/Linux PCs with **zero C compiler installed**), and **local-AI shim review / synthesis** written in 100% pure Rust (`std`, zero external crates).

UniRecomp proves a neuro-symbolic architecture on **two fundamentally different target styles** using one unified runtime:
1. **Hardware / LLE+MMIO:** Clean-room `.gba` ROMs (ARM7TDMI 32-bit ARM + core Thumb lifting, DMA3, BIOS SWI HLE, Mode 3/4 framebuffer rendering, MMIO trap capture).
2. **Container + OS/ABI HLE:** Unencrypted PlayStation-style `.pkg` containers (`\x7fCNT` + `param.sfo` + `eboot.bin` ELF64 in FreeBSD/Orbis ABI) and folder bundles (`manifest.json` + Linux SysV ELF64).

Encrypted retail `.pkg` files are intentionally rejected with `EncryptedUnsupported` — no DRM/decryption bypass is performed or planned.

## Quickstart (PC Binary)

Download the prebuilt release archive from **GitHub Releases** (`unirecomp-v0.2.2-windows-x64.zip` or `unirecomp-v0.2.2-linux-x64.tar.gz`), or build from source:

```bash
cargo build --release --bin unirecomp
```

### 0. Check available backends & compilers (`v0.2.2`)
```powershell
.\unirecomp.exe doctor
```
Checks:
- Built-in **native x86-64 `W^X` JIT** (`VirtualAlloc`/`VirtualProtect` on Windows, `mmap`/`mprotect` on Linux).
- C11 compilers both on `PATH` and **outside `PATH`**: bundled `tcc`, `zig cc`, MSYS2 (`ucrt64`/`mingw64`/`clang64`), MinGW, Strawberry, LLVM, Scoop, Chocolatey, WinGet packages, and **Visual Studio `cl.exe` via `vswhere.exe` + automatic `vcvars64.bat` `.cmd` wrapper** (works from plain PowerShell, even on non-`C:` drives like `D:\VS\BuildTools`).

### 1. Run built-in offline self-test & dump rendered BMP frames
```bash
./unirecomp selftest --out-dir ./out --json
```

### 2. Recompile to a standalone executable & verify bit-for-bit (`v0.2.2`)
Works **out-of-the-box even without any C compiler installed** (`--backend auto` uses C11 if discovered, otherwise automatically builds a standalone native x86-64 JIT executable!):
```powershell
.\unirecomp.exe recompile .\fixtures\demo_homebrew.pkg --out-dir .\moj_aot_pkg --build --verify
.\unirecomp.exe recompile .\fixtures\demo_mode3.gba --out-dir .\moj_aot_mode3 --backend jit --build --verify
.\unirecomp.exe recompile .\fixtures\demo_mode3.gba --out-dir .\moj_aot_c11 --backend c11 --build --verify
.\unirecomp.exe recompile .\fixtures\demo_homebrew.pkg --out-dir .\moj_msvc_pkg --backend c11 --cc msvc --build --verify

# Run the generated standalone executable directly:
.\moj_aot_pkg\demo_homebrew_aot.exe --out-fb pkg_native.bmp --json
```

### 3. Extract fixtures, inspect, lift to UniIR, and run (Interpreter or JIT)
```bash
./unirecomp extract-fixtures ./fixtures_local
./unirecomp inspect ./fixtures_local/demo_homebrew.pkg --json
./unirecomp lift ./fixtures_local/demo_mode3.gba --max-insns 60
./unirecomp run ./fixtures_local/demo_mode3.gba --jit --out-fb mode3_jit.bmp
./unirecomp run ./fixtures_local/demo_homebrew.pkg --out-fb pkg.bmp --report pkg_report.json
```

### 4. Review with a Local AI Model (Ollama / LM Studio / llama.cpp)
```bash
./unirecomp review ./fixtures_local/demo_trap.gba \
  --out-bundle trap_bundle.json \
  --out-prompt trap_prompt.md

# Direct local OpenAI-compatible / Ollama review (http://, zero TLS deps)
./unirecomp review ./fixtures_local/demo_trap.gba \
  --endpoint http://127.0.0.1:11434/v1/chat/completions \
  --model qwen2.5-coder:7b \
  --out-review trap_ai_review.md
```

## Workspace Layout
- `crates/ur-core` — Zero-dependency SHA-256, JSON codec, RGB24/BMP/PPM framebuffer, VFS, `.gba`/`.sfo`/`.pkg`/`ELF64`/`PE` detectors, embedded fixtures.
- `crates/ur-ir` — `UniIR` architecture-neutral IR types (`IrOp`, `IrBlock`, `IrProgram`), text & JSON formatters.
- `crates/ur-lifter` — Real ARM7TDMI (ARMv4T + core Thumb) and x86-64 decoders lifting to `UniIR` + static CFG discovery.
- `crates/ur-runtime` — Deterministic `UniIR` interpreter with block cache, canonical flags, `ShimTrap` hints, GBA bus/Mode 3/4 PPU/DMA3/BIOS-HLE, and POSIX/Orbis HLE platform.
- `crates/ur-codegen` — Dual native backends: portable ISO C11 AOT (`emit_c.rs`, `runtime_c.rs`), smart Windows/Unix compiler discovery (`driver.rs`), pure-Rust native x86-64 `W^X` JIT (`x86_64_jit.rs`), and zero-compiler standalone executable bundler (`bundle_exe.rs`).
- `crates/ur-ai` — Review bundle/prompt generator and pure-Rust HTTP/1.1 client.
- `crates/ur-cli` — Single standalone `unirecomp` / `unirecomp.exe` binary.
- `fixtures/` — Clean-room assembly sources, `build_fixtures.py`, and prebuilt legal test artifacts.

## Testing
```bash
cargo test --workspace
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design overview and roadmap.
