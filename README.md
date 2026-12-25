# UniRecomp (`unirecomp`)

Universal multi-format binary lifting, shared **UniIR** deterministic runtime, **trace-guided AOT C11 native recompiler**, **built-in pure-Rust native x86-64 JIT** (works on clean Windows/Linux PCs with **zero C compiler installed**), and **local-AI shim review / synthesis** written in 100% pure Rust (`std`, zero external crates).

UniRecomp proves a neuro-symbolic architecture on **two fundamentally different target styles** using one unified runtime:
1. **Hardware / LLE+MMIO:** Clean-room `.gba` ROMs (ARMv4T + all 19 Thumb formats incl. fused `BL`, `MRS`/`MSR` & banked `SP`/`LR`, hardware timers `TM0..TM3` w/ prescalers & cascade, `DMA0..3` Immediate/VBlank/HBlank, generic `IE & IF` + VCount/LYC IRQ hook, `SIO`/`RCNT`, Audio MMIO + `SOUNDBIAS`, Flash 128 KB JEDEC `0x1362`, BIOS SWIs incl. `BgAffineSet`/`ObjAffineSet`/`BitUnPack`/`SoundBias`/`MidiKey2Freq`/`LZ77`/`RL`/`RegisterRamReset`, Mode 0–4 + OBJ + Forced Blank + `BLDY` fade rendering, MMIO trap capture).
2. **Container + OS/ABI HLE:** Unencrypted PlayStation-style `.pkg` containers (`\x7fCNT` + `param.sfo` + `eboot.bin` ELF64 in FreeBSD/Orbis ABI) and folder bundles (`manifest.json` + Linux SysV ELF64).

Encrypted retail `.pkg` files are intentionally rejected with `EncryptedUnsupported` — no DRM/decryption bypass is performed or planned.

## Quickstart (PC Binary)

Download the prebuilt release archive from **GitHub Releases** (`unirecomp-v0.5.0-windows-x64.zip` or `unirecomp-v0.5.0-linux-x64.tar.gz`), or build from source:

```bash
cargo build --release --bin unirecomp
```

### 0. Generate a Deep Diagnostic Pack for a Local AI Session (`v0.5.0`)
```powershell
.\unirecomp.exe diagnose --all --out-dir .\build_diag --with-aot
```
Then open `.\build_diag\INDEX.md` directly in your local AI session (no HTTP server required). The self-contained pack contains:
- `INDEX.md` & `summary.json` — host `doctor` snapshot, master target scorecard, and ready-to-use local AI review instructions.
- Per-target folders (`demo_mode3/`, `demo_trap/`, `demo_crt0_thumb/`, `demo_homebrew/`, `demo_folder/`) with:
  - `REPORT.md` — 10-section diagnostic report (header sanity, static IR coverage & unsupported opcodes, exercised platform events incl. IRQs, interpreter/JIT register & flag parity, trace-guided AOT C11 parity, traps, tail trace, hot blocks, 4x4 RGB grid & 24x8 ASCII framebuffer preview).
  - `diagnostic_bundle.json` (`unirecomp.diagnostic.v2`) — full machine-readable telemetry.
  - `lifted_ir.txt` — static `UniIR` CFG dump.
  - `framebuffer.bmp` — rendered image (for graphical targets).
  - `aot/` — generated per-block C11 source, runtime header, manifest, and native binary (with `--with-aot`, automatically trace-guided with IWRAM/indirect targets).

Single-target diagnostics also work on any file or folder (including graceful static-only reports for `.exe` PE/COFF headers):
```powershell
.\unirecomp.exe diagnose .\fixtures\demo_crt0_thumb.gba --out-dir .\crt0_diag --with-aot
```

### 1. Check available backends & compilers (`doctor`)
```powershell
.\unirecomp.exe doctor
```
Checks:
- Built-in **native x86-64 `W^X` JIT** (`VirtualAlloc`/`VirtualProtect` on Windows, `mmap`/`mprotect` on Linux).
- C11 compilers both on `PATH` and **outside `PATH`**: bundled `tcc`, `zig cc`, MSYS2 (`ucrt64`/`mingw64`/`clang64`), MinGW, Strawberry, LLVM, Scoop, Chocolatey, WinGet packages, and **Visual Studio `cl.exe` via `vswhere.exe` + automatic `vcvars64.bat` `.cmd` wrapper** (works from plain PowerShell, even on non-`C:` drives like `D:\VS\BuildTools`).

### 2. Run built-in offline self-test & dump rendered BMP frames
```bash
./unirecomp selftest --out-dir ./out --json
```

### 3. Recompile to a standalone executable & verify bit-for-bit
Works **out-of-the-box even without any C compiler installed** (`--backend auto` uses C11 if discovered, otherwise automatically builds a standalone native x86-64 JIT executable!). Pass `--trace-guided` to merge dynamically executed blocks (such as DMA-copied IWRAM code and indirect jump targets) into AOT C11:
```powershell
.\unirecomp.exe recompile .\fixtures\demo_homebrew.pkg --out-dir .\moj_aot_pkg --build --verify
.\unirecomp.exe recompile .\fixtures\demo_crt0_thumb.gba --out-dir .\moj_aot_crt0 --backend jit --build --verify
.\unirecomp.exe recompile .\fixtures\demo_mode3.gba --out-dir .\moj_aot_c11 --backend c11 --trace-guided --build --verify
.\unirecomp.exe recompile .\fixtures\demo_homebrew.pkg --out-dir .\moj_msvc_pkg --backend c11 --cc msvc --build --verify

# Run the generated standalone executable directly:
.\moj_aot_pkg\demo_homebrew_aot.exe --out-fb pkg_native.bmp --json
```

### 4. Extract fixtures, inspect, lift to UniIR, and run (Interpreter or JIT)
```bash
./unirecomp extract-fixtures ./fixtures_local
./unirecomp inspect ./fixtures_local/demo_homebrew.pkg --json
./unirecomp lift ./fixtures_local/demo_crt0_thumb.gba --max-insns 120
./unirecomp run ./fixtures_local/demo_mode3.gba --jit --out-fb mode3_jit.bmp
./unirecomp run ./fixtures_local/demo_homebrew.pkg --out-fb pkg.bmp --report pkg_report.json
```

### 5. Legacy `review` alias (optional HTTP Ollama / LM Studio / llama.cpp endpoint)
`review` remains an alias for `diagnose`:
```bash
./unirecomp review ./fixtures_local/demo_trap.gba \
  --out-bundle trap_bundle.json \
  --out-prompt trap_prompt.md

# Optional direct local OpenAI-compatible / Ollama review (http://, zero TLS deps)
./unirecomp review ./fixtures_local/demo_trap.gba \
  --endpoint http://127.0.0.1:11434/v1/chat/completions \
  --model qwen2.5-coder:7b \
  --out-review trap_ai_review.md
```

## Workspace Layout
- `crates/ur-core` — Zero-dependency SHA-256, JSON codec, RGB24/BMP/PPM framebuffer (incl. 4x4 RGB grid & ASCII preview), VFS, `.gba`/`.sfo`/`.pkg`/`ELF64`/`PE` detectors, embedded fixtures (`demo_mode3.gba`, `demo_trap.gba`, `demo_crt0_thumb.gba`, `demo_homebrew.pkg`, `demo_folder`).
- `crates/ur-ir` — `UniIR` architecture-neutral IR types (`IrOp` incl. `ReadPsr`/`WritePsr`, `AluOp` incl. `Adc`/`Sbc`/`Rsc`/`Teq`, `IrBlock`, `IrProgram`), text & JSON formatters.
- `crates/ur-lifter` — ARMv4T (incl. `rd == rn` writeback guards & 8-bit shift masking) + all 19 Thumb formats (fused 32-bit `BL`, ARMv4T `POP {pc}`) and x86-64 decoders lifting to `UniIR` + constant-tracking static CFG discovery.
- `crates/ur-runtime` — Deterministic `UniIR` interpreter with PSR/banked `SP`/`LR`, canonical flags (incl. `SAR`/`ROR` carry), trace capture (`run_target_with_trace`), `ShimTrap` & `PlatformEvent` telemetry, tail trace, hot blocks, GBA hardware timers `TM0..TM3`, DMA0–3 (Immediate/VBlank/HBlank), generic IRQ/VCount hook, `SIO`/`RCNT`, Audio MMIO + `SOUNDBIAS`, Flash 128 KB (`0x1362`), BIOS SWIs (`0x00..0x1F`), Mode 0–4 + OBJ + Forced Blank + `BLDY` fade, and POSIX/Orbis HLE platform.
- `crates/ur-codegen` — Dual native backends: per-block portable ISO C11 AOT (`emit_c.rs`, `runtime_c.rs`) with `--trace-guided` merging, smart Windows/Unix compiler discovery (`driver.rs`), pure-Rust native x86-64 `W^X` JIT (`x86_64_jit.rs`), and zero-compiler standalone executable bundler (`bundle_exe.rs`).
- `crates/ur-ai` — Deep diagnostic pack engine (`unirecomp.diagnostic.v2`, `INDEX.md`, `REPORT.md`, `summary.json`) and optional pure-Rust HTTP/1.1 client.
- `crates/ur-cli` — Single standalone `unirecomp` / `unirecomp.exe` binary.
- `fixtures/` — Clean-room assembly sources, `build_fixtures.py`, and prebuilt legal test artifacts.

## Testing
```bash
cargo test --workspace
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design overview and the full **`v0.5.0` → `v1.0.0` Roadmap**.
