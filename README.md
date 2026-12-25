# UniRecomp (`unirecomp`)

Universal multi-format binary lifting, shared **UniIR** deterministic runtime, **AOT C11 native recompiler** (N64Recomp-style), and **local-AI shim review / synthesis** written in 100% pure Rust (`std`, zero external crates).

UniRecomp proves a neuro-symbolic architecture on **two fundamentally different target styles** using one unified runtime and one code generator:
1. **Hardware / LLE+MMIO:** Clean-room `.gba` ROMs (ARM7TDMI 32-bit ARM + core Thumb lifting, DMA3, BIOS SWI HLE, Mode 3/4 framebuffer rendering, MMIO trap capture).
2. **Container + OS/ABI HLE:** Unencrypted PlayStation-style `.pkg` containers (`\x7fCNT` + `param.sfo` + `eboot.bin` ELF64 in FreeBSD/Orbis ABI) and folder bundles (`manifest.json` + Linux SysV ELF64).

Encrypted retail `.pkg` files are intentionally rejected with `EncryptedUnsupported` — no DRM/decryption bypass is performed or planned.

## Quickstart (PC Binary)

Download the prebuilt release archive from **GitHub Releases** (`unirecomp-v0.2.0-windows-x64.zip` or `unirecomp-v0.2.0-linux-x64.tar.gz`), or build from source:

```bash
cargo build --release --bin unirecomp
```

### 1. Run built-in offline self-test & dump rendered BMP frames
```bash
./unirecomp selftest --out-dir ./out --json
```
Verifies all 4 embedded clean-room fixtures:
- `demo_mode3.gba` (240×160 Mode 3 gradient + checkerboard + border, 0 traps)
- `demo_trap.gba` (captures `SOUNDCNT_H`, `FIFO_A`, and `SWI 0x1F` traps with Rust stub skeletons)
- `demo_homebrew.pkg` (parses `\x7fCNT` + `param.sfo`, executes x86-64 `eboot.bin`, captures stdout + 128×96 framebuffer + syscall `532` trap)
- `demo_folder` (loads `manifest.json` + `payload.elf`, executes Linux SysV ELF64, 0 traps)

### 2. Extract editable/inspectable clean-room fixtures to disk
```bash
./unirecomp extract-fixtures ./fixtures_local
```

### 3. Recompile any supported target to portable ISO C11 & native PC binary (`v0.2.0`)
```bash
# Emit portable recomp.c + ur_aot_rt.h + recomp_manifest.json, compile natively,
# and differentially verify bit-for-bit against the UniIR interpreter!
./unirecomp recompile ./fixtures_local/demo_mode3.gba --out-dir ./aot_mode3 --build --verify
./unirecomp recompile ./fixtures_local/demo_homebrew.pkg --out-dir ./aot_pkg --build --verify
./unirecomp recompile ./fixtures_local/demo_trap.gba --out-dir ./aot_trap --build --verify
./unirecomp recompile ./fixtures_local/demo_folder --out-dir ./aot_folder --build --verify

# Run the generated native executable directly:
./aot_mode3/demo_mode3_aot --out-fb mode3_native.bmp --json
```
Supported host C11 compilers (auto-detected): `clang`, `gcc`, `cc`, and Windows MSVC `cl` / MinGW `gcc` (override with `--cc <path>`).

### 4. Inspect, lift to UniIR, and run via interpreter
```bash
./unirecomp inspect ./fixtures_local/demo_homebrew.pkg --json
./unirecomp lift ./fixtures_local/demo_mode3.gba --max-insns 60
./unirecomp run ./fixtures_local/demo_mode3.gba --out-fb mode3.bmp --report mode3_report.json
./unirecomp run ./fixtures_local/demo_homebrew.pkg --out-fb pkg.bmp --report pkg_report.json
./unirecomp run ./fixtures_local/demo_folder --report folder_report.json
```

### 5. Review with a Local AI Model (Ollama / LM Studio / llama.cpp)
Generate a structured JSON review bundle and Markdown prompt without calling any network endpoint:
```bash
./unirecomp review ./fixtures_local/demo_trap.gba \
  --out-bundle trap_bundle.json \
  --out-prompt trap_prompt.md
```

Or send the bundle directly to a local OpenAI-compatible or Ollama server (`http://` only, zero TLS dependency):
```bash
# Ollama
./unirecomp review ./fixtures_local/demo_trap.gba \
  --endpoint http://127.0.0.1:11434/v1/chat/completions \
  --model qwen2.5-coder:7b \
  --out-review trap_ai_review.md

# LM Studio
./unirecomp review ./fixtures_local/demo_homebrew.pkg \
  --endpoint http://127.0.0.1:1234/v1/chat/completions \
  --model local-model \
  --out-review pkg_ai_review.md
```

## Workspace Layout
- `crates/ur-core` — Zero-dependency SHA-256, JSON codec, RGB24/BMP/PPM framebuffer, VFS, `.gba`/`.sfo`/`.pkg`/`ELF64`/`PE` detectors, embedded fixtures.
- `crates/ur-ir` — `UniIR` architecture-neutral IR types (`IrOp`, `IrBlock`, `IrProgram`), text & JSON formatters.
- `crates/ur-lifter` — Real ARM7TDMI (ARMv4T + core Thumb) and x86-64 decoders lifting to `UniIR` + static CFG discovery.
- `crates/ur-runtime` — Deterministic `UniIR` interpreter with block cache, canonical flags, `ShimTrap` hints, GBA bus/Mode 3/4 PPU/DMA3/BIOS-HLE, and POSIX/Orbis HLE platform.
- `crates/ur-codegen` — Static AOT recompiler (`UniIR` → portable ISO C11 + `ur_aot_rt.h` → native executable) + bit-for-bit differential verifier.
- `crates/ur-ai` — Review bundle/prompt generator and pure-Rust HTTP/1.1 client supporting `Content-Length` and chunked responses.
- `crates/ur-cli` — Single standalone `unirecomp` / `unirecomp.exe` binary.
- `fixtures/` — Clean-room assembly sources, `build_fixtures.py`, and prebuilt legal test artifacts.

## Testing
```bash
cargo test --workspace
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design overview and roadmap.
