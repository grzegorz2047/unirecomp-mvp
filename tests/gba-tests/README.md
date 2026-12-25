# Vendored GBA Reference Test ROMs (`jsmolka/gba-tests`)

- **Upstream repository:** https://github.com/jsmolka/gba-tests
- **Pinned commit:** `a7113b67e63f83a9b321696ddd7042ccfad6c881`
- **License:** MIT License (see `LICENSE` in this directory)

## Included Files
- `arm.gba` (8824 bytes) — ARM7TDMI 32-bit instruction tests (`r12`: `0` = all passed, `N > 0` = first failed test number at `idle: b idle`)
- `thumb.gba` (3680 bytes) — Thumb 16-bit instruction & memory tests (`r7`: `0` = all passed, `N > 0` = first failed test number at `idle: b idle`)
- `memory.gba` (2172 bytes) — Memory mirror and VRAM/OAM byte-store tests (`r12`: `0` = all passed, `N > 0` = first failed test number at `idle: b idle`)

These ROMs are public, MIT-licensed hardware-behavior test suites used by `crates/ur-cli/tests/gba_oracle.rs` in CI to catch CPU/memory bugs against external expectations (not just internal backend parity).
