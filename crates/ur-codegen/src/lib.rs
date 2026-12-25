pub mod bundle_exe;
pub mod driver;
pub mod emit_c;
pub mod runtime_c;
pub mod x86_64_jit;

pub use bundle_exe::{build_standalone_jit_binary, maybe_run_embedded_bundle};
pub use driver::{
    discover_all_compilers, merge_ir_programs, recompile_target, recompile_target_with_program,
    verify_aot_against_interpreter, CompilerKind, CompilerProbe, DifferentialResult,
    RecompileResult,
};
pub use emit_c::{RecompileBackend, RecompileOptions};
pub use x86_64_jit::{jit_self_check, run_target_jit};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use ur_core::fixtures::*;
    use ur_runtime::RunConfig;

    #[test]
    fn aot_c11_matches_interpreter_on_all_four_fixtures() {
        let base = std::env::temp_dir().join("ur_codegen_test_suite");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let cases = vec![
            ("mode3", load_demo_mode3_gba().unwrap()),
            ("trap", load_demo_trap_gba().unwrap()),
            ("crt0_thumb", load_demo_crt0_thumb_gba().unwrap()),
            ("pkg", load_demo_homebrew_pkg().unwrap()),
            ("folder", load_demo_folder().unwrap()),
        ];

        for (label, target) in cases {
            let out_dir = base.join(label);
            let opts = RecompileOptions {
                out_dir,
                max_insns: 2000,
                build: true,
                backend: RecompileBackend::C11,
                cc: None,
                abi_override: None,
                embed_limit_bytes: 256 * 1024,
                trace_guided: false,
            };
            let res = recompile_target(&target, &opts)
                .unwrap_or_else(|e| panic!("recompile failed for {label}: {e}"));
            let bin = res.binary_path.expect("native binary built");
            let diff = verify_aot_against_interpreter(&target, &bin, &RunConfig::default())
                .unwrap_or_else(|e| panic!("verify failed for {label}: {e}"));
            assert!(
                diff.passed,
                "differential mismatch for {label}: {:?}",
                diff.mismatches
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trace_guided_aot_and_jit_parity_with_iwram_timers_sio_flash() {
        use std::collections::BTreeSet;
        use ur_core::formats::detect::load_bytes;
        use ur_runtime::run_target;

        // Build clean-room ARM GBA ROM that:
        // 1) Sets DISPCNT=Mode 3, copies a 3-insn IWRAM routine via DMA3 to 0x0300_1000
        // 2) Probes RCNT/SIOCNT (disconnected), Audio MMIO, and Flash 128 KB ID (0x1362)
        // 3) Starts TM3 (/1024) and polls until TM3CNT_L >= 1
        // 4) Indirectly jumps into IWRAM via `bx r0`, painting VRAM[0..16] with color derived from Flash ID
        // 5) Calls VBlankIntrWait (SWI 0x05)
        let mut rom = vec![0u8; 4096];
        let b_entry = 0xEA00_0000u32 | (((0xC0 - 8) >> 2) & 0x00FF_FFFF);
        rom[0..4].copy_from_slice(&b_entry.to_le_bytes());
        rom[0xA0..0xAC].copy_from_slice(b"UNIRTRACE05\0");
        rom[0xAC..0xB0].copy_from_slice(b"UR05");
        rom[0xB0..0xB2].copy_from_slice(b"UR");
        rom[0xB2] = 0x96;
        let mut chk: u8 = 0;
        for &b in &rom[0xA0..0xBD] {
            chk = chk.wrapping_sub(b);
        }
        rom[0xBD] = chk.wrapping_sub(0x19);

        let mut code: Vec<u32> = Vec::new();
        let emit = |c: &mut Vec<u32>, insn: u32| c.push(insn);
        // Helper to load word from literal pool at fixed offset
        let mut lits: Vec<u32> = Vec::new();
        let add_lit = |lits: &mut Vec<u32>, v: u32| -> usize {
            let idx = lits.len();
            lits.push(v);
            idx
        };
        let mut ldr_fixups: Vec<(usize, u32, usize)> = Vec::new();
        let ldr_lit = |c: &mut Vec<u32>, fix: &mut Vec<(usize, u32, usize)>, lits: &mut Vec<u32>, rd: u32, val: u32| {
            let li = add_lit(lits, val);
            let ci = c.len();
            c.push(0);
            fix.push((ci, rd, li));
        };

        // 1) DISPCNT = 0x0403 (Mode 3 + BG2)
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 0, 0x0400_0000);
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 1, 0x0403);
        emit(&mut code, 0xE1C0_10B0); // strh r1, [r0]

        // 2) DMA3 copy IWRAM payload (4 words) from ROM literal label to 0x0300_1000
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 0, 0x0400_00D4);
        let dma_src_fix = code.len();
        code.push(0);
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 2, 0x0300_1000);
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 3, 0x8400_0004); // en | 32-bit | 4 words
        emit(&mut code, 0xE580_1000); // str r1, [r0, #0]
        emit(&mut code, 0xE580_2004); // str r2, [r0, #4]
        emit(&mut code, 0xE580_3008); // str r3, [r0, #8]

        // 3) Audio + RCNT + SIOCNT disconnected transfer (0 traps)
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 0, 0x0400_0084);
        emit(&mut code, 0xE3A0_108F); // mov r1, #0x8f
        emit(&mut code, 0xE1C0_10B0); // strh r1, [r0]
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 0, 0x0400_0134);
        emit(&mut code, 0xE3A0_1000); // mov r1, #0
        emit(&mut code, 0xE1C0_10B0); // strh r1, [r0]
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 0, 0x0400_0128);
        emit(&mut code, 0xE3A0_1080); // mov r1, #0x80 (Start)
        emit(&mut code, 0xE1C0_10B0); // strh r1, [r0]

        // 4) Flash 128 KB ID sequence -> r4 = 0x1362
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 0, 0x0E00_5555);
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 1, 0x0E00_2AAA);
        emit(&mut code, 0xE3A0_20AA); // mov r2, #0xAA
        emit(&mut code, 0xE5C0_2000); // strb r2, [r0]
        emit(&mut code, 0xE3A0_2055); // mov r2, #0x55
        emit(&mut code, 0xE5C1_2000); // strb r2, [r1]
        emit(&mut code, 0xE3A0_2090); // mov r2, #0x90
        emit(&mut code, 0xE5C0_2000); // strb r2, [r0]
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 3, 0x0E00_0000);
        emit(&mut code, 0xE1D3_40B0); // ldrh r4, [r3]

        // 5) Timer 3 (/1024) poll loop until TM3CNT_L >= 1
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 0, 0x0400_010C);
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 1, 0x0083_0000);
        emit(&mut code, 0xE580_1000); // str r1, [r0]
        let poll_idx = code.len();
        emit(&mut code, 0xE1D0_20B0); // ldrh r2, [r0]
        emit(&mut code, 0xE352_0001); // cmp r2, #1
        let back_off = ((poll_idx as i32) - ((code.len() as i32) + 2)) & 0x00FF_FFFF;
        emit(&mut code, 0x3A00_0000 | (back_off as u32)); // bcc poll

        // 6) Indirect jump to IWRAM routine (0x0300_1000) with r0=0x0600_0000, r1=r4, lr=.after
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 0, 0x0600_0000);
        emit(&mut code, 0xE1A0_1004); // mov r1, r4
        ldr_lit(&mut code, &mut ldr_fixups, &mut lits, 3, 0x0300_1000);
        emit(&mut code, 0xE1A0_E00F); // mov lr, pc (points to bx + 4 = swi)
        emit(&mut code, 0xE12F_FF13); // bx r3
        emit(&mut code, 0xEF05_0000); // swi 0x050000 (ARM high-byte VBlankIntrWait)
        emit(&mut code, 0xEAFF_FFFD); // b . - 4 (back to swi 0x05)

        // IWRAM routine (4 words): paints 3 pixels from r1 (Flash ID) and returns via bx lr
        let iwram_payload_idx = code.len();
        emit(&mut code, 0xE1C0_10B0); // strh r1, [r0]
        emit(&mut code, 0xE1C0_10B2); // strh r1, [r0, #2]
        emit(&mut code, 0xE1C0_10B4); // strh r1, [r0, #4]
        emit(&mut code, 0xE12F_FF1E); // bx lr

        let lit_base_addr = 0x0800_00C0u32 + (code.len() as u32) * 4;
        // Patch dma_src literal
        let iwram_src_addr = 0x0800_00C0u32 + (iwram_payload_idx as u32) * 4;
        let dma_src_lit_idx = add_lit(&mut lits, iwram_src_addr);
        ldr_fixups.push((dma_src_fix, 1, dma_src_lit_idx));

        for (ci, rd, li) in ldr_fixups {
            let pc_val = 0x0800_00C0u32 + (ci as u32) * 4 + 8;
            let tgt = lit_base_addr + (li as u32) * 4;
            let off = tgt - pc_val;
            code[ci] = 0xE59F_0000 | (rd << 12) | off;
        }
        code.extend_from_slice(&lits);

        for (i, w) in code.iter().enumerate() {
            let off = 0xC0 + i * 4;
            rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }

        let target = load_bytes("mem://trace_iwram.gba", "trace_iwram.gba", "gba", rom).unwrap();
        let cfg = RunConfig { max_frames: 1, ..RunConfig::default() };
        let (interp, _) = run_target(&target, &cfg).unwrap();
        let (jit, _) = run_target_jit(&target, &cfg).unwrap();
        assert_eq!(interp.traps.len(), 0, "unexpected interp traps: {:?}", interp.traps);
        assert_eq!(interp.framebuffer.as_ref().unwrap().sha256, jit.framebuffer.as_ref().unwrap().sha256);
        assert_eq!(interp.final_regs, jit.final_regs);
        let t_i: BTreeSet<_> = interp.traps.iter().map(|t| (t.kind.as_str(), t.address_or_id)).collect();
        let t_j: BTreeSet<_> = jit.traps.iter().map(|t| (t.kind.as_str(), t.address_or_id)).collect();
        assert_eq!(t_i, t_j);

        let base = std::env::temp_dir().join("ur_codegen_trace_guided_test");
        let _ = fs::remove_dir_all(&base);
        let opts = RecompileOptions {
            out_dir: base.clone(),
            max_insns: 2000,
            build: true,
            backend: RecompileBackend::C11,
            cc: None,
            abi_override: None,
            embed_limit_bytes: 256 * 1024,
            trace_guided: true,
        };
        let res = recompile_target(&target, &opts).expect("trace-guided recompile failed");
        let bin = res.binary_path.expect("native binary built");
        let diff = verify_aot_against_interpreter(&target, &bin, &cfg).expect("verify failed");
        assert!(diff.passed, "trace-guided AOT mismatch: {:?}", diff.mismatches);
        assert!(!diff.static_cfg_incomplete, "trace-guided AOT must lift IWRAM routine");
        let _ = fs::remove_dir_all(&base);
    }
}
