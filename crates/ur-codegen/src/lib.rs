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

    fn build_gba_test_rom(title: &str, code_bytes: &[u8]) -> Vec<u8> {
        let mut rom = vec![0u8; 4096];
        rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes()); // b 0x0800_00C0
        let tbytes = title.as_bytes();
        let tlen = tbytes.len().min(12);
        rom[0xA0..0xA0 + tlen].copy_from_slice(&tbytes[..tlen]);
        rom[0xAC..0xB0].copy_from_slice(b"URT1");
        rom[0xB0..0xB2].copy_from_slice(b"UR");
        rom[0xB2] = 0x96;
        let mut chk: u8 = 0;
        for &b in &rom[0xA0..0xBD] {
            chk = chk.wrapping_sub(b);
        }
        rom[0xBD] = chk.wrapping_sub(0x19);
        rom[0xC0..0xC0 + code_bytes.len()].copy_from_slice(code_bytes);
        rom
    }

    fn run_aot_json(bin: &std::path::Path, max_steps: u64) -> ur_core::json::JsonValue {
        let out = std::process::Command::new(bin)
            .args([
                "--json",
                "--max-steps",
                &max_steps.to_string(),
                "--max-frames",
                "2",
            ])
            .output()
            .expect("failed to run AOT binary");
        assert!(
            out.status.success(),
            "AOT exited non-zero ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8_lossy(&out.stdout);
        ur_core::json::parse_json(&s).unwrap_or_else(|e| panic!("bad AOT JSON: {e}\n{s}"))
    }

    fn find_reg<'a>(regs: &'a [(String, String)], name: &str) -> &'a str {
        regs.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or_else(|| panic!("register '{name}' missing in {regs:?}"))
    }

    #[test]
    fn stop_pc_parity_arm_key_wait_loop_25_steps() {
        use ur_core::formats::detect::load_bytes;
        use ur_runtime::run_target;

        // "Czekanie na klawisz A" ROM: polls KEYINPUT bit 0 in a 3-insn loop.
        let words = [
            0xE3A0_0301u32,
            0xE280_0E13,
            0xE1D0_10B0,
            0xE311_0001,
            0x1AFF_FFFC,
        ];
        let mut code = Vec::with_capacity(words.len() * 4);
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let rom = build_gba_test_rom("URKEYWAIT", &code);
        let target = load_bytes("mem://key_wait.gba", "key_wait.gba", "gba", rom).unwrap();

        let base = std::env::temp_dir().join("ur_codegen_stop_pc_arm");
        let _ = fs::remove_dir_all(&base);
        let opts = RecompileOptions {
            out_dir: base.clone(),
            max_insns: 2000,
            build: true,
            backend: RecompileBackend::C11,
            cc: None,
            abi_override: None,
            embed_limit_bytes: 256 * 1024,
            trace_guided: false,
        };
        let res = recompile_target(&target, &opts).expect("recompile key_wait failed");
        let bin = res.binary_path.expect("native binary built");

        for k in 0u64..=25 {
            let expected_pc = match k {
                0 => 0x0800_0000u64,
                1 => 0x0800_00C0,
                2 => 0x0800_00C4,
                _ => [0x0800_00C8u64, 0x0800_00CC, 0x0800_00D0][((k - 3) % 3) as usize],
            };
            let expected_hex = format!("0x{expected_pc:x}");
            let cfg = RunConfig {
                max_steps: k,
                max_frames: 2,
                ..RunConfig::default()
            };
            let (interp, _) = run_target(&target, &cfg).unwrap();
            let (jit, _) = run_target_jit(&target, &cfg).unwrap();
            let aot = run_aot_json(&bin, k);
            let aot_steps = aot.get("steps_executed").and_then(|v| v.as_f64()).map(|n| n as u64);
            let aot_pc = aot.get("pc").and_then(|v| v.as_str());

            assert_eq!(interp.steps_executed, k, "interp steps mismatch at max_steps={k}");
            assert_eq!(jit.steps_executed, k, "jit steps mismatch at max_steps={k}");
            assert_eq!(aot_steps, Some(k), "aot steps mismatch at max_steps={k}");
            assert_eq!(
                find_reg(&interp.final_regs, "pc"),
                expected_hex,
                "interp pc mismatch at max_steps={k}"
            );
            assert_eq!(
                find_reg(&jit.final_regs, "pc"),
                expected_hex,
                "jit pc mismatch at max_steps={k}"
            );
            assert_eq!(
                aot_pc,
                Some(expected_hex.as_str()),
                "aot pc mismatch at max_steps={k}"
            );
            assert_eq!(interp.final_regs, jit.final_regs, "regs mismatch at max_steps={k}");
            assert!(interp.traps.is_empty(), "unexpected interp traps at max_steps={k}: {:?}", interp.traps);
            assert!(jit.traps.is_empty(), "unexpected jit traps at max_steps={k}: {:?}", jit.traps);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stop_pc_parity_thumb_loop_25_steps() {
        use ur_core::formats::detect::load_bytes;
        use ur_runtime::{lift_target_cfg, run_target, run_target_with_trace};

        let mut code = Vec::new();
        // ARM entry trampoline: add r0, pc, #1 ; bx r0  -> Thumb @ 0x0800_00C8
        for w in [0xE28F_0001u32, 0xE12F_FF10] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        // Thumb loop: movs r1, #0 ; adds r1, #1 ; adds r2, r1, #0 ; cmp r1, #0 ; bne 0x0800_00CA
        for hw in [0x2100u16, 0x3101, 0x1C0A, 0x2900, 0xD1FB] {
            code.extend_from_slice(&hw.to_le_bytes());
        }
        let rom = build_gba_test_rom("URTHUMBLOOP", &code);
        let target = load_bytes("mem://thumb_loop.gba", "thumb_loop.gba", "gba", rom).unwrap();

        let static_prog = lift_target_cfg(&target, 2000).unwrap();
        let (_, _, trace_prog) = run_target_with_trace(
            &target,
            &RunConfig {
                max_steps: 32,
                ..RunConfig::default()
            },
        )
        .unwrap();
        let merged = merge_ir_programs(static_prog, trace_prog, 2000);

        let base = std::env::temp_dir().join("ur_codegen_stop_pc_thumb");
        let _ = fs::remove_dir_all(&base);
        let opts = RecompileOptions {
            out_dir: base.clone(),
            max_insns: 2000,
            build: true,
            backend: RecompileBackend::C11,
            cc: None,
            abi_override: None,
            embed_limit_bytes: 256 * 1024,
            trace_guided: false,
        };
        let res = recompile_target_with_program(&target, &merged, &opts)
            .expect("recompile thumb_loop failed");
        let bin = res.binary_path.expect("native binary built");

        for k in 0u64..=25 {
            let expected_pc = match k {
                0 => 0x0800_0000u64,
                1 => 0x0800_00C0,
                2 => 0x0800_00C4,
                3 => 0x0800_00C8,
                _ => [0x0800_00CAu64, 0x0800_00CC, 0x0800_00CE, 0x0800_00D0][((k - 4) % 4) as usize],
            };
            let expected_hex = format!("0x{expected_pc:x}");
            let cfg = RunConfig {
                max_steps: k,
                max_frames: 2,
                ..RunConfig::default()
            };
            let (interp, _) = run_target(&target, &cfg).unwrap();
            let (jit, _) = run_target_jit(&target, &cfg).unwrap();
            let aot = run_aot_json(&bin, k);
            let aot_steps = aot.get("steps_executed").and_then(|v| v.as_f64()).map(|n| n as u64);
            let aot_pc = aot.get("pc").and_then(|v| v.as_str());

            assert_eq!(interp.steps_executed, k, "interp steps mismatch at max_steps={k}");
            assert_eq!(jit.steps_executed, k, "jit steps mismatch at max_steps={k}");
            assert_eq!(aot_steps, Some(k), "aot steps mismatch at max_steps={k}");
            assert_eq!(
                find_reg(&interp.final_regs, "pc"),
                expected_hex,
                "interp pc mismatch at max_steps={k}"
            );
            assert_eq!(
                find_reg(&jit.final_regs, "pc"),
                expected_hex,
                "jit pc mismatch at max_steps={k}"
            );
            assert_eq!(
                aot_pc,
                Some(expected_hex.as_str()),
                "aot pc mismatch at max_steps={k}"
            );
            assert_eq!(interp.final_regs, jit.final_regs, "regs mismatch at max_steps={k}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stop_pc_parity_x86_64_mid_block_25_steps() {
        use ur_runtime::run_target;

        let target = load_demo_homebrew_pkg().unwrap();
        let base = std::env::temp_dir().join("ur_codegen_stop_pc_x86");
        let _ = fs::remove_dir_all(&base);
        let opts = RecompileOptions {
            out_dir: base.clone(),
            max_insns: 2000,
            build: true,
            backend: RecompileBackend::C11,
            cc: None,
            abi_override: None,
            embed_limit_bytes: 256 * 1024,
            trace_guided: false,
        };
        let res = recompile_target(&target, &opts).expect("recompile demo_homebrew failed");
        let bin = res.binary_path.expect("native binary built");

        let mut hit_max_steps = 0usize;
        for k in 0u64..=25 {
            let cfg = RunConfig {
                max_steps: k,
                max_frames: 2,
                ..RunConfig::default()
            };
            let (interp, _) = run_target(&target, &cfg).unwrap();
            let (jit, _) = run_target_jit(&target, &cfg).unwrap();
            let aot = run_aot_json(&bin, k);
            let aot_steps = aot.get("steps_executed").and_then(|v| v.as_f64()).map(|n| n as u64);
            let aot_pc = aot.get("pc").and_then(|v| v.as_str());

            if interp.halt_reason.contains("reached max_steps") {
                hit_max_steps += 1;
            }
            assert_eq!(
                interp.steps_executed, jit.steps_executed,
                "interp vs jit steps mismatch at max_steps={k}"
            );
            assert_eq!(
                aot_steps,
                Some(interp.steps_executed),
                "aot vs interp steps mismatch at max_steps={k}"
            );
            let interp_rip = find_reg(&interp.final_regs, "rip");
            let jit_rip = find_reg(&jit.final_regs, "rip");
            assert_eq!(interp_rip, jit_rip, "interp vs jit rip mismatch at max_steps={k}");
            assert_eq!(
                aot_pc,
                Some(interp_rip),
                "aot pc vs interp rip mismatch at max_steps={k}"
            );
            assert_eq!(interp.final_regs, jit.final_regs, "regs mismatch at max_steps={k}");
        }
        assert!(
            hit_max_steps >= 10,
            "expected at least 10 mid-block max_steps stops on demo_homebrew.pkg, got {hit_max_steps}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
