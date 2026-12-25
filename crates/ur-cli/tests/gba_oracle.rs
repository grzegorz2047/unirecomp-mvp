use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use ur_codegen::{
    recompile_target, run_target_jit, verify_aot_against_interpreter, RecompileBackend,
    RecompileOptions,
};
use ur_core::formats::detect::load_bytes;
use ur_runtime::{run_target, RunConfig, RunReport, StopCategory};

fn unique_temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = env::temp_dir().join(format!("unirecomp_oracle_{name}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_gba_mini_rom(title: &[u8], words: &[u32]) -> Vec<u8> {
    let mut rom = vec![0u8; 4096];
    rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes()); // b 0x0800_00C0
    let tlen = title.len().min(12);
    rom[0xA0..0xA0 + tlen].copy_from_slice(&title[..tlen]);
    rom[0xAC..0xB0].copy_from_slice(b"URT7");
    rom[0xB0..0xB2].copy_from_slice(b"UR");
    rom[0xB2] = 0x96;
    let mut chk: u8 = 0;
    for &b in &rom[0xA0..0xBD] {
        chk = chk.wrapping_sub(b);
    }
    rom[0xBD] = chk.wrapping_sub(0x19);
    for (i, w) in words.iter().enumerate() {
        let off = 0xC0 + i * 4;
        rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    rom
}

fn parse_reg_hex(regs: &[(String, String)], name: &str) -> u32 {
    let val = regs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("register '{name}' missing from final_regs: {regs:?}"));
    let trimmed = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")).unwrap_or(val);
    u32::from_str_radix(trimmed, 16)
        .unwrap_or_else(|e| panic!("invalid hex value '{val}' for register '{name}': {e}"))
}

fn verify_all_backends(name: &str, rom: Vec<u8>, max_steps: u64) -> (RunReport, RunReport) {
    let target = load_bytes(&format!("mem://{name}.gba"), &format!("{name}.gba"), "gba", rom)
        .expect("failed to load mini GBA ROM");
    let cfg = RunConfig {
        max_steps,
        max_frames: 4,
        ..RunConfig::default()
    };

    let (interp, _) = run_target(&target, &cfg).expect("interpreter failed");
    let (jit, _) = run_target_jit(&target, &cfg).expect("native x86-64 JIT failed");

    assert_eq!(
        interp.steps_executed, jit.steps_executed,
        "{name}: step mismatch interp={} jit={}",
        interp.steps_executed, jit.steps_executed
    );
    assert_eq!(
        interp.ram_sha256, jit.ram_sha256,
        "{name}: RAM SHA-256 mismatch interp={} jit={}",
        interp.ram_sha256, jit.ram_sha256
    );
    assert_eq!(
        interp.final_regs, jit.final_regs,
        "{name}: final_regs mismatch\ninterp={:?}\njit={:?}",
        interp.final_regs, jit.final_regs
    );

    let out_dir = unique_temp_dir(name);
    let opts = RecompileOptions {
        out_dir: out_dir.clone(),
        build: true,
        backend: RecompileBackend::C11,
        trace_guided: true,
        trace_max_steps: Some(max_steps),
        trace_max_frames: Some(4),
        ..RecompileOptions::default()
    };
    let rec = recompile_target(&target, &opts).expect("AOT C11 recompile failed");
    let bin = rec
        .binary_path
        .as_deref()
        .expect("AOT C11 binary was not produced");
    let diff = verify_aot_against_interpreter(&target, bin, &cfg)
        .expect("AOT C11 differential verification failed");
    let _ = fs::remove_dir_all(&out_dir);

    assert!(
        diff.passed && diff.final_regs_match && diff.ram_sha_match,
        "{name}: AOT C11 mismatch: {:?}",
        diff.mismatches
    );

    (interp, jit)
}

fn load_vendored_rom(file_name: &str) -> ur_core::formats::detect::LoadedTarget {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let rom_path = manifest_dir.join("../../tests/gba-tests").join(file_name);
    let bytes = fs::read(&rom_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", rom_path.display()));
    load_bytes(&rom_path.display().to_string(), file_name, "gba", bytes)
        .unwrap_or_else(|e| panic!("failed to parse {file_name}: {e}"))
}

#[test]
fn mini_rom_unaligned_ldr_matches_arm7_spec_across_all_backends() {
    // Exact 7-word reproducer from the v0.5.0 diagnostic review appendix.
    let rom = build_gba_mini_rom(
        b"UNALIGNLDR",
        &[
            0xE3A0_0402, // mov r0, #0x02000000
            0xE59F_100C, // ldr r1, [pc, #12] (=0x11223344)
            0xE580_1000, // str r1, [r0]
            0xE590_3001, // ldr r3, [r0, #1] -> rotated right by 8 = 0x44112233
            0xEF00_0000, // swi 0x00 (SoftReset)
            0xEAFF_FFFE, // b .
            0x1122_3344,
        ],
    );
    let (interp, _jit) = verify_all_backends("unaligned_ldr", rom, 64);
    assert_eq!(interp.exit_code, Some(0));
    assert_eq!(
        parse_reg_hex(&interp.final_regs, "r3"),
        0x4411_2233,
        "ARM7TDMI unaligned LDR must rotate the aligned word right by (addr & 3) * 8 bits"
    );
}

#[test]
fn mini_rom_unaligned_halfword_store_and_block_transfer_across_all_backends() {
    let mut code: Vec<u32> = Vec::new();
    let mut lits: Vec<u32> = Vec::new();
    let mut fixups: Vec<(usize, u32, usize)> = Vec::new();
    let ldr_lit =
        |c: &mut Vec<u32>, fix: &mut Vec<(usize, u32, usize)>, ls: &mut Vec<u32>, rd: u32, val: u32| {
            let li = ls.len();
            ls.push(val);
            fix.push((c.len(), rd, li));
            c.push(0);
        };

    // 1. Force-aligned STR at +3 and rotated LDR at +0/+1/+2/+3.
    ldr_lit(&mut code, &mut fixups, &mut lits, 0, 0x0200_0000);
    ldr_lit(&mut code, &mut fixups, &mut lits, 1, 0x1122_3344);
    code.push(0xE580_1003); // str r1, [r0, #3] -> aligns to 0x0200_0000
    code.push(0xE590_2000); // ldr r2, [r0, #0] -> 0x1122_3344
    code.push(0xE590_3001); // ldr r3, [r0, #1] -> 0x4411_2233
    code.push(0xE590_4002); // ldr r4, [r0, #2] -> 0x3344_1122
    code.push(0xE590_5003); // ldr r5, [r0, #3] -> 0x2233_4411

    // 2. Force-aligned STRH at +1 and rotated LDRH at +1.
    code.push(0xE3A0_10FF); // mov r1, #0x00FF
    code.push(0xE1C0_11B1); // strh r1, [r0, #0x11] -> aligns to 0x0200_0010
    code.push(0xE1D0_61B1); // ldrh r6, [r0, #0x11] -> 0xFF00_0000

    // 3. Odd-address LDRSH acts as LDRSB on ARM7TDMI.
    code.push(0xE3A0_1CFF); // mov r1, #0xFF00
    code.push(0xE1C0_11B4); // strh r1, [r0, #0x14]
    code.push(0xE1D0_71F5); // ldrsh r7, [r0, #0x15] -> 0xFFFF_FFFF (-1)
    ldr_lit(&mut code, &mut fixups, &mut lits, 1, 0x0000_7F80);
    code.push(0xE1C0_11B8); // strh r1, [r0, #0x18]
    code.push(0xE1D0_81F9); // ldrsh r8, [r0, #0x19] -> 0x0000_007F (+127)

    // 4. Unaligned LDMIA aligns bus address without rotation and preserves unaligned writeback.
    code.push(0xE280_9001); // add r9, r0, #1 -> 0x0200_0001
    code.push(0xE8B9_0400); // ldmia r9!, {r10} -> r10 = 0x1122_3344, r9 = 0x0200_0005

    // 5. Switch to Thumb and test unaligned SP with PUSH/POP (no rotation, SP stays unaligned).
    ldr_lit(&mut code, &mut fixups, &mut lits, 0, 0x0300_7F01);
    code.push(0xE1A0_D000); // mov sp, r0
    ldr_lit(&mut code, &mut fixups, &mut lits, 0, 0x1357_2468);
    ldr_lit(&mut code, &mut fixups, &mut lits, 1, 0xFDB9_7531);
    let thumb_ptr_fix = code.len();
    code.push(0); // ldr r12, =thumb_start + 1
    code.push(0xE12F_FF1C); // bx r12

    // Thumb payload (4-byte aligned).
    let thumb_start_addr = 0x0800_00C0u32 + (code.len() as u32) * 4;
    let thumb_insns: [u16; 6] = [
        0xB403, // push {r0, r1}
        0x2000, // mov r0, #0
        0x2100, // mov r1, #0
        0xBC03, // pop {r0, r1}
        0xDF00, // swi 0x00
        0xE7FE, // b .
    ];
    for pair in thumb_insns.chunks(2) {
        code.push((pair[0] as u32) | ((pair[1] as u32) << 16));
    }

    let lit_base = 0x0800_00C0u32 + (code.len() as u32) * 4;
    let thumb_lit_idx = lits.len();
    lits.push(thumb_start_addr | 1);
    fixups.push((thumb_ptr_fix, 12, thumb_lit_idx));

    for (ci, rd, li) in fixups {
        let pc_val = 0x0800_00C0u32 + (ci as u32) * 4 + 8;
        let tgt = lit_base + (li as u32) * 4;
        code[ci] = 0xE59F_0000 | (rd << 12) | (tgt - pc_val);
    }
    code.extend_from_slice(&lits);

    let rom = build_gba_mini_rom(b"UNALIGNALL", &code);
    let (interp, _jit) = verify_all_backends("unaligned_all", rom, 256);
    assert_eq!(interp.exit_code, Some(0));
    assert_eq!(parse_reg_hex(&interp.final_regs, "r2"), 0x1122_3344);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r3"), 0x4411_2233);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r4"), 0x3344_1122);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r5"), 0x2233_4411);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r6"), 0xFF00_0000);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r7"), 0xFFFF_FFFF);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r8"), 0x0000_007F);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r9"), 0x0200_0005);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r10"), 0x1122_3344);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r0"), 0x1357_2468);
    assert_eq!(parse_reg_hex(&interp.final_regs, "r1"), 0xFDB9_7531);
    assert_eq!(parse_reg_hex(&interp.final_regs, "sp"), 0x0300_7F01);
}

#[test]
fn jsmolka_thumb_gba_passes_misaligned_memory_tests() {
    let target = load_vendored_rom("thumb.gba");
    let cfg = RunConfig {
        max_steps: 200_000,
        max_frames: 40,
        ..RunConfig::default()
    };
    let (interp, _) = run_target(&target, &cfg).expect("thumb.gba interpreter failed");
    let (jit, _) = run_target_jit(&target, &cfg).expect("thumb.gba JIT failed");

    assert_eq!(interp.unimplemented_ops, 0);
    assert!(interp.traps.is_empty(), "unexpected traps: {:?}", interp.traps);
    assert_eq!(
        interp.stop_analysis.as_ref().map(|s| s.category),
        Some(StopCategory::Hang),
        "thumb.gba should finish in idle: b idle loop"
    );

    let i_r7 = parse_reg_hex(&interp.final_regs, "r7");
    let j_r7 = parse_reg_hex(&jit.final_regs, "r7");
    let i_pc = parse_reg_hex(&interp.final_regs, "pc");
    let j_pc = parse_reg_hex(&jit.final_regs, "pc");
    assert_eq!(i_r7, j_r7, "JIT r7 mismatch on thumb.gba");
    assert_eq!(i_pc, j_pc, "JIT pc mismatch on thumb.gba");
    assert!(
        i_r7 == 0 || i_r7 > 221,
        "jsmolka/gba-tests thumb.gba failed at test {i_r7} (expected > 221 or 0; t204/t216/t221 are misaligned LDR, t211/t219 LDRH, t212 LDRSH)"
    );
}

#[test]
fn jsmolka_arm_gba_no_regression_baseline() {
    let target = load_vendored_rom("arm.gba");
    let cfg = RunConfig {
        max_steps: 200_000,
        max_frames: 40,
        ..RunConfig::default()
    };
    let (interp, _) = run_target(&target, &cfg).expect("arm.gba interpreter failed");
    let (jit, _) = run_target_jit(&target, &cfg).expect("arm.gba JIT failed");

    assert_eq!(interp.unimplemented_ops, 0);
    assert!(interp.traps.is_empty(), "unexpected traps: {:?}", interp.traps);

    let i_r12 = parse_reg_hex(&interp.final_regs, "r12");
    let j_r12 = parse_reg_hex(&jit.final_regs, "r12");
    let i_pc = parse_reg_hex(&interp.final_regs, "pc");
    let j_pc = parse_reg_hex(&jit.final_regs, "pc");
    assert_eq!(i_r12, j_r12, "JIT r12 mismatch on arm.gba");
    assert_eq!(i_pc, j_pc, "JIT pc mismatch on arm.gba");
    assert!(
        i_r12 == 0 || i_r12 >= 151,
        "jsmolka/gba-tests arm.gba regressed to test {i_r12} (baseline expects >= 151; t151 shift carry is known out-of-scope for PR #5)"
    );
}

#[test]
fn jsmolka_memory_gba_no_regression_baseline() {
    let target = load_vendored_rom("memory.gba");
    let cfg = RunConfig {
        max_steps: 200_000,
        max_frames: 40,
        ..RunConfig::default()
    };
    let (interp, _) = run_target(&target, &cfg).expect("memory.gba interpreter failed");
    let (jit, _) = run_target_jit(&target, &cfg).expect("memory.gba JIT failed");

    assert_eq!(interp.unimplemented_ops, 0);
    assert!(interp.traps.is_empty(), "unexpected traps: {:?}", interp.traps);

    let i_r12 = parse_reg_hex(&interp.final_regs, "r12");
    let j_r12 = parse_reg_hex(&jit.final_regs, "r12");
    let i_pc = parse_reg_hex(&interp.final_regs, "pc");
    let j_pc = parse_reg_hex(&jit.final_regs, "pc");
    assert_eq!(i_r12, j_r12, "JIT r12 mismatch on memory.gba");
    assert_eq!(i_pc, j_pc, "JIT pc mismatch on memory.gba");
    assert!(
        i_r12 == 0 || i_r12 >= 50,
        "jsmolka/gba-tests memory.gba regressed to test {i_r12} (baseline expects >= 50; t050 OAM byte store is known out-of-scope for PR #5)"
    );
}

#[test]
fn mini_rom_timer_prescaler1_counts_280896_cycles_per_vcount_frame_across_all_backends() {
    let rom = build_gba_mini_rom(
        b"URCLKVCNT",
        &[
            0xE3A0_0301, // mov r0, #0x04000000
            0xE280_0006, // add r0, r0, #6 (VCOUNT)
            // wait until VCOUNT == 160
            0xE1D0_10B0, // ldrh r1, [r0]
            0xE351_00A0, // cmp r1, #160
            0x1AFF_FFFC, // bne loop
            // start cascaded 32-bit timer: TM0 (/1, en) + TM1 (cascade, en)
            0xE3A0_2301, // mov r2, #0x04000000
            0xE282_2C01, // add r2, r2, #0x100
            0xE3A0_3502, // mov r3, #0x00800000
            0xE582_3000, // str r3, [r2, #0] (TM0CNT_L=0, TM0CNT_H=0x0080)
            0xE3A0_3721, // mov r3, #0x00840000
            0xE582_3004, // str r3, [r2, #4] (TM1CNT_L=0, TM1CNT_H=0x0084)
            // wait while VCOUNT >= 160
            0xE1D0_10B0, // ldrh r1, [r0]
            0xE351_00A0, // cmp r1, #160
            0x2AFF_FFFC, // bcs loop
            // wait while VCOUNT < 160
            0xE1D0_10B0, // ldrh r1, [r0]
            0xE351_00A0, // cmp r1, #160
            0x3AFF_FFFC, // bcc loop
            // stop TM0 and read 32-bit elapsed cycles into r6
            0xE3A0_3000, // mov r3, #0
            0xE1C2_30B2, // strh r3, [r2, #2] (TM0CNT_H=0)
            0xE1D2_40B0, // ldrh r4, [r2, #0]
            0xE1D2_50B4, // ldrh r5, [r2, #4]
            0xE184_6805, // orr r6, r4, r5, lsl #16
            0xEF00_0000, // swi 0x00 (SoftReset)
            0xEAFF_FFFE, // b .
        ],
    );
    let (interp, _jit) = verify_all_backends("clock_vcount_frame", rom, 60_000);
    assert_eq!(interp.exit_code, Some(0));
    let cycles = parse_reg_hex(&interp.final_regs, "r6");
    let diff = (cycles as i64 - 280_896).abs();
    assert!(
        diff <= 1024,
        "expected ~280896 cycles per VCOUNT frame (tol <= 1024), got {cycles} (diff={diff})"
    );
}

#[test]
fn mini_rom_timer_prescaler1_counts_280896_cycles_per_vblank_swi_frame_across_all_backends() {
    let rom = build_gba_mini_rom(
        b"URCLKSWI5",
        &[
            // start cascaded 32-bit timer: TM0 (/1, en) + TM1 (cascade, en)
            0xE3A0_2301, // mov r2, #0x04000000
            0xE282_2C01, // add r2, r2, #0x100
            0xE3A0_3502, // mov r3, #0x00800000
            0xE582_3000, // str r3, [r2, #0]
            0xE3A0_3721, // mov r3, #0x00840000
            0xE582_3004, // str r3, [r2, #4]
            0xEF05_0000, // swi 0x050000 (VBlankIntrWait #1)
            0xE1D2_40B0, // ldrh r4, [r2, #0]
            0xE1D2_70B4, // ldrh r7, [r2, #4]
            0xE184_4807, // orr r4, r4, r7, lsl #16
            0xEF05_0000, // swi 0x050000 (VBlankIntrWait #2)
            0xE1D2_50B0, // ldrh r5, [r2, #0]
            0xE1D2_70B4, // ldrh r7, [r2, #4]
            0xE185_5807, // orr r5, r5, r7, lsl #16
            0xE045_6004, // sub r6, r5, r4
            0xEF00_0000, // swi 0x00 (SoftReset)
            0xEAFF_FFFE, // b .
        ],
    );
    let (interp, _jit) = verify_all_backends("clock_swi_frame", rom, 1_000);
    assert_eq!(interp.exit_code, Some(0));
    let cycles = parse_reg_hex(&interp.final_regs, "r6");
    let diff = (cycles as i64 - 280_896).abs();
    assert!(
        diff <= 1024,
        "expected ~280896 cycles per SWI 0x05 frame (tol <= 1024), got {cycles} (diff={diff})"
    );
}
