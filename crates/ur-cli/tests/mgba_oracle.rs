use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use ur_codegen::{
    recompile_target, run_target_jit, verify_aot_against_interpreter, RecompileBackend,
    RecompileOptions,
};
use ur_core::fixtures::{DEMO_CRT0_THUMB_GBA, DEMO_MODE3_GBA};
use ur_core::formats::detect::load_bytes;
use ur_core::json::parse_json;
use ur_runtime::{
    compare_checkpoint_frame, compare_checkpoint_pc, compare_step_by_step, probe_mgba_support,
    run_target, GbaDebugSession, GdbRspOracle, LibMgbaOracle, MemoryWatch, RecordedJsonOracle,
    RecordedOracleData, RunConfig, StepSnapshot,
};

fn unique_temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = env::temp_dir().join(format!(
        "unirecomp_mgba_test_{name}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn require_libmgba() -> bool {
    let avail = probe_mgba_support();
    if avail.libmgba_bridge.is_some() {
        return true;
    }
    if cfg!(target_os = "linux") && env::var("CI").is_ok() {
        panic!(
            "libmgba bridge is required on Linux CI, but probe_mgba_support() reported: {}",
            avail.detail
        );
    }
    eprintln!(
        "SKIP: real libmgba oracle unavailable on this host ({})",
        avail.detail
    );
    false
}

fn gba_header(title: &[u8]) -> Vec<u8> {
    let mut rom = vec![0u8; 4096];
    rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes()); // b 0x0800_00C0
    let tlen = title.len().min(12);
    rom[0xA0..0xA0 + tlen].copy_from_slice(&title[..tlen]);
    rom[0xAC..0xB0].copy_from_slice(b"URMG");
    rom[0xB0..0xB2].copy_from_slice(b"UR");
    rom[0xB2] = 0x96;
    let mut chk: u8 = 0;
    for &b in &rom[0xA0..0xBD] {
        chk = chk.wrapping_sub(b);
    }
    rom[0xBD] = chk.wrapping_sub(0x19);
    rom
}

fn build_arm_no_irq_rom() -> Vec<u8> {
    let mut rom = gba_header(b"MGBAARM");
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

    // Base addresses & ALU/flag coverage
    code.push(0xE3A0_0402); // mov r0, #0x02000000
    code.push(0xE3A0_1403); // mov r1, #0x03000000
    code.push(0xE3A0_2005); // mov r2, #5
    code.push(0xE3A0_300A); // mov r3, #10
    code.push(0xE052_4003); // subs r4, r2, r3
    code.push(0xE0B3_5002); // adcs r5, r3, r2
    code.push(0xE272_600F); // rsbs r6, r2, #15
    code.push(0xE0D6_7002); // sbcs r7, r6, r2
    code.push(0xE317_0005); // tst r7, #5
    code.push(0xE337_0005); // teq r7, #5

    // Barrel shifts
    code.push(0xE1A0_8182); // mov r8, r2, lsl #3
    code.push(0xE1A0_90A8); // mov r9, r8, lsr #1
    code.push(0xE1A0_A1E2); // mov r10, r2, ror #3
    code.push(0xE1A0_B14A); // mov r11, r10, asr #2

    // Unaligned LDR / LDRH / LDRSH / STR / STRH
    ldr_lit(&mut code, &mut fixups, &mut lits, 12, 0x1122_3344);
    code.push(0xE580_C000); // str r12, [r0]
    code.push(0xE590_4001); // ldr r4, [r0, #1] -> 0x44112233
    code.push(0xE1C0_C0B4); // strh r12, [r0, #4]
    code.push(0xE1D0_50B5); // ldrh r5, [r0, #5]
    code.push(0xE1D0_60F5); // ldrsh r6, [r0, #5]
    code.push(0xE580_4008); // str r4, [r0, #8]
    code.push(0xE1C0_C0BD); // strh r12, [r0, #13]

    // Block transfer LDM/STM
    code.push(0xE881_000C); // stmia r1, {r2, r3}
    code.push(0xE891_0300); // ldmia r1, {r8, r9}

    // Multiplies
    code.push(0xE004_0392); // mul r4, r2, r3
    code.push(0xE025_4392); // mla r5, r2, r3, r4
    code.push(0xE087_6594); // umull r6, r7, r4, r5

    // PSR banking + SWP
    code.push(0xE10F_8000); // mrs r8, cpsr
    code.push(0xE321_F012); // msr cpsr_c, #0x12 (IRQ)
    code.push(0xE321_F01F); // msr cpsr_c, #0x1f (SYS)
    code.push(0xE101_9092); // swp r9, r2, [r1]

    // Conditional branch -> SWI 0x00
    code.push(0xE352_0005); // cmp r2, #5
    code.push(0x0A00_0000); // beq skip_bad
    code.push(0xE3A0_A0EE); // mov r10, #0xee (skipped)
    code.push(0xE3A0_A055); // mov r10, #0x55
    code.push(0xEF00_0000); // swi #0

    let lit_base_idx = code.len();
    for (insn_idx, rd, li) in fixups {
        let lit_idx = lit_base_idx + li;
        let off = ((lit_idx as i32) - (insn_idx as i32 + 2)) * 4;
        assert!(off >= 0 && off < 4096);
        code[insn_idx] = 0xE59F_0000 | (rd << 12) | (off as u32);
    }
    code.extend_from_slice(&lits);

    for (i, w) in code.iter().enumerate() {
        let off = 0xC0 + i * 4;
        rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    rom
}

fn build_thumb_no_irq_rom() -> Vec<u8> {
    let mut rom = gba_header(b"MGBATHUMB");
    // ARM trampoline at 0x0800_00C0 -> BX to Thumb at 0x0800_00CC
    let arm_tramp = [
        0xE28F_0005u32, // add r0, pc, #5 (=0x0800_00CD)
        0xE12F_FF10u32, // bx r0
        0x0000_0000u32, // align padding
    ];
    for (i, w) in arm_tramp.iter().enumerate() {
        let off = 0xC0 + i * 4;
        rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }

    let thumb_code: [u16; 20] = [
        0x2002, // movs r0, #0x02
        0x0600, // lsls r0, r0, #24 (0x02000000)
        0x2103, // movs r1, #0x03
        0x0609, // lsls r1, r1, #24 (0x03000000)
        0x2255, // movs r2, #0x55
        0x23AA, // movs r3, #0xAA
        0x18D4, // adds r4, r2, r3
        0x405C, // eors r4, r3
        0x08A4, // lsrs r4, r4, #2
        0x1125, // asrs r5, r4, #4
        0x6004, // str r4, [r0, #0]
        0x6806, // ldr r6, [r0, #0]
        0xB430, // push {r4, r5}
        0xBC30, // pop {r4, r5}
        0xF000, // bl helper (hi) -> target = (pc + 4) + 4 = +8 bytes (skips swi + b .)
        0xF802, // bl helper (lo)
        0xDF00, // swi #0
        0xE7FE, // b .
        0x3607, // helper: adds r6, #7
        0x4770, // bx lr
    ];
    for (i, h) in thumb_code.iter().enumerate() {
        let off = 0xCC + i * 2;
        rom[off..off + 2].copy_from_slice(&h.to_le_bytes());
    }
    rom
}

fn build_mini_step_rom() -> Vec<u8> {
    let mut rom = gba_header(b"MGBASTEP");
    let words = [
        0xE3A0_0402u32, // 0x080000C0: mov r0, #0x02000000
        0xE3A0_1011u32, // 0x080000C4: mov r1, #0x11
        0xE580_1004u32, // 0x080000C8: str r1, [r0, #4]
        0xE3A0_3022u32, // 0x080000CC: mov r3, #0x22
        0xE283_3001u32, // 0x080000D0: add r3, r3, #1
        0xE590_4004u32, // 0x080000D4: ldr r4, [r0, #4]
        0xEF00_0000u32, // 0x080000D8: swi #0
    ];
    for (i, w) in words.iter().enumerate() {
        let off = 0xC0 + i * 4;
        rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    rom
}

fn record_session_trace(rom: &[u8], max_steps: u64, watches: &[MemoryWatch]) -> RecordedOracleData {
    let mut session = GbaDebugSession::new(rom.to_vec(), false);
    let initial = StepSnapshot {
        step: 0,
        exec_pc: session.cpu.pc as u32,
        disasm: "<initial>".into(),
        oracle_steps: 0,
        cpu: session.snapshot_cpu(),
        ram_fingerprints: Some(session.snapshot_ram_fingerprints()),
        watches: session.read_watches(watches),
    };
    let mut steps = Vec::new();
    for s in 1..=max_steps {
        let res = session.step_one(watches);
        if res.halted_cleanly {
            break;
        }
        steps.push(StepSnapshot {
            step: s,
            exec_pc: res.exec_pc,
            disasm: res.disasm,
            oracle_steps: if res.was_thumb && res.insn_bytes_len == 4 { 2 } else { 1 },
            cpu: res.cpu,
            ram_fingerprints: Some(res.ram_fingerprints),
            watches: res.watches,
        });
    }
    RecordedOracleData::StepTrace {
        oracle_name: "recorded-test-oracle".into(),
        initial,
        steps,
    }
}

#[test]
fn mgba_step_by_step_arm_and_thumb_no_irq_programs_match_exactly() {
    if !require_libmgba() {
        return;
    }

    // ROM A: ARM no-IRQ comprehensive ALU/flags/shifts/unaligned/LDM/STM/MUL/MLA/UMULL/PSR/SWP/branch
    let arm_rom = build_arm_no_irq_rom();
    let mut arm_oracle = LibMgbaOracle::spawn(&arm_rom, None).expect("spawn libmgba for ARM ROM");
    let arm_rep = compare_step_by_step(&arm_rom, &mut arm_oracle, 128, &[], true, None)
        .expect("ARM step compare failed");
    assert!(
        arm_rep.passed && arm_rep.halted_early && arm_rep.first_mismatch.is_none(),
        "ARM no-IRQ step mismatch vs real mGBA:\n{}",
        arm_rep.format_markdown()
    );
    assert!(arm_rep.full_ram_checked);
    assert!(arm_rep.steps_compared >= 25, "expected >= 25 ARM steps, got {}", arm_rep.steps_compared);

    // ROM B: ARM -> BX -> Thumb no-IRQ including PUSH/POP and fused 32-bit BL
    let thumb_rom = build_thumb_no_irq_rom();
    let mut thumb_oracle = LibMgbaOracle::spawn(&thumb_rom, None).expect("spawn libmgba for Thumb ROM");
    let thumb_rep = compare_step_by_step(&thumb_rom, &mut thumb_oracle, 128, &[], true, None)
        .expect("Thumb step compare failed");
    assert!(
        thumb_rep.passed && thumb_rep.halted_early && thumb_rep.first_mismatch.is_none(),
        "Thumb no-IRQ step mismatch vs real mGBA:\n{}",
        thumb_rep.format_markdown()
    );
    assert!(thumb_rep.full_ram_checked);
    assert!(thumb_rep.steps_compared >= 18, "expected >= 18 Thumb steps, got {}", thumb_rep.steps_compared);
}

#[test]
fn mgba_step_comparator_stops_on_first_difference_reg_and_memory() {
    let rom = build_mini_step_rom();
    let watches = [MemoryWatch::parse("0x02000000:16").unwrap()];
    let clean = record_session_trace(&rom, 16, &watches);

    // 1. Clean replay passes
    let mut clean_oracle = RecordedJsonOracle::from_data(clean.clone());
    let ok_rep = compare_step_by_step(&rom, &mut clean_oracle, 16, &watches, true, None).unwrap();
    assert!(ok_rep.passed);

    // Step 1 is ROM header `b 0x080000C0`, step 2 `mov r0`, step 3 `mov r1`,
    // step 4 `str r1, [r0, #4]`, step 5 `mov r3, #0x22`.
    // 2. Perturb register r3 at step 5 -> must stop immediately at step 5
    let mut bad_reg = clean.clone();
    if let RecordedOracleData::StepTrace { ref mut steps, .. } = bad_reg {
        steps[4].cpu.regs[3] = 0xDEAD_BEEF; // step 5 (0-indexed 4)
    }
    let mut reg_oracle = RecordedJsonOracle::from_data(bad_reg);
    let reg_rep = compare_step_by_step(&rom, &mut reg_oracle, 16, &watches, true, None).unwrap();
    assert!(!reg_rep.passed);
    assert_eq!(reg_rep.steps_compared, 5, "must stop on first differing step");
    let mm = reg_rep.first_mismatch.expect("expected first_mismatch");
    assert_eq!(mm.step, 5);
    assert!(mm.reg_diffs.iter().any(|d| d.reg == "r3" && d.unirecomp == 0x22 && d.oracle == 0xDEAD_BEEF));

    // 3. Perturb watched EWRAM byte at 0x0200_0004 at step 4 -> must stop immediately at step 4
    let mut bad_mem = clean;
    if let RecordedOracleData::StepTrace { ref mut steps, .. } = bad_mem {
        // Step 4 (0-indexed 3) is `str r1, [r0, #4]` writing 0x11 to 0x0200_0004
        steps[3].watches[0].bytes[4] = 0x99;
    }
    let mut mem_oracle = RecordedJsonOracle::from_data(bad_mem);
    let mem_rep = compare_step_by_step(&rom, &mut mem_oracle, 16, &watches, true, None).unwrap();
    assert!(!mem_rep.passed);
    assert_eq!(mem_rep.steps_compared, 4, "must stop on first differing memory step");
    let mm = mem_rep.first_mismatch.expect("expected memory first_mismatch");
    assert_eq!(mm.step, 4);
    assert!(
        mm.mem_diffs.iter().any(|d| d.addr == 0x0200_0004 && d.unirecomp == 0x11 && d.oracle == 0x99),
        "expected exact EWRAM diff at 0x02000004: {:?}",
        mm.mem_diffs
    );
}

#[test]
fn mgba_checkpoint_function_entry_matches_real_mgba() {
    if !require_libmgba() {
        return;
    }

    // 1. demo_mode3.gba at .frame_done (0x0800_0160, 988,904 steps)
    let mut m3_oracle = LibMgbaOracle::spawn(DEMO_MODE3_GBA, None).expect("spawn libmgba for mode3");
    let m3_rep = compare_checkpoint_pc(
        DEMO_MODE3_GBA,
        &mut m3_oracle,
        0x0800_0160,
        1,
        2_000_000,
        &[],
        false,
        false,
        0,
        0,
    )
    .expect("mode3 checkpoint-pc");
    assert!(
        m3_rep.passed && m3_rep.unirecomp_reached && m3_rep.oracle_reached,
        "demo_mode3 checkpoint-pc mismatch:\n{}",
        m3_rep.format_markdown()
    );
    assert!(m3_rep.reg_diffs.is_empty());
    assert!(m3_rep.cpsr_diff.is_none());
    assert!(m3_rep.mem_region_diffs.is_empty());

    // 2. demo_crt0_thumb.gba at thumb_main (0x0800_016c) after ARM crt0 -> BX Thumb
    let mut c_oracle = LibMgbaOracle::spawn(DEMO_CRT0_THUMB_GBA, None).expect("spawn libmgba for crt0");
    let c_rep = compare_checkpoint_pc(
        DEMO_CRT0_THUMB_GBA,
        &mut c_oracle,
        0x0800_016C,
        1,
        10_000,
        &[],
        false,
        false,
        0,
        0,
    )
    .expect("crt0 thumb_main checkpoint-pc");
    assert!(
        c_rep.passed && c_rep.unirecomp_reached && c_rep.oracle_reached,
        "demo_crt0_thumb thumb_main mismatch:\n{}",
        c_rep.format_markdown()
    );
    assert!(c_rep.reg_diffs.is_empty());
    assert!(c_rep.cpsr_diff.is_none());
    assert!(c_rep.mem_region_diffs.is_empty());

    // 3. demo_crt0_thumb.gba at setup_mode0_and_obj (0x0800_0198) after SWI 0x11 LZ77UnCompWram:
    //    decompressed 64-byte EWRAM buffer matches mGBA byte-for-byte, while the comparator
    //    honestly reports the real BIOS HLE r0/r1 pointer-advance & SVC stack difference.
    let mut c2_oracle = LibMgbaOracle::spawn(DEMO_CRT0_THUMB_GBA, None).expect("spawn libmgba for crt0 #2");
    let lz_watch = [MemoryWatch::parse("0x02000000:64").unwrap()];
    let c2_rep = compare_checkpoint_pc(
        DEMO_CRT0_THUMB_GBA,
        &mut c2_oracle,
        0x0800_0198,
        1,
        100_000,
        &lz_watch,
        false,
        false,
        0,
        0,
    )
    .expect("crt0 setup_mode0_and_obj checkpoint-pc");
    assert!(c2_rep.unirecomp_reached && c2_rep.oracle_reached);
    assert!(
        !c2_rep.mem_byte_diffs.iter().any(|d| d.region.starts_with("watch@")),
        "LZ77 decompressed EWRAM 0x02000000..0x02000040 must match mGBA: {:?}",
        c2_rep.mem_byte_diffs
    );
    assert!(!c2_rep.passed, "expected honest SWI 0x11 r0/r1/iwram diff vs mGBA replacement BIOS");
    assert!(c2_rep.reg_diffs.iter().any(|d| d.reg == "r0"));
    assert!(c2_rep.reg_diffs.iter().any(|d| d.reg == "r1"));
}

#[test]
fn mgba_checkpoint_scene_framebuffer_matches_real_mgba() {
    if !require_libmgba() {
        return;
    }

    let mut m3_oracle = LibMgbaOracle::spawn(DEMO_MODE3_GBA, None).expect("spawn libmgba for mode3 scene");
    let m3_rep = compare_checkpoint_frame(DEMO_MODE3_GBA, &mut m3_oracle, 60, 5_000_000, &[], 0, 0)
        .expect("mode3 scene compare");
    let m3_fb = m3_rep.framebuffer_diff.as_ref().expect("mode3 fb diff");
    assert!(
        m3_rep.passed && m3_fb.exact_match && m3_fb.differing_pixels == 0,
        "demo_mode3 scene mismatch vs real mGBA:\n{}",
        m3_rep.format_markdown()
    );
    assert_eq!(m3_fb.unirecomp_sha256, "4450f261eebc858ce2a76dbc00189678c366ea9272fa17190ac985da3e3cd4c7");
    assert_eq!(m3_fb.oracle_sha256, m3_fb.unirecomp_sha256);

    let mut c_oracle = LibMgbaOracle::spawn(DEMO_CRT0_THUMB_GBA, None).expect("spawn libmgba for crt0 scene");
    let c_rep = compare_checkpoint_frame(DEMO_CRT0_THUMB_GBA, &mut c_oracle, 5, 5_000_000, &[], 0, 0)
        .expect("crt0 scene compare");
    let c_fb = c_rep.framebuffer_diff.as_ref().expect("crt0 fb diff");
    assert!(
        c_rep.passed && c_fb.exact_match && c_fb.differing_pixels == 0,
        "demo_crt0_thumb scene mismatch vs real mGBA:\n{}",
        c_rep.format_markdown()
    );
    assert_eq!(c_fb.unirecomp_sha256, "2cd517467bfbd905625a822acc159ba19430d7beb6fcca26cb3a074b25f047cd");
    assert_eq!(c_fb.oracle_sha256, c_fb.unirecomp_sha256);
}

fn send_rsp(stream: &mut std::net::TcpStream, payload: &str) {
    let sum = payload.bytes().fold(0u8, |a, b| a.wrapping_add(b));
    let msg = format!("${payload}#{sum:02x}");
    stream.write_all(msg.as_bytes()).unwrap();
    stream.flush().unwrap();
}

fn recv_rsp(stream: &mut std::net::TcpStream) -> Option<String> {
    let mut b = [0u8; 1];
    loop {
        if stream.read_exact(&mut b).is_err() {
            return None;
        }
        if b[0] == b'$' {
            break;
        }
    }
    let mut body = Vec::new();
    loop {
        stream.read_exact(&mut b).ok()?;
        if b[0] == b'#' {
            break;
        }
        body.push(b[0]);
    }
    let mut csum = [0u8; 2];
    stream.read_exact(&mut csum).ok()?;
    String::from_utf8(body).ok()
}

fn run_mock_gdb_server(listener: TcpListener, rom: Vec<u8>, perturb_r3: bool) {
    let (mut stream, _) = listener.accept().expect("mock gdb accept");
    let mut session = GbaDebugSession::new(rom, false);
    let mut no_ack = false;
    let mut bp: Option<u32> = None;

    while let Some(cmd) = recv_rsp(&mut stream) {
        if !no_ack {
            let _ = stream.write_all(b"+");
            let _ = stream.flush();
        }
        if cmd == "QStartNoAckMode" {
            send_rsp(&mut stream, "OK");
            no_ack = true;
        } else if cmd == "g" {
            let mut snap = session.snapshot_cpu();
            if perturb_r3 && session.steps >= 4 {
                snap.regs[3] = 0xBAD0_1234;
            }
            let mut hex = String::with_capacity(17 * 8);
            for i in 0..16 {
                let v = if i == 15 { snap.pc } else { snap.regs[i] };
                for byte in v.to_le_bytes() {
                    hex.push_str(&format!("{byte:02x}"));
                }
            }
            for byte in snap.cpsr.to_le_bytes() {
                hex.push_str(&format!("{byte:02x}"));
            }
            send_rsp(&mut stream, &hex);
        } else if cmd == "s" {
            let _ = session.step_one(&[]);
            send_rsp(&mut stream, "S05");
        } else if let Some(rest) = cmd.strip_prefix('m') {
            let (addr_s, len_s) = rest.split_once(',').unwrap();
            let addr = u32::from_str_radix(addr_s, 16).unwrap();
            let len = u32::from_str_radix(len_s, 16).unwrap();
            let mut hex = String::with_capacity((len as usize) * 2);
            for i in 0..len {
                let val = session.gba.read_byte_pure((addr as u64) + (i as u64)).unwrap_or(0);
                hex.push_str(&format!("{val:02x}"));
            }
            send_rsp(&mut stream, &hex);
        } else if let Some(rest) = cmd.strip_prefix("Z0,") {
            let addr_s = rest.split(',').next().unwrap();
            bp = Some(u32::from_str_radix(addr_s, 16).unwrap());
            send_rsp(&mut stream, "OK");
        } else if cmd.starts_with("z0,") {
            bp = None;
            send_rsp(&mut stream, "OK");
        } else if cmd == "c" {
            for _ in 0..100 {
                let _ = session.step_one(&[]);
                if Some(session.cpu.pc as u32) == bp {
                    break;
                }
            }
            send_rsp(&mut stream, "S05");
        } else {
            send_rsp(&mut stream, "");
        }
    }
}

#[test]
fn gdb_rsp_client_mock_server_steps_reads_mem_and_hits_breakpoint() {
    let rom = build_mini_step_rom();
    let watches = [MemoryWatch::parse("0x02000000:16").unwrap()];

    // 1. Step-by-step match over live loopback TCP
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr1 = l1.local_addr().unwrap().to_string();
    let rom1 = rom.clone();
    let t1 = thread::spawn(move || run_mock_gdb_server(l1, rom1, false));
    let mut c1 = GdbRspOracle::connect(&addr1).expect("connect mock gdb #1");
    let r1 = compare_step_by_step(&rom, &mut c1, 16, &watches, false, None).unwrap();
    drop(c1);
    t1.join().unwrap();
    assert!(r1.passed, "mock GDB step compare failed:\n{}", r1.format_markdown());
    assert!(r1.halted_early);

    // 2. Deliberate mismatch stop over live loopback TCP
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = l2.local_addr().unwrap().to_string();
    let rom2 = rom.clone();
    let t2 = thread::spawn(move || run_mock_gdb_server(l2, rom2, true));
    let mut c2 = GdbRspOracle::connect(&addr2).expect("connect mock gdb #2");
    let r2 = compare_step_by_step(&rom, &mut c2, 16, &watches, false, None).unwrap();
    drop(c2);
    t2.join().unwrap();
    assert!(!r2.passed);
    assert_eq!(r2.steps_compared, 4);
    assert!(r2.first_mismatch.unwrap().reg_diffs.iter().any(|d| d.reg == "r3" && d.oracle == 0xBAD0_1234));

    // 3. Function-entry breakpoint over live loopback TCP
    let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr3 = l3.local_addr().unwrap().to_string();
    let rom3 = rom.clone();
    let t3 = thread::spawn(move || run_mock_gdb_server(l3, rom3, false));
    let mut c3 = GdbRspOracle::connect(&addr3).expect("connect mock gdb #3");
    let r3 = compare_checkpoint_pc(&rom, &mut c3, 0x0800_00D4, 1, 64, &watches, true, false, 0, 0).unwrap();
    drop(c3);
    t3.join().unwrap();
    assert!(r3.passed, "mock GDB breakpoint compare failed:\n{}", r3.format_markdown());
    assert!(r3.unirecomp_reached && r3.oracle_reached);
}

#[test]
fn cli_compare_mgba_save_replay_and_diagnose_correctness() {
    let bin = env!("CARGO_BIN_EXE_unirecomp");
    let dir = unique_temp_dir("cli");
    let rom_path = dir.join("mini.gba");
    let rom = build_mini_step_rom();
    fs::write(&rom_path, &rom).unwrap();

    // Cross-platform JSON replay test for both compare-mgba and diagnose --mgba-steps
    let trace_json = dir.join("trace.json");
    let trace = record_session_trace(&rom, 16, &[]);
    fs::write(&trace_json, trace.to_json().to_json_pretty()).unwrap();

    let cmp_out = dir.join("cmp_json");
    let s1 = Command::new(bin)
        .args([
            "compare-mgba",
            rom_path.to_str().unwrap(),
            "--backend",
            "json",
            "--oracle-json",
            trace_json.to_str().unwrap(),
            "--steps",
            "16",
            "--out-dir",
            cmp_out.to_str().unwrap(),
        ])
        .status()
        .expect("run compare-mgba json");
    assert!(s1.success(), "compare-mgba json replay should pass");
    assert!(cmp_out.join("mgba_compare.json").is_file());
    assert!(cmp_out.join("MGBA_COMPARE.md").is_file());

    let diag_out = dir.join("diag_json");
    let s2 = Command::new(bin)
        .args([
            "diagnose",
            rom_path.to_str().unwrap(),
            "--out-dir",
            diag_out.to_str().unwrap(),
            "--max-steps",
            "32",
            "--mgba-steps",
            "16",
            "--mgba-backend",
            "json",
            "--oracle-json",
            trace_json.to_str().unwrap(),
        ])
        .status()
        .expect("run diagnose with json oracle");
    assert!(s2.success(), "diagnose with json oracle should succeed");
    let bundle_txt = fs::read_to_string(diag_out.join("diagnostic_bundle.json")).unwrap();
    let bundle_val = parse_json(&bundle_txt).unwrap();
    assert_eq!(bundle_val.get("correctness_status").and_then(|v| v.as_str()), Some("pass"));
    let report_md = fs::read_to_string(diag_out.join("REPORT.md")).unwrap();
    assert!(!report_md.contains("correctness: NOT CHECKED"));

    // Live libmgba CLI save/replay + diagnose --mgba-checkpoint-frame test (Linux CI)
    if require_libmgba() {
        let crt0_path = dir.join("demo_crt0_thumb.gba");
        fs::write(&crt0_path, DEMO_CRT0_THUMB_GBA).unwrap();
        let saved_cp = dir.join("crt0_cp.json");
        let saved_fb = dir.join("crt0_cp_fb.bmp");
        let live_out = dir.join("cmp_live");

        let s3 = Command::new(bin)
            .args([
                "compare-mgba",
                crt0_path.to_str().unwrap(),
                "--checkpoint-frame",
                "5",
                "--save-oracle",
                saved_cp.to_str().unwrap(),
                "--out-dir",
                live_out.to_str().unwrap(),
            ])
            .status()
            .expect("run compare-mgba live");
        assert!(s3.success(), "live compare-mgba frame 5 should pass");
        assert!(saved_cp.is_file());
        assert!(saved_fb.is_file());
        assert!(live_out.join("unirecomp_fb.bmp").is_file());
        assert!(live_out.join("mgba_fb.bmp").is_file());

        let s4 = Command::new(bin)
            .args([
                "compare-mgba",
                crt0_path.to_str().unwrap(),
                "--checkpoint-frame",
                "5",
                "--backend",
                "json",
                "--oracle-json",
                saved_cp.to_str().unwrap(),
                "--oracle-fb",
                saved_fb.to_str().unwrap(),
            ])
            .status()
            .expect("run compare-mgba offline replay");
        assert!(s4.success(), "offline replay of saved mGBA checkpoint should pass");

        let diag_live = dir.join("diag_live");
        let s5 = Command::new(bin)
            .args([
                "diagnose",
                crt0_path.to_str().unwrap(),
                "--out-dir",
                diag_live.to_str().unwrap(),
                "--mgba-checkpoint-frame",
                "5",
            ])
            .status()
            .expect("run diagnose with live mGBA");
        assert!(s5.success(), "diagnose with live mGBA should succeed");
        let b2_txt = fs::read_to_string(diag_live.join("diagnostic_bundle.json")).unwrap();
        let b2_val = parse_json(&b2_txt).unwrap();
        assert_eq!(b2_val.get("correctness_status").and_then(|v| v.as_str()), Some("pass"));
        let r2_md = fs::read_to_string(diag_live.join("REPORT.md")).unwrap();
        assert!(r2_md.contains("mgba"));
    }

    let _ = fs::remove_dir_all(&dir);
}

struct ArmAsm {
    code: Vec<u32>,
    lits: Vec<u32>,
    fixups: Vec<(usize, u32, usize)>,
}

impl ArmAsm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            lits: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn ldr_lit(&mut self, rd: u32, val: u32) {
        let li = self.lits.len();
        self.lits.push(val);
        self.fixups.push((self.code.len(), rd, li));
        self.code.push(0);
    }

    fn bne_to(&mut self, target_idx: usize) {
        let off = (target_idx as i32) - (self.code.len() as i32 + 2);
        self.code.push(0x1A00_0000 | ((off as u32) & 0x00FF_FFFF));
    }

    fn write16(&mut self, addr: u32, val: u16) {
        self.ldr_lit(0, addr);
        self.ldr_lit(1, val as u32);
        self.code.push(0xE1C0_10B0); // strh r1, [r0]
    }

    fn write32(&mut self, addr: u32, val: u32) {
        self.ldr_lit(0, addr);
        self.ldr_lit(1, val);
        self.code.push(0xE580_1000); // str r1, [r0]
    }

    fn fill_words(&mut self, dst: u32, val: u32, count: u32) {
        self.ldr_lit(0, dst);
        self.ldr_lit(1, val);
        self.ldr_lit(2, count);
        let loop_idx = self.code.len();
        self.code.push(0xE480_1004); // str r1, [r0], #4
        self.code.push(0xE252_2001); // subs r2, r2, #1
        self.bne_to(loop_idx);
    }

    fn fill_hwords(&mut self, dst: u32, val: u16, count: u32) {
        self.ldr_lit(0, dst);
        self.ldr_lit(1, val as u32);
        self.ldr_lit(2, count);
        let loop_idx = self.code.len();
        self.code.push(0xE0C0_10B2); // strh r1, [r0], #2
        self.code.push(0xE252_2001); // subs r2, r2, #1
        self.bne_to(loop_idx);
    }

    fn fill_tilemap_rect(&mut self, base: u32, tile: u16, cols: u32, rows: u32) {
        self.ldr_lit(0, base);
        self.ldr_lit(1, tile as u32);
        self.ldr_lit(2, rows);
        let outer = self.code.len();
        self.ldr_lit(3, cols);
        let inner = self.code.len();
        self.code.push(0xE0C0_10B2); // strh r1, [r0], #2
        self.code.push(0xE253_3001); // subs r3, r3, #1
        self.bne_to(inner);
        let stride_skip = (32 - cols) * 2;
        self.code.push(0xE280_0000 | stride_skip); // add r0, r0, #stride_skip
        self.code.push(0xE252_2001); // subs r2, r2, #1
        self.bne_to(outer);
    }

    fn finish_b_self(mut self, title: &[u8]) -> Vec<u8> {
        self.code.push(0xEAFF_FFFE); // b .
        let lit_base = self.code.len();
        for (insn_idx, rd, li) in self.fixups {
            let lit_idx = lit_base + li;
            let off = ((lit_idx as i32) - (insn_idx as i32 + 2)) * 4;
            assert!(off >= 0 && off < 4096, "literal pool offset {off} out of range");
            self.code[insn_idx] = 0xE59F_0000 | (rd << 12) | (off as u32);
        }
        self.code.extend_from_slice(&self.lits);
        let mut rom = gba_header(title);
        for (i, w) in self.code.iter().enumerate() {
            let off = 0xC0 + i * 4;
            rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        rom
    }
}

fn verify_ppu_rom_mgba_and_all_backends(name: &str, rom: Vec<u8>) {
    // 1. Pixel-exact comparison against real mGBA 0.10.2 at frame 5
    let mut oracle = LibMgbaOracle::spawn(&rom, None).expect("spawn libmgba for PPU test");
    let rep = compare_checkpoint_frame(&rom, &mut oracle, 5, 500_000, &[], 0, 0)
        .expect("checkpoint frame 5 comparison");
    let fb_diff = rep.framebuffer_diff.as_ref().expect("expected framebuffer diff");
    assert!(
        rep.passed && fb_diff.exact_match && fb_diff.differing_pixels == 0 && fb_diff.max_channel_diff == 0,
        "{name}: framebuffer mismatch vs real mGBA 0.10.2:\n{}",
        rep.format_markdown()
    );

    // 2. Interpreter / Native x86-64 JIT / ISO C11 AOT framebuffer SHA-256 parity
    let target = load_bytes(&format!("mem://{name}.gba"), &format!("{name}.gba"), "gba", rom)
        .expect("load PPU test ROM");
    let cfg = RunConfig {
        max_steps: 90_000,
        max_frames: 10,
        ..RunConfig::default()
    };
    let (interp, interp_fb) = run_target(&target, &cfg).expect("interpreter PPU run");
    let (jit, jit_fb) = run_target_jit(&target, &cfg).expect("JIT PPU run");
    let interp_sha = interp_fb.expect("interp fb").sha256_hex();
    let jit_sha = jit_fb.expect("jit fb").sha256_hex();
    assert_eq!(interp.steps_executed, jit.steps_executed, "{name}: interp vs jit steps");
    assert_eq!(interp_sha, jit_sha, "{name}: interp vs jit FB SHA-256");

    let out_dir = unique_temp_dir(name);
    let opts = RecompileOptions {
        out_dir: out_dir.clone(),
        build: true,
        backend: RecompileBackend::C11,
        trace_guided: true,
        trace_max_steps: Some(cfg.max_steps),
        trace_max_frames: Some(cfg.max_frames),
        ..RecompileOptions::default()
    };
    let rec = recompile_target(&target, &opts).expect("AOT C11 PPU recompile");
    let bin = rec.binary_path.as_deref().expect("AOT binary missing");
    let diff = verify_aot_against_interpreter(&target, bin, &cfg).expect("AOT PPU verify");
    let _ = fs::remove_dir_all(&out_dir);
    assert!(
        diff.passed && diff.fb_sha_match,
        "{name}: AOT C11 mismatch vs interpreter: {:?}",
        diff.mismatches
    );
}

#[test]
fn mgba_ppu_windows_win0_win1_objwin_and_wrap_match_real_mgba() {
    if !require_libmgba() {
        return;
    }
    let mut a = ArmAsm::new();
    // Palette: backdrop=yellow, BG0=red, BG1=green, OBJ=blue
    a.write16(0x0500_0000, 0x03FF);
    a.write16(0x0500_0002, 0x0018);
    a.write16(0x0500_0004, 0x0300);
    a.write16(0x0500_0202, 0x6000);
    // Solid 4bpp tiles
    a.fill_words(0x0600_0020, 0x1111_1111, 8); // BG tile 1 = color 1
    a.fill_words(0x0600_0040, 0x2222_2222, 8); // BG tile 2 = color 2
    a.fill_hwords(0x0600_F000, 1, 1024); // BG0 screen base 30 = tile 1
    a.fill_hwords(0x0600_F800, 2, 1024); // BG1 screen base 31 = tile 2
    a.fill_words(0x0601_0020, 0x1111_1111, 8); // OBJ tile 1 (8x8)
    a.fill_words(0x0601_0040, 0x1111_1111, 32); // OBJ tiles 2..5 (16x16 OBJWIN)
    // BG0 prio 1 (sb 30), BG1 prio 0 (sb 31)
    a.write16(0x0400_0008, 0x1E01);
    a.write16(0x0400_000A, 0x1F00);
    // OBJ #0: normal 8x8 at (24, 24), prio 0, tile 1
    a.write16(0x0700_0000, 24);
    a.write16(0x0700_0002, 24);
    a.write16(0x0700_0004, 1);
    // OBJ #1: OBJWIN 16x16 at (112, 48), mode=2 (0x0800), size=1 (0x4000), tile 2
    a.write16(0x0700_0008, 48 | 0x0800);
    a.write16(0x0700_000A, 112 | 0x4000);
    a.write16(0x0700_000C, 2);
    // Windows (WIN1H wraps x=200..40 and overlaps WIN0 at [16..40)x[60..80))
    a.write16(0x0400_0040, (16 << 8) | 96); // WIN0H
    a.write16(0x0400_0042, (200 << 8) | 40); // WIN1H
    a.write16(0x0400_0044, (16 << 8) | 80); // WIN0V
    a.write16(0x0400_0046, (60 << 8) | 140); // WIN1V
    a.write16(0x0400_0048, 0x0211); // WININ: WIN0=BG0+OBJ, WIN1=BG1
    a.write16(0x0400_004A, 0x0300); // WINOUT: out=none, OBJWIN=BG0+BG1
    // DISPCNT: Mode 0 + 1D OBJ + BG0 + BG1 + OBJ + WIN0 + WIN1 + OBJWIN
    a.write16(0x0400_0000, 0xF340);

    let rom = a.finish_b_self(b"PPUWIN");
    verify_ppu_rom_mgba_and_all_backends("ppu_windows", rom);
}

#[test]
fn mgba_ppu_alpha_blending_and_semitransparent_obj_match_real_mgba() {
    if !require_libmgba() {
        return;
    }
    let mut a = ArmAsm::new();
    // Even 5-bit channels so 5-bit GBA hardware math & mGBA 32-bit mColorMix5Bit agree exactly
    a.write16(0x0500_0000, 0x4000); // backdrop = (0,0,16)
    a.write16(0x0500_0002, 0x0018); // BG0 = (24,0,0)
    a.write16(0x0500_0004, 0x0200); // BG1 = (0,16,0)
    a.write16(0x0500_0202, 0x6000); // OBJ = (0,0,24)
    a.fill_words(0x0600_0020, 0x1111_1111, 8);
    a.fill_words(0x0600_0040, 0x2222_2222, 8);
    // BG0 covers left half (x < 120), BG1 covers full screen
    a.fill_tilemap_rect(0x0600_F000, 1, 15, 20);
    a.fill_hwords(0x0600_F800, 2, 1024);
    a.fill_words(0x0601_0040, 0x1111_1111, 32);
    // BG0 prio 0 (sb 30), BG1 prio 1 (sb 31)
    a.write16(0x0400_0008, 0x1E00);
    a.write16(0x0400_000A, 0x1F01);
    // Semi-transparent 16x16 OBJ at (128, 16) over BG1 inside WIN0 where SFX=0
    a.write16(0x0700_0000, 16 | 0x0400);
    a.write16(0x0700_0002, 128 | 0x4000);
    a.write16(0x0700_0004, 2);
    // BLDCNT: alpha (mode 1), t1=BG0 (NOT OBJ!), t2=BG1|BD
    a.write16(0x0400_0050, 0x2241);
    a.write16(0x0400_0052, 0x0808); // EVA=8, EVB=8
    // WIN0 covers [80..160)x[0..80) with SFX=0; WINOUT enables SFX=1
    a.write16(0x0400_0040, (80 << 8) | 160);
    a.write16(0x0400_0044, (0 << 8) | 80);
    a.write16(0x0400_0048, 0x0013); // WININ: BG0+BG1+OBJ, SFX=0
    a.write16(0x0400_004A, 0x0033); // WINOUT: BG0+BG1+OBJ+SFX=1
    // DISPCNT: Mode 0 + 1D OBJ + BG0 + BG1 + OBJ + WIN0
    a.write16(0x0400_0000, 0x3340);

    let rom = a.finish_b_self(b"PPUALPHA");
    verify_ppu_rom_mgba_and_all_backends("ppu_alpha", rom);
}

#[test]
fn mgba_ppu_mosaic_bg_and_obj_match_real_mgba() {
    if !require_libmgba() {
        return;
    }
    let mut a = ArmAsm::new();
    // 4 distinct colors mirrored for BG and OBJ palettes
    for &(off, col) in &[
        (0x0000u32, 0x0000u16),
        (0x0002, 0x001F),
        (0x0004, 0x03E0),
        (0x0006, 0x7C00),
        (0x0008, 0x03FF),
        (0x0202, 0x001F),
        (0x0204, 0x03E0),
        (0x0206, 0x7C00),
        (0x0208, 0x03FF),
    ] {
        a.write16(0x0500_0000 + off, col);
    }
    // High-contrast 4bpp pattern tile (even rows: 1,2,3,4,1,2,3,4; odd rows: 2,3,4,1,2,3,4,1)
    for r in 0..8u32 {
        let pat = if (r & 1) == 0 { 0x4321_4321 } else { 0x1432_1432 };
        a.write32(0x0600_0020 + r * 4, pat);
        for t in 0..4u32 {
            a.write32(0x0601_0040 + t * 32 + r * 4, pat);
        }
    }
    a.fill_hwords(0x0600_F800, 1, 1024); // BG0 screen base 31 = tile 1
    // BG0CNT: sb 31, mosaic enable (bit 6 = 0x0040)
    a.write16(0x0400_0008, 0x1F40);
    // OBJ #0: 16x16 mosaic sprite at (40, 32), mosaic bit 12 (0x1000), size=1 (0x4000)
    a.write16(0x0700_0000, 32 | 0x1000);
    a.write16(0x0700_0002, 40 | 0x4000);
    a.write16(0x0700_0004, 2);
    // MOSAIC: bg_h=2 (3px), bg_v=1 (2px), obj_h=3 (4px), obj_v=2 (3px)
    a.write16(0x0400_004C, 0x2312);
    // DISPCNT: Mode 0 + 1D OBJ + BG0 + OBJ
    a.write16(0x0400_0000, 0x1140);

    let rom = a.finish_b_self(b"PPUMOSAIC");
    verify_ppu_rom_mgba_and_all_backends("ppu_mosaic", rom);
}

impl ArmAsm {
    fn beq_to(&mut self, target_idx: usize) {
        let off = (target_idx as i32) - (self.code.len() as i32 + 2);
        self.code.push(0x0A00_0000 | ((off as u32) & 0x00FF_FFFF));
    }

    fn read16_store(&mut self, addr: u32, dst: u32) {
        self.ldr_lit(0, addr);
        self.code.push(0xE1D0_10B0); // ldrh r1, [r0]
        self.ldr_lit(2, dst);
        self.code.push(0xE1C2_10B0); // strh r1, [r2]
    }

    fn read32_store(&mut self, addr: u32, dst: u32) {
        self.ldr_lit(0, addr);
        self.code.push(0xE590_1000); // ldr r1, [r0]
        self.ldr_lit(2, dst);
        self.code.push(0xE582_1000); // str r1, [r2]
    }

    fn clear_regs_and_flags(&mut self) {
        self.code.push(0xE3A0_0000); // mov r0, #0
        self.code.push(0xE3A0_1000); // mov r1, #0
        self.code.push(0xE3A0_2000); // mov r2, #0
        self.code.push(0xE3A0_3000); // mov r3, #0
        self.code.push(0xE3A0_4000); // mov r4, #0
        self.code.push(0xE050_0000); // subs r0, r0, r0 (N=0, Z=1, C=1, V=0)
    }
}

fn verify_audio_rom_mgba_and_all_backends(
    name: &str,
    rom: Vec<u8>,
    watches: &[MemoryWatch],
    expect_dma_a_refills: Option<u64>,
) {
    // 1. Compare registers, CPSR, RAM regions, watched bytes, and framebuffer against real mGBA 0.10.2
    let mut oracle = LibMgbaOracle::spawn(&rom, None).expect("spawn libmgba for audio test");
    let rep = compare_checkpoint_frame(&rom, &mut oracle, 5, 500_000, watches, 0, 0)
        .expect("checkpoint frame 5 comparison");
    assert!(
        rep.passed,
        "{name}: mismatch vs real mGBA 0.10.2:\n{}",
        rep.format_markdown()
    );

    // 2. Interpreter / Native x86-64 JIT / ISO C11 AOT parity (including audio PCM SHA-256 & FIFO refills)
    let target = load_bytes(&format!("mem://{name}.gba"), &format!("{name}.gba"), "gba", rom)
        .expect("load audio test ROM");
    let cfg = RunConfig {
        max_steps: 90_000,
        max_frames: 10,
        ..RunConfig::default()
    };
    let (interp, interp_fb) = run_target(&target, &cfg).expect("interpreter audio run");
    let (jit, jit_fb) = run_target_jit(&target, &cfg).expect("JIT audio run");
    assert!(interp.traps.is_empty(), "{name}: unexpected interp traps: {:?}", interp.traps);
    assert!(jit.traps.is_empty(), "{name}: unexpected jit traps: {:?}", jit.traps);
    assert_eq!(interp.steps_executed, jit.steps_executed, "{name}: interp vs jit steps");
    assert_eq!(interp.ram_sha256, jit.ram_sha256, "{name}: interp vs jit ram_sha256");
    assert_eq!(
        interp_fb.expect("interp fb").sha256_hex(),
        jit_fb.expect("jit fb").sha256_hex(),
        "{name}: interp vs jit FB SHA-256"
    );
    let ia = interp.audio.as_ref().expect("interp audio summary");
    let ja = jit.audio.as_ref().expect("jit audio summary");
    assert_eq!(ia, ja, "{name}: interp vs jit audio summary mismatch");
    assert!(ia.non_silent_samples > 0, "{name}: expected non-silent PCM samples, got {ia:?}");
    assert!(ia.peak_abs > 0, "{name}: expected peak_abs > 0, got {ia:?}");
    if let Some(expected_refills) = expect_dma_a_refills {
        assert_eq!(
            ia.dma_fifo_a_refills, expected_refills,
            "{name}: expected {expected_refills} DMA FIFO A refills, got {ia:?}"
        );
    }

    let out_dir = unique_temp_dir(name);
    let opts = RecompileOptions {
        out_dir: out_dir.clone(),
        build: true,
        backend: RecompileBackend::C11,
        trace_guided: true,
        trace_max_steps: Some(cfg.max_steps),
        trace_max_frames: Some(cfg.max_frames),
        ..RecompileOptions::default()
    };
    let rec = recompile_target(&target, &opts).expect("AOT C11 audio recompile");
    let bin = rec.binary_path.as_deref().expect("AOT binary missing");
    let diff = verify_aot_against_interpreter(&target, bin, &cfg).expect("AOT audio verify");
    let _ = fs::remove_dir_all(&out_dir);
    assert!(
        diff.passed && diff.ram_sha_match && diff.fb_sha_match && diff.audio_sha_match && diff.traps_match,
        "{name}: AOT C11 mismatch vs interpreter: {:?}",
        diff.mismatches
    );
}

#[test]
fn mgba_audio_dma1_sound_fifo_irq_and_repeat_match_real_mgba() {
    if !require_libmgba() {
        return;
    }
    let mut a = ArmAsm::new();
    a.write16(0x0400_0000, 0x0080); // DISPCNT forced blank (matches mGBA skipBios boot default)
    // Prepare non-zero PCM source words in EWRAM 0x0200_1000..0x0200_1080
    a.fill_words(0x0200_1000, 0x4020_1008, 32);

    // Phase A (Repeat=1): enable audio, FIFO A = Timer 0 + L/R + 100% + reset
    a.write16(0x0400_0084, 0x0080); // SOUNDCNT_X
    a.write16(0x0400_0082, 0x0B04); // SOUNDCNT_H
    a.write32(0x0400_00BC, 0x0200_1000); // DMA1SAD
    a.write32(0x0400_00C0, 0x0400_00A0); // DMA1DAD = FIFO_A
    // word32=0, dst_ctrl=0, repeat=1, timing=3, irq=1, en=1 -> hardware latches 0xF640
    a.write32(0x0400_00C4, 0xF200_0001);
    a.read16_store(0x0400_00C6, 0x0200_0000);
    a.write16(0x0400_0202, 0xFFFF); // clear IF
    a.write32(0x0400_0100, 0x0080_FC00); // start TM0 (1024-cycle period)

    // Poll IF bit 9 (DMA1 IRQ = 0x0200) 4 times, acking each time
    a.ldr_lit(0, 0x0400_0202);
    a.ldr_lit(2, 0x0200);
    a.ldr_lit(3, 4);
    a.ldr_lit(4, 0); // counted IRQs
    let poll_a = a.code.len();
    a.code.push(0xE1D0_10B0); // ldrh r1, [r0]
    a.code.push(0xE111_0002); // tst r1, r2
    a.beq_to(poll_a);
    a.code.push(0xE1C0_20B0); // strh r2, [r0] (ack IF bit 9)
    a.code.push(0xE284_4001); // add r4, r4, #1
    a.code.push(0xE253_3001); // subs r3, r3, #1
    a.bne_to(poll_a);
    a.ldr_lit(0, 0x0200_0004);
    a.code.push(0xE580_4000); // str r4, [r0]

    a.write32(0x0400_0100, 0x0000_0000); // stop TM0
    a.write16(0x0400_00C6, 0x0000); // disable DMA1

    // Phase B (Repeat=0): reset FIFO A, arm DMA1 with Repeat=0, fire once, check enable cleared
    a.write16(0x0400_0082, 0x0B04);
    a.write32(0x0400_00BC, 0x0200_1000);
    a.write32(0x0400_00C0, 0x0400_00A0);
    a.write32(0x0400_00C4, 0xF400_0001); // Repeat=0
    a.write16(0x0400_0202, 0xFFFF);
    a.write32(0x0400_0100, 0x0080_FC00);
    a.ldr_lit(0, 0x0400_0202);
    a.ldr_lit(2, 0x0200);
    let poll_b = a.code.len();
    a.code.push(0xE1D0_10B0); // ldrh r1, [r0]
    a.code.push(0xE111_0002); // tst r1, r2
    a.beq_to(poll_b);
    a.code.push(0xE001_1002); // and r1, r1, r2
    a.ldr_lit(3, 0x0200_0008);
    a.code.push(0xE583_1000); // str r1, [r3]
    a.write32(0x0400_0100, 0x0000_0000); // stop TM0
    a.read16_store(0x0400_00C6, 0x0200_000C); // expect 0x7440 (en cleared)

    // Phase C (Master audio off): DMA1 must not fire while SOUNDCNT_X bit 7 == 0
    a.write16(0x0400_0084, 0x0000);
    a.write32(0x0400_00C4, 0xF600_0001);
    a.write16(0x0400_0202, 0xFFFF);
    a.write32(0x0400_0100, 0x0080_FC00);
    a.ldr_lit(3, 2000);
    let wait_c = a.code.len();
    a.code.push(0xE253_3001); // subs r3, r3, #1
    a.bne_to(wait_c);
    a.write32(0x0400_0100, 0x0000_0000);
    a.write16(0x0400_00C6, 0x0000);
    a.ldr_lit(0, 0x0400_0202);
    a.code.push(0xE1D0_10B0);
    a.ldr_lit(2, 0x0200);
    a.code.push(0xE001_1002); // and r1, r1, r2
    a.ldr_lit(3, 0x0200_0010);
    a.code.push(0xE583_1000);

    // Re-enable master audio, mark completion, normalize regs/flags, halt loop
    a.write16(0x0400_0084, 0x0080);
    a.write32(0x0200_0014, 0xCAFE_BABE);
    a.clear_regs_and_flags();

    let rom = a.finish_b_self(b"DMAAUDIO");
    let watches = [MemoryWatch::parse("0x02000000:24").unwrap()];
    verify_audio_rom_mgba_and_all_backends("audio_dma1_fifo", rom, &watches, Some(5));
}

#[test]
fn mgba_audio_psg_registers_waveram_length_sweep_and_disable_match_real_mgba() {
    if !require_libmgba() {
        return;
    }
    let mut a = ArmAsm::new();
    a.write16(0x0400_0000, 0x0080); // DISPCNT forced blank (matches mGBA skipBios boot default)
    a.write16(0x0400_0084, 0x0080); // SOUNDCNT_X master enable
    // Register readback masks
    a.write16(0x0400_0082, 0xFFFF);
    a.read16_store(0x0400_0082, 0x0200_0000); // expect 0x770F
    a.write16(0x0400_0088, 0xFFFF);
    a.read16_store(0x0400_0088, 0x0200_0002); // expect 0xC3FE
    a.write16(0x0400_0080, 0xFFFF);
    a.read16_store(0x0400_0080, 0x0200_0004); // expect 0xFF77

    // Dual-bank WAVE_RAM read/write through bank switching
    a.write16(0x0400_0070, 0x0000); // bank=0 playing -> CPU writes bank 1
    a.write32(0x0400_0090, 0x1122_3344);
    a.write16(0x0400_0070, 0x0040); // bank=1 playing -> CPU writes bank 0
    a.write32(0x0400_0090, 0xAABB_CCDD);
    a.read32_store(0x0400_0090, 0x0200_0008); // bank 0 = 0xAABBCCDD
    a.write16(0x0400_0070, 0x0000);
    a.read32_store(0x0400_0090, 0x0200_000C); // bank 1 = 0x11223344

    // Trigger Ch1 (length=63 + stop), Ch2, Ch3, Ch4 -> SOUNDCNT_X == 0x008F
    a.write16(0x0400_0060, 0x0000);
    a.write16(0x0400_0062, 0xF0BF);
    a.write16(0x0400_0064, 0xC400);
    a.write16(0x0400_0068, 0xF080);
    a.write16(0x0400_006C, 0x8400);
    a.write16(0x0400_0070, 0x0080);
    a.write16(0x0400_0072, 0x2000);
    a.write16(0x0400_0074, 0x8400);
    a.write16(0x0400_0078, 0xF000);
    a.write16(0x0400_007C, 0x8000);
    a.read16_store(0x0400_0084, 0x0200_0010); // expect 0x008F

    // Poll SOUNDCNT_X until Ch1 length expires (bit 0 clears -> 0x008E)
    a.ldr_lit(0, 0x0400_0084);
    a.ldr_lit(2, 0x0001);
    let poll_len = a.code.len();
    a.code.push(0xE1D0_10B0);
    a.code.push(0xE111_0002); // tst r1, #1
    a.bne_to(poll_len);
    a.ldr_lit(3, 0x0200_0012);
    a.code.push(0xE1C3_10B0);

    // Ch1 immediate sweep overflow disables Ch1 on trigger
    a.write16(0x0400_0060, 0x0011); // time=1, inc, shift=1
    a.write16(0x0400_0062, 0xF080);
    a.write16(0x0400_0064, 0x8600); // 1536 + 768 = 2304 > 2047 -> overflow!
    a.read16_store(0x0400_0084, 0x0200_0014); // expect 0x008E

    // Ch1 deferred sweep overflow: active right after trigger, disables on sweep tick
    a.write16(0x0400_0064, 0x8480); // 1152 + 576 = 1728 OK, next tick +864 = 2592 > 2047!
    a.read16_store(0x0400_0084, 0x0200_0016); // expect 0x008F
    a.ldr_lit(0, 0x0400_0084);
    a.ldr_lit(2, 0x0001);
    let poll_swp = a.code.len();
    a.code.push(0xE1D0_10B0);
    a.code.push(0xE111_0002);
    a.bne_to(poll_swp);
    a.ldr_lit(3, 0x0200_0018);
    a.code.push(0xE1C3_10B0);

    // Master disable test: clears 0x60..=0x82, ignores writes to 0x80, keeps SOUNDCNT_H high byte & SOUNDBIAS
    a.write16(0x0400_0082, 0x770F);
    a.write16(0x0400_0088, 0x4200);
    a.write16(0x0400_0084, 0x0000);
    a.write16(0x0400_0080, 0x1234); // ignored while master off
    a.read16_store(0x0400_0084, 0x0200_001A); // expect 0x0000
    a.read16_store(0x0400_0080, 0x0200_001C); // expect 0x0000
    a.read16_store(0x0400_0082, 0x0200_001E); // expect 0x7700
    a.read16_store(0x0400_0088, 0x0200_0020); // expect 0x4200

    // Re-enable audio and play Ch2 for non-silent PCM synthesis
    a.write16(0x0400_0084, 0x0080);
    a.write16(0x0400_0088, 0x0200);
    a.write16(0x0400_0080, 0x2277);
    a.write16(0x0400_0082, 0x0002);
    a.write16(0x0400_0068, 0xF080);
    a.write16(0x0400_006C, 0x8400);
    a.write32(0x0200_0024, 0x5053_4731);
    a.clear_regs_and_flags();

    let rom = a.finish_b_self(b"PSGAUDIO");
    let watches = [MemoryWatch::parse("0x02000000:40").unwrap()];
    verify_audio_rom_mgba_and_all_backends("audio_psg", rom, &watches, None);
}
