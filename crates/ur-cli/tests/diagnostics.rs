use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use ur_core::json::parse_json;

fn unique_temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = env::temp_dir().join(format!("unirecomp_{name}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn diagnose_all_with_aot_generates_complete_pack() {
    let bin = env!("CARGO_BIN_EXE_unirecomp");
    let out_dir = unique_temp_dir("diag_all");

    let output = Command::new(bin)
        .args([
            "diagnose",
            "--all",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--with-aot",
        ])
        .output()
        .expect("failed to execute unirecomp diagnose --all");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "diagnose --all failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    assert!(out_dir.join("INDEX.md").is_file(), "INDEX.md missing");
    assert!(out_dir.join("summary.json").is_file(), "summary.json missing");
    let index_md = fs::read_to_string(out_dir.join("INDEX.md")).unwrap();
    assert!(index_md.contains("demo_mode3/REPORT.md"));
    assert!(index_md.contains("demo_trap/REPORT.md"));
    assert!(index_md.contains("demo_crt0_thumb/REPORT.md"));
    assert!(index_md.contains("demo_homebrew/REPORT.md"));
    assert!(index_md.contains("demo_folder/REPORT.md"));

    for (id, expect_fb) in [
        ("demo_mode3", true),
        ("demo_trap", true),
        ("demo_crt0_thumb", true),
        ("demo_homebrew", true),
        ("demo_folder", false),
    ] {
        let sub = out_dir.join(id);
        assert!(sub.join("REPORT.md").is_file(), "{id}/REPORT.md missing");
        assert!(
            sub.join("diagnostic_bundle.json").is_file(),
            "{id}/diagnostic_bundle.json missing"
        );
        assert!(sub.join("lifted_ir.txt").is_file(), "{id}/lifted_ir.txt missing");
        if expect_fb {
            assert!(
                sub.join("framebuffer.bmp").is_file(),
                "{id}/framebuffer.bmp missing"
            );
        }
        assert!(
            sub.join("aot").join("recomp.c").is_file(),
            "{id}/aot/recomp.c missing"
        );

        let bundle_text = fs::read_to_string(sub.join("diagnostic_bundle.json")).unwrap();
        let parsed = parse_json(&bundle_text).expect("invalid diagnostic_bundle.json");
        assert_eq!(
            parsed.get("schema_version").and_then(|v| v.as_str()),
            Some("unirecomp.diagnostic.v2")
        );

        let scorecard = parsed
            .get("scorecard")
            .and_then(|v| v.as_array())
            .expect("missing scorecard array");
        let jit_status = scorecard
            .iter()
            .find(|c| c.get("name").and_then(|v| v.as_str()) == Some("native_jit_parity"))
            .and_then(|c| c.get("status").and_then(|v| v.as_str()));
        assert_eq!(jit_status, Some("pass"), "{id} native_jit_parity failed: {scorecard:?}");

        let aot_status = scorecard
            .iter()
            .find(|c| c.get("name").and_then(|v| v.as_str()) == Some("aot_c11_parity"))
            .and_then(|c| c.get("status").and_then(|v| v.as_str()));
        assert_eq!(aot_status, Some("pass"), "{id} aot_c11_parity failed: {scorecard:?}");

        let dv = parsed
            .get("aot_c11")
            .and_then(|v| v.get("differential_verify"))
            .expect("missing aot_c11.differential_verify");
        let ts = dv.get("trace_steps").and_then(|v| v.as_f64()).expect("missing trace_steps") as u64;
        let vs = dv.get("verify_steps").and_then(|v| v.as_f64()).expect("missing verify_steps") as u64;
        assert!(
            vs >= ts.saturating_mul(2),
            "{id}: expected verify_steps ({vs}) >= 2 * trace_steps ({ts})"
        );
        for flag in ["steps_match", "halt_reason_match", "final_regs_match", "ram_sha_match"] {
            assert_eq!(
                dv.get(flag).and_then(|v| v.as_bool()),
                Some(true),
                "{id}: expected {flag}=true, got {:?}",
                dv.get("mismatches")
            );
        }
    }

    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn diagnose_single_trap_json_reports_warn_and_ascii_preview() {
    let bin = env!("CARGO_BIN_EXE_unirecomp");
    let fix_dir = unique_temp_dir("diag_single_fix");

    let ext = Command::new(bin)
        .args(["extract-fixtures", fix_dir.to_str().unwrap()])
        .output()
        .expect("extract-fixtures failed");
    assert!(ext.status.success());

    let trap_path = fix_dir.join("demo_trap.gba");
    let output = Command::new(bin)
        .args(["diagnose", trap_path.to_str().unwrap(), "--json"])
        .output()
        .expect("diagnose single failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "diagnose single failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let parsed = parse_json(&stdout).expect("invalid JSON from diagnose --json");
    assert_eq!(
        parsed.get("schema_version").and_then(|v| v.as_str()),
        Some("unirecomp.diagnostic.v2")
    );
    assert_eq!(
        parsed.get("overall_status").and_then(|v| v.as_str()),
        Some("warn")
    );
    let ascii = parsed
        .get("framebuffer_ascii_24x8")
        .and_then(|v| v.as_str())
        .expect("missing framebuffer_ascii_24x8");
    assert!(!ascii.trim().is_empty(), "ASCII preview must be non-empty");

    let _ = fs::remove_dir_all(&fix_dir);
}

#[test]
fn diagnose_with_aot_traces_n_and_verifies_2n_catches_late_indirect_block() {
    let bin = env!("CARGO_BIN_EXE_unirecomp");
    let dir = unique_temp_dir("diag_n_vs_2n");
    let rom_path = dir.join("late_iwram.gba");

    // Clean-room GBA ROM: DMA3 copies a 4-word IWRAM stub + target pointer to 0x0300_1000,
    // loops 300 times (~600 steps), then loads the pointer from IWRAM (opaque to static CFG),
    // calls 0x0300_1000 indirectly via bx r3, and halts via SWI 0x00.
    let mut rom = vec![0u8; 4096];
    rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes()); // b 0x0800_00C0
    rom[0xA0..0xAA].copy_from_slice(b"URLATEIWRM");
    rom[0xAC..0xB0].copy_from_slice(b"URT2");
    rom[0xB0..0xB2].copy_from_slice(b"UR");
    rom[0xB2] = 0x96;
    let mut chk: u8 = 0;
    for &b in &rom[0xA0..0xBD] {
        chk = chk.wrapping_sub(b);
    }
    rom[0xBD] = chk.wrapping_sub(0x19);

    let mut code: Vec<u32> = Vec::new();
    let mut lits: Vec<u32> = Vec::new();
    let mut fixups: Vec<(usize, u32, usize)> = Vec::new();
    let mut ldr_lit = |code: &mut Vec<u32>, rd: u32, val: u32| {
        let li = lits.len();
        lits.push(val);
        fixups.push((code.len(), rd, li));
        code.push(0);
    };
    ldr_lit(&mut code, 0, 0x0400_00D4); // DMA3SAD
    let dma_src_fix = code.len();
    code.push(0);
    ldr_lit(&mut code, 2, 0x0300_1000);
    ldr_lit(&mut code, 3, 0x8400_0004); // en | 32-bit | 4 words
    code.push(0xE580_1000); // str r1, [r0, #0]
    code.push(0xE580_2004); // str r2, [r0, #4]
    code.push(0xE580_3008); // str r3, [r0, #8]
    ldr_lit(&mut code, 5, 300); // ~600 loop steps
    let loop_idx = code.len();
    code.push(0xE255_5001); // subs r5, r5, #1
    let back = ((loop_idx as i32) - ((code.len() as i32) + 2)) & 0x00FF_FFFF;
    code.push(0x1A00_0000 | (back as u32)); // bne loop
    ldr_lit(&mut code, 0, 0x0200_0000);
    ldr_lit(&mut code, 1, 0xCAFE_BABE);
    ldr_lit(&mut code, 4, 0x0300_100C);
    code.push(0xE594_3000); // ldr r3, [r4] -> opaque runtime target 0x0300_1000
    code.push(0xE1A0_E00F); // mov lr, pc (-> swi 0x00)
    code.push(0xE12F_FF13); // bx r3
    code.push(0xEF00_0000); // swi 0x00 (SoftReset)
    code.push(0xEAFF_FFFE); // b .

    let payload_idx = code.len();
    code.push(0xE580_1000); // str r1, [r0]
    code.push(0xE12F_FF1E); // bx lr
    code.push(0xE1A0_0000); // nop
    code.push(0x0300_1000); // indirect target pointer

    let lit_base = 0x0800_00C0u32 + (code.len() as u32) * 4;
    let payload_addr = 0x0800_00C0u32 + (payload_idx as u32) * 4;
    let dma_src_li = lits.len();
    lits.push(payload_addr);
    fixups.push((dma_src_fix, 1, dma_src_li));
    for (ci, rd, li) in fixups {
        let pc_val = 0x0800_00C0u32 + (ci as u32) * 4 + 8;
        let tgt = lit_base + (li as u32) * 4;
        code[ci] = 0xE59F_0000 | (rd << 12) | (tgt - pc_val);
    }
    code.extend_from_slice(&lits);
    for (i, w) in code.iter().enumerate() {
        let off = 0xC0 + i * 4;
        rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    fs::write(&rom_path, &rom).unwrap();

    let output = Command::new(bin)
        .args([
            "diagnose",
            rom_path.to_str().unwrap(),
            "--max-steps",
            "1000",
            "--with-aot",
            "--json",
        ])
        .output()
        .expect("diagnose late_iwram failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "diagnose failed:\n{stdout}\n{stderr}");

    let parsed = parse_json(&stdout).expect("invalid JSON");
    let dv = parsed
        .get("aot_c11")
        .and_then(|v| v.get("differential_verify"))
        .expect("missing differential_verify");
    let ts = dv.get("trace_steps").and_then(|v| v.as_f64()).unwrap() as u64;
    let vs = dv.get("verify_steps").and_then(|v| v.as_f64()).unwrap() as u64;
    assert!(ts <= 320, "expected trace_steps <= 320, got {ts}");
    assert!(vs >= ts * 2, "expected verify_steps ({vs}) >= 2 * trace_steps ({ts})");
    assert_eq!(dv.get("static_cfg_incomplete").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(dv.get("passed").and_then(|v| v.as_bool()), Some(false));

    let aot_status = parsed
        .get("scorecard")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|c| c.get("name").and_then(|v| v.as_str()) == Some("aot_c11_parity"))
        })
        .and_then(|c| c.get("status").and_then(|v| v.as_str()));
    assert_eq!(aot_status, Some("warn"), "expected aot_c11_parity=warn");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diagnose_shareable_omits_aot_ir_images_and_strips_user_paths() {
    let bin = env!("CARGO_BIN_EXE_unirecomp");
    let base = unique_temp_dir("diag_shareable");
    let secret_dir = base.join("secret_user_dir").join("my_roms");
    fs::create_dir_all(&secret_dir).unwrap();
    let rom_path = secret_dir.join("test_target.gba");

    // Clean-room key-wait ROM
    let mut rom = vec![0u8; 4096];
    rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes());
    rom[0xA0..0xA9].copy_from_slice(b"URSHAREBL");
    rom[0xAC..0xB0].copy_from_slice(b"URT7");
    rom[0xB0..0xB2].copy_from_slice(b"UR");
    rom[0xB2] = 0x96;
    let mut chk: u8 = 0;
    for &b in &rom[0xA0..0xBD] {
        chk = chk.wrapping_sub(b);
    }
    rom[0xBD] = chk.wrapping_sub(0x19);
    for (i, w) in [0xE3A0_0301u32, 0xE280_0E13, 0xE1D0_10B0, 0xE311_0001, 0x1AFF_FFFC]
        .iter()
        .enumerate()
    {
        let off = 0xC0 + i * 4;
        rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    fs::write(&rom_path, &rom).unwrap();

    let out_dir = base.join("out");
    let output = Command::new(bin)
        .args([
            "diagnose",
            rom_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--with-aot",
            "--shareable",
            "--max-steps",
            "5000",
        ])
        .output()
        .expect("diagnose --shareable failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "diagnose --shareable failed:\n{stdout}\n{stderr}");

    assert!(out_dir.join("REPORT.md").is_file());
    assert!(out_dir.join("diagnostic_bundle.json").is_file());
    assert!(!out_dir.join("aot").exists(), "aot/ must be omitted in --shareable mode");
    assert!(!out_dir.join("lifted_ir.txt").exists(), "lifted_ir.txt must be omitted in --shareable mode");
    assert!(!out_dir.join("framebuffer.bmp").exists(), "framebuffer.bmp must be omitted in --shareable mode");
    assert!(!out_dir.join("frames").exists(), "frames/ must be omitted in --shareable mode");

    let report_md = fs::read_to_string(out_dir.join("REPORT.md")).unwrap();
    let bundle_txt = fs::read_to_string(out_dir.join("diagnostic_bundle.json")).unwrap();
    assert!(!report_md.contains("secret_user_dir"), "REPORT.md leaked user path");
    assert!(!report_md.contains("my_roms"), "REPORT.md leaked user path");
    assert!(!bundle_txt.contains("secret_user_dir"), "bundle JSON leaked user path");
    assert!(!bundle_txt.contains("my_roms"), "bundle JSON leaked user path");

    let parsed = parse_json(&bundle_txt).expect("invalid bundle JSON");
    assert_eq!(parsed.get("shareable").and_then(|v| v.as_bool()), Some(true));
    assert!(matches!(parsed.get("static_ir_preview"), Some(ur_core::json::JsonValue::Null)));
    assert!(matches!(parsed.get("framebuffer_ascii_24x8"), Some(ur_core::json::JsonValue::Null)));
    assert!(parsed.get("stop_analysis").and_then(|v| v.as_object()).is_some());

    let _ = fs::remove_dir_all(&base);
}
