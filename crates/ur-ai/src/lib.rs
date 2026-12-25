pub mod bundle;
pub mod http;

pub use bundle::{
    build_diagnostic_bundle, build_review_bundle, build_suite_index, sanitize_shareable_path,
    CheckStatus, DiagnosticCheck, DiagnosticInput, ExternalCorrectness, ReviewBundle,
    SuiteEntrySummary,
};
pub use http::request_local_ai_review;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use ur_codegen::run_target_jit;
    use ur_core::fixtures::*;
    use ur_core::formats::detect::load_bytes;
    use ur_runtime::{lift_target_cfg, run_target, RunConfig};

    #[test]
    fn http_client_handles_content_length_and_chunked() {
        for use_chunked in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf);
                let json = r#"{"choices":[{"message":{"content":"Looks good; implement FIFO_A ring buffer."}}]}"#;
                let resp = if use_chunked {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n",
                        json.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    )
                };
                sock.write_all(resp.as_bytes()).unwrap();
            });

            let url = format!("http://127.0.0.1:{port}/v1/chat/completions");
            let reply = request_local_ai_review(&url, "mock-model", None, "review me").unwrap();
            assert_eq!(reply, "Looks good; implement FIFO_A ring buffer.");
            handle.join().unwrap();
        }
    }

    #[test]
    fn diagnostic_bundle_mode3_trap_pkg_and_pe() {
        // 1. demo_mode3.gba: clean PASS with 100% JIT register parity & ASCII preview
        let mode3 = load_demo_mode3_gba().unwrap();
        let ir = lift_target_cfg(&mode3, 200).ok();
        let (interp, fb) = run_target(&mode3, &RunConfig::default()).unwrap();
        let (jit, _) = run_target_jit(&mode3, &RunConfig::default()).unwrap();
        let b = build_diagnostic_bundle(&DiagnosticInput {
            target: &mode3,
            ir: ir.as_ref(),
            interp_report: Some(&interp),
            interp_error: None,
            jit_report: Some(&jit),
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: fb.as_ref(),
            shareable: false,
            correctness: None,
        });
        assert_eq!(b.overall_status, CheckStatus::Pass, "mode3 checks: {:?}", b.checks);
        assert!(b.json.get("framebuffer_ascii_24x8").and_then(|v| v.as_str()).is_some());
        assert!(!interp.events.is_empty());
        assert!(!interp.hot_blocks.is_empty());
        assert!(!interp.tail_trace.is_empty());

        // 2. demo_trap.gba: WARN with synthetic test-only traps & exercised shims
        let trap = load_demo_trap_gba().unwrap();
        let trap_cfg = RunConfig {
            enable_test_trap_mmio: true,
            ..RunConfig::default()
        };
        let (t_interp, t_fb) = run_target(&trap, &trap_cfg).unwrap();
        let (t_jit, _) = run_target_jit(&trap, &trap_cfg).unwrap();
        let tb = build_diagnostic_bundle(&DiagnosticInput {
            target: &trap,
            ir: None,
            interp_report: Some(&t_interp),
            interp_error: None,
            jit_report: Some(&t_jit),
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: t_fb.as_ref(),
            shareable: false,
            correctness: None,
        });
        assert_eq!(tb.overall_status, CheckStatus::Warn);
        assert!(tb.prompt_md.contains("UR_TEST_TRAP_1"));
        assert!(tb.prompt_md.contains("Tail (last"));

        // 3. demo_homebrew.pkg: SFO + Orbis syscalls + JIT register parity
        let pkg = load_demo_homebrew_pkg().unwrap();
        let (p_interp, p_fb) = run_target(&pkg, &RunConfig::default()).unwrap();
        let (p_jit, _) = run_target_jit(&pkg, &RunConfig::default()).unwrap();
        let pb = build_diagnostic_bundle(&DiagnosticInput {
            target: &pkg,
            ir: None,
            interp_report: Some(&p_interp),
            interp_error: None,
            jit_report: Some(&p_jit),
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: p_fb.as_ref(),
            shareable: false,
            correctness: None,
        });
        let jit_chk = pb.checks.iter().find(|c| c.name == "native_jit_parity").unwrap();
        assert_eq!(jit_chk.status, CheckStatus::Pass, "pkg jit parity detail: {}", jit_chk.detail);
        assert!(pb.prompt_md.contains("UNIR00001"));

        // 4. Synthetic PE header: graceful static diagnostic without failure
        let mut pe = vec![0u8; 0x100];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[0x54..0x56].copy_from_slice(&0x20u16.to_le_bytes());   // opt header size
        pe[0x58..0x5A].copy_from_slice(&0x20Bu16.to_le_bytes());  // PE32+
        let pe_target = load_bytes("mem://sample.exe", "sample.exe", "exe", pe).unwrap();
        let pe_b = build_diagnostic_bundle(&DiagnosticInput {
            target: &pe_target,
            ir: None,
            interp_report: None,
            interp_error: Some("Win32 PE/COFF inspection works, but runtime HLE execution is not in MVP yet"),
            jit_report: None,
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: None,
            shareable: false,
            correctness: None,
        });
        assert_eq!(pe_b.overall_status, CheckStatus::Warn);
        assert!(pe_b.prompt_md.contains("PE/COFF"));

        // 5. Suite index generation
        let (idx_md, idx_json) = build_suite_index(
            "0.3.0",
            "linux",
            "x86_64",
            true,
            "ok",
            &[],
            &[SuiteEntrySummary {
                id: "demo_mode3".into(),
                label: "demo_mode3.gba".into(),
                target_kind: "gba-rom".into(),
                overall_status: b.overall_status,
                report_rel_path: "demo_mode3/REPORT.md".into(),
                bundle_rel_path: "demo_mode3/diagnostic_bundle.json".into(),
                fb_rel_path: Some("demo_mode3/framebuffer.bmp".into()),
                aot_c_rel_path: None,
                checks: b.checks,
                steps: Some(interp.steps_executed),
                traps: 0,
                fb_sha: interp.framebuffer.map(|f| f.sha256),
            }],
            false,
        );
        assert!(idx_md.contains("demo_mode3/REPORT.md"));
        assert_eq!(idx_json.get("overall_status").and_then(|v| v.as_str()), Some("pass"));
    }

    #[test]
    fn diagnose_key_wait_rom_jit_parity_passes_across_20_step_limits() {
        let mut rom = vec![0u8; 4096];
        rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes()); // b 0x0800_00C0
        rom[0xA0..0xA9].copy_from_slice(b"URKEYWAIT");
        rom[0xAC..0xB0].copy_from_slice(b"URT1");
        rom[0xB0..0xB2].copy_from_slice(b"UR");
        rom[0xB2] = 0x96;
        let mut chk: u8 = 0;
        for &b in &rom[0xA0..0xBD] {
            chk = chk.wrapping_sub(b);
        }
        rom[0xBD] = chk.wrapping_sub(0x19);
        for (i, w) in [
            0xE3A0_0301u32,
            0xE280_0E13,
            0xE1D0_10B0,
            0xE311_0001,
            0x1AFF_FFFC,
        ]
        .iter()
        .enumerate()
        {
            let off = 0xC0 + i * 4;
            rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        let target = load_bytes("mem://key_wait.gba", "key_wait.gba", "gba", rom).unwrap();

        for max_steps in 1u64..=20 {
            let cfg = RunConfig {
                max_steps,
                max_frames: 2,
                ..RunConfig::default()
            };
            let (interp, fb) = run_target(&target, &cfg).unwrap();
            let (jit, _) = run_target_jit(&target, &cfg).unwrap();
            let bundle = build_diagnostic_bundle(&DiagnosticInput {
                target: &target,
                ir: None,
                interp_report: Some(&interp),
                interp_error: None,
                jit_report: Some(&jit),
                jit_error: None,
                aot_result: None,
                aot_diff: None,
                aot_error: None,
                framebuffer: fb.as_ref(),
                shareable: false,
                correctness: None,
            });
            let jit_chk = bundle
                .checks
                .iter()
                .find(|c| c.name == "native_jit_parity")
                .unwrap();
            assert_eq!(
                jit_chk.status,
                CheckStatus::Pass,
                "native_jit_parity failed at max_steps={max_steps}: {}",
                jit_chk.detail
            );
        }
    }

    #[test]
    fn diagnostic_report_lists_audio_stub_dma_timing3_missing_unmapped_read_and_sorts_loop_blocker_first() {
        use ur_runtime::{GapImpact, HardwareGap, MmioStatus, TraceEntry};

        let mut code: Vec<u32> = Vec::new();
        let mut lits: Vec<u32> = Vec::new();
        let mut fixups: Vec<(usize, u32, usize)> = Vec::new();
        let ldr_lit = |c: &mut Vec<u32>, fix: &mut Vec<(usize, u32, usize)>, lits: &mut Vec<u32>, rd: u32, val: u32| {
            let li = lits.len();
            lits.push(val);
            fix.push((c.len(), rd, li));
            c.push(0);
        };

        // AGBPrint debug write (ignored), Audio SOUNDCNT_X write (now implemented), KEYCNT write (stub),
        // DMA1 timing 3 non-FIFO (missing), unmapped read (missing)
        ldr_lit(&mut code, &mut fixups, &mut lits, 0, 0x09FE_2000);
        code.push(0xE3A0_1041);
        code.push(0xE1C0_10B0);
        ldr_lit(&mut code, &mut fixups, &mut lits, 0, 0x0400_0084);
        code.push(0xE3A0_108F);
        code.push(0xE1C0_10B0);
        ldr_lit(&mut code, &mut fixups, &mut lits, 0, 0x0400_0132);
        ldr_lit(&mut code, &mut fixups, &mut lits, 1, 0x4001);
        code.push(0xE1C0_10B0);
        ldr_lit(&mut code, &mut fixups, &mut lits, 0, 0x0400_00C4);
        ldr_lit(&mut code, &mut fixups, &mut lits, 1, 0xB600_0001);
        code.push(0xE580_1000);
        ldr_lit(&mut code, &mut fixups, &mut lits, 0, 0x0100_0000);
        code.push(0xE590_3000);
        code.push(0xEF00_0000); // swi 0

        let lit_base = 0x0800_00C0u32 + (code.len() as u32) * 4;
        for (ci, rd, li) in fixups {
            let pc_val = 0x0800_00C0u32 + (ci as u32) * 4 + 8;
            let off = (lit_base + (li as u32) * 4) - pc_val;
            code[ci] = 0xE59F_0000 | (rd << 12) | off;
        }
        code.extend_from_slice(&lits);

        let mut rom = vec![0u8; 4096];
        rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes());
        rom[0xA0..0xAA].copy_from_slice(b"URGAPREPRT");
        rom[0xAC..0xB0].copy_from_slice(b"URT3");
        rom[0xB0..0xB2].copy_from_slice(b"UR");
        rom[0xB2] = 0x96;
        let mut chk: u8 = 0;
        for &b in &rom[0xA0..0xBD] {
            chk = chk.wrapping_sub(b);
        }
        rom[0xBD] = chk.wrapping_sub(0x19);
        for (i, w) in code.iter().enumerate() {
            let off = 0xC0 + i * 4;
            rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        let target = load_bytes("mem://gap_report.gba", "gap_report.gba", "gba", rom).unwrap();
        let (mut interp, fb) = run_target(&target, &RunConfig { max_steps: 200, ..RunConfig::default() }).unwrap();
        // Mark an explicit loop_blocker gap at the top and verify ordering in REPORT.md
        interp.tail_trace.push(TraceEntry {
            step: 99,
            pc: 0x0800_00D0,
            disasm: "b loop".into(),
        });
        interp.gaps.insert(
            0,
            HardwareGap {
                status: MmioStatus::Missing,
                category: "mmio".into(),
                address_or_id: 0x0400_0158,
                name: "JOYSTAT_BLOCKER".into(),
                detail: "synthetic loop blocker for sorting test".into(),
                count: 500,
                first_guest_pc: 0x0800_00D0,
                last_guest_pc: 0x0800_00D0,
                last_value: Some(0),
                impact: GapImpact::LoopBlocker,
            },
        );
        let bundle = build_diagnostic_bundle(&DiagnosticInput {
            target: &target,
            ir: None,
            interp_report: Some(&interp),
            interp_error: None,
            jit_report: None,
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: fb.as_ref(),
            shareable: false,
            correctness: None,
        });
        let interp_chk = bundle.checks.iter().find(|c| c.name == "interpreter_runtime").unwrap();
        assert_eq!(interp_chk.status, CheckStatus::Warn, "active gaps must prevent PASS");
        assert!(interp_chk.detail.contains("gaps="));

        let md = &bundle.prompt_md;
        let sec5b_start = md.find("## 5b. Hardware Gaps").expect("missing Section 5b");
        let sec6_start = md.find("## 6. Shim Traps").expect("missing Section 6");
        let sec5b = &md[sec5b_start..sec6_start];
        assert!(!sec5b.contains("SOUNDCNT_X"), "implemented SOUNDCNT_X must not appear in Section 5b:\n{sec5b}");
        assert!(sec5b.contains("KEYCNT") && sec5b.contains("`stub`"));
        assert!(sec5b.contains("DMA1CNT_H") && sec5b.contains("timing 3") && sec5b.contains("`missing`"));
        assert!(sec5b.contains("0x1000000") && sec5b.contains("Unmapped GBA bus read"));
        assert!(sec5b.contains("Ignored / Low-Impact Accesses") && sec5b.contains("AGBPrint"));

        let pos_blocker = sec5b.find("JOYSTAT_BLOCKER").expect("JOYSTAT_BLOCKER present");
        let pos_stub = sec5b.find("KEYCNT").expect("KEYCNT present");
        assert!(pos_blocker < pos_stub, "loop_blocker must sort before stub gap");

        let hw_arr = bundle.json.get("hardware_gaps").and_then(|v| v.as_array()).unwrap();
        let ign_arr = bundle.json.get("ignored_accesses").and_then(|v| v.as_array()).unwrap();
        assert!(hw_arr.len() >= 4);
        assert!(ign_arr.iter().any(|v| v.get("name").and_then(|x| x.as_str()).unwrap_or("").contains("AGBPrint")));
    }

    #[test]
    fn report_starts_with_stop_analysis_and_p2_section10_and_honest_static_ir_cap() {
        let mut rom = vec![0u8; 4096];
        rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes());
        rom[0xA0..0xAA].copy_from_slice(b"URTM3REPRT");
        rom[0xAC..0xB0].copy_from_slice(b"URT5");
        rom[0xB0..0xB2].copy_from_slice(b"UR");
        rom[0xB2] = 0x96;
        let mut chk: u8 = 0;
        for &b in &rom[0xA0..0xBD] {
            chk = chk.wrapping_sub(b);
        }
        rom[0xBD] = chk.wrapping_sub(0x19);
        // 220 NOPs to exceed 200-instruction static IR cap, then TM3 disabled poll loop.
        let mut off = 0xC0usize;
        for _ in 0..220 {
            rom[off..off + 4].copy_from_slice(&0xE1A0_0000u32.to_le_bytes());
            off += 4;
        }
        for w in [
            0xE3A0_0301u32, // mov r0, #0x04000000
            0xE280_0C01,    // add r0, r0, #0x100
            0xE280_000C,    // add r0, r0, #0x0C (TM3CNT_L)
            0xE1D0_20B0,    // ldrh r2, [r0]
            0xE352_0011,    // cmp r2, #0x11
            0x9AFF_FFFC,    // bls loop
        ] {
            rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
            off += 4;
        }
        let target = load_bytes("mem://tm3_cap.gba", "tm3_cap.gba", "gba", rom).unwrap();
        let ir = lift_target_cfg(&target, 200).unwrap();
        assert!(ir.limit_reached, "expected static IR lifter to mark limit_reached");
        let (interp, fb) = run_target(&target, &RunConfig { max_steps: 500, ..RunConfig::default() }).unwrap();
        let bundle = build_diagnostic_bundle(&DiagnosticInput {
            target: &target,
            ir: Some(&ir),
            interp_report: Some(&interp),
            interp_error: None,
            jit_report: None,
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: fb.as_ref(),
            shareable: false,
            correctness: None,
        });
        let ir_chk = bundle.checks.iter().find(|c| c.name == "static_ir_lifting").unwrap();
        assert_eq!(ir_chk.status, CheckStatus::Warn, "capped IR lift must not claim PASS: {}", ir_chk.detail);
        assert!(ir_chk.detail.contains("limit 200 reached"), "detail={}", ir_chk.detail);
        assert!(!ir_chk.detail.contains("100%"), "capped IR lift must not say 100%: {}", ir_chk.detail);

        let md = &bundle.prompt_md;
        let pos0 = md.find("## 0. Why Is the Program Stopped?").expect("section 0 missing");
        let pos1 = md.find("## 1. Diagnostic Scorecard").expect("section 1 missing");
        assert!(pos0 < pos1, "section 0 must appear before scorecard");
        assert!(md.contains("TM3CNT_L") && md.contains("TM3CNT_L > 0x11") && md.contains("zawieszenie"));

        let s10 = md.split("## 10.").nth(1).expect("section 10 missing");
        assert!(s10.contains("Why Is the Program Stopped?"));
        assert!(s10.contains("one"));
        assert!(s10.contains("fails before"));
        assert!(s10.contains("what was NOT checked"));
    }

    #[test]
    fn key_wait_mini_rom_report_says_waiting_input_and_jit_parity_pass() {
        let mut rom = vec![0u8; 4096];
        rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes());
        rom[0xA0..0xA9].copy_from_slice(b"URKEYWAIT");
        rom[0xAC..0xB0].copy_from_slice(b"URT6");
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
        let target = load_bytes("mem://key_wait_rep.gba", "key_wait_rep.gba", "gba", rom).unwrap();
        let cfg = RunConfig { max_steps: 200, ..RunConfig::default() };
        let (interp, fb) = run_target(&target, &cfg).unwrap();
        let (jit, _) = run_target_jit(&target, &cfg).unwrap();
        let bundle = build_diagnostic_bundle(&DiagnosticInput {
            target: &target,
            ir: None,
            interp_report: Some(&interp),
            interp_error: None,
            jit_report: Some(&jit),
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: fb.as_ref(),
            shareable: false,
            correctness: None,
        });
        assert!(bundle.prompt_md.contains("czeka na wejście"));
        let jit_chk = bundle.checks.iter().find(|c| c.name == "native_jit_parity").unwrap();
        assert_eq!(jit_chk.status, CheckStatus::Pass);
    }

    #[test]
    fn report_separates_parity_from_correctness_not_checked_and_supports_oracle() {
        let mode3 = load_demo_mode3_gba().unwrap();
        let (interp, fb) = run_target(&mode3, &RunConfig::default()).unwrap();
        let (jit, _) = run_target_jit(&mode3, &RunConfig::default()).unwrap();

        let b_unchecked = build_diagnostic_bundle(&DiagnosticInput {
            target: &mode3,
            ir: None,
            interp_report: Some(&interp),
            interp_error: None,
            jit_report: Some(&jit),
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: fb.as_ref(),
            shareable: false,
            correctness: None,
        });
        assert_eq!(
            b_unchecked.json.get("parity_status").and_then(|v| v.as_str()),
            Some("pass")
        );
        assert_eq!(
            b_unchecked.json.get("correctness_status").and_then(|v| v.as_str()),
            Some("not_checked")
        );
        let corr_chk = b_unchecked
            .checks
            .iter()
            .find(|c| c.name == "external_correctness")
            .unwrap();
        assert_eq!(corr_chk.status, CheckStatus::NotChecked);
        assert!(b_unchecked.prompt_md.contains("correctness: NOT CHECKED"));

        let (idx_md, idx_json) = build_suite_index(
            "0.5.0",
            "linux",
            "x86_64",
            true,
            "ok",
            &[],
            &[SuiteEntrySummary {
                id: "demo_mode3".into(),
                label: "demo_mode3.gba".into(),
                target_kind: "gba-rom".into(),
                overall_status: b_unchecked.overall_status,
                report_rel_path: "demo_mode3/REPORT.md".into(),
                bundle_rel_path: "demo_mode3/diagnostic_bundle.json".into(),
                fb_rel_path: Some("demo_mode3/framebuffer.bmp".into()),
                aot_c_rel_path: None,
                checks: b_unchecked.checks.clone(),
                steps: Some(interp.steps_executed),
                traps: 0,
                fb_sha: interp.framebuffer.clone().map(|f| f.sha256),
            }],
            false,
        );
        assert!(idx_md.contains("| Parity | Correctness |"));
        assert!(idx_md.contains("NOT CHECKED"));
        let entry0 = &idx_json.get("targets").and_then(|v| v.as_array()).unwrap()[0];
        assert_eq!(entry0.get("parity_status").and_then(|v| v.as_str()), Some("pass"));
        assert_eq!(entry0.get("correctness_status").and_then(|v| v.as_str()), Some("not_checked"));

        let oracle = ExternalCorrectness {
            status: CheckStatus::Pass,
            oracle: Some("jsmolka/gba-tests".into()),
            detail: "all tests passed".into(),
        };
        let b_checked = build_diagnostic_bundle(&DiagnosticInput {
            target: &mode3,
            ir: None,
            interp_report: Some(&interp),
            interp_error: None,
            jit_report: Some(&jit),
            jit_error: None,
            aot_result: None,
            aot_diff: None,
            aot_error: None,
            framebuffer: fb.as_ref(),
            shareable: false,
            correctness: Some(&oracle),
        });
        assert_eq!(
            b_checked.json.get("correctness_status").and_then(|v| v.as_str()),
            Some("pass")
        );
        assert_eq!(
            b_checked
                .json
                .get("correctness")
                .and_then(|v| v.get("oracle"))
                .and_then(|v| v.as_str()),
            Some("jsmolka/gba-tests")
        );
    }
}
