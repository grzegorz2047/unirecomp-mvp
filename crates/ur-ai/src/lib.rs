pub mod bundle;
pub mod http;

pub use bundle::{
    build_diagnostic_bundle, build_review_bundle, build_suite_index, CheckStatus, DiagnosticCheck,
    DiagnosticInput, ReviewBundle, SuiteEntrySummary,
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
        });
        assert_eq!(b.overall_status, CheckStatus::Pass, "mode3 checks: {:?}", b.checks);
        assert!(b.json.get("framebuffer_ascii_24x8").and_then(|v| v.as_str()).is_some());
        assert!(!interp.events.is_empty());
        assert!(!interp.hot_blocks.is_empty());
        assert!(!interp.tail_trace.is_empty());

        // 2. demo_trap.gba: WARN with traps & exercised shims
        let trap = load_demo_trap_gba().unwrap();
        let (t_interp, t_fb) = run_target(&trap, &RunConfig::default()).unwrap();
        let (t_jit, _) = run_target_jit(&trap, &RunConfig::default()).unwrap();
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
        });
        assert_eq!(tb.overall_status, CheckStatus::Warn);
        assert!(tb.prompt_md.contains("JOY_RECV"));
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
}
