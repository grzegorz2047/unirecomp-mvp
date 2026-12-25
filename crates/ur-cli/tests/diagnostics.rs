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
