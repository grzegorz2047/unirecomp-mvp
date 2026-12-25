//! Integration test verifying `doctor`, zero-compiler standalone JIT bundling (`--backend jit`),
//! and direct execution of the produced standalone executable.

use std::fs;
use std::process::Command;
use ur_core::json::parse_json;

#[test]
fn doctor_and_standalone_jit_bundle_work_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_unirecomp");
    let base = std::env::temp_dir().join("ur_cli_jit_integration");
    let _ = fs::remove_dir_all(&base);
    let fix_dir = base.join("fixtures");
    fs::create_dir_all(&fix_dir).unwrap();

    // 1. Check doctor --json reports native x86-64 JIT available
    let doc_out = Command::new(bin).args(["doctor", "--json"]).output().unwrap();
    assert!(doc_out.status.success(), "doctor failed: {}", String::from_utf8_lossy(&doc_out.stderr));
    let doc_json = parse_json(&String::from_utf8_lossy(&doc_out.stdout)).unwrap();
    assert_eq!(doc_json.get("jit_available").and_then(|v| v.as_bool()), Some(true));

    // 2. Extract fixtures
    let ext_out = Command::new(bin)
        .args(["extract-fixtures", fix_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ext_out.status.success());

    // 3. Build + differentially verify standalone JIT executable for all 4 fixtures
    let cases = [
        ("mode3", "demo_mode3.gba", "demo_mode3_aot"),
        ("trap", "demo_trap.gba", "demo_trap_aot"),
        ("pkg", "demo_homebrew.pkg", "demo_homebrew_aot"),
        ("folder", "demo_folder", "demo_folder_aot"),
    ];
    for (dir_name, target_rel, stem) in cases {
        let out_dir = base.join(dir_name);
        let out = Command::new(bin)
            .args([
                "recompile",
                fix_dir.join(target_rel).to_str().unwrap(),
                "--out-dir",
                out_dir.to_str().unwrap(),
                "--backend",
                "jit",
                "--build",
                "--verify",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "recompile --backend jit failed for {target_rel}:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let exe_name = if cfg!(windows) { format!("{stem}.exe") } else { stem.to_string() };
        assert!(out_dir.join(exe_name).is_file());
    }

    // 4. Execute standalone demo_mode3_aot directly and confirm exact FB SHA-256
    let mode3_exe = base.join("mode3").join(if cfg!(windows) { "demo_mode3_aot.exe" } else { "demo_mode3_aot" });
    let bmp_out = base.join("mode3_jit.bmp");
    let run_out = Command::new(&mode3_exe)
        .args(["--out-fb", bmp_out.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(run_out.status.success(), "standalone JIT failed: {}", String::from_utf8_lossy(&run_out.stderr));
    let rep = parse_json(&String::from_utf8_lossy(&run_out.stdout)).unwrap();
    assert_eq!(rep.get("mode").and_then(|v| v.as_str()), Some("native-x86_64-jit"));
    assert_eq!(
        rep.get("framebuffer").and_then(|f| f.get("sha256")).and_then(|s| s.as_str()),
        Some("4450f261eebc858ce2a76dbc00189678c366ea9272fa17190ac985da3e3cd4c7")
    );
    assert!(
        rep.get("ram_sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.len() == 64)
            .unwrap_or(false),
        "standalone JIT JSON missing 64-hex ram_sha256"
    );
    assert!(
        rep.get("final_regs").and_then(|v| v.as_object()).is_some(),
        "standalone JIT JSON missing final_regs"
    );
    assert!(bmp_out.is_file());

    let _ = fs::remove_dir_all(&base);
}
