pub mod bundle_exe;
pub mod driver;
pub mod emit_c;
pub mod runtime_c;
pub mod x86_64_jit;

pub use bundle_exe::{build_standalone_jit_binary, maybe_run_embedded_bundle};
pub use driver::{
    discover_all_compilers, recompile_target, verify_aot_against_interpreter, CompilerKind,
    CompilerProbe, DifferentialResult, RecompileResult,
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
}
