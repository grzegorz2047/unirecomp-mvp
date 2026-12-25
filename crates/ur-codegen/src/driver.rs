//! Host C compiler driver and bit-for-bit Interpreter-vs-AOT differential verifier.

use crate::emit_c::{emit_c_project, RecompileOptions};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use ur_core::formats::detect::LoadedTarget;
use ur_core::json::{parse_json, JsonValue};
use ur_runtime::{lift_target_cfg, run_target, RunConfig};

#[derive(Debug, Clone)]
pub struct RecompileResult {
    pub out_dir: PathBuf,
    pub header_path: PathBuf,
    pub c_source_path: PathBuf,
    pub manifest_path: PathBuf,
    pub binary_path: Option<PathBuf>,
    pub compiler_used: Option<String>,
    pub blocks_emitted: usize,
    pub insns_emitted: usize,
    pub unimplemented_emitted: usize,
    pub compile_ms: Option<u128>,
}

impl RecompileResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("out_dir", JsonValue::String(self.out_dir.display().to_string())),
            ("header_path", JsonValue::String(self.header_path.display().to_string())),
            ("c_source_path", JsonValue::String(self.c_source_path.display().to_string())),
            ("manifest_path", JsonValue::String(self.manifest_path.display().to_string())),
            (
                "binary_path",
                self.binary_path
                    .as_ref()
                    .map(|p| JsonValue::String(p.display().to_string()))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "compiler_used",
                self.compiler_used
                    .clone()
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null),
            ),
            ("blocks_emitted", JsonValue::Number(self.blocks_emitted as f64)),
            ("insns_emitted", JsonValue::Number(self.insns_emitted as f64)),
            ("unimplemented_emitted", JsonValue::Number(self.unimplemented_emitted as f64)),
            (
                "compile_ms",
                self.compile_ms
                    .map(|m| JsonValue::Number(m as f64))
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct DifferentialResult {
    pub passed: bool,
    pub interp_ms: u128,
    pub aot_ms: u128,
    pub exit_code_match: bool,
    pub stdout_match: bool,
    pub fb_sha_match: bool,
    pub traps_match: bool,
    pub interp_fb_sha: Option<String>,
    pub aot_fb_sha: Option<String>,
    pub mismatches: Vec<String>,
}

impl DifferentialResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("passed", JsonValue::Bool(self.passed)),
            ("interp_ms", JsonValue::Number(self.interp_ms as f64)),
            ("aot_ms", JsonValue::Number(self.aot_ms as f64)),
            ("exit_code_match", JsonValue::Bool(self.exit_code_match)),
            ("stdout_match", JsonValue::Bool(self.stdout_match)),
            ("fb_sha_match", JsonValue::Bool(self.fb_sha_match)),
            ("traps_match", JsonValue::Bool(self.traps_match)),
            (
                "interp_fb_sha",
                self.interp_fb_sha.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "aot_fb_sha",
                self.aot_fb_sha.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "mismatches",
                JsonValue::Array(self.mismatches.iter().cloned().map(JsonValue::String).collect()),
            ),
        ])
    }
}

pub fn recompile_target(
    target: &LoadedTarget,
    opts: &RecompileOptions,
) -> Result<RecompileResult, String> {
    let program = lift_target_cfg(target, opts.max_insns)?;
    let emitted = emit_c_project(target, &program, opts)?;

    let mut binary_path = None;
    let mut compiler_used = None;
    let mut compile_ms = None;

    if opts.build {
        let cc = match &opts.cc {
            Some(explicit) => explicit.clone(),
            None => detect_compiler()?,
        };
        let exe_name = if cfg!(windows) {
            format!("{}.exe", emitted.binary_stem)
        } else {
            emitted.binary_stem.clone()
        };
        let out_bin = opts.out_dir.join(exe_name);
        let t0 = Instant::now();
        compile_c(&cc, &emitted.c_source_path, &out_bin)?;
        compile_ms = Some(t0.elapsed().as_millis());
        compiler_used = Some(cc);
        binary_path = Some(out_bin);
    }

    Ok(RecompileResult {
        out_dir: opts.out_dir.clone(),
        header_path: emitted.header_path,
        c_source_path: emitted.c_source_path,
        manifest_path: emitted.manifest_path,
        binary_path,
        compiler_used,
        blocks_emitted: emitted.blocks_emitted,
        insns_emitted: emitted.insns_emitted,
        unimplemented_emitted: emitted.unimplemented_emitted,
        compile_ms,
    })
}

fn detect_compiler() -> Result<String, String> {
    let candidates: &[&str] = if cfg!(windows) {
        &["gcc", "clang", "cl"]
    } else {
        &["clang", "gcc", "cc"]
    };
    for cand in candidates {
        let check = Command::new(cand).arg("--version").output();
        if let Ok(out) = check {
            if out.status.success() {
                return Ok((*cand).to_string());
            }
        }
        if *cand == "cl" {
            // MSVC `cl` writes banner on stderr/exit 0 when invoked with no args
            if Command::new(cand).output().is_ok() {
                return Ok((*cand).to_string());
            }
        }
    }
    Err("no C11 compiler found on PATH (tried clang/gcc/cc/cl); pass --cc <compiler>".into())
}

fn compile_c(cc: &str, c_src: &Path, out_bin: &Path) -> Result<(), String> {
    let base = Path::new(cc)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cc)
        .to_ascii_lowercase();
    let is_msvc = base == "cl" || base == "cl.exe";

    let mut cmd = Command::new(cc);
    if is_msvc {
        cmd.arg("/nologo")
            .arg("/std:c11")
            .arg("/O2")
            .arg(format!("/Fe:{}", out_bin.display()))
            .arg(c_src);
    } else {
        cmd.arg("-std=c11")
            .arg("-O2")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Wno-unused-label")
            .arg("-Wno-unused-variable")
            .arg("-o")
            .arg(out_bin)
            .arg(c_src);
    }

    let out = cmd
        .output()
        .map_err(|e| format!("failed to invoke compiler '{cc}': {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "C11 compilation failed ({cc}, status={}):\n{stdout}{stderr}",
            out.status
        ));
    }
    Ok(())
}

pub fn verify_aot_against_interpreter(
    target: &LoadedTarget,
    binary_path: &Path,
    cfg: &RunConfig,
) -> Result<DifferentialResult, String> {
    let t_interp = Instant::now();
    let (interp, _) = run_target(target, cfg)?;
    let interp_ms = t_interp.elapsed().as_millis();

    let abs_bin = std::fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());
    let mut cmd = Command::new(&abs_bin);
    cmd.arg("--json")
        .arg("--max-steps")
        .arg(cfg.max_steps.to_string())
        .arg("--max-frames")
        .arg(cfg.max_frames.to_string());
    if cfg.strict {
        cmd.arg("--strict");
    }
    if let Some(parent) = abs_bin.parent() {
        if !parent.as_os_str().is_empty() {
            cmd.current_dir(parent);
        }
    }

    let t_aot = Instant::now();
    let out = cmd
        .output()
        .map_err(|e| format!("failed to execute AOT binary {}: {e}", binary_path.display()))?;
    let aot_ms = t_aot.elapsed().as_millis();
    if !out.status.success() {
        return Err(format!(
            "AOT binary exited with status {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    let aot_json_str = String::from_utf8_lossy(&out.stdout);
    let aot_json = parse_json(&aot_json_str)
        .map_err(|e| format!("failed to parse AOT JSON output: {e}\nraw output:\n{aot_json_str}"))?;

    let mut mismatches = Vec::new();

    let aot_exit = aot_json.get("exit_code").and_then(|v| v.as_f64()).map(|n| n as i64);
    let exit_code_match = interp.exit_code == aot_exit;
    if !exit_code_match {
        mismatches.push(format!("exit_code mismatch: interp={:?} aot={:?}", interp.exit_code, aot_exit));
    }

    let aot_stdout = aot_json.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
    let stdout_match = interp.stdout == aot_stdout;
    if !stdout_match {
        mismatches.push(format!("stdout mismatch: interp={:?} aot={:?}", interp.stdout, aot_stdout));
    }

    let interp_fb_sha = interp.framebuffer.as_ref().map(|f| f.sha256.clone());
    let aot_fb_sha = aot_json
        .get("framebuffer")
        .and_then(|f| f.get("sha256"))
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    let fb_sha_match = interp_fb_sha == aot_fb_sha;
    if !fb_sha_match {
        mismatches.push(format!(
            "framebuffer sha256 mismatch: interp={:?} aot={:?}",
            interp_fb_sha, aot_fb_sha
        ));
    }

    let interp_traps: BTreeSet<(String, u64)> = interp
        .traps
        .iter()
        .map(|t| (t.kind.as_str().to_string(), t.address_or_id))
        .collect();
    let aot_traps: BTreeSet<(String, u64)> = aot_json
        .get("traps")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let kind = item.get("kind")?.as_str()?.to_string();
                    let id = item.get("address_or_id_dec")?.as_f64()? as u64;
                    Some((kind, id))
                })
                .collect()
        })
        .unwrap_or_default();
    let traps_match = interp_traps == aot_traps;
    if !traps_match {
        mismatches.push(format!("traps mismatch: interp={interp_traps:?} aot={aot_traps:?}"));
    }

    Ok(DifferentialResult {
        passed: mismatches.is_empty(),
        interp_ms,
        aot_ms,
        exit_code_match,
        stdout_match,
        fb_sha_match,
        traps_match,
        interp_fb_sha,
        aot_fb_sha,
        mismatches,
    })
}
