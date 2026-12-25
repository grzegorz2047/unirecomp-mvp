//! Smart host C11 compiler discovery (incl. Windows outside-PATH & VS vswhere/vcvars64),
//! zero-compiler native JIT bundling fallback, and bit-for-bit differential verifier.

use crate::bundle_exe::build_standalone_jit_binary;
use crate::emit_c::{emit_c_project, RecompileBackend, RecompileOptions};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use ur_core::formats::detect::LoadedTarget;
use ur_core::json::{parse_json, JsonValue};
use ur_ir::IrProgram;
use ur_runtime::{lift_target_cfg, run_target, run_target_with_trace, RunConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompilerKind {
    GccLike,
    ZigCc,
    Tcc,
    MsvcDirect,
    MsvcViaVcvars,
}

impl CompilerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CompilerKind::GccLike => "gcc/clang",
            CompilerKind::ZigCc => "zig-cc",
            CompilerKind::Tcc => "tcc",
            CompilerKind::MsvcDirect => "msvc-cl",
            CompilerKind::MsvcViaVcvars => "msvc-vcvars64",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompilerProbe {
    pub kind: CompilerKind,
    /// Executable path or `vcvars64.bat` path when `kind == MsvcViaVcvars`.
    pub path: String,
    pub source: String,
}

impl CompilerProbe {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("kind", JsonValue::String(self.kind.as_str().to_string())),
            ("path", JsonValue::String(self.path.clone())),
            ("source", JsonValue::String(self.source.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct RecompileResult {
    pub out_dir: PathBuf,
    pub header_path: PathBuf,
    pub c_source_path: PathBuf,
    pub manifest_path: PathBuf,
    pub binary_path: Option<PathBuf>,
    pub backend_used: Option<String>,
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
                "backend_used",
                self.backend_used.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "compiler_used",
                self.compiler_used.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            ("blocks_emitted", JsonValue::Number(self.blocks_emitted as f64)),
            ("insns_emitted", JsonValue::Number(self.insns_emitted as f64)),
            ("unimplemented_emitted", JsonValue::Number(self.unimplemented_emitted as f64)),
            (
                "compile_ms",
                self.compile_ms.map(|m| JsonValue::Number(m as f64)).unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct DifferentialResult {
    pub passed: bool,
    pub interp_ms: u128,
    pub aot_ms: u128,
    pub steps_match: bool,
    pub exit_code_match: bool,
    pub halt_reason_match: bool,
    pub stdout_match: bool,
    pub final_regs_match: bool,
    pub ram_sha_match: bool,
    pub fb_sha_match: bool,
    pub audio_sha_match: bool,
    pub traps_match: bool,
    pub trace_steps: Option<u64>,
    pub verify_steps: u64,
    pub interp_steps: u64,
    pub aot_steps: Option<u64>,
    pub interp_halt_reason: String,
    pub aot_halt_reason: Option<String>,
    pub interp_ram_sha: String,
    pub aot_ram_sha: Option<String>,
    pub interp_fb_sha: Option<String>,
    pub aot_fb_sha: Option<String>,
    pub interp_audio_sha: Option<String>,
    pub aot_audio_sha: Option<String>,
    pub static_cfg_incomplete: bool,
    pub mismatches: Vec<String>,
}

impl DifferentialResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("passed", JsonValue::Bool(self.passed)),
            ("interp_ms", JsonValue::Number(self.interp_ms as f64)),
            ("aot_ms", JsonValue::Number(self.aot_ms as f64)),
            ("steps_match", JsonValue::Bool(self.steps_match)),
            ("exit_code_match", JsonValue::Bool(self.exit_code_match)),
            ("halt_reason_match", JsonValue::Bool(self.halt_reason_match)),
            ("stdout_match", JsonValue::Bool(self.stdout_match)),
            ("final_regs_match", JsonValue::Bool(self.final_regs_match)),
            ("ram_sha_match", JsonValue::Bool(self.ram_sha_match)),
            ("fb_sha_match", JsonValue::Bool(self.fb_sha_match)),
            ("audio_sha_match", JsonValue::Bool(self.audio_sha_match)),
            ("traps_match", JsonValue::Bool(self.traps_match)),
            ("static_cfg_incomplete", JsonValue::Bool(self.static_cfg_incomplete)),
            (
                "trace_steps",
                self.trace_steps
                    .map(|n| JsonValue::Number(n as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("verify_steps", JsonValue::Number(self.verify_steps as f64)),
            ("interp_steps", JsonValue::Number(self.interp_steps as f64)),
            (
                "aot_steps",
                self.aot_steps
                    .map(|n| JsonValue::Number(n as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("interp_halt_reason", JsonValue::String(self.interp_halt_reason.clone())),
            (
                "aot_halt_reason",
                self.aot_halt_reason.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            ("interp_ram_sha", JsonValue::String(self.interp_ram_sha.clone())),
            (
                "aot_ram_sha",
                self.aot_ram_sha.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "interp_fb_sha",
                self.interp_fb_sha.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "aot_fb_sha",
                self.aot_fb_sha.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "interp_audio_sha",
                self.interp_audio_sha.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "aot_audio_sha",
                self.aot_audio_sha.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "mismatches",
                JsonValue::Array(self.mismatches.iter().cloned().map(JsonValue::String).collect()),
            ),
        ])
    }
}

/// Merges dynamically executed trace blocks with static CFG blocks.
/// Trace blocks come first so runtime-copied IWRAM/EWRAM code and indirect targets always win.
pub fn merge_ir_programs(
    static_prog: IrProgram,
    trace_prog: IrProgram,
    max_insns: usize,
) -> IrProgram {
    let mut blocks = trace_prog.blocks;
    let mut total_insns: usize = blocks.values().map(|b| b.guest_insns.len()).sum();
    let mut truncated = false;
    for (pc, blk) in static_prog.blocks {
        if blocks.contains_key(&pc) {
            continue;
        }
        if total_insns >= max_insns {
            truncated = true;
            break;
        }
        total_insns += blk.guest_insns.len();
        blocks.insert(pc, blk);
    }
    IrProgram {
        arch: static_prog.arch,
        entry_addr: static_prog.entry_addr,
        blocks,
        insn_limit: Some(max_insns),
        limit_reached: truncated || static_prog.limit_reached,
    }
}

pub fn recompile_target(
    target: &LoadedTarget,
    opts: &RecompileOptions,
) -> Result<RecompileResult, String> {
    let static_prog = lift_target_cfg(target, opts.max_insns)?;
    let program = if opts.trace_guided {
        let mut trace_cfg = RunConfig {
            abi_override: opts.abi_override.clone(),
            ..RunConfig::default()
        };
        if let Some(s) = opts.trace_max_steps {
            trace_cfg.max_steps = s;
        }
        if let Some(f) = opts.trace_max_frames {
            trace_cfg.max_frames = f;
        }
        let (_, _, trace_prog) = run_target_with_trace(target, &trace_cfg)?;
        merge_ir_programs(static_prog, trace_prog, opts.max_insns.max(25_000))
    } else {
        static_prog
    };
    recompile_target_with_program(target, &program, opts)
}

pub fn recompile_target_with_program(
    target: &LoadedTarget,
    program: &IrProgram,
    opts: &RecompileOptions,
) -> Result<RecompileResult, String> {
    let emitted = emit_c_project(target, program, opts)?;

    let mut binary_path = None;
    let mut backend_used = None;
    let mut compiler_used = None;
    let mut compile_ms = None;

    if opts.build {
        let exe_name = if cfg!(windows) {
            format!("{}.exe", emitted.binary_stem)
        } else {
            emitted.binary_stem.clone()
        };
        let out_bin = opts.out_dir.join(exe_name);

        match opts.backend {
            RecompileBackend::NativeJit => {
                let t0 = Instant::now();
                build_standalone_jit_binary(target, opts.abi_override.as_deref(), &out_bin)?;
                compile_ms = Some(t0.elapsed().as_millis());
                backend_used = Some("native-x86_64-jit".to_string());
                compiler_used = Some("builtin-rust-jit".to_string());
                binary_path = Some(out_bin);
            }
            RecompileBackend::C11 => {
                let probe = resolve_explicit_or_first_compiler(opts.cc.as_deref())?;
                let t0 = Instant::now();
                compile_c_with_probe(&probe, &emitted.c_source_path, &out_bin)?;
                compile_ms = Some(t0.elapsed().as_millis());
                backend_used = Some("aot-c11".to_string());
                compiler_used = Some(format!("{} ({})", probe.path, probe.source));
                binary_path = Some(out_bin);
            }
            RecompileBackend::Auto => {
                let found = if let Some(explicit) = opts.cc.as_deref() {
                    Some(classify_explicit_compiler(explicit)?)
                } else {
                    discover_all_compilers().into_iter().next()
                };
                if let Some(probe) = found {
                    let t0 = Instant::now();
                    compile_c_with_probe(&probe, &emitted.c_source_path, &out_bin)?;
                    compile_ms = Some(t0.elapsed().as_millis());
                    backend_used = Some("aot-c11".to_string());
                    compiler_used = Some(format!("{} ({})", probe.path, probe.source));
                    binary_path = Some(out_bin);
                } else {
                    let t0 = Instant::now();
                    build_standalone_jit_binary(target, opts.abi_override.as_deref(), &out_bin)?;
                    compile_ms = Some(t0.elapsed().as_millis());
                    backend_used = Some("native-x86_64-jit (auto-fallback: no C11 compiler)".to_string());
                    compiler_used = Some("builtin-rust-jit".to_string());
                    binary_path = Some(out_bin);
                }
            }
        }
    }

    Ok(RecompileResult {
        out_dir: opts.out_dir.clone(),
        header_path: emitted.header_path,
        c_source_path: emitted.c_source_path,
        manifest_path: emitted.manifest_path,
        binary_path,
        backend_used,
        compiler_used,
        blocks_emitted: emitted.blocks_emitted,
        insns_emitted: emitted.insns_emitted,
        unimplemented_emitted: emitted.unimplemented_emitted,
        compile_ms,
    })
}

fn resolve_explicit_or_first_compiler(explicit: Option<&str>) -> Result<CompilerProbe, String> {
    if let Some(cc) = explicit {
        return classify_explicit_compiler(cc);
    }
    discover_all_compilers().into_iter().next().ok_or_else(|| {
        "no C11 compiler found (checked bundled tcc, PATH, MSYS2/MinGW/LLVM/Zig/WinGet, and VS vswhere.exe). Use `--backend jit` or `--backend auto` to build a zero-compiler standalone JIT executable, or pass `--cc <path>`.".into()
    })
}

fn to_abs_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir().map(|cwd| cwd.join(p)).unwrap_or_else(|_| p.to_path_buf())
    }
}

fn classify_explicit_compiler(cc: &str) -> Result<CompilerProbe, String> {
    if cc.eq_ignore_ascii_case("msvc") {
        if has_msvc_env() && command_exists("cl", &CompilerKind::MsvcDirect) {
            return Ok(CompilerProbe {
                kind: CompilerKind::MsvcDirect,
                path: "cl".to_string(),
                source: "explicit --cc msvc (env)".into(),
            });
        }
        if let Some(vcvars) = find_vs_vcvars64() {
            return Ok(CompilerProbe {
                kind: CompilerKind::MsvcViaVcvars,
                path: vcvars,
                source: "explicit --cc msvc (vswhere)".into(),
            });
        }
        return Err("MSVC requested (--cc msvc), but neither Developer Prompt env nor vswhere.exe vcvars64.bat was found".into());
    }

    let base = Path::new(cc)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cc)
        .to_ascii_lowercase();
    let kind = if base == "zig" || base == "zig.exe" {
        CompilerKind::ZigCc
    } else if base == "tcc" || base == "tcc.exe" {
        CompilerKind::Tcc
    } else if base == "vcvars64.bat" {
        CompilerKind::MsvcViaVcvars
    } else if base == "cl" || base == "cl.exe" {
        if has_msvc_env() {
            CompilerKind::MsvcDirect
        } else if let Some(vcvars) = find_vs_vcvars64() {
            return Ok(CompilerProbe {
                kind: CompilerKind::MsvcViaVcvars,
                path: vcvars,
                source: "vswhere".into(),
            });
        } else {
            return Err("cl.exe found, but INCLUDE/LIB are not set and vcvars64.bat was not located; run inside Developer PowerShell or use --backend jit".into());
        }
    } else {
        CompilerKind::GccLike
    };
    Ok(CompilerProbe {
        kind,
        path: cc.to_string(),
        source: "explicit --cc".into(),
    })
}

fn has_msvc_env() -> bool {
    env::var_os("INCLUDE").is_some() && env::var_os("LIB").is_some()
}

/// Discovers usable C11 compilers across bundled toolchains, PATH, common Windows paths, and VS vswhere.
pub fn discover_all_compilers() -> Vec<CompilerProbe> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_unique = |kind: CompilerKind, path: String, source: &str| {
        let key = path.to_ascii_lowercase();
        if seen.insert(key) {
            found.push(CompilerProbe { kind, path, source: source.to_string() });
        }
    };

    // 1. Bundled TinyCC next to the unirecomp executable
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let exe_name = if cfg!(windows) { "tcc.exe" } else { "tcc" };
            for rel in [
                format!("toolchain/tcc/{exe_name}"),
                format!("tcc/{exe_name}"),
            ] {
                let cand = dir.join(&rel);
                if cand.is_file() {
                    push_unique(CompilerKind::Tcc, cand.display().to_string(), "bundled");
                }
            }
        }
    }

    // 2. PATH compilers
    let path_candidates: &[(&str, CompilerKind)] = if cfg!(windows) {
        &[
            ("gcc", CompilerKind::GccLike),
            ("clang", CompilerKind::GccLike),
            ("zig", CompilerKind::ZigCc),
            ("tcc", CompilerKind::Tcc),
            ("cl", CompilerKind::MsvcDirect),
        ]
    } else {
        &[
            ("clang", CompilerKind::GccLike),
            ("gcc", CompilerKind::GccLike),
            ("cc", CompilerKind::GccLike),
            ("zig", CompilerKind::ZigCc),
            ("tcc", CompilerKind::Tcc),
        ]
    };
    for (name, kind) in path_candidates {
        if *kind == CompilerKind::MsvcDirect && !has_msvc_env() {
            continue;
        }
        if command_exists(name, kind) {
            push_unique(kind.clone(), (*name).to_string(), "PATH");
        }
    }

    // 3. Windows common install directories outside PATH
    #[cfg(windows)]
    {
        let mut static_dirs: Vec<(&str, CompilerKind, &str)> = vec![
            (r"C:\msys64\ucrt64\bin\gcc.exe", CompilerKind::GccLike, "MSYS2 UCRT64"),
            (r"C:\msys64\mingw64\bin\gcc.exe", CompilerKind::GccLike, "MSYS2 MinGW64"),
            (r"C:\msys64\clang64\bin\clang.exe", CompilerKind::GccLike, "MSYS2 Clang64"),
            (r"C:\mingw64\bin\gcc.exe", CompilerKind::GccLike, "MinGW64"),
            (r"C:\Strawberry\c\bin\gcc.exe", CompilerKind::GccLike, "Strawberry"),
            (r"C:\Program Files\LLVM\bin\clang.exe", CompilerKind::GccLike, "LLVM"),
            (r"C:\Program Files (x86)\LLVM\bin\clang.exe", CompilerKind::GccLike, "LLVM (x86)"),
            (r"C:\ProgramData\chocolatey\bin\gcc.exe", CompilerKind::GccLike, "Chocolatey"),
            (r"C:\ProgramData\chocolatey\bin\tcc.exe", CompilerKind::Tcc, "Chocolatey"),
        ];
        for (p, k, src) in static_dirs.drain(..) {
            if Path::new(p).is_file() {
                push_unique(k, p.to_string(), src);
            }
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            let scoop = Path::new(&profile).join("scoop").join("shims");
            for (name, k) in [
                ("gcc.exe", CompilerKind::GccLike),
                ("clang.exe", CompilerKind::GccLike),
                ("zig.exe", CompilerKind::ZigCc),
            ] {
                let cand = scoop.join(name);
                if cand.is_file() {
                    push_unique(k, cand.display().to_string(), "Scoop");
                }
            }
        }
        if let Ok(local_app) = env::var("LOCALAPPDATA") {
            let winget_pkgs = Path::new(&local_app).join("Microsoft").join("WinGet").join("Packages");
            if winget_pkgs.is_dir() {
                let mut hits = Vec::new();
                scan_dir_shallow(&winget_pkgs, 4, &mut hits);
                for (p, k) in hits {
                    push_unique(k, p, "WinGet");
                }
            }
        }
        // 4. Visual Studio via vswhere.exe + vcvars64.bat
        if let Some(vcvars) = find_vs_vcvars64() {
            push_unique(CompilerKind::MsvcViaVcvars, vcvars, "Visual Studio (vswhere)");
        }
    }

    found
}

#[cfg(windows)]
fn scan_dir_shallow(dir: &Path, depth_left: usize, out: &mut Vec<(String, CompilerKind)>) {
    if depth_left == 0 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            scan_dir_shallow(&p, depth_left - 1, out);
        } else if p.is_file() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
            let path_l = p.to_string_lossy().to_ascii_lowercase();
            if !(path_l.contains("winlibs") || path_l.contains("mingw") || path_l.contains("llvm") || path_l.contains("zig")) {
                continue;
            }
            match name.as_str() {
                "gcc.exe" | "clang.exe" => out.push((p.display().to_string(), CompilerKind::GccLike)),
                "zig.exe" => out.push((p.display().to_string(), CompilerKind::ZigCc)),
                _ => {}
            }
        }
    }
}

fn find_vs_vcvars64() -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let vswhere = Path::new(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe");
    if !vswhere.is_file() {
        return None;
    }
    let out = Command::new(vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let base = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if base.is_empty() {
        return None;
    }
    let vcvars = Path::new(&base)
        .join("VC")
        .join("Auxiliary")
        .join("Build")
        .join("vcvars64.bat");
    if vcvars.is_file() {
        Some(vcvars.display().to_string())
    } else {
        None
    }
}

fn command_exists(name: &str, kind: &CompilerKind) -> bool {
    let args: &[&str] = match kind {
        CompilerKind::ZigCc => &["version"],
        CompilerKind::Tcc => &["-v"],
        CompilerKind::MsvcDirect => &[],
        _ => &["--version"],
    };
    let res = Command::new(name).args(args).output();
    match res {
        Ok(out) => *kind == CompilerKind::Tcc || *kind == CompilerKind::MsvcDirect || out.status.success(),
        Err(_) => false,
    }
}

fn format_msvc_batch_script(vcvars: &str, abs_obj: &Path, abs_out_bin: &Path, abs_c_src: &Path) -> String {
    format!(
        "@echo off\r\ncall \"{vcvars}\" >nul\r\nif errorlevel 1 exit /b %errorlevel%\r\ncl /nologo /std:c11 /O2 \"/Fo{}\" \"/Fe{}\" \"{}\"\r\n",
        abs_obj.display(),
        abs_out_bin.display(),
        abs_c_src.display()
    )
}

fn compile_c_with_probe(probe: &CompilerProbe, c_src: &Path, out_bin: &Path) -> Result<(), String> {
    let abs_c_src = to_abs_path(c_src);
    let abs_out_bin = to_abs_path(out_bin);
    let abs_obj = abs_out_bin.with_extension("obj");
    let mut temp_bat: Option<PathBuf> = None;

    let mut cmd = match probe.kind {
        CompilerKind::GccLike => {
            let mut c = Command::new(&probe.path);
            c.args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Wno-unused-label",
                "-Wno-unused-variable",
                "-o",
            ])
            .arg(&abs_out_bin)
            .arg(&abs_c_src);
            c
        }
        CompilerKind::ZigCc => {
            let mut c = Command::new(&probe.path);
            c.args(["cc", "-std=c11", "-O2", "-Wno-unused-label", "-Wno-unused-variable", "-o"])
                .arg(&abs_out_bin)
                .arg(&abs_c_src);
            c
        }
        CompilerKind::Tcc => {
            let mut c = Command::new(&probe.path);
            c.args(["-std=c11", "-O2", "-o"]).arg(&abs_out_bin).arg(&abs_c_src);
            c
        }
        CompilerKind::MsvcDirect => {
            let mut c = Command::new(&probe.path);
            c.arg("/nologo")
                .arg("/std:c11")
                .arg("/O2")
                .arg(format!("/Fo{}", abs_obj.display()))
                .arg(format!("/Fe{}", abs_out_bin.display()))
                .arg(&abs_c_src);
            c
        }
        CompilerKind::MsvcViaVcvars => {
            let bat_path = abs_out_bin.with_extension("ur_msvc_build.cmd");
            let script = format_msvc_batch_script(&probe.path, &abs_obj, &abs_out_bin, &abs_c_src);
            fs::write(&bat_path, &script)
                .map_err(|e| format!("failed to write temporary MSVC script '{}': {e}", bat_path.display()))?;
            temp_bat = Some(bat_path.clone());
            let mut c = Command::new("cmd");
            c.args(["/D", "/C"]).arg(&bat_path);
            c
        }
    };

    let out = cmd
        .output()
        .map_err(|e| format!("failed to invoke compiler '{}': {e}", probe.path))?;
    let _ = fs::remove_file(&abs_obj);
    if let Some(bat) = temp_bat {
        let _ = fs::remove_file(&bat);
    }
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "C11 compilation failed ({}, status={}):\n{stdout}{stderr}",
            probe.path, out.status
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

    let abs_bin = fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());
    let mut cmd = Command::new(&abs_bin);
    cmd.arg("--json")
        .arg("--max-steps")
        .arg(cfg.max_steps.to_string())
        .arg("--max-frames")
        .arg(cfg.max_frames.to_string());
    if cfg.strict {
        cmd.arg("--strict");
    }
    if cfg.enable_test_trap_mmio {
        cmd.arg("--enable-test-traps");
    }
    if let Some(parent) = abs_bin.parent() {
        if !parent.as_os_str().is_empty() {
            cmd.current_dir(parent);
        }
    }

    let t_aot = Instant::now();
    let out = cmd
        .output()
        .map_err(|e| format!("failed to execute AOT binary {}: {e}", abs_bin.display()))?;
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

    let aot_steps = aot_json
        .get("steps_executed")
        .and_then(|v| v.as_f64())
        .map(|n| n as u64);
    let steps_match = aot_steps == Some(interp.steps_executed);
    if !steps_match {
        mismatches.push(format!(
            "steps_executed mismatch: interp={} aot={:?}",
            interp.steps_executed, aot_steps
        ));
    }

    let aot_exit = aot_json.get("exit_code").and_then(|v| v.as_f64()).map(|n| n as i64);
    let exit_code_match = interp.exit_code == aot_exit;
    if !exit_code_match {
        mismatches.push(format!("exit_code mismatch: interp={:?} aot={:?}", interp.exit_code, aot_exit));
    }

    let aot_halt_reason = aot_json
        .get("halt_reason")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let halt_reason_match = aot_halt_reason.as_deref() == Some(interp.halt_reason.as_str());
    if !halt_reason_match {
        mismatches.push(format!(
            "halt_reason mismatch: interp={:?} aot={:?}",
            interp.halt_reason, aot_halt_reason
        ));
    }

    let aot_stdout = aot_json.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
    let stdout_match = interp.stdout == aot_stdout;
    if !stdout_match {
        mismatches.push(format!("stdout mismatch: interp={:?} aot={:?}", interp.stdout, aot_stdout));
    }

    let mut final_regs_match = true;
    match aot_json.get("final_regs").filter(|v| v.as_object().is_some()) {
        Some(aot_regs) => {
            for (name, iv) in &interp.final_regs {
                match aot_regs.get(name).and_then(|v| v.as_str()) {
                    Some(av) if av == iv => {}
                    Some(av) => {
                        final_regs_match = false;
                        mismatches.push(format!("reg mismatch ({name}): interp={iv} aot={av}"));
                    }
                    None => {
                        final_regs_match = false;
                        mismatches.push(format!("reg missing in AOT ({name}): interp={iv}"));
                    }
                }
            }
        }
        None => {
            final_regs_match = false;
            mismatches.push("final_regs object missing in AOT JSON".to_string());
        }
    }

    let aot_ram_sha = aot_json
        .get("ram_sha256")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let ram_sha_match = aot_ram_sha.as_deref() == Some(interp.ram_sha256.as_str());
    if !ram_sha_match {
        mismatches.push(format!(
            "ram_sha256 mismatch: interp={} aot={:?}",
            interp.ram_sha256, aot_ram_sha
        ));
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

    let interp_audio_sha = interp.audio.as_ref().map(|a| a.pcm_sha256.clone());
    let interp_fifo_a = interp.audio.as_ref().map(|a| a.dma_fifo_a_refills);
    let interp_fifo_b = interp.audio.as_ref().map(|a| a.dma_fifo_b_refills);
    let aot_audio_obj = aot_json.get("audio").filter(|v| v.as_object().is_some());
    let aot_audio_sha = aot_audio_obj
        .and_then(|a| a.get("pcm_sha256"))
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    let aot_fifo_a = aot_audio_obj
        .and_then(|a| a.get("dma_fifo_a_refills"))
        .and_then(|n| n.as_f64())
        .map(|n| n as u64);
    let aot_fifo_b = aot_audio_obj
        .and_then(|a| a.get("dma_fifo_b_refills"))
        .and_then(|n| n.as_f64())
        .map(|n| n as u64);
    let audio_sha_match = interp_audio_sha == aot_audio_sha
        && interp_fifo_a == aot_fifo_a
        && interp_fifo_b == aot_fifo_b;
    if !audio_sha_match {
        mismatches.push(format!(
            "audio mismatch: interp=(sha={:?}, fifo_a={:?}, fifo_b={:?}) aot=(sha={:?}, fifo_a={:?}, fifo_b={:?})",
            interp_audio_sha, interp_fifo_a, interp_fifo_b, aot_audio_sha, aot_fifo_a, aot_fifo_b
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

    let static_cfg_incomplete = aot_halt_reason
        .as_deref()
        .map(|s| s == "no lifted AOT block at target PC")
        .unwrap_or(false);

    Ok(DifferentialResult {
        passed: mismatches.is_empty(),
        interp_ms,
        aot_ms,
        steps_match,
        exit_code_match,
        halt_reason_match,
        stdout_match,
        final_regs_match,
        ram_sha_match,
        fb_sha_match,
        audio_sha_match,
        traps_match,
        trace_steps: None,
        verify_steps: cfg.max_steps,
        interp_steps: interp.steps_executed,
        aot_steps,
        interp_halt_reason: interp.halt_reason,
        aot_halt_reason,
        interp_ram_sha: interp.ram_sha256,
        aot_ram_sha,
        interp_fb_sha,
        aot_fb_sha,
        interp_audio_sha,
        aot_audio_sha,
        static_cfg_incomplete,
        mismatches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msvc_batch_script_uses_call_and_no_escaped_quotes() {
        let bat = format_msvc_batch_script(
            r"D:\VS\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
            Path::new(r"C:\Users\me\moj aot\demo_homebrew_aot.obj"),
            Path::new(r"C:\Users\me\moj aot\demo_homebrew_aot.exe"),
            Path::new(r"C:\Users\me\moj aot\recomp.c"),
        );
        assert!(bat.contains("@echo off\r\n"));
        assert!(bat.contains("call \"D:\\VS\\BuildTools\\VC\\Auxiliary\\Build\\vcvars64.bat\" >nul\r\n"));
        assert!(bat.contains("if errorlevel 1 exit /b %errorlevel%\r\n"));
        assert!(bat.contains(
            "cl /nologo /std:c11 /O2 \"/FoC:\\Users\\me\\moj aot\\demo_homebrew_aot.obj\" \"/FeC:\\Users\\me\\moj aot\\demo_homebrew_aot.exe\" \"C:\\Users\\me\\moj aot\\recomp.c\"\r\n"
        ));
        assert!(!bat.contains("\\\""));
    }
}

