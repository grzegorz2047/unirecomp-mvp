//! Standalone CLI for UniRecomp MVP: inspect, lift, run, recompile, diagnose/review, selftest, and extract-fixtures.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use ur_ai::{
    build_diagnostic_bundle, build_suite_index, request_local_ai_review, CheckStatus,
    DiagnosticInput, ExternalCorrectness, SuiteEntrySummary,
};
use ur_codegen::{
    discover_all_compilers, jit_self_check, maybe_run_embedded_bundle, merge_ir_programs,
    recompile_target, recompile_target_with_program, run_target_jit,
    verify_aot_against_interpreter, RecompileBackend, RecompileOptions,
};
use ur_core::fixtures::{
    extract_all_fixtures, load_demo_crt0_thumb_gba, load_demo_folder, load_demo_homebrew_pkg,
    load_demo_mode3_gba, load_demo_trap_gba,
};
use ur_core::formats::detect::{load_target, LoadedTarget};
use ur_core::json::JsonValue;
use ur_runtime::{
    compare_checkpoint_frame, compare_checkpoint_pc, compare_step_by_step, lift_target_cfg,
    parse_hex_u32, probe_mgba_support, render_diff_framebuffer, run_target, run_target_with_trace,
    GdbRspOracle, LibMgbaOracle, MemoryWatch, OracleBackend, RecordedJsonOracle,
    RecordedOracleData, RunConfig,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    match maybe_run_embedded_bundle() {
        Ok(true) => return,
        Ok(false) => {}
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(err) = dispatch(&args) {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn dispatch(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        print_help();
        return Ok(());
    };
    let rest = &args[1..];
    match cmd {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        "-V" | "--version" | "version" => {
            println!("unirecomp {VERSION}");
            Ok(())
        }
        "doctor" => cmd_doctor(rest),
        "inspect" => cmd_inspect(rest),
        "lift" => cmd_lift(rest),
        "run" => cmd_run(rest),
        "recompile" => cmd_recompile(rest),
        "diagnose" | "review" => cmd_diagnose(rest),
        "compare-mgba" => cmd_compare_mgba(rest),
        "selftest" => cmd_selftest(rest),
        "extract-fixtures" => cmd_extract_fixtures(rest),
        other => Err(format!("unknown command '{other}'. Run `unirecomp --help` for usage.")),
    }
}

fn print_help() {
    println!(
        "unirecomp {VERSION} — Universal multi-format lifting, UniIR AOT C11 / Native x86-64 JIT & local-AI diagnostics

USAGE:
  unirecomp doctor [--json]
  unirecomp inspect <path> [--json]
  unirecomp lift <path> [--max-insns N] [--format text|json]
  unirecomp run <path> [--jit] [--max-steps N] [--max-frames N] [--out-fb out.bmp] [--report report.json] [--trace N] [--strict] [--enable-test-traps] [--abi linux|orbis]
  unirecomp recompile <path> --out-dir <DIR> [--build] [--verify] [--trace-guided] [--trace-steps N] [--backend auto|c11|jit] [--cc <COMPILER>] [--max-insns N] [--max-steps N] [--max-frames N] [--enable-test-traps] [--abi linux|orbis] [--json]
  unirecomp compare-mgba <rom.gba> [--steps N | --checkpoint-pc 0xADDR [--hit N] [--watch-only] [--compare-fb] | --checkpoint-frame N] [--watch 0xADDR:LEN] [--no-full-ram] [--max-steps N] [--max-pixel-diff N] [--max-channel-diff N] [--backend auto|libmgba|gdb|json] [--mgba-bridge PATH] [--gdb HOST:PORT] [--mgba-bin PATH] [--oracle-json PATH] [--oracle-fb PATH] [--save-oracle PATH] [--out-dir DIR] [--json]
  unirecomp diagnose --all --out-dir <DIR> [--with-aot] [--shareable] [--trace-steps N] [--cc <COMPILER>] [--max-insns N] [--max-steps N] [--max-frames N] [--enable-test-traps] [--json]
  unirecomp diagnose <path> [--out-dir <DIR>] [--with-aot] [--shareable] [--trace-steps N] [--cc <COMPILER>] [--max-insns N] [--max-steps N] [--max-frames N] [--enable-test-traps] [--abi linux|orbis] [--mgba-steps N | --mgba-checkpoint-pc 0xADDR | --mgba-checkpoint-frame N] [--mgba-backend auto|libmgba|gdb|json] [--mgba-bridge PATH] [--gdb HOST:PORT] [--oracle-json PATH] [--oracle-fb PATH] [--json]
  unirecomp review <path> [alias for diagnose; also supports --out-bundle, --out-prompt, --endpoint, --model, --api-key, --out-review]
  unirecomp selftest [--out-dir DIR] [--json]
  unirecomp extract-fixtures <DIR>
  (default --max-steps is 20000000)

SUPPORTED INPUTS:
  .gba                 Clean-room / homebrew Game Boy Advance ROM (ARM7TDMI LLE + BIOS HLE)
  .pkg                 Unencrypted PlayStation-style \\x7fCNT container (param.sfo + eboot.bin)
  .elf                 Little-endian ELF64 x86-64 executable (Linux SysV or FreeBSD/Orbis ABI)
  .exe                 Windows PE/COFF header inspection
  <folder>             Directory bundle (auto-detects manifest.json, eboot.bin, *.elf, *.gba, *.pkg, *.exe)"
    );
}

fn cmd_doctor(args: &[String]) -> Result<(), String> {
    let as_json = args.iter().any(|a| a == "--json");
    let jit_res = jit_self_check();
    let jit_ok = jit_res.is_ok();
    let jit_msg = match &jit_res {
        Ok(m) => m.clone(),
        Err(e) => e.clone(),
    };
    let compilers = discover_all_compilers();
    let mgba = probe_mgba_support();
    let default_backend = if !compilers.is_empty() {
        "c11"
    } else if jit_ok {
        "jit (zero-compiler auto-fallback)"
    } else {
        "none"
    };

    if as_json {
        let obj = JsonValue::obj(vec![
            ("version", JsonValue::String(VERSION.to_string())),
            ("os", JsonValue::String(env::consts::OS.to_string())),
            ("arch", JsonValue::String(env::consts::ARCH.to_string())),
            ("jit_available", JsonValue::Bool(jit_ok)),
            ("jit_status", JsonValue::String(jit_msg)),
            (
                "compilers",
                JsonValue::Array(compilers.iter().map(|c| c.to_json()).collect()),
            ),
            ("default_backend", JsonValue::String(default_backend.to_string())),
            (
                "mgba_oracle",
                JsonValue::obj(vec![
                    ("available", JsonValue::Bool(mgba.available)),
                    (
                        "libmgba_bridge",
                        mgba.libmgba_bridge
                            .map(JsonValue::String)
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "mgba_sdl_bin",
                        mgba.mgba_sdl_bin
                            .map(JsonValue::String)
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("detail", JsonValue::String(mgba.detail)),
                ]),
            ),
        ]);
        println!("{}", obj.to_json_pretty());
    } else {
        println!("UniRecomp {VERSION} doctor ({} / {})", env::consts::OS, env::consts::ARCH);
        println!(
            "  Native x86-64 JIT: [{}] {jit_msg}",
            if jit_ok { "OK" } else { "UNAVAILABLE" }
        );
        if compilers.is_empty() {
            println!("  C11 compilers:     none found (checked bundled tcc, PATH, MSYS2/MinGW/LLVM/Zig/WinGet, VS vswhere)");
        } else {
            println!("  C11 compilers ({}):", compilers.len());
            for c in &compilers {
                println!("    - [{}] {} ({})", c.kind.as_str(), c.path, c.source);
            }
        }
        println!(
            "  mGBA oracle:       [{}] {}",
            if mgba.available { "OK" } else { "UNAVAILABLE" },
            mgba.detail
        );
        println!("  Default --build backend: {default_backend}");
    }
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("inspect requires <path>")?;
    let as_json = args.iter().any(|a| a == "--json");
    let target = load_target(Path::new(path)).map_err(|e| e.to_string())?;
    if as_json {
        println!("{}", target.to_json().to_json_pretty());
        return Ok(());
    }
    println!("Source:     {}", target.source_path);
    println!("Kind:       {}", target.kind.as_str());
    println!("SHA-256:    {}", target.primary_sha256);
    if let Some(ep) = &target.entrypoint_vfs_path {
        println!("Entrypoint: {ep}");
    }
    if let Some(abi) = &target.abi_hint {
        println!("ABI hint:   {abi}");
    }
    if let Some(g) = &target.gba {
        println!(
            "GBA:        title='{}' code='{}' maker='{}' fixed=0x{:02x} checksum_ok={} entry=0x{:08x} size={}",
            g.title, g.game_code, g.maker_code, g.fixed_byte, g.checksum_valid, g.entry_branch_target, g.rom_size
        );
    }
    if let Some(p) = &target.pkg {
        println!(
            "PKG:        content_id='{}' entries={} flags=0x{:08x}",
            p.content_id, p.entry_count, p.content_flags
        );
        if let Some(sfo) = &p.sfo {
            println!("param.sfo:");
            for (k, v) in &sfo.entries {
                println!("  {k} = {v:?}");
            }
        }
    }
    if let Some(e) = &target.elf {
        println!(
            "ELF64:      machine='{}' abi='{}' entry=0x{:x} segments={} sections={:?}",
            e.machine_name(), e.os_abi_name(), e.entry_addr, e.segments.len(), e.section_names
        );
    }
    if let Some(p) = &target.pe {
        println!(
            "PE/COFF:    machine='{}' pe32+={} entry_rva=0x{:x} base=0x{:x} sections={:?}",
            p.machine_name(), p.is_pe32_plus, p.entry_rva, p.image_base, p.sections
        );
    }
    println!("VFS ({} files):", target.vfs.len());
    for (p, sz) in target.vfs.list() {
        println!("  {p} ({sz} bytes)");
    }
    for n in &target.notes {
        println!("Note: {n}");
    }
    Ok(())
}

fn cmd_lift(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("lift requires <path>")?;
    let max_insns = parse_flag_value(args, "--max-insns")
        .map(|s| s.parse::<usize>().map_err(|e| format!("invalid --max-insns: {e}")))
        .transpose()?
        .unwrap_or(120);
    let format = parse_flag_value(args, "--format").unwrap_or("text");
    let target = load_target(Path::new(path)).map_err(|e| e.to_string())?;
    let program = lift_target_cfg(&target, max_insns)?;
    if format.eq_ignore_ascii_case("json") {
        println!("{}", program.to_json().to_json_pretty());
    } else {
        print!("{}", program.format_text());
    }
    Ok(())
}

fn cmd_run(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("run requires <path>")?;
    let mut cfg = RunConfig::default();
    if let Some(v) = parse_flag_value(args, "--max-steps") {
        cfg.max_steps = v.parse().map_err(|e| format!("invalid --max-steps: {e}"))?;
    }
    if let Some(v) = parse_flag_value(args, "--max-frames") {
        cfg.max_frames = v.parse().map_err(|e| format!("invalid --max-frames: {e}"))?;
    }
    if let Some(v) = parse_flag_value(args, "--trace") {
        cfg.trace_limit = v.parse().map_err(|e| format!("invalid --trace: {e}"))?;
    }
    if let Some(v) = parse_flag_value(args, "--abi") {
        cfg.abi_override = Some(v.to_string());
    }
    cfg.strict = args.iter().any(|a| a == "--strict");
    cfg.enable_test_trap_mmio = args.iter().any(|a| a == "--enable-test-traps");
    let use_jit = args.iter().any(|a| a == "--jit");

    let target = load_target(Path::new(path)).map_err(|e| e.to_string())?;
    let (report, fb) = if use_jit {
        run_target_jit(&target, &cfg)?
    } else {
        run_target(&target, &cfg)?
    };

    if let Some(fb_path) = parse_flag_value(args, "--out-fb") {
        if let Some(img) = &fb {
            let p = Path::new(fb_path);
            if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("ppm")).unwrap_or(false) {
                img.write_ppm(p).map_err(|e| format!("failed writing PPM: {e}"))?;
            } else {
                img.write_bmp(p).map_err(|e| format!("failed writing BMP: {e}"))?;
            }
            println!("Saved framebuffer -> {}", p.display());
        } else {
            eprintln!("note: target did not render a framebuffer");
        }
    }

    if let Some(rep_path) = parse_flag_value(args, "--report") {
        write_text_file(Path::new(rep_path), &report.to_json().to_json_pretty())?;
        println!("Saved run report -> {rep_path}");
    }

    println!(
        "Mode: {} | Kind: {} | Arch: {} | ABI: {}",
        if use_jit { "native-x86_64-jit" } else { "interpreter" },
        report.target_kind,
        report.arch,
        report.abi
    );
    println!(
        "Steps: {} | Blocks: {} | VBlank frames: {} | VBlankIntrWait: {} | Exit: {:?} ({})",
        report.steps_executed, report.blocks_lifted, report.vblank_frames, report.vblank_intr_wait_calls, report.exit_code, report.halt_reason
    );
    if let Some(sa) = &report.stop_analysis {
        println!("Stop: {} ({}) — {}", sa.category.as_str(), sa.category.label_pl(), sa.summary);
    }
    if !report.stdout.is_empty() {
        print!("Stdout:\n{}", report.stdout);
        if !report.stdout.ends_with('\n') {
            println!();
        }
    }
    if let Some(fbs) = &report.framebuffer {
        println!(
            "Framebuffer: {}x{} | non_black={} | unique_colors={} | sha256={}",
            fbs.width, fbs.height, fbs.non_black_pixels, fbs.unique_colors, fbs.sha256
        );
    }
    if !report.traps.is_empty() {
        println!("Traps ({}):", report.traps.len());
        for t in &report.traps {
            println!(
                "  [{}] @0x{:x} target=0x{:x} ({}) — {}",
                t.kind.as_str(),
                t.guest_pc,
                t.address_or_id,
                t.access,
                t.symbol_hint
            );
        }
    }
    Ok(())
}

fn cmd_recompile(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("recompile requires <path>")?;
    let out_dir = parse_flag_value(args, "--out-dir")
        .map(PathBuf::from)
        .ok_or("recompile requires --out-dir <DIR>")?;
    let verify = args.iter().any(|a| a == "--verify");
    let build = verify || args.iter().any(|a| a == "--build");
    let as_json = args.iter().any(|a| a == "--json");

    let backend = match parse_flag_value(args, "--backend").unwrap_or("auto") {
        "auto" => RecompileBackend::Auto,
        "c11" => RecompileBackend::C11,
        "jit" | "native-jit" => RecompileBackend::NativeJit,
        other => return Err(format!("invalid --backend '{other}' (expected auto, c11, or jit)")),
    };

    let trace_guided = args.iter().any(|a| a == "--trace-guided");
    let user_trace_steps = parse_flag_value(args, "--trace-steps")
        .map(|s| s.parse::<u64>().map_err(|e| format!("invalid --trace-steps: {e}")))
        .transpose()?;
    let user_max_insns = parse_flag_value(args, "--max-insns")
        .map(|s| s.parse::<usize>().map_err(|e| format!("invalid --max-insns: {e}")))
        .transpose()?;
    let max_insns = user_max_insns.unwrap_or(if trace_guided { 25_000 } else { 2000 });
    let cc = parse_flag_value(args, "--cc").map(|s| s.to_string());
    let abi_override = parse_flag_value(args, "--abi").map(|s| s.to_string());

    let mut run_cfg = RunConfig::default();
    if let Some(v) = parse_flag_value(args, "--max-steps") {
        run_cfg.max_steps = v.parse().map_err(|e| format!("invalid --max-steps: {e}"))?;
    }
    if let Some(v) = parse_flag_value(args, "--max-frames") {
        run_cfg.max_frames = v.parse().map_err(|e| format!("invalid --max-frames: {e}"))?;
    }
    run_cfg.abi_override = abi_override.clone();
    run_cfg.enable_test_trap_mmio = args.iter().any(|a| a == "--enable-test-traps");
    let eff_trace_steps = user_trace_steps.unwrap_or(run_cfg.max_steps);

    let target = load_target(Path::new(path)).map_err(|e| e.to_string())?;
    let opts = RecompileOptions {
        out_dir,
        max_insns,
        build,
        backend,
        cc,
        abi_override,
        trace_guided,
        trace_max_steps: Some(eff_trace_steps),
        trace_max_frames: Some(run_cfg.max_frames),
        ..RecompileOptions::default()
    };
    let result = recompile_target(&target, &opts)?;

    let diff = if verify {
        let bin = result
            .binary_path
            .as_deref()
            .ok_or("verification requested but no AOT binary was produced")?;
        let mut d = verify_aot_against_interpreter(&target, bin, &run_cfg)?;
        d.trace_steps = if trace_guided {
            Some(eff_trace_steps)
        } else {
            None
        };
        Some(d)
    } else {
        None
    };

    if as_json {
        let payload = JsonValue::obj(vec![
            ("recompile", result.to_json()),
            (
                "differential_verify",
                diff.as_ref().map(|d| d.to_json()).unwrap_or(JsonValue::Null),
            ),
        ]);
        println!("{}", payload.to_json_pretty());
    } else {
        println!(
            "AOT C11 emitted: {} ({} blocks, {} insns, {} unimpl)",
            result.c_source_path.display(),
            result.blocks_emitted,
            result.insns_emitted,
            result.unimplemented_emitted
        );
        println!("Runtime header:  {}", result.header_path.display());
        println!("Manifest:        {}", result.manifest_path.display());
        if let (Some(bin), Some(back), Some(cc_name), Some(ms)) = (
            &result.binary_path,
            &result.backend_used,
            &result.compiler_used,
            result.compile_ms,
        ) {
            println!("Backend:         {back}");
            println!("Native binary:   {} (via {cc_name} in {ms} ms)", bin.display());
            if back.contains("auto-fallback") {
                println!("Note:            No C11 compiler detected; built standalone native x86-64 JIT executable instead. Run `unirecomp doctor` for details.");
            }
        }
        if let Some(d) = &diff {
            let trace_label = match d.trace_steps {
                Some(ts) => format!("trace={ts}/verify={} ", d.verify_steps),
                None => format!("verify={} ", d.verify_steps),
            };
            println!(
                "Differential verify: [{}] {trace_label}interp={} ms vs target={} ms | steps={} exit={} halt={} stdout={} regs={} ram={} fb_sha={} audio_sha={} traps={}",
                if d.passed { "PASS" } else { "FAIL" },
                d.interp_ms,
                d.aot_ms,
                d.steps_match,
                d.exit_code_match,
                d.halt_reason_match,
                d.stdout_match,
                d.final_regs_match,
                d.ram_sha_match,
                d.fb_sha_match,
                d.audio_sha_match,
                d.traps_match
            );
            if let Some(sha) = &d.aot_fb_sha {
                println!("  FB SHA-256:    {sha}");
            }
            if let Some(sha) = &d.aot_ram_sha {
                println!("  RAM SHA-256:   {sha}");
            }
            for m in &d.mismatches {
                println!("  MISMATCH:      {m}");
            }
        }
    }

    if let Some(d) = diff {
        if !d.passed {
            return Err("AOT vs interpreter differential verification failed".into());
        }
    }
    Ok(())
}

#[derive(Clone, Default)]
struct MgbaDiagOpts {
    steps: Option<u64>,
    checkpoint_pc: Option<u32>,
    checkpoint_frame: Option<u32>,
    backend: Option<String>,
    bridge: Option<PathBuf>,
    gdb: Option<String>,
    oracle_json: Option<PathBuf>,
    oracle_fb: Option<PathBuf>,
}

impl MgbaDiagOpts {
    fn is_enabled(&self) -> bool {
        self.steps.is_some() || self.checkpoint_pc.is_some() || self.checkpoint_frame.is_some()
    }
}

struct DiagnoseOpts {
    ir_max_insns: usize,
    aot_max_insns: usize,
    with_aot: bool,
    shareable: bool,
    trace_steps: Option<u64>,
    cc: Option<String>,
    run_cfg: RunConfig,
    mgba: MgbaDiagOpts,
    as_json: bool,
}

struct DiagnosedTarget {
    bundle: ur_ai::ReviewBundle,
    steps: Option<u64>,
    traps: usize,
    fb_sha: Option<String>,
    has_fb: bool,
    has_aot_c: bool,
}

fn cmd_diagnose(args: &[String]) -> Result<(), String> {
    let run_all = args.iter().any(|a| a == "--all");
    let with_aot = args.iter().any(|a| a == "--with-aot");
    let shareable = args.iter().any(|a| a == "--shareable");
    let as_json = args.iter().any(|a| a == "--json");
    let out_dir = parse_flag_value(args, "--out-dir").map(PathBuf::from);
    let cc = parse_flag_value(args, "--cc").map(|s| s.to_string());
    let trace_steps = parse_flag_value(args, "--trace-steps")
        .map(|s| s.parse::<u64>().map_err(|e| format!("invalid --trace-steps: {e}")))
        .transpose()?;
    let user_max_insns = parse_flag_value(args, "--max-insns")
        .map(|s| s.parse::<usize>().map_err(|e| format!("invalid --max-insns: {e}")))
        .transpose()?;

    let mut run_cfg = RunConfig::default();
    if let Some(v) = parse_flag_value(args, "--max-steps") {
        run_cfg.max_steps = v.parse().map_err(|e| format!("invalid --max-steps: {e}"))?;
    }
    if let Some(v) = parse_flag_value(args, "--max-frames") {
        run_cfg.max_frames = v.parse().map_err(|e| format!("invalid --max-frames: {e}"))?;
    }
    if let Some(v) = parse_flag_value(args, "--trace") {
        run_cfg.trace_limit = v.parse().map_err(|e| format!("invalid --trace: {e}"))?;
    }
    if let Some(v) = parse_flag_value(args, "--abi") {
        run_cfg.abi_override = Some(v.to_string());
    }
    run_cfg.enable_test_trap_mmio = args.iter().any(|a| a == "--enable-test-traps");

    let mgba = MgbaDiagOpts {
        steps: parse_flag_value(args, "--mgba-steps")
            .map(|s| s.parse::<u64>().map_err(|e| format!("invalid --mgba-steps: {e}")))
            .transpose()?,
        checkpoint_pc: parse_flag_value(args, "--mgba-checkpoint-pc")
            .map(parse_hex_u32)
            .transpose()?,
        checkpoint_frame: parse_flag_value(args, "--mgba-checkpoint-frame")
            .map(|s| s.parse::<u32>().map_err(|e| format!("invalid --mgba-checkpoint-frame: {e}")))
            .transpose()?,
        backend: parse_flag_value(args, "--mgba-backend").map(|s| s.to_string()),
        bridge: parse_flag_value(args, "--mgba-bridge").map(PathBuf::from),
        gdb: parse_flag_value(args, "--gdb").map(|s| s.to_string()),
        oracle_json: parse_flag_value(args, "--oracle-json").map(PathBuf::from),
        oracle_fb: parse_flag_value(args, "--oracle-fb").map(PathBuf::from),
    };

    let opts = DiagnoseOpts {
        ir_max_insns: user_max_insns.unwrap_or(200),
        aot_max_insns: user_max_insns.unwrap_or(2000),
        with_aot,
        shareable,
        trace_steps,
        cc,
        run_cfg,
        mgba,
        as_json,
    };

    if run_all {
        let out_dir = out_dir.ok_or("diagnose --all requires --out-dir <DIR>")?;
        fs::create_dir_all(&out_dir)
            .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

        let jit_res = jit_self_check();
        let jit_ok = jit_res.is_ok();
        let jit_msg = match &jit_res {
            Ok(m) => m.clone(),
            Err(e) => e.clone(),
        };
        let compilers = discover_all_compilers();

        let fixtures: Vec<(&str, &str, LoadedTarget)> = vec![
            (
                "demo_mode3",
                "demo_mode3.gba",
                load_demo_mode3_gba().map_err(|e| e.to_string())?,
            ),
            (
                "demo_trap",
                "demo_trap.gba",
                load_demo_trap_gba().map_err(|e| e.to_string())?,
            ),
            (
                "demo_crt0_thumb",
                "demo_crt0_thumb.gba",
                load_demo_crt0_thumb_gba().map_err(|e| e.to_string())?,
            ),
            (
                "demo_homebrew",
                "demo_homebrew.pkg",
                load_demo_homebrew_pkg().map_err(|e| e.to_string())?,
            ),
            (
                "demo_folder",
                "demo_folder",
                load_demo_folder().map_err(|e| e.to_string())?,
            ),
        ];

        let mut entries = Vec::with_capacity(fixtures.len());
        let mut any_fail = false;

        for (id, label, target) in &fixtures {
            let sub_dir = out_dir.join(id);
            let mut target_run_cfg = opts.run_cfg.clone();
            if *id == "demo_trap" {
                target_run_cfg.enable_test_trap_mmio = true;
            }
            let target_opts = DiagnoseOpts {
                ir_max_insns: opts.ir_max_insns,
                aot_max_insns: opts.aot_max_insns,
                with_aot: opts.with_aot,
                shareable: opts.shareable,
                trace_steps: opts.trace_steps,
                cc: opts.cc.clone(),
                run_cfg: target_run_cfg,
                mgba: opts.mgba.clone(),
                as_json: opts.as_json,
            };
            let res = diagnose_one_target(target, label, Some(&sub_dir), &target_opts)?;
            if res.bundle.overall_status == CheckStatus::Fail {
                any_fail = true;
            }
            entries.push(SuiteEntrySummary {
                id: (*id).to_string(),
                label: (*label).to_string(),
                target_kind: target.kind.as_str().to_string(),
                overall_status: res.bundle.overall_status,
                report_rel_path: format!("{id}/REPORT.md"),
                bundle_rel_path: format!("{id}/diagnostic_bundle.json"),
                fb_rel_path: res.has_fb.then(|| format!("{id}/framebuffer.bmp")),
                aot_c_rel_path: res.has_aot_c.then(|| format!("{id}/aot/recomp.c")),
                checks: res.bundle.checks,
                steps: res.steps,
                traps: res.traps,
                fb_sha: res.fb_sha,
            });
        }

        let (index_md, index_json) = build_suite_index(
            VERSION,
            env::consts::OS,
            env::consts::ARCH,
            jit_ok,
            &jit_msg,
            &compilers,
            &entries,
            opts.shareable,
        );
        let index_path = out_dir.join("INDEX.md");
        let summary_path = out_dir.join("summary.json");
        write_text_file(&index_path, &index_md)?;
        write_text_file(&summary_path, &index_json.to_json_pretty())?;

        if opts.as_json {
            println!("{}", index_json.to_json_pretty());
        } else {
            println!(
                "UniRecomp {VERSION} diagnostic pack ({} / {})",
                env::consts::OS,
                env::consts::ARCH
            );
            for e in &entries {
                let steps = e
                    .steps
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "n/a".into());
                let sha = e
                    .fb_sha
                    .as_deref()
                    .map(|s| if s.len() > 12 { &s[..12] } else { s })
                    .unwrap_or("-");
                println!(
                    "  [{}] {:<18} kind={:<14} steps={:<7} traps={} fb={}",
                    e.overall_status.as_str(),
                    e.label,
                    e.target_kind,
                    steps,
                    e.traps,
                    sha
                );
            }
            println!("Saved pack index -> {}", index_path.display());
            println!("Open {} in your local AI session", index_path.display());
        }

        if any_fail {
            return Err("one or more diagnostic targets reported FAIL".into());
        }
        return Ok(());
    }

    let path = args.first().ok_or("diagnose requires <path> or --all")?;
    let target = load_target(Path::new(path)).map_err(|e| e.to_string())?;
    let label = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    let diag = diagnose_one_target(&target, label, out_dir.as_deref(), &opts)?;

    let out_bundle = parse_flag_value(args, "--out-bundle");
    let out_prompt = parse_flag_value(args, "--out-prompt");
    let endpoint = parse_flag_value(args, "--endpoint");
    let out_review = parse_flag_value(args, "--out-review");

    if let Some(p) = out_bundle {
        write_text_file(Path::new(p), &diag.bundle.json.to_json_pretty())?;
        println!("Saved review bundle -> {p}");
    }
    if let Some(p) = out_prompt {
        write_text_file(Path::new(p), &diag.bundle.prompt_md)?;
        println!("Saved review prompt -> {p}");
    }

    if let Some(endpoint_url) = endpoint {
        let model =
            parse_flag_value(args, "--model").ok_or("--endpoint requires --model <name>")?;
        let api_key = parse_flag_value(args, "--api-key");
        println!("Querying local AI endpoint {endpoint_url} (model={model})...");
        let response =
            request_local_ai_review(endpoint_url, model, api_key, &diag.bundle.prompt_md)?;
        if let Some(out_rev) = out_review {
            write_text_file(Path::new(out_rev), &response)?;
            println!("Saved AI review -> {out_rev}");
        } else if let Some(ref d) = out_dir {
            let p = d.join("ai_review.md");
            write_text_file(&p, &response)?;
            println!("Saved AI review -> {}", p.display());
        } else {
            println!("\n--- AI Review Response ---\n{response}");
        }
        return Ok(());
    }

    if opts.as_json {
        println!("{}", diag.bundle.json.to_json_pretty());
    } else if out_dir.is_some() || out_bundle.is_some() || out_prompt.is_some() {
        print_target_scorecard(label, &diag.bundle);
        if let Some(ref d) = out_dir {
            let rep = d.join("REPORT.md");
            println!("Saved diagnostic report -> {}", rep.display());
            println!("Open {} in your local AI session", rep.display());
        }
    } else {
        print!("{}", diag.bundle.prompt_md);
    }

    Ok(())
}

fn diagnose_one_target(
    target: &LoadedTarget,
    label: &str,
    out_dir: Option<&Path>,
    opts: &DiagnoseOpts,
) -> Result<DiagnosedTarget, String> {
    let ir = lift_target_cfg(target, opts.ir_max_insns).ok();
    let diag_run_cfg = RunConfig {
        capture_frame_snapshots: true,
        ..opts.run_cfg.clone()
    };
    let (interp_report, interp_error, fb, frame_snapshots, _full_trace_prog) =
        match ur_runtime::run_target_diagnostic(target, &diag_run_cfg) {
            Ok(out) => (
                Some(out.report),
                None,
                out.framebuffer,
                out.frame_snapshots,
                Some(out.trace_program),
            ),
            Err(e) => (None, Some(e), None, Vec::new(), None),
        };
    let (jit_report, jit_error) = if interp_report.is_some() {
        match run_target_jit(target, &opts.run_cfg) {
            Ok((r, _)) => (Some(r), None),
            Err(e) => (None, Some(e)),
        }
    } else {
        (None, None)
    };

    let mut aot_result = None;
    let mut aot_diff = None;
    let mut aot_error = None;
    let mut temp_aot_dir: Option<PathBuf> = None;

    if opts.with_aot {
        if let Some(ref ir_rep) = interp_report {
            let aot_dir = if !opts.shareable {
                if let Some(d) = out_dir {
                    d.join("aot")
                } else {
                    let safe: String = label
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
                        .collect();
                    let tmp = env::temp_dir().join(format!("unirecomp_diag_aot_{}_{safe}", process::id()));
                    temp_aot_dir = Some(tmp.clone());
                    tmp
                }
            } else {
                let safe: String = label
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
                    .collect();
                let tmp = env::temp_dir().join(format!("unirecomp_diag_aot_{}_{safe}", process::id()));
                temp_aot_dir = Some(tmp.clone());
                tmp
            };
            // Record trace for N steps and verify AOT on >= 2N steps so missing blocks beyond the trace surface.
            let trace_steps = opts.trace_steps.unwrap_or_else(|| {
                if ir_rep.steps_executed >= 2 {
                    ir_rep.steps_executed / 2
                } else {
                    ir_rep.steps_executed
                }
            });
            let verify_steps = opts.run_cfg.max_steps.max(trace_steps.saturating_mul(2));
            let trace_cfg = RunConfig {
                max_steps: trace_steps,
                ..opts.run_cfg.clone()
            };
            let verify_cfg = RunConfig {
                max_steps: verify_steps,
                ..opts.run_cfg.clone()
            };
            let rec_opts = RecompileOptions {
                out_dir: aot_dir,
                max_insns: opts.aot_max_insns,
                build: true,
                backend: RecompileBackend::Auto,
                cc: opts.cc.clone(),
                abi_override: opts.run_cfg.abi_override.clone(),
                trace_guided: true,
                trace_max_steps: Some(trace_steps),
                trace_max_frames: Some(opts.run_cfg.max_frames),
                ..RecompileOptions::default()
            };
            let rec_res = match run_target_with_trace(target, &trace_cfg) {
                Ok((_, _, aot_trace_prog)) => match lift_target_cfg(target, opts.aot_max_insns) {
                    Ok(sp) => {
                        let merged = merge_ir_programs(sp, aot_trace_prog, opts.aot_max_insns.max(25_000));
                        recompile_target_with_program(target, &merged, &rec_opts)
                    }
                    Err(_) => recompile_target_with_program(target, &aot_trace_prog, &rec_opts),
                },
                Err(e) => Err(e),
            };
            match rec_res {
                Ok(res) => {
                    if let Some(bin) = res.binary_path.as_deref() {
                        match verify_aot_against_interpreter(target, bin, &verify_cfg) {
                            Ok(mut diff) => {
                                diff.trace_steps = Some(trace_steps);
                                aot_diff = Some(diff);
                            }
                            Err(e) => aot_error = Some(e),
                        }
                    }
                    aot_result = Some(res);
                }
                Err(e) => aot_error = Some(e),
            }
        }
    }

    let correctness = if opts.mgba.is_enabled() && target.gba.is_some() {
        target.entrypoint_bytes().map(|rom| run_diagnose_mgba_check(rom, &opts.mgba, opts.run_cfg.max_steps))
    } else {
        None
    };

    let bundle = build_diagnostic_bundle(&DiagnosticInput {
        target,
        ir: ir.as_ref(),
        interp_report: interp_report.as_ref(),
        interp_error: interp_error.as_deref(),
        jit_report: jit_report.as_ref(),
        jit_error: jit_error.as_deref(),
        aot_result: aot_result.as_ref(),
        aot_diff: aot_diff.as_ref(),
        aot_error: aot_error.as_deref(),
        framebuffer: fb.as_ref(),
        shareable: opts.shareable,
        correctness: correctness.as_ref(),
    });

    if let Some(d) = out_dir {
        fs::create_dir_all(d).map_err(|e| format!("failed to create {}: {e}", d.display()))?;
        write_text_file(&d.join("REPORT.md"), &bundle.prompt_md)?;
        write_text_file(&d.join("diagnostic_bundle.json"), &bundle.json.to_json_pretty())?;
        if !opts.shareable {
            if let Some(ref prog) = ir {
                write_text_file(&d.join("lifted_ir.txt"), &prog.format_text())?;
            }
            if let Some(ref img) = fb {
                img.write_bmp(&d.join("framebuffer.bmp"))
                    .map_err(|e| format!("failed writing BMP: {e}"))?;
            }
            if !frame_snapshots.is_empty() {
                let frames_dir = d.join("frames");
                fs::create_dir_all(&frames_dir)
                    .map_err(|e| format!("failed to create {}: {e}", frames_dir.display()))?;
                for (cp, snap_img) in frame_snapshots.iter().take(6) {
                    let fname = format!("frame_{:04}_step_{}.bmp", cp.vblank_frame, cp.step);
                    snap_img
                        .write_bmp(&frames_dir.join(fname))
                        .map_err(|e| format!("failed writing frame checkpoint BMP: {e}"))?;
                }
            }
        }
    }

    if let Some(tmp) = temp_aot_dir {
        let _ = fs::remove_dir_all(tmp);
    }

    Ok(DiagnosedTarget {
        steps: interp_report.as_ref().map(|r| r.steps_executed),
        traps: interp_report.as_ref().map(|r| r.traps.len()).unwrap_or(0),
        fb_sha: interp_report
            .as_ref()
            .and_then(|r| r.framebuffer.as_ref().map(|f| f.sha256.clone())),
        has_fb: !opts.shareable && fb.is_some(),
        has_aot_c: !opts.shareable && aot_result.is_some() && out_dir.is_some(),
        bundle,
    })
}

fn print_target_scorecard(label: &str, bundle: &ur_ai::ReviewBundle) {
    println!("UniRecomp {VERSION} diagnostic: {label} [{}]", bundle.overall_status.as_str());
    for c in &bundle.checks {
        println!("  [{}] {:<20} — {}", c.status.as_str(), c.name, c.detail);
    }
}

fn cmd_extract_fixtures(args: &[String]) -> Result<(), String> {
    let dir = args.first().ok_or("extract-fixtures requires <DIR>")?;
    let written = extract_all_fixtures(Path::new(dir)).map_err(|e| e.to_string())?;
    println!("Extracted {} clean-room fixture files:", written.len());
    for p in written {
        println!("  {p}");
    }
    Ok(())
}

fn cmd_selftest(args: &[String]) -> Result<(), String> {
    let as_json = args.iter().any(|a| a == "--json");
    let out_dir = parse_flag_value(args, "--out-dir").map(PathBuf::from);
    if let Some(ref d) = out_dir {
        fs::create_dir_all(d).map_err(|e| format!("failed to create {}: {e}", d.display()))?;
    }

    let mut checks = Vec::new();
    let mut all_ok = true;

    // 1. GBA Mode 3
    let gba = load_demo_mode3_gba().map_err(|e| e.to_string())?;
    let (rep1, fb1) = run_target(&gba, &RunConfig::default())?;
    let fb1_ok = fb1
        .as_ref()
        .map(|f| f.width == 240 && f.height == 160 && f.non_black_pixel_count() > 30_000 && f.unique_color_count() > 50)
        .unwrap_or(false);
    let ok1 = gba.gba.as_ref().map(|h| h.checksum_valid).unwrap_or(false) && rep1.traps.is_empty() && fb1_ok;
    if let (Some(ref d), Some(ref img)) = (&out_dir, &fb1) {
        img.write_bmp(&d.join("demo_mode3.bmp")).map_err(|e| e.to_string())?;
    }
    all_ok &= ok1;
    checks.push(check_entry(
        "demo_mode3.gba",
        ok1,
        format!(
            "steps={} frames={} traps={} fb_sha={}",
            rep1.steps_executed,
            rep1.frames_rendered,
            rep1.traps.len(),
            rep1.framebuffer.as_ref().map(|f| f.sha256.as_str()).unwrap_or("none")
        ),
    ));

    // 2. GBA Trap demo (synthetic test-only registers & SWI)
    let trap_gba = load_demo_trap_gba().map_err(|e| e.to_string())?;
    let trap_cfg = RunConfig {
        enable_test_trap_mmio: true,
        ..RunConfig::default()
    };
    let (rep2, fb2) = run_target(&trap_gba, &trap_cfg)?;
    let has_t0 = rep2.traps.iter().any(|t| t.address_or_id == 0x0400_03F0);
    let has_t1 = rep2.traps.iter().any(|t| t.address_or_id == 0x0400_03F4);
    let has_swi = rep2.traps.iter().any(|t| t.address_or_id == 0xFE);
    let ok2 = has_t0 && has_t1 && has_swi;
    if let (Some(ref d), Some(ref img)) = (&out_dir, &fb2) {
        img.write_bmp(&d.join("demo_trap.bmp")).map_err(|e| e.to_string())?;
    }
    all_ok &= ok2;
    checks.push(check_entry(
        "demo_trap.gba",
        ok2,
        format!("traps={} test_trap_0={has_t0} test_trap_1={has_t1} swi_fe={has_swi}", rep2.traps.len()),
    ));

    // 3. Unencrypted PKG (Orbis-ABI x86-64 eboot.bin)
    let pkg = load_demo_homebrew_pkg().map_err(|e| e.to_string())?;
    let title_ok = pkg
        .pkg
        .as_ref()
        .and_then(|p| p.sfo.as_ref())
        .and_then(|s| s.entries.get("TITLE_ID"))
        .and_then(|v| v.as_str())
        == Some("UNIR00001");
    let (rep3, fb3) = run_target(&pkg, &RunConfig::default())?;
    let has_sc532 = rep3.traps.iter().any(|t| t.address_or_id == 532);
    let ok3 = title_ok
        && rep3.exit_code == Some(0)
        && rep3.stdout == "UniRecomp Orbis-HLE eboot online\n"
        && fb3.is_some()
        && has_sc532;
    if let (Some(ref d), Some(ref img)) = (&out_dir, &fb3) {
        img.write_bmp(&d.join("demo_homebrew.bmp")).map_err(|e| e.to_string())?;
    }
    all_ok &= ok3;
    checks.push(check_entry(
        "demo_homebrew.pkg",
        ok3,
        format!(
            "title_ok={title_ok} exit={:?} syscall_532_trap={has_sc532} fb_sha={}",
            rep3.exit_code,
            rep3.framebuffer.as_ref().map(|f| f.sha256.as_str()).unwrap_or("none")
        ),
    ));

    // 4. Folder bundle (Linux SysV ELF)
    let folder = load_demo_folder().map_err(|e| e.to_string())?;
    let (rep4, _) = run_target(&folder, &RunConfig::default())?;
    let ok4 = rep4.exit_code == Some(0)
        && rep4.stdout == "UniRecomp Linux-ELF folder payload OK\n"
        && rep4.traps.is_empty();
    all_ok &= ok4;
    checks.push(check_entry(
        "demo_folder",
        ok4,
        format!("exit={:?} traps={} stdout={:?}", rep4.exit_code, rep4.traps.len(), rep4.stdout.trim()),
    ));

    // 5. GBA ARMv4T crt0 + Thumb + Mode 0 + OBJ + LZ77 + VBlank IRQ
    let crt0 = load_demo_crt0_thumb_gba().map_err(|e| e.to_string())?;
    let (rep5, fb5) = run_target(&crt0, &RunConfig::default())?;
    let irq_ok = rep5.events.iter().any(|e| e.kind == "irq");
    let fb5_ok = fb5
        .as_ref()
        .map(|f| f.width == 240 && f.height == 160 && f.non_black_pixel_count() > 30_000 && f.unique_color_count() >= 4)
        .unwrap_or(false);
    let ok5 = crt0.gba.as_ref().map(|h| h.checksum_valid).unwrap_or(false)
        && rep5.traps.is_empty()
        && irq_ok
        && fb5_ok;
    if let (Some(ref d), Some(ref img)) = (&out_dir, &fb5) {
        img.write_bmp(&d.join("demo_crt0_thumb.bmp")).map_err(|e| e.to_string())?;
    }
    all_ok &= ok5;
    checks.push(check_entry(
        "demo_crt0_thumb.gba",
        ok5,
        format!(
            "steps={} frames={} irq={irq_ok} traps={} fb_sha={}",
            rep5.steps_executed,
            rep5.frames_rendered,
            rep5.traps.len(),
            rep5.framebuffer.as_ref().map(|f| f.sha256.as_str()).unwrap_or("none")
        ),
    ));

    if as_json {
        let out = JsonValue::obj(vec![
            ("version", JsonValue::String(VERSION.to_string())),
            ("all_passed", JsonValue::Bool(all_ok)),
            ("checks", JsonValue::Array(checks)),
        ]);
        println!("{}", out.to_json_pretty());
    } else {
        println!("UniRecomp {VERSION} selftest:");
        for c in &checks {
            let name = c.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let pass = c.get("passed").and_then(|x| x.as_bool()).unwrap_or(false);
            let detail = c.get("detail").and_then(|x| x.as_str()).unwrap_or("");
            println!("  [{}] {name} — {detail}", if pass { "PASS" } else { "FAIL" });
        }
    }

    if !all_ok {
        return Err("one or more selftest checks failed".into());
    }
    Ok(())
}

fn check_entry(name: &str, passed: bool, detail: String) -> JsonValue {
    JsonValue::obj(vec![
        ("name", JsonValue::String(name.to_string())),
        ("passed", JsonValue::Bool(passed)),
        ("detail", JsonValue::String(detail)),
    ])
}

fn open_mgba_oracle(
    rom: &[u8],
    backend: &str,
    bridge: Option<&Path>,
    gdb: Option<&str>,
    mgba_bin: Option<&Path>,
    oracle_json: Option<&Path>,
    oracle_fb: Option<&Path>,
) -> Result<Box<dyn OracleBackend>, String> {
    let chosen = if backend.eq_ignore_ascii_case("auto") {
        if oracle_json.is_some() {
            "json"
        } else if gdb.is_some() {
            "gdb"
        } else {
            "libmgba"
        }
    } else {
        backend
    };

    match chosen.to_ascii_lowercase().as_str() {
        "json" => {
            let jp = oracle_json.ok_or("--backend json requires --oracle-json <path>")?;
            Ok(Box::new(RecordedJsonOracle::from_files(jp, oracle_fb)?))
        }
        "gdb" => {
            if let Some(addr) = gdb {
                Ok(Box::new(GdbRspOracle::connect(addr)?))
            } else {
                Ok(Box::new(GdbRspOracle::spawn_mgba_sdl(rom, mgba_bin)?))
            }
        }
        "libmgba" => Ok(Box::new(LibMgbaOracle::spawn(rom, bridge)?)),
        other => Err(format!("unknown mGBA backend '{other}' (expected auto|libmgba|gdb|json)")),
    }
}

fn run_diagnose_mgba_check(rom: &[u8], opts: &MgbaDiagOpts, max_steps: u64) -> ExternalCorrectness {
    let backend = opts.backend.as_deref().unwrap_or("auto");
    let mut oracle = match open_mgba_oracle(
        rom,
        backend,
        opts.bridge.as_deref(),
        opts.gdb.as_deref(),
        None,
        opts.oracle_json.as_deref(),
        opts.oracle_fb.as_deref(),
    ) {
        Ok(o) => o,
        Err(e) => {
            return ExternalCorrectness {
                status: CheckStatus::NotChecked,
                oracle: None,
                detail: format!("correctness: NOT CHECKED (failed to start mGBA oracle: {e})"),
            };
        }
    };
    let ora_name = oracle.oracle_name();
    if let Some(steps) = opts.steps {
        return match compare_step_by_step(rom, oracle.as_mut(), steps, &[], true, None) {
            Ok(rep) => ExternalCorrectness {
                status: if rep.passed { CheckStatus::Pass } else { CheckStatus::Fail },
                oracle: Some(ora_name.clone()),
                detail: if rep.passed {
                    format!("mGBA step-by-step PASS ({} instructions, full RAM={})", rep.steps_compared, rep.full_ram_checked)
                } else {
                    let s = rep.first_mismatch.as_ref().map(|m| m.step).unwrap_or(0);
                    let pc = rep.first_mismatch.as_ref().map(|m| m.exec_pc).unwrap_or(0);
                    format!("mGBA step-by-step FAIL at step {s} (pc=0x{pc:08x})")
                },
            },
            Err(e) => ExternalCorrectness {
                status: CheckStatus::Fail,
                oracle: Some(ora_name),
                detail: format!("mGBA step-by-step error: {e}"),
            },
        };
    }
    if let Some(pc) = opts.checkpoint_pc {
        return match compare_checkpoint_pc(rom, oracle.as_mut(), pc, 1, max_steps, &[], false, false, 0, 0) {
            Ok(rep) => ExternalCorrectness {
                status: if rep.passed { CheckStatus::Pass } else { CheckStatus::Fail },
                oracle: Some(ora_name.clone()),
                detail: if rep.passed {
                    format!("mGBA PC checkpoint 0x{pc:08x} PASS (regs + RAM match)")
                } else {
                    format!(
                        "mGBA PC checkpoint 0x{pc:08x} FAIL (regs_diff={}, cpsr_diff={}, ram_diff={})",
                        rep.reg_diffs.len(),
                        rep.cpsr_diff.is_some(),
                        rep.mem_region_diffs.join(",")
                    )
                },
            },
            Err(e) => ExternalCorrectness {
                status: CheckStatus::Fail,
                oracle: Some(ora_name),
                detail: format!("mGBA PC checkpoint error: {e}"),
            },
        };
    }
    let frame = opts.checkpoint_frame.unwrap_or(1);
    match compare_checkpoint_frame(rom, oracle.as_mut(), frame, max_steps, &[], 0, 0) {
        Ok(rep) => {
            let (diff_px, max_ch) = rep
                .framebuffer_diff
                .as_ref()
                .map(|d| (d.differing_pixels, d.max_channel_diff))
                .unwrap_or((usize::MAX, 255));
            ExternalCorrectness {
                status: if rep.passed { CheckStatus::Pass } else { CheckStatus::Fail },
                oracle: Some(ora_name),
                detail: if rep.passed {
                    format!("mGBA scene frame {frame} PASS (0 differing pixels, max channel diff 0)")
                } else {
                    format!("mGBA scene frame {frame} FAIL ({diff_px} differing pixels, max channel diff {max_ch})")
                },
            }
        }
        Err(e) => ExternalCorrectness {
            status: CheckStatus::Fail,
            oracle: Some(ora_name),
            detail: format!("mGBA scene frame {frame} error: {e}"),
        },
    }
}

fn save_recorded_oracle(path: &Path, data: &RecordedOracleData, fb: Option<&ur_core::image::Framebuffer>) -> Result<(), String> {
    write_text_file(path, &data.to_json().to_json_pretty())?;
    if let Some(img) = fb {
        let fb_name = format!(
            "{}_fb.bmp",
            path.file_stem().and_then(|s| s.to_str()).unwrap_or("oracle")
        );
        let fb_path = path.parent().unwrap_or_else(|| Path::new(".")).join(fb_name);
        img.write_bmp(&fb_path)
            .map_err(|e| format!("failed writing oracle BMP {}: {e}", fb_path.display()))?;
    }
    Ok(())
}

fn cmd_compare_mgba(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("compare-mgba requires <rom.gba>")?;
    let target = load_target(Path::new(path)).map_err(|e| e.to_string())?;
    if target.gba.is_none() {
        return Err("compare-mgba currently supports GBA (.gba) ROMs only".into());
    }
    let rom = target
        .entrypoint_bytes()
        .ok_or("GBA target has no ROM bytes")?
        .to_vec();

    let as_json = args.iter().any(|a| a == "--json");
    let no_full_ram = args.iter().any(|a| a == "--no-full-ram");
    let watch_only = args.iter().any(|a| a == "--watch-only");
    let compare_fb = args.iter().any(|a| a == "--compare-fb");
    let backend = parse_flag_value(args, "--backend").unwrap_or("auto");
    let bridge = parse_flag_value(args, "--mgba-bridge").map(PathBuf::from);
    let gdb = parse_flag_value(args, "--gdb");
    let mgba_bin = parse_flag_value(args, "--mgba-bin").map(PathBuf::from);
    let oracle_json = parse_flag_value(args, "--oracle-json").map(PathBuf::from);
    let oracle_fb = parse_flag_value(args, "--oracle-fb").map(PathBuf::from);
    let save_oracle = parse_flag_value(args, "--save-oracle").map(PathBuf::from);
    let out_dir = parse_flag_value(args, "--out-dir").map(PathBuf::from);

    let max_steps = parse_flag_value(args, "--max-steps")
        .map(|s| s.parse::<u64>().map_err(|e| format!("invalid --max-steps: {e}")))
        .transpose()?
        .unwrap_or(20_000_000);
    let hit = parse_flag_value(args, "--hit")
        .map(|s| s.parse::<u32>().map_err(|e| format!("invalid --hit: {e}")))
        .transpose()?
        .unwrap_or(1);
    let max_pixel_diff = parse_flag_value(args, "--max-pixel-diff")
        .map(|s| s.parse::<usize>().map_err(|e| format!("invalid --max-pixel-diff: {e}")))
        .transpose()?
        .unwrap_or(0);
    let max_channel_diff = parse_flag_value(args, "--max-channel-diff")
        .map(|s| s.parse::<u8>().map_err(|e| format!("invalid --max-channel-diff: {e}")))
        .transpose()?
        .unwrap_or(0);

    let watches = parse_flag_values(args, "--watch")
        .into_iter()
        .map(MemoryWatch::parse)
        .collect::<Result<Vec<_>, _>>()?;

    let checkpoint_pc = parse_flag_value(args, "--checkpoint-pc")
        .map(parse_hex_u32)
        .transpose()?;
    let checkpoint_frame = parse_flag_value(args, "--checkpoint-frame")
        .map(|s| s.parse::<u32>().map_err(|e| format!("invalid --checkpoint-frame: {e}")))
        .transpose()?;
    let step_limit = parse_flag_value(args, "--steps")
        .map(|s| s.parse::<u64>().map_err(|e| format!("invalid --steps: {e}")))
        .transpose()?;

    if checkpoint_pc.is_some() && checkpoint_frame.is_some() {
        return Err("specify only one of --checkpoint-pc or --checkpoint-frame".into());
    }

    let mut oracle = open_mgba_oracle(
        &rom,
        backend,
        bridge.as_deref(),
        gdb,
        mgba_bin.as_deref(),
        oracle_json.as_deref(),
        oracle_fb.as_deref(),
    )?;

    if let Some(target_pc) = checkpoint_pc {
        let rep = compare_checkpoint_pc(
            &rom,
            oracle.as_mut(),
            target_pc,
            hit,
            max_steps,
            &watches,
            watch_only,
            compare_fb,
            max_pixel_diff,
            max_channel_diff,
        )?;
        if let Some(sp) = save_oracle.as_deref() {
            let rec = RecordedOracleData::Checkpoint {
                oracle_name: rep.oracle_name.clone(),
                kind: "checkpoint_pc".into(),
                checkpoint: rep.oracle_checkpoint.clone(),
            };
            save_recorded_oracle(sp, &rec, rep.oracle_fb.as_ref())?;
        }
        let md = rep.format_markdown();
        let json = rep.to_json();
        write_checkpoint_outputs(out_dir.as_deref(), &json, &md, &rep)?;
        if as_json {
            println!("{}", json.to_json_pretty());
        } else {
            print!("{md}");
        }
        return if rep.passed {
            Ok(())
        } else {
            Err("mGBA checkpoint-pc comparison failed".into())
        };
    }

    if let Some(target_frame) = checkpoint_frame {
        let rep = compare_checkpoint_frame(
            &rom,
            oracle.as_mut(),
            target_frame,
            max_steps,
            &watches,
            max_pixel_diff,
            max_channel_diff,
        )?;
        if let Some(sp) = save_oracle.as_deref() {
            let rec = RecordedOracleData::Checkpoint {
                oracle_name: rep.oracle_name.clone(),
                kind: "checkpoint_frame".into(),
                checkpoint: rep.oracle_checkpoint.clone(),
            };
            save_recorded_oracle(sp, &rec, rep.oracle_fb.as_ref())?;
        }
        let md = rep.format_markdown();
        let json = rep.to_json();
        write_checkpoint_outputs(out_dir.as_deref(), &json, &md, &rep)?;
        if as_json {
            println!("{}", json.to_json_pretty());
        } else {
            print!("{md}");
        }
        return if rep.passed {
            Ok(())
        } else {
            Err("mGBA checkpoint-frame comparison failed".into())
        };
    }

    let steps = step_limit.unwrap_or(512);
    let mut rec_slot = RecordedOracleData::StepTrace {
        oracle_name: oracle.oracle_name(),
        initial: ur_runtime::StepSnapshot {
            step: 0,
            exec_pc: 0,
            disasm: String::new(),
            oracle_steps: 0,
            cpu: ur_runtime::CpuSnapshot {
                pc: 0,
                cpsr: 0,
                regs: [0; 16],
            },
            ram_fingerprints: None,
            watches: Vec::new(),
        },
        steps: Vec::new(),
    };
    let rec_opt = if save_oracle.is_some() {
        Some(&mut rec_slot)
    } else {
        None
    };
    let rep = compare_step_by_step(&rom, oracle.as_mut(), steps, &watches, !no_full_ram, rec_opt)?;
    if let Some(sp) = save_oracle.as_deref() {
        save_recorded_oracle(sp, &rec_slot, None)?;
    }
    let md = rep.format_markdown();
    let json = rep.to_json();
    if let Some(d) = out_dir.as_deref() {
        fs::create_dir_all(d).map_err(|e| format!("failed creating {}: {e}", d.display()))?;
        write_text_file(&d.join("mgba_compare.json"), &json.to_json_pretty())?;
        write_text_file(&d.join("MGBA_COMPARE.md"), &md)?;
    }
    if as_json {
        println!("{}", json.to_json_pretty());
    } else {
        print!("{md}");
    }
    if rep.passed {
        Ok(())
    } else {
        Err("mGBA step-by-step comparison failed".into())
    }
}

fn write_checkpoint_outputs(
    out_dir: Option<&Path>,
    json: &JsonValue,
    md: &str,
    rep: &ur_runtime::CheckpointCompareReport,
) -> Result<(), String> {
    let Some(d) = out_dir else {
        return Ok(());
    };
    fs::create_dir_all(d).map_err(|e| format!("failed creating {}: {e}", d.display()))?;
    write_text_file(&d.join("mgba_compare.json"), &json.to_json_pretty())?;
    write_text_file(&d.join("MGBA_COMPARE.md"), md)?;
    if let (Some(uf), Some(of)) = (&rep.unirecomp_fb, &rep.oracle_fb) {
        uf.write_bmp(&d.join("unirecomp_fb.bmp"))
            .map_err(|e| format!("failed writing unirecomp_fb.bmp: {e}"))?;
        of.write_bmp(&d.join("mgba_fb.bmp"))
            .map_err(|e| format!("failed writing mgba_fb.bmp: {e}"))?;
        if let Some(diff) = &rep.framebuffer_diff {
            if !diff.exact_match {
                let vis = render_diff_framebuffer(uf, of);
                vis.write_bmp(&d.join("diff_fb.bmp"))
                    .map_err(|e| format!("failed writing diff_fb.bmp: {e}"))?;
            }
        }
    }
    Ok(())
}

fn parse_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == flag {
            return iter.next().map(|s| s.as_str());
        }
        if let Some(rest) = a.strip_prefix(&format!("{flag}=")) {
            return Some(rest);
        }
    }
    None
}

fn parse_flag_values<'a>(args: &'a [String], flag: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let prefix = format!("{flag}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            if let Some(val) = args.get(i + 1) {
                out.push(val.as_str());
                i += 2;
                continue;
            }
        } else if let Some(rest) = args[i].strip_prefix(&prefix) {
            out.push(rest);
        }
        i += 1;
    }
    out
}

fn write_text_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
    }
    fs::write(path, content).map_err(|e| format!("{}: {e}", path.display()))
}
