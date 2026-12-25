//! Zero-compiler standalone executable bundler (`UNIRECOMP_AOT_V1`).
//!
//! Appends a guest payload + JSON metadata trailer to a clean copy of the `unirecomp` executable
//! so users on clean Windows/Linux PCs without any C11 compiler can still run `recompile --build`
//! and produce a self-contained executable powered by the built-in pure-Rust native x86-64 JIT.

use crate::x86_64_jit::run_target_jit;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use ur_core::formats::detect::{load_bytes, LoadedTarget};
use ur_core::json::{parse_json, JsonValue};
use ur_runtime::RunConfig;

pub const BUNDLE_MAGIC: &[u8; 16] = b"UNIRECOMP_AOT_V1";
const FOOTER_LEN: usize = 24; // u64 payload_len LE + 16-byte magic

pub fn build_standalone_jit_binary(
    target: &LoadedTarget,
    abi_override: Option<&str>,
    out_bin: &Path,
) -> Result<PathBuf, String> {
    let ep_bytes = target
        .entrypoint_bytes()
        .ok_or_else(|| "target has no executable entrypoint bytes to bundle".to_string())?;

    let ext = if target.gba.is_some() {
        "gba"
    } else if target.elf.is_some() {
        "elf"
    } else {
        return Err(format!(
            "standalone JIT bundling does not support target kind '{}' yet",
            target.kind.as_str()
        ));
    };

    let filename = target
        .entrypoint_vfs_path
        .clone()
        .unwrap_or_else(|| format!("payload.{ext}"));
    let eff_abi = abi_override
        .map(|s| s.to_string())
        .or_else(|| target.abi_hint.clone());

    let meta_json = JsonValue::obj(vec![
        ("filename", JsonValue::String(filename)),
        ("ext", JsonValue::String(ext.to_string())),
        (
            "abi_override",
            eff_abi.map(JsonValue::String).unwrap_or(JsonValue::Null),
        ),
        ("source_path", JsonValue::String(target.source_path.clone())),
    ])
    .to_json_string();
    let meta_bytes = meta_json.as_bytes();

    // Read clean host executable (strip existing bundle trailer if invoked from a bundled binary).
    let cur_exe = env::current_exe().map_err(|e| format!("failed to locate current_exe: {e}"))?;
    let mut host_bytes = fs::read(&cur_exe)
        .map_err(|e| format!("failed to read current_exe '{}': {e}", cur_exe.display()))?;
    if let Some((clean_len, _)) = find_footer(&host_bytes) {
        host_bytes.truncate(clean_len);
    }

    let payload_len = (4 + meta_bytes.len() + ep_bytes.len()) as u64;
    if let Some(parent) = out_bin.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }

    let mut out = Vec::with_capacity(host_bytes.len() + payload_len as usize + FOOTER_LEN);
    out.extend_from_slice(&host_bytes);
    out.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(meta_bytes);
    out.extend_from_slice(ep_bytes);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(BUNDLE_MAGIC);

    fs::write(out_bin, &out)
        .map_err(|e| format!("failed to write standalone binary '{}': {e}", out_bin.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(out_bin)
            .map_err(|e| format!("failed to stat {}: {e}", out_bin.display()))?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(out_bin, perms)
            .map_err(|e| format!("failed to chmod {}: {e}", out_bin.display()))?;
    }

    Ok(out_bin.to_path_buf())
}

/// If the running binary carries an `UNIRECOMP_AOT_V1` trailer, execute the bundled payload
/// using the built-in native x86-64 JIT and return `Ok(true)`. Otherwise return `Ok(false)`.
pub fn maybe_run_embedded_bundle() -> Result<bool, String> {
    let Ok(cur_exe) = env::current_exe() else {
        return Ok(false);
    };
    let Ok(data) = fs::read(&cur_exe) else {
        return Ok(false);
    };
    let Some((payload_start, payload_len)) = find_footer(&data) else {
        return Ok(false);
    };
    let payload_end = payload_start + payload_len;
    let payload = &data[payload_start..payload_end];
    if payload.len() < 4 {
        return Err("corrupted embedded bundle (truncated metadata length)".into());
    }
    let meta_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if 4 + meta_len > payload.len() {
        return Err("corrupted embedded bundle (metadata out of bounds)".into());
    }
    let meta_str = std::str::from_utf8(&payload[4..4 + meta_len])
        .map_err(|e| format!("corrupted embedded bundle metadata UTF-8: {e}"))?;
    let meta = parse_json(meta_str)
        .map_err(|e| format!("corrupted embedded bundle metadata JSON: {e}"))?;
    let guest_bytes = payload[4 + meta_len..].to_vec();

    let filename = meta.get("filename").and_then(|v| v.as_str()).unwrap_or("payload.bin");
    let ext = meta.get("ext").and_then(|v| v.as_str()).unwrap_or("bin");
    let source_path = meta
        .get("source_path")
        .and_then(|v| v.as_str())
        .unwrap_or("bundled://payload");
    let abi_override = meta.get("abi_override").and_then(|v| v.as_str());

    let target = load_bytes(source_path, filename, ext, guest_bytes)
        .map_err(|e| format!("failed to parse bundled payload: {e}"))?;

    // Parse CLI flags matching the C11 AOT runtime executable interface.
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = RunConfig::default();
    let mut out_fb: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => as_json = true,
            "--strict" => cfg.strict = true,
            "--enable-test-traps" => cfg.enable_test_trap_mmio = true,
            "--max-steps" if i + 1 < args.len() => {
                i += 1;
                cfg.max_steps = args[i]
                    .parse()
                    .map_err(|e| format!("invalid --max-steps: {e}"))?;
            }
            "--max-frames" if i + 1 < args.len() => {
                i += 1;
                cfg.max_frames = args[i]
                    .parse()
                    .map_err(|e| format!("invalid --max-frames: {e}"))?;
            }
            "--out-fb" if i + 1 < args.len() => {
                i += 1;
                out_fb = Some(args[i].clone());
            }
            _ => {}
        }
        i += 1;
    }
    if abi_override.is_some() {
        cfg.abi_override = abi_override.map(|s| s.to_string());
    }

    let (report, fb) = run_target_jit(&target, &cfg)?;
    if let (Some(path), Some(img)) = (out_fb, fb) {
        let p = Path::new(&path);
        if p.extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("ppm"))
            .unwrap_or(false)
        {
            img.write_ppm(p).map_err(|e| format!("failed to write PPM: {e}"))?;
        } else {
            img.write_bmp(p).map_err(|e| format!("failed to write BMP: {e}"))?;
        }
    }

    if as_json {
        let fb_json = match &report.framebuffer {
            Some(f) => JsonValue::obj(vec![
                ("width", JsonValue::Number(f.width as f64)),
                ("height", JsonValue::Number(f.height as f64)),
                ("sha256", JsonValue::String(f.sha256.clone())),
                ("non_black_pixels", JsonValue::Number(f.non_black_pixels as f64)),
                ("unique_colors", JsonValue::Number(f.unique_colors as f64)),
            ]),
            None => JsonValue::Null,
        };
        let traps_json = JsonValue::Array(report.traps.iter().map(|t| t.to_json()).collect());
        let regs_json = JsonValue::Object(
            report
                .final_regs
                .iter()
                .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                .collect(),
        );
        let pc_str = report
            .final_regs
            .iter()
            .find(|(k, _)| k == "pc" || k == "rip")
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "0x0".into());
        let obj = JsonValue::obj(vec![
            ("mode", JsonValue::String("native-x86_64-jit".into())),
            ("arch", JsonValue::String(report.arch)),
            ("abi", JsonValue::String(report.abi)),
            ("steps_executed", JsonValue::Number(report.steps_executed as f64)),
            ("frames_rendered", JsonValue::Number(report.frames_rendered as f64)),
            ("pc", JsonValue::String(pc_str)),
            (
                "exit_code",
                report.exit_code.map(|c| JsonValue::Number(c as f64)).unwrap_or(JsonValue::Null),
            ),
            ("halt_reason", JsonValue::String(report.halt_reason)),
            ("stdout", JsonValue::String(report.stdout)),
            ("final_regs", regs_json),
            ("ram_sha256", JsonValue::String(report.ram_sha256)),
            ("framebuffer", fb_json),
            (
                "audio",
                report.audio.as_ref().map(|a| a.to_json()).unwrap_or(JsonValue::Null),
            ),
            ("traps", traps_json),
        ]);
        println!("{}", obj.to_json_pretty());
    } else {
        if !report.stdout.is_empty() {
            print!("{}", report.stdout);
        }
        let fb_sha = report
            .framebuffer
            .as_ref()
            .map(|f| f.sha256.as_str())
            .unwrap_or("none");
        println!(
            "UniRecomp JIT ({}) steps={} frames={} exit={:?} traps={} fb_sha={}",
            report.abi,
            report.steps_executed,
            report.frames_rendered,
            report.exit_code,
            report.traps.len(),
            fb_sha
        );
    }

    Ok(true)
}

fn find_footer(data: &[u8]) -> Option<(usize, usize)> {
    if data.len() < FOOTER_LEN {
        return None;
    }
    let magic_start = data.len() - 16;
    if &data[magic_start..] != BUNDLE_MAGIC {
        return None;
    }
    let len_start = magic_start - 8;
    let payload_len = u64::from_le_bytes([
        data[len_start],
        data[len_start + 1],
        data[len_start + 2],
        data[len_start + 3],
        data[len_start + 4],
        data[len_start + 5],
        data[len_start + 6],
        data[len_start + 7],
    ]) as usize;
    if payload_len > len_start {
        return None;
    }
    Some((len_start - payload_len, payload_len))
}
