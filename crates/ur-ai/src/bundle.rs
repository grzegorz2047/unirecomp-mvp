//! Build structured JSON bundles and Markdown prompts for human or local-AI review.

use std::fmt::Write;
use ur_core::formats::detect::LoadedTarget;
use ur_core::json::JsonValue;
use ur_ir::IrProgram;
use ur_runtime::RunReport;

pub struct ReviewBundle {
    pub json: JsonValue,
    pub prompt_md: String,
}

pub fn build_review_bundle(
    target: &LoadedTarget,
    ir: Option<&IrProgram>,
    report: &RunReport,
) -> ReviewBundle {
    let ir_json = ir.map(|p| p.to_json()).unwrap_or(JsonValue::Null);
    let json = JsonValue::obj(vec![
        ("schema_version", JsonValue::String("unirecomp.review.v1".into())),
        ("target", target.to_json()),
        ("run_report", report.to_json()),
        (
            "static_ir_summary",
            match ir {
                Some(p) => JsonValue::obj(vec![
                    ("arch", JsonValue::String(p.arch.as_str().to_string())),
                    ("blocks", JsonValue::Number(p.blocks.len() as f64)),
                    ("guest_insns", JsonValue::Number(p.total_guest_insns() as f64)),
                    ("ir_ops", JsonValue::Number(p.total_ir_ops() as f64)),
                    ("unimplemented", JsonValue::Number(p.total_unimplemented() as f64)),
                ]),
                None => JsonValue::Null,
            },
        ),
        ("static_ir_preview", ir_json),
    ]);

    let mut md = String::new();
    let _ = writeln!(md, "# UniRecomp Build & Shim Review Request\n");
    let _ = writeln!(md, "You are reviewing an automated lift/execution report from **UniRecomp MVP**.");
    let _ = writeln!(md, "Analyze the target format detection, UniIR lifting coverage, execution trace, and any trapped MMIO/syscall/opcode gaps.\n");

    let _ = writeln!(md, "## 1. Target Summary");
    let _ = writeln!(md, "- **Source:** `{}`", target.source_path);
    let _ = writeln!(md, "- **Detected kind:** `{}`", target.kind.as_str());
    let _ = writeln!(md, "- **ABI hint:** `{}`", target.abi_hint.as_deref().unwrap_or("none"));
    let _ = writeln!(md, "- **Primary SHA-256:** `{}`", target.primary_sha256);
    if let Some(ep) = &target.entrypoint_vfs_path {
        let _ = writeln!(md, "- **Entrypoint in VFS:** `{ep}`");
    }
    if let Some(gba) = &target.gba {
        let _ = writeln!(
            md,
            "- **GBA Header:** title=`{}` code=`{}` maker=`{}` checksum_valid=`{}` entry=`0x{:08x}`",
            gba.title, gba.game_code, gba.maker_code, gba.checksum_valid, gba.entry_branch_target
        );
    }
    if let Some(pkg) = &target.pkg {
        let _ = writeln!(
            md,
            "- **PKG Container:** content_id=`{}` entries=`{}` flags=`0x{:08x}`",
            pkg.content_id, pkg.entry_count, pkg.content_flags
        );
        if let Some(sfo) = &pkg.sfo {
            let _ = writeln!(md, "- **param.sfo:**");
            for (k, v) in &sfo.entries {
                match v {
                    ur_core::formats::sfo::SfoValue::String(s) => {
                        let _ = writeln!(md, "  - `{k}` = `{s}`");
                    }
                    ur_core::formats::sfo::SfoValue::U32(n) => {
                        let _ = writeln!(md, "  - `{k}` = `{n}`");
                    }
                }
            }
        }
    }

    let _ = writeln!(md, "\n## 2. Execution Result");
    let _ = writeln!(md, "- **Arch / ABI:** `{}` / `{}`", report.arch, report.abi);
    let _ = writeln!(md, "- **Steps executed:** `{}`", report.steps_executed);
    let _ = writeln!(md, "- **Blocks lifted:** `{}`", report.blocks_lifted);
    let _ = writeln!(md, "- **Frames rendered:** `{}`", report.frames_rendered);
    let _ = writeln!(md, "- **Exit code:** `{:?}` ({})", report.exit_code, report.halt_reason);
    if !report.stdout.is_empty() {
        let _ = writeln!(md, "- **Captured stdout:**\n```\n{}```", report.stdout);
    }
    if let Some(fb) = &report.framebuffer {
        let _ = writeln!(
            md,
            "- **Framebuffer:** `{}x{}` non_black=`{}` unique_colors=`{}` sha256=`{}`",
            fb.width, fb.height, fb.non_black_pixels, fb.unique_colors, fb.sha256
        );
    }

    let _ = writeln!(md, "\n## 3. Shim Traps ({})", report.traps.len());
    if report.traps.is_empty() {
        let _ = writeln!(md, "No unimplemented MMIO, syscall, or opcode traps were triggered.");
    } else {
        for (i, trap) in report.traps.iter().enumerate() {
            let _ = writeln!(
                md,
                "### Trap #{}: `{}` @ `0x{:x}` -> `0x{:x}` ({})\n- Access: `{}` | Hint: {}\n- Suggested Rust shim:\n```rust\n{}\n```",
                i + 1,
                trap.kind.as_str(),
                trap.guest_pc,
                trap.address_or_id,
                trap.address_or_id,
                trap.access,
                trap.symbol_hint,
                trap.suggested_rust_stub
            );
        }
    }

    let _ = writeln!(md, "\n## 4. Execution Trace Excerpt ({} entries)", report.trace.len());
    let _ = writeln!(md, "```text");
    for entry in report.trace.iter().take(25) {
        let _ = writeln!(md, "{:>4}  0x{:08x}  {}", entry.step, entry.pc, entry.disasm);
    }
    let _ = writeln!(md, "```");

    let _ = writeln!(md, "\n## 5. Review Tasks");
    let _ = writeln!(md, "1. Confirm whether target format detection, ABI selection, and lifting coverage look sound.");
    let _ = writeln!(md, "2. For each trap above, propose an accurate, clean-room Rust shim implementation for `ur-runtime` (or decoder rule for `ur-lifter`).");
    let _ = writeln!(md, "3. Flag any suspicious register/flag transitions, missing edge cases, or differential-testing assertions to add.");

    ReviewBundle { json, prompt_md: md }
}
