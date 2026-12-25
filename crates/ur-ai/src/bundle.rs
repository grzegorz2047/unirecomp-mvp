//! Deep diagnostic pack generator for humans and local AI sessions (`unirecomp.diagnostic.v2`).

use std::collections::BTreeSet;
use std::fmt::Write;
use ur_codegen::{CompilerProbe, DifferentialResult, RecompileResult};
use ur_core::formats::detect::LoadedTarget;
use ur_core::image::Framebuffer;
use ur_core::json::JsonValue;
use ur_ir::{IrOp, IrProgram};
use ur_runtime::RunReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
    NotChecked,
}

impl CheckStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skip => "SKIP",
            CheckStatus::NotChecked => "NOT CHECKED",
        }
    }

    pub fn as_lower(&self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
            CheckStatus::Skip => "skip",
            CheckStatus::NotChecked => "not_checked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExternalCorrectness {
    pub status: CheckStatus,
    pub oracle: Option<String>,
    pub detail: String,
}

impl ExternalCorrectness {
    pub fn not_checked() -> Self {
        Self {
            status: CheckStatus::NotChecked,
            oracle: None,
            detail: "correctness: NOT CHECKED (no external hardware test ROM or mGBA oracle compared; parity only checks agreement between internal backends)".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiagnosticCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

impl DiagnosticCheck {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("name", JsonValue::String(self.name.clone())),
            ("status", JsonValue::String(self.status.as_lower().to_string())),
            ("detail", JsonValue::String(self.detail.clone())),
        ])
    }
}

pub struct DiagnosticInput<'a> {
    pub target: &'a LoadedTarget,
    pub ir: Option<&'a IrProgram>,
    pub interp_report: Option<&'a RunReport>,
    pub interp_error: Option<&'a str>,
    pub jit_report: Option<&'a RunReport>,
    pub jit_error: Option<&'a str>,
    pub aot_result: Option<&'a RecompileResult>,
    pub aot_diff: Option<&'a DifferentialResult>,
    pub aot_error: Option<&'a str>,
    pub framebuffer: Option<&'a Framebuffer>,
    pub shareable: bool,
    pub correctness: Option<&'a ExternalCorrectness>,
}

pub fn sanitize_shareable_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((_, tail)) = trimmed.rsplit_once(['/', '\\']) {
        if !tail.is_empty() {
            return tail.to_string();
        }
    }
    trimmed.to_string()
}

fn sanitize_json_for_shareable(val: JsonValue) -> JsonValue {
    match val {
        JsonValue::Object(entries) => JsonValue::Object(
            entries
                .into_iter()
                .map(|(k, v)| {
                    let next_v = match (k.as_str(), v) {
                        ("c_source_path" | "header_path" | "manifest_path" | "binary_path", JsonValue::String(_)) => {
                            JsonValue::String("<omitted>".to_string())
                        }
                        ("source_path" | "path", JsonValue::String(s)) => {
                            JsonValue::String(sanitize_shareable_path(&s))
                        }
                        (_, other) => sanitize_json_for_shareable(other),
                    };
                    (k, next_v)
                })
                .collect(),
        ),
        JsonValue::Array(items) => JsonValue::Array(
            items.into_iter().map(sanitize_json_for_shareable).collect(),
        ),
        other => other,
    }
}

pub struct ReviewBundle {
    pub overall_status: CheckStatus,
    pub checks: Vec<DiagnosticCheck>,
    pub json: JsonValue,
    pub prompt_md: String,
}

pub struct SuiteEntrySummary {
    pub id: String,
    pub label: String,
    pub target_kind: String,
    pub overall_status: CheckStatus,
    pub report_rel_path: String,
    pub bundle_rel_path: String,
    pub fb_rel_path: Option<String>,
    pub aot_c_rel_path: Option<String>,
    pub checks: Vec<DiagnosticCheck>,
    pub steps: Option<u64>,
    pub traps: usize,
    pub fb_sha: Option<String>,
}

/// Backwards-compatible wrapper around `build_diagnostic_bundle`.
pub fn build_review_bundle(
    target: &LoadedTarget,
    ir: Option<&IrProgram>,
    report: &RunReport,
) -> ReviewBundle {
    build_diagnostic_bundle(&DiagnosticInput {
        target,
        ir,
        interp_report: Some(report),
        interp_error: None,
        jit_report: None,
        jit_error: None,
        aot_result: None,
        aot_diff: None,
        aot_error: None,
        framebuffer: None,
        shareable: false,
        correctness: None,
    })
}

pub fn build_diagnostic_bundle(input: &DiagnosticInput<'_>) -> ReviewBundle {
    let target = input.target;
    let mut checks = Vec::new();

    // 1. container_headers
    let header_check = evaluate_container_headers(target);
    checks.push(header_check);

    // 2. static_ir_lifting
    let unsupported_ops = collect_unsupported_ops(input.ir);
    checks.push(evaluate_static_ir(input.ir, &unsupported_ops));

    // 3. interpreter_runtime
    checks.push(evaluate_interpreter(input.interp_report, input.interp_error));

    // 4. native_jit_parity (includes full final_regs & flags comparison!)
    let (jit_check, jit_parity_json, reg_diffs) =
        evaluate_jit_parity(input.interp_report, input.jit_report, input.jit_error);
    checks.push(jit_check);

    // 5. aot_c11_parity
    let aot_check = evaluate_aot_parity(input.aot_result, input.aot_diff, input.aot_error);
    checks.push(aot_check);

    // 6. framebuffer_render
    checks.push(evaluate_framebuffer(input.framebuffer, input.interp_report));

    // 7. external_correctness (distinct from internal backend parity)
    let (correctness_check, correctness_json) = evaluate_external_correctness(input.correctness);
    let correctness_status = correctness_check.status;
    checks.push(correctness_check);

    let parity_status = compute_parity_status(&checks);
    let overall_status = compute_overall_status(&checks);

    let grid_4x4 = input
        .framebuffer
        .map(|fb| fb.grid_summary(4, 4))
        .unwrap_or_default();
    let ascii_24x8 = input
        .framebuffer
        .map(|fb| fb.ascii_preview(24, 8))
        .unwrap_or_default();

    let grid_json = JsonValue::Array(
        grid_4x4
            .iter()
            .map(|c| {
                JsonValue::obj(vec![
                    ("row", JsonValue::Number(c.row as f64)),
                    ("col", JsonValue::Number(c.col as f64)),
                    ("avg_r", JsonValue::Number(c.avg_r as f64)),
                    ("avg_g", JsonValue::Number(c.avg_g as f64)),
                    ("avg_b", JsonValue::Number(c.avg_b as f64)),
                    ("fill_pct", JsonValue::Number(c.fill_pct as f64)),
                ])
            })
            .collect(),
    );

    let unsupported_json = JsonValue::Array(
        unsupported_ops
            .iter()
            .map(|(pc, hex, reason)| {
                JsonValue::obj(vec![
                    ("addr", JsonValue::String(format!("0x{pc:x}"))),
                    ("bytes", JsonValue::String(hex.clone())),
                    ("reason", JsonValue::String(reason.clone())),
                ])
            })
            .collect(),
    );

    let aot_json = match (input.aot_result, input.aot_diff, input.aot_error) {
        (Some(res), Some(diff), _) => JsonValue::obj(vec![
            ("recompile", res.to_json()),
            ("differential_verify", diff.to_json()),
        ]),
        (Some(res), None, None) => JsonValue::obj(vec![("recompile", res.to_json())]),
        (_, _, Some(err)) => JsonValue::obj(vec![("error", JsonValue::String(err.to_string()))]),
        _ => JsonValue::Null,
    };

    let json = JsonValue::obj(vec![
        ("schema_version", JsonValue::String("unirecomp.diagnostic.v2".into())),
        ("shareable", JsonValue::Bool(input.shareable)),
        ("overall_status", JsonValue::String(overall_status.as_lower().to_string())),
        ("parity_status", JsonValue::String(parity_status.as_lower().to_string())),
        ("correctness_status", JsonValue::String(correctness_status.as_lower().to_string())),
        ("correctness", correctness_json),
        (
            "stop_analysis",
            input
                .interp_report
                .and_then(|r| r.stop_analysis.as_ref())
                .map(|s| s.to_json())
                .unwrap_or(JsonValue::Null),
        ),
        (
            "scorecard",
            JsonValue::Array(checks.iter().map(|c| c.to_json()).collect()),
        ),
        (
            "target",
            if input.shareable {
                sanitize_json_for_shareable(target.to_json())
            } else {
                target.to_json()
            },
        ),
        (
            "static_ir_summary",
            match input.ir {
                Some(p) => JsonValue::obj(vec![
                    ("arch", JsonValue::String(p.arch.as_str().to_string())),
                    ("blocks", JsonValue::Number(p.blocks.len() as f64)),
                    ("guest_insns", JsonValue::Number(p.total_guest_insns() as f64)),
                    ("ir_ops", JsonValue::Number(p.total_ir_ops() as f64)),
                    ("unimplemented", JsonValue::Number(p.total_unimplemented() as f64)),
                    (
                        "insn_limit",
                        p.insn_limit
                            .map(|n| JsonValue::Number(n as f64))
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("limit_reached", JsonValue::Bool(p.limit_reached)),
                ]),
                None => JsonValue::Null,
            },
        ),
        ("unsupported_opcodes", unsupported_json),
        (
            "hardware_gaps",
            match input.interp_report {
                Some(r) => JsonValue::Array(
                    r.gaps
                        .iter()
                        .filter(|g| g.is_active())
                        .map(|g| g.to_json())
                        .collect(),
                ),
                None => JsonValue::Array(Vec::new()),
            },
        ),
        (
            "ignored_accesses",
            match input.interp_report {
                Some(r) => JsonValue::Array(
                    r.gaps
                        .iter()
                        .filter(|g| !g.is_active())
                        .map(|g| g.to_json())
                        .collect(),
                ),
                None => JsonValue::Array(Vec::new()),
            },
        ),
        (
            "interpreter_report",
            match input.interp_report {
                Some(r) if input.shareable => sanitize_json_for_shareable(r.to_json()),
                Some(r) => r.to_json(),
                None => JsonValue::Null,
            },
        ),
        (
            "interpreter_error",
            input
                .interp_error
                .map(|s| JsonValue::String(s.to_string()))
                .unwrap_or(JsonValue::Null),
        ),
        ("jit_parity", jit_parity_json),
        (
            "aot_c11",
            if input.shareable {
                sanitize_json_for_shareable(aot_json)
            } else {
                aot_json
            },
        ),
        ("framebuffer_grid_4x4", grid_json),
        (
            "framebuffer_ascii_24x8",
            if input.shareable || ascii_24x8.is_empty() {
                JsonValue::Null
            } else {
                JsonValue::String(ascii_24x8.clone())
            },
        ),
        (
            "static_ir_preview",
            if input.shareable {
                JsonValue::Null
            } else {
                input.ir.map(|p| p.to_json()).unwrap_or(JsonValue::Null)
            },
        ),
    ]);

    let prompt_md = format_report_markdown(
        overall_status,
        &checks,
        input,
        &unsupported_ops,
        &reg_diffs,
        &grid_4x4,
        &ascii_24x8,
    );

    ReviewBundle {
        overall_status,
        checks,
        json,
        prompt_md,
    }
}

pub fn build_suite_index(
    version: &str,
    os: &str,
    arch: &str,
    jit_ok: bool,
    jit_status: &str,
    compilers: &[CompilerProbe],
    entries: &[SuiteEntrySummary],
    shareable: bool,
) -> (String, JsonValue) {
    let mut md = String::new();
    let _ = writeln!(md, "# UniRecomp v{version} Diagnostic Build Pack\n");
    if shareable {
        let _ = writeln!(
            md,
            "> Shareable mode: user paths redacted; `aot/`, `lifted_ir.txt`, and framebuffer images omitted.\n"
        );
    }
    let _ = writeln!(
        md,
        "This self-contained diagnostic pack is designed for direct review in a **local AI session** (or by a human engineer). Start here, then open any per-target `REPORT.md` or `diagnostic_bundle.json` linked below.\n"
    );

    let _ = writeln!(md, "## Host Environment");
    let _ = writeln!(md, "- **OS / Arch:** `{os}` / `{arch}`");
    let _ = writeln!(
        md,
        "- **Native x86-64 JIT:** `{}` — {jit_status}",
        if jit_ok { "OK" } else { "UNAVAILABLE" }
    );
    if compilers.is_empty() {
        let _ = writeln!(md, "- **C11 Compilers:** none detected (zero-compiler JIT fallback active)");
    } else {
        let _ = writeln!(md, "- **C11 Compilers ({}):**", compilers.len());
        for c in compilers {
            let p = if shareable {
                sanitize_shareable_path(&c.path)
            } else {
                c.path.clone()
            };
            let _ = writeln!(md, "  - `{}` `{p}` ({})", c.kind.as_str(), c.source);
        }
    }

    let _ = writeln!(md, "\n## Target Scorecard\n");
    let _ = writeln!(md, "| Target | Kind | Overall | Parity | Correctness | Steps | Traps | FB SHA-256 | Files |");
    let _ = writeln!(md, "| --- | --- | --- | --- | --- | ---: | ---: | --- | --- |");

    let mut json_entries = Vec::with_capacity(entries.len());
    let mut overall = CheckStatus::Pass;

    for e in entries {
        overall = merge_status(overall, e.overall_status);
        let entry_parity = compute_parity_status(&e.checks);
        let entry_correctness = e
            .checks
            .iter()
            .find(|c| c.name == "external_correctness")
            .map(|c| c.status)
            .unwrap_or(CheckStatus::NotChecked);
        let steps_s = e.steps.map(|s| s.to_string()).unwrap_or_else(|| "n/a".into());
        let sha_short = e
            .fb_sha
            .as_deref()
            .map(|s| if s.len() > 12 { format!("`{}...`", &s[..12]) } else { format!("`{s}`") })
            .unwrap_or_else(|| "—".into());
        let mut links = vec![
            format!("[REPORT.md]({})", e.report_rel_path),
            format!("[json]({})", e.bundle_rel_path),
        ];
        if !shareable {
            if let Some(fb) = &e.fb_rel_path {
                links.push(format!("[bmp]({fb})"));
            }
            if let Some(c) = &e.aot_c_rel_path {
                links.push(format!("[recomp.c]({c})"));
            }
        }
        let _ = writeln!(
            md,
            "| **{}** | `{}` | `{}` | `{}` | `{}` | {} | {} | {} | {} |",
            e.label,
            e.target_kind,
            e.overall_status.as_str(),
            entry_parity.as_str(),
            entry_correctness.as_str(),
            steps_s,
            e.traps,
            sha_short,
            links.join(" · ")
        );

        json_entries.push(JsonValue::obj(vec![
            ("id", JsonValue::String(e.id.clone())),
            ("label", JsonValue::String(e.label.clone())),
            ("target_kind", JsonValue::String(e.target_kind.clone())),
            ("overall_status", JsonValue::String(e.overall_status.as_lower().to_string())),
            ("parity_status", JsonValue::String(entry_parity.as_lower().to_string())),
            ("correctness_status", JsonValue::String(entry_correctness.as_lower().to_string())),
            ("report_path", JsonValue::String(e.report_rel_path.clone())),
            ("bundle_path", JsonValue::String(e.bundle_rel_path.clone())),
            (
                "fb_path",
                if shareable {
                    JsonValue::Null
                } else {
                    e.fb_rel_path.clone().map(JsonValue::String).unwrap_or(JsonValue::Null)
                },
            ),
            (
                "aot_c_path",
                if shareable {
                    JsonValue::Null
                } else {
                    e.aot_c_rel_path.clone().map(JsonValue::String).unwrap_or(JsonValue::Null)
                },
            ),
            (
                "steps",
                e.steps.map(|s| JsonValue::Number(s as f64)).unwrap_or(JsonValue::Null),
            ),
            ("traps", JsonValue::Number(e.traps as f64)),
            (
                "fb_sha256",
                e.fb_sha.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
            ),
            (
                "checks",
                JsonValue::Array(e.checks.iter().map(|c| c.to_json()).collect()),
            ),
        ]));
    }

    let _ = writeln!(md, "\n## Suggested Prompt for Your Local AI Session\n");
    let _ = writeln!(md, "```text");
    let _ = writeln!(
        md,
        "Read INDEX.md and each target's REPORT.md, starting at section '## 0. Why Is the Program Stopped?'."
    );
    let _ = writeln!(md, "Follow the 7-step hypothesis-driven loop in section 10:");
    let _ = writeln!(md, "1. Start from '## 0. Why Is the Program Stopped?'. Do not fix traps one by one in arbitrary order.");
    let _ = writeln!(md, "2. State ONE hypothesis backed by evidence (address, register, value).");
    let _ = writeln!(md, "3. Write a minimal test ROM that fails before the fix.");
    let _ = writeln!(md, "4. Make the smallest clean-room change across all backends.");
    let _ = writeln!(md, "5. Run tests, reference ROMs, and the target; report before and after.");
    let _ = writeln!(md, "6. List explicitly what was NOT checked.");
    let _ = writeln!(md, "7. If data is missing, ask for a specific additional trace instead of guessing.");
    let _ = writeln!(md, "```");

    let json = JsonValue::obj(vec![
        ("schema_version", JsonValue::String("unirecomp.diagnostic.suite.v1".into())),
        ("shareable", JsonValue::Bool(shareable)),
        ("version", JsonValue::String(version.to_string())),
        ("os", JsonValue::String(os.to_string())),
        ("arch", JsonValue::String(arch.to_string())),
        ("overall_status", JsonValue::String(overall.as_lower().to_string())),
        ("jit_available", JsonValue::Bool(jit_ok)),
        ("jit_status", JsonValue::String(jit_status.to_string())),
        (
            "compilers",
            JsonValue::Array(
                compilers
                    .iter()
                    .map(|c| {
                        if shareable {
                            sanitize_json_for_shareable(c.to_json())
                        } else {
                            c.to_json()
                        }
                    })
                    .collect(),
            ),
        ),
        ("targets", JsonValue::Array(json_entries)),
    ]);

    (md, json)
}

fn evaluate_container_headers(target: &LoadedTarget) -> DiagnosticCheck {
    if let Some(g) = &target.gba {
        let status = if g.checksum_valid {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        };
        return DiagnosticCheck {
            name: "container_headers".into(),
            status,
            detail: format!(
                "GBA title='{}' code='{}' checksum_valid={} entry=0x{:08x}",
                g.title, g.game_code, g.checksum_valid, g.entry_branch_target
            ),
        };
    }
    if let Some(p) = &target.pkg {
        let has_sfo = p.sfo.is_some();
        let has_elf = target.elf.is_some();
        let status = if has_sfo && has_elf {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        };
        return DiagnosticCheck {
            name: "container_headers".into(),
            status,
            detail: format!(
                "PKG content_id='{}' entries={} sfo={} elf64={}",
                p.content_id, p.entry_count, has_sfo, has_elf
            ),
        };
    }
    if let Some(e) = &target.elf {
        let status = if !e.segments.is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        };
        return DiagnosticCheck {
            name: "container_headers".into(),
            status,
            detail: format!(
                "ELF64 {} {} entry=0x{:x} segments={}",
                e.machine_name(),
                e.os_abi_name(),
                e.entry_addr,
                e.segments.len()
            ),
        };
    }
    if let Some(pe) = &target.pe {
        return DiagnosticCheck {
            name: "container_headers".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "PE/COFF {} pe32+={} entry_rva=0x{:x} sections={} (inspection only; no Win32 HLE yet)",
                pe.machine_name(),
                pe.is_pe32_plus,
                pe.entry_rva,
                pe.sections.len()
            ),
        };
    }
    DiagnosticCheck {
        name: "container_headers".into(),
        status: CheckStatus::Warn,
        detail: format!("kind={} without recognized executable header", target.kind.as_str()),
    }
}

fn collect_unsupported_ops(ir: Option<&IrProgram>) -> Vec<(u64, String, String)> {
    let mut out = Vec::new();
    let Some(prog) = ir else { return out };
    for block in prog.blocks.values() {
        for op in &block.ops {
            if let IrOp::Unimplemented { addr, bytes, reason } = op {
                let hex = bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push((*addr, hex, reason.clone()));
            }
        }
    }
    out
}

fn evaluate_static_ir(
    ir: Option<&IrProgram>,
    unsupported: &[(u64, String, String)],
) -> DiagnosticCheck {
    let Some(prog) = ir else {
        return DiagnosticCheck {
            name: "static_ir_lifting".into(),
            status: CheckStatus::Skip,
            detail: "static UniIR lifting unavailable for this target format".into(),
        };
    };
    let total = prog.total_guest_insns();
    let unimpl = unsupported.len();
    let decoded = total.saturating_sub(unimpl);
    let pct = if total > 0 {
        (decoded * 100) / total
    } else {
        0
    };
    let (status, detail) = if total == 0 {
        (
            CheckStatus::Fail,
            "0 blocks, 0 instructions decoded".to_string(),
        )
    } else if prog.limit_reached {
        (
            CheckStatus::Warn,
            format!(
                "{} blocks, {decoded}/{total} insns inspected (limit {} reached; not full binary), {unimpl} unimplemented",
                prog.blocks.len(),
                prog.insn_limit.unwrap_or(total)
            ),
        )
    } else if unimpl == 0 {
        (
            CheckStatus::Pass,
            format!(
                "{} blocks, {decoded}/{total} insns decoded ({pct}%), {unimpl} unimplemented",
                prog.blocks.len()
            ),
        )
    } else {
        (
            CheckStatus::Warn,
            format!(
                "{} blocks, {decoded}/{total} insns decoded ({pct}%), {unimpl} unimplemented",
                prog.blocks.len()
            ),
        )
    };
    DiagnosticCheck {
        name: "static_ir_lifting".into(),
        status,
        detail,
    }
}

fn evaluate_interpreter(
    report: Option<&RunReport>,
    err: Option<&str>,
) -> DiagnosticCheck {
    if let Some(e) = err {
        let status = if e.contains("not in MVP yet") || e.contains("cannot execute") {
            CheckStatus::Skip
        } else {
            CheckStatus::Fail
        };
        return DiagnosticCheck {
            name: "interpreter_runtime".into(),
            status,
            detail: e.to_string(),
        };
    }
    let Some(r) = report else {
        return DiagnosticCheck {
            name: "interpreter_runtime".into(),
            status: CheckStatus::Skip,
            detail: "interpreter was not run".into(),
        };
    };
    let active_gaps = r.gaps.iter().filter(|g| g.is_active()).count();
    let status = if r.exit_code == Some(0)
        && r.traps.is_empty()
        && r.unimplemented_ops == 0
        && active_gaps == 0
    {
        CheckStatus::Pass
    } else {
        CheckStatus::Warn
    };
    DiagnosticCheck {
        name: "interpreter_runtime".into(),
        status,
        detail: format!(
            "steps={} vblank_frames={} vblank_intr_wait={} exit={:?} traps={} gaps={active_gaps} ({})",
            r.steps_executed,
            r.vblank_frames,
            r.vblank_intr_wait_calls,
            r.exit_code,
            r.traps.len(),
            r.halt_reason
        ),
    }
}

fn evaluate_jit_parity(
    interp: Option<&RunReport>,
    jit: Option<&RunReport>,
    jit_err: Option<&str>,
) -> (DiagnosticCheck, JsonValue, Vec<String>) {
    if let Some(e) = jit_err {
        return (
            DiagnosticCheck {
                name: "native_jit_parity".into(),
                status: CheckStatus::Skip,
                detail: e.to_string(),
            },
            JsonValue::obj(vec![("error", JsonValue::String(e.to_string()))]),
            Vec::new(),
        );
    }
    let (Some(i_rep), Some(j_rep)) = (interp, jit) else {
        return (
            DiagnosticCheck {
                name: "native_jit_parity".into(),
                status: CheckStatus::Skip,
                detail: "JIT parity check not executed".into(),
            },
            JsonValue::Null,
            Vec::new(),
        );
    };

    let steps_ok = i_rep.steps_executed == j_rep.steps_executed;
    let exit_ok = i_rep.exit_code == j_rep.exit_code;
    let stdout_ok = i_rep.stdout == j_rep.stdout;
    let ram_ok = i_rep.ram_sha256 == j_rep.ram_sha256;
    let i_sha = i_rep.framebuffer.as_ref().map(|f| f.sha256.as_str());
    let j_sha = j_rep.framebuffer.as_ref().map(|f| f.sha256.as_str());
    let fb_ok = i_sha == j_sha;

    let i_audio = i_rep.audio.as_ref();
    let j_audio = j_rep.audio.as_ref();
    let audio_ok = i_audio.map(|a| (a.pcm_sha256.as_str(), a.dma_fifo_a_refills, a.dma_fifo_b_refills))
        == j_audio.map(|a| (a.pcm_sha256.as_str(), a.dma_fifo_a_refills, a.dma_fifo_b_refills));

    let i_traps: BTreeSet<(&str, u64)> = i_rep
        .traps
        .iter()
        .map(|t| (t.kind.as_str(), t.address_or_id))
        .collect();
    let j_traps: BTreeSet<(&str, u64)> = j_rep
        .traps
        .iter()
        .map(|t| (t.kind.as_str(), t.address_or_id))
        .collect();
    let traps_ok = i_traps == j_traps;

    let mut reg_diffs = Vec::new();
    if !steps_ok {
        reg_diffs.push(format!(
            "steps: interp={} vs jit={}",
            i_rep.steps_executed, j_rep.steps_executed
        ));
    }
    if !ram_ok {
        reg_diffs.push(format!(
            "ram_sha256: interp={} vs jit={}",
            i_rep.ram_sha256, j_rep.ram_sha256
        ));
    }
    if !audio_ok {
        reg_diffs.push(format!(
            "audio_sha: interp={:?} vs jit={:?}",
            i_audio.map(|a| &a.pcm_sha256),
            j_audio.map(|a| &a.pcm_sha256)
        ));
    }
    for (name, iv) in &i_rep.final_regs {
        match j_rep.final_regs.iter().find(|(n, _)| n == name) {
            Some((_, jv)) if jv != iv => reg_diffs.push(format!("{name}: interp={iv} vs jit={jv}")),
            None => reg_diffs.push(format!("{name}: missing in JIT")),
            _ => {}
        }
    }
    let regs_ok = i_rep.final_regs.iter().all(|(name, iv)| {
        j_rep
            .final_regs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, jv)| jv == iv)
            .unwrap_or(false)
    });

    let passed = steps_ok && exit_ok && stdout_ok && ram_ok && fb_ok && audio_ok && traps_ok && regs_ok;
    let status = if passed { CheckStatus::Pass } else { CheckStatus::Fail };
    let detail = if passed {
        format!(
            "steps={} exit={} stdout={} ram={} fb_sha={} audio_sha={} traps={} final_regs={} ({} regs)",
            steps_ok,
            exit_ok,
            stdout_ok,
            ram_ok,
            fb_ok,
            audio_ok,
            traps_ok,
            regs_ok,
            i_rep.final_regs.len()
        )
    } else {
        format!(
            "MISMATCH steps={steps_ok} exit={exit_ok} stdout={stdout_ok} ram={ram_ok} fb_sha={fb_ok} audio_sha={audio_ok} traps={traps_ok} regs={regs_ok} diffs={reg_diffs:?}"
        )
    };

    let json = JsonValue::obj(vec![
        ("passed", JsonValue::Bool(passed)),
        ("steps_match", JsonValue::Bool(steps_ok)),
        ("exit_code_match", JsonValue::Bool(exit_ok)),
        ("stdout_match", JsonValue::Bool(stdout_ok)),
        ("ram_sha_match", JsonValue::Bool(ram_ok)),
        ("fb_sha_match", JsonValue::Bool(fb_ok)),
        ("audio_sha_match", JsonValue::Bool(audio_ok)),
        ("traps_match", JsonValue::Bool(traps_ok)),
        ("final_regs_match", JsonValue::Bool(regs_ok)),
        (
            "reg_diffs",
            JsonValue::Array(reg_diffs.iter().cloned().map(JsonValue::String).collect()),
        ),
        ("jit_steps", JsonValue::Number(j_rep.steps_executed as f64)),
    ]);

    (
        DiagnosticCheck {
            name: "native_jit_parity".into(),
            status,
            detail,
        },
        json,
        reg_diffs,
    )
}

fn evaluate_aot_parity(
    aot_res: Option<&RecompileResult>,
    aot_diff: Option<&DifferentialResult>,
    aot_err: Option<&str>,
) -> DiagnosticCheck {
    if let Some(e) = aot_err {
        return DiagnosticCheck {
            name: "aot_c11_parity".into(),
            status: CheckStatus::Fail,
            detail: e.to_string(),
        };
    }
    if let (Some(res), Some(diff)) = (aot_res, aot_diff) {
        let back = res.backend_used.as_deref().unwrap_or("aot");
        let (status, note) = if diff.passed {
            (CheckStatus::Pass, String::new())
        } else if diff.static_cfg_incomplete {
            (
                CheckStatus::Warn,
                format!(" [missing AOT block beyond trace; {}]", diff.mismatches.join("; ")),
            )
        } else {
            (CheckStatus::Fail, format!(" [{}]", diff.mismatches.join("; ")))
        };
        let trace_info = match diff.trace_steps {
            Some(ts) => format!("trace={ts}/verify={} ", diff.verify_steps),
            None => format!("verify={} ", diff.verify_steps),
        };
        return DiagnosticCheck {
            name: "aot_c11_parity".into(),
            status,
            detail: format!(
                "{back}: {trace_info}interp={} ms vs target={} ms | steps={} exit={} halt={} stdout={} regs={} ram={} fb_sha={} audio_sha={} traps={}{note}",
                diff.interp_ms,
                diff.aot_ms,
                diff.steps_match,
                diff.exit_code_match,
                diff.halt_reason_match,
                diff.stdout_match,
                diff.final_regs_match,
                diff.ram_sha_match,
                diff.fb_sha_match,
                diff.audio_sha_match,
                diff.traps_match
            ),
        };
    }
    DiagnosticCheck {
        name: "aot_c11_parity".into(),
        status: CheckStatus::Skip,
        detail: "pass --with-aot to compile and verify AOT C11".into(),
    }
}

fn evaluate_framebuffer(
    fb: Option<&Framebuffer>,
    interp: Option<&RunReport>,
) -> DiagnosticCheck {
    if let Some(img) = fb {
        let nb = img.non_black_pixel_count();
        let uc = img.unique_color_count();
        let status = if nb > 0 { CheckStatus::Pass } else { CheckStatus::Warn };
        return DiagnosticCheck {
            name: "framebuffer_render".into(),
            status,
            detail: format!("{}x{} non_black={nb} unique_colors={uc}", img.width, img.height),
        };
    }
    if let Some(r) = interp {
        if let Some(s) = &r.framebuffer {
            let status = if s.non_black_pixels > 0 {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };
            return DiagnosticCheck {
                name: "framebuffer_render".into(),
                status,
                detail: format!(
                    "{}x{} non_black={} unique_colors={}",
                    s.width, s.height, s.non_black_pixels, s.unique_colors
                ),
            };
        }
    }
    DiagnosticCheck {
        name: "framebuffer_render".into(),
        status: CheckStatus::Skip,
        detail: "target did not present a framebuffer".into(),
    }
}

fn evaluate_external_correctness(
    corr: Option<&ExternalCorrectness>,
) -> (DiagnosticCheck, JsonValue) {
    let owned_default;
    let c = match corr {
        Some(explicit) => explicit,
        None => {
            owned_default = ExternalCorrectness::not_checked();
            &owned_default
        }
    };
    let check = DiagnosticCheck {
        name: "external_correctness".into(),
        status: c.status,
        detail: c.detail.clone(),
    };
    let json = JsonValue::obj(vec![
        ("status", JsonValue::String(c.status.as_str().to_string())),
        (
            "oracle",
            c.oracle
                .clone()
                .map(JsonValue::String)
                .unwrap_or(JsonValue::Null),
        ),
        ("detail", JsonValue::String(c.detail.clone())),
    ]);
    (check, json)
}

fn compute_parity_status(checks: &[DiagnosticCheck]) -> CheckStatus {
    let mut saw_pass = false;
    let mut saw_warn = false;
    for c in checks {
        if c.name == "native_jit_parity" || c.name == "aot_c11_parity" {
            match c.status {
                CheckStatus::Fail => return CheckStatus::Fail,
                CheckStatus::Warn => saw_warn = true,
                CheckStatus::Pass => saw_pass = true,
                CheckStatus::Skip | CheckStatus::NotChecked => {}
            }
        }
    }
    if saw_warn {
        CheckStatus::Warn
    } else if saw_pass {
        CheckStatus::Pass
    } else {
        CheckStatus::Skip
    }
}

fn compute_overall_status(checks: &[DiagnosticCheck]) -> CheckStatus {
    let mut overall = CheckStatus::Pass;
    for c in checks {
        overall = merge_status(overall, c.status);
    }
    overall
}

fn merge_status(a: CheckStatus, b: CheckStatus) -> CheckStatus {
    match (a, b) {
        (CheckStatus::Fail, _) | (_, CheckStatus::Fail) => CheckStatus::Fail,
        (CheckStatus::Warn, _) | (_, CheckStatus::Warn) => CheckStatus::Warn,
        _ => CheckStatus::Pass,
    }
}

fn format_report_markdown(
    overall: CheckStatus,
    checks: &[DiagnosticCheck],
    input: &DiagnosticInput<'_>,
    unsupported: &[(u64, String, String)],
    reg_diffs: &[String],
    grid: &[ur_core::image::RegionStat],
    ascii: &str,
) -> String {
    let target = input.target;
    let display_source = if input.shareable {
        sanitize_shareable_path(&target.source_path)
    } else {
        target.source_path.clone()
    };
    let mut md = String::new();
    let _ = writeln!(md, "# UniRecomp Diagnostic Report — `{display_source}` (`{}`)\n", overall.as_str());
    if input.shareable {
        let _ = writeln!(
            md,
            "> Shareable mode: user paths redacted; `aot/`, `lifted_ir.txt`, and framebuffer images omitted.\n"
        );
    }
    let parity_status = compute_parity_status(checks);
    let corr_chk = checks.iter().find(|c| c.name == "external_correctness");
    let corr_status = corr_chk.map(|c| c.status).unwrap_or(CheckStatus::NotChecked);
    let corr_detail = corr_chk
        .map(|c| c.detail.as_str())
        .unwrap_or("correctness: NOT CHECKED");
    let _ = writeln!(
        md,
        "- **Parity:** `{}` (Interpreter vs JIT vs AOT C11 — internal backend agreement only)",
        parity_status.as_str()
    );
    let _ = writeln!(
        md,
        "- **Correctness:** `{}` — {corr_detail}\n",
        corr_status.as_str()
    );

    // 0. Why Is the Program Stopped?
    let _ = writeln!(md, "## 0. Why Is the Program Stopped?\n");
    if let Some(sa) = input.interp_report.and_then(|r| r.stop_analysis.as_ref()) {
        let _ = writeln!(
            md,
            "- **Category:** `{}` (**{}**)",
            sa.category.as_str(),
            sa.category.label_pl()
        );
        let _ = writeln!(md, "- **Summary:** {}", sa.summary);
        if sa.loop_detected {
            if let (Some(ls), Some(le)) = (sa.loop_start_pc, sa.loop_end_pc) {
                let _ = writeln!(
                    md,
                    "- **Loop range:** `0x{ls:08x}..0x{le:08x}` ({} instructions)",
                    sa.loop_insns.len()
                );
            }
            if !sa.loop_insns.is_empty() {
                let _ = writeln!(md, "\n```text");
                for insn in &sa.loop_insns {
                    let _ = writeln!(md, "0x{:08x}  {}", insn.pc, insn.disasm);
                }
                let _ = writeln!(md, "```");
            }
            if !sa.polled_reads.is_empty() {
                let _ = writeln!(
                    md,
                    "\n| Addr | Register / Name | Reads | First -> Last | Changed? | Expected Source | Table Status |"
                );
                let _ = writeln!(md, "| --- | --- | ---: | --- | --- | --- | --- |");
                for pr in &sa.polled_reads {
                    let _ = writeln!(
                        md,
                        "| `0x{:08x}` | {} | {} | `0x{:x}` -> `0x{:x}` | `{}` | {} | `{}` ({}) |",
                        pr.addr,
                        pr.name,
                        pr.count,
                        pr.first_value,
                        pr.last_value,
                        pr.value_changed,
                        pr.expected_source,
                        pr.source_status,
                        pr.source_note
                    );
                }
            }
            if let Some(cond) = &sa.exit_condition {
                let _ = writeln!(md, "\n- **Inferred exit condition:** `{cond}`");
            }
            if let Some(src) = &sa.expected_source {
                let st = sa.source_status.as_deref().unwrap_or("unknown");
                let _ = writeln!(md, "- **Expected hardware source:** {src} (status: `{st}`)");
            }
        }
    } else if let Some(err) = input.interp_error {
        let _ = writeln!(md, "- **Category:** `unknown` (**nie wiadomo**)");
        let _ = writeln!(md, "- **Summary:** Interpreter did not run: `{err}`.");
    } else {
        let _ = writeln!(md, "- **Category:** `unknown` (**nie wiadomo**)");
        let _ = writeln!(md, "- **Summary:** Stop analysis unavailable.");
    }
    let _ = writeln!(md);

    // 1. Scorecard
    let _ = writeln!(md, "## 1. Diagnostic Scorecard\n");
    let _ = writeln!(md, "| Status | Check | Details |");
    let _ = writeln!(md, "| --- | --- | --- |");
    for c in checks {
        let _ = writeln!(md, "| `{}` | `{}` | {} |", c.status.as_str(), c.name, c.detail);
    }

    // 2. Target Anatomy
    let _ = writeln!(md, "\n## 2. Target & Container Anatomy");
    let _ = writeln!(md, "- **Source:** `{display_source}`");
    let _ = writeln!(md, "- **Kind:** `{}` | **ABI hint:** `{}`", target.kind.as_str(), target.abi_hint.as_deref().unwrap_or("none"));
    let _ = writeln!(md, "- **Primary SHA-256:** `{}`", target.primary_sha256);
    if let Some(ep) = &target.entrypoint_vfs_path {
        let _ = writeln!(md, "- **Entrypoint in VFS:** `{ep}`");
    }
    if let Some(gba) = &target.gba {
        let _ = writeln!(
            md,
            "- **GBA Header:** title=`{}` code=`{}` maker=`{}` fixed=`0x{:02x}` checksum_valid=`{}` entry=`0x{:08x}` size=`{} B`",
            gba.title, gba.game_code, gba.maker_code, gba.fixed_byte, gba.checksum_valid, gba.entry_branch_target, gba.rom_size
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
                    ur_core::formats::sfo::SfoValue::String(s) => { let _ = writeln!(md, "  - `{k}` = `{s}`"); }
                    ur_core::formats::sfo::SfoValue::U32(n) => { let _ = writeln!(md, "  - `{k}` = `{n}`"); }
                }
            }
        }
    }
    if let Some(elf) = &target.elf {
        let _ = writeln!(
            md,
            "- **ELF64:** machine=`{}` os_abi=`{}` entry=`0x{:x}` segments=`{}` sections=`{:?}`",
            elf.machine_name(), elf.os_abi_name(), elf.entry_addr, elf.segments.len(), elf.section_names
        );
    }
    if let Some(pe) = &target.pe {
        let _ = writeln!(
            md,
            "- **PE/COFF:** machine=`{}` pe32+=`{}` entry_rva=`0x{:x}` image_base=`0x{:x}` sections=`{:?}`",
            pe.machine_name(), pe.is_pe32_plus, pe.entry_rva, pe.image_base, pe.sections
        );
    }
    let _ = writeln!(md, "- **VFS ({} files):**", target.vfs.len());
    for (p, sz) in target.vfs.list() {
        let _ = writeln!(md, "  - `{p}` ({sz} bytes)");
    }

    // 3. Static UniIR Coverage
    let _ = writeln!(md, "\n## 3. Static UniIR Lifting Coverage");
    if let Some(ir) = input.ir {
        let total = ir.total_guest_insns();
        let unimpl = unsupported.len();
        let _ = writeln!(
            md,
            "- **Arch:** `{}` | **Blocks:** `{}` | **Guest Insns:** `{total}` | **UniIR Ops:** `{}` | **Unimplemented:** `{unimpl}`",
            ir.arch.as_str(),
            ir.blocks.len(),
            ir.total_ir_ops()
        );
        if ir.limit_reached {
            let _ = writeln!(
                md,
                "- **Coverage note:** inspected first {} instructions only (**limit reached** — not full binary).",
                ir.insn_limit.unwrap_or(total)
            );
        }
        if !unsupported.is_empty() {
            let _ = writeln!(md, "\n| Addr | Bytes | Reason |");
            let _ = writeln!(md, "| --- | --- | --- |");
            for (addr, hex, reason) in unsupported.iter().take(20) {
                let _ = writeln!(md, "| `0x{addr:x}` | `{hex}` | {reason} |");
            }
        }
    } else {
        let _ = writeln!(md, "Static UniIR lifting was skipped or unavailable for this target.");
    }

    // 4. Multi-Backend Parity Matrix
    let _ = writeln!(md, "\n## 4. Multi-Backend Parity Matrix");
    let _ = writeln!(
        md,
        "\n> Note: **parity** only verifies agreement across UniRecomp backends (shared lifter/runtime bugs pass parity). External hardware **correctness** is tracked separately (`correctness: {}`).",
        corr_status.as_str()
    );
    if let Some(r) = input.interp_report {
        let _ = writeln!(
            md,
            "\n- **Frame Counters (Interpreter):** `vblank_frames={}` | `vblank_intr_wait_calls={}` | `first_visible_frame={}`",
            r.vblank_frames,
            r.vblank_intr_wait_calls,
            r.first_visible_frame
                .map(|f| f.to_string())
                .unwrap_or_else(|| "none".into())
        );
        let _ = writeln!(md, "\n| Backend | Steps | Exit | Halt Reason | RAM SHA-256 | FB SHA-256 | Traps |");
        let _ = writeln!(md, "| --- | ---: | --- | --- | --- | --- | ---: |");
        let _ = writeln!(
            md,
            "| Interpreter | {} | `{:?}` | `{}` | `{}` | `{}` | {} |",
            r.steps_executed,
            r.exit_code,
            r.halt_reason,
            r.ram_sha256,
            r.framebuffer.as_ref().map(|f| f.sha256.as_str()).unwrap_or("—"),
            r.traps.len()
        );
        if let Some(j) = input.jit_report {
            let _ = writeln!(
                md,
                "| Native x86-64 JIT | {} | `{:?}` | `{}` | `{}` | `{}` | {} |",
                j.steps_executed,
                j.exit_code,
                j.halt_reason,
                j.ram_sha256,
                j.framebuffer.as_ref().map(|f| f.sha256.as_str()).unwrap_or("—"),
                j.traps.len()
            );
        }
        if let (Some(res), Some(diff)) = (input.aot_result, input.aot_diff) {
            let aot_steps_s = diff
                .aot_steps
                .map(|s| s.to_string())
                .unwrap_or_else(|| "—".into());
            let _ = writeln!(
                md,
                "| {} | {} | match=`{}` | `{}` | `{}` | `{}` | match=`{}` |",
                res.backend_used.as_deref().unwrap_or("AOT C11"),
                aot_steps_s,
                diff.exit_code_match,
                diff.aot_halt_reason.as_deref().unwrap_or("—"),
                diff.aot_ram_sha.as_deref().unwrap_or("—"),
                diff.aot_fb_sha.as_deref().unwrap_or("—"),
                diff.traps_match
            );
            if let Some(ts) = diff.trace_steps {
                let _ = writeln!(
                    md,
                    "\n- **AOT trace/verify window:** traced `{ts}` steps, verified up to `{}` steps (`regs_match={}`, `ram_match={}`, `halt_match={}`).",
                    diff.verify_steps,
                    diff.final_regs_match,
                    diff.ram_sha_match,
                    diff.halt_reason_match
                );
            }
            if !diff.mismatches.is_empty() {
                let _ = writeln!(md, "\n**AOT parity mismatches (Interpreter vs AOT):**");
                for m in &diff.mismatches {
                    let _ = writeln!(md, "- `{m}`");
                }
            }
        }
        if !reg_diffs.is_empty() {
            let _ = writeln!(md, "\n**Register/RAM parity diffs (Interpreter vs JIT):**");
            for d in reg_diffs {
                let _ = writeln!(md, "- `{d}`");
            }
        }
        if !r.stdout.is_empty() {
            let _ = writeln!(md, "\n**Captured stdout:**\n```text\n{}```", r.stdout);
        }
    } else if let Some(err) = input.interp_error {
        let _ = writeln!(md, "Execution skipped/failed: `{err}`");
    }

    // 5. Exercised Platform Shims
    if let Some(r) = input.interp_report {
        let _ = writeln!(md, "\n## 5. Exercised Platform Shims ({})", r.events.len());
        if r.events.is_empty() {
            let _ = writeln!(md, "No implemented MMIO, SWI, or syscall events recorded.");
        } else {
            let _ = writeln!(md, "\n| Kind | ID / Addr | Name | Calls | Last Value |");
            let _ = writeln!(md, "| --- | --- | --- | ---: | --- |");
            for ev in &r.events {
                let lv = ev
                    .last_value
                    .map(|v| format!("`0x{v:x}`"))
                    .unwrap_or_else(|| "—".into());
                let _ = writeln!(
                    md,
                    "| `{}` | `0x{:x}` | {} | {} | {} |",
                    ev.kind, ev.address_or_id, ev.name, ev.count, lv
                );
            }
        }

        // 5b. Hardware Gaps (active missing/partial/stub + ignored/low-impact)
        let active_gaps: Vec<_> = r.gaps.iter().filter(|g| g.is_active()).collect();
        let ignored_gaps: Vec<_> = r.gaps.iter().filter(|g| !g.is_active()).collect();
        let _ = writeln!(md, "\n## 5b. Hardware Gaps ({})", active_gaps.len());
        if active_gaps.is_empty() {
            let _ = writeln!(md, "No active `missing`, `partial`, or `stub` hardware gaps recorded.");
        } else {
            let _ = writeln!(md, "\n| Impact | Status | Addr / ID | Name | Calls | First PC | Detail |");
            let _ = writeln!(md, "| --- | --- | --- | --- | ---: | --- | --- |");
            for g in &active_gaps {
                let _ = writeln!(
                    md,
                    "| `{}` | `{}` | `0x{:x}` | {} | {} | `0x{:x}` | {} |",
                    g.impact.as_str(),
                    g.status.as_str(),
                    g.address_or_id,
                    g.name,
                    g.count,
                    g.first_guest_pc,
                    g.detail
                );
            }
        }
        if !ignored_gaps.is_empty() {
            let _ = writeln!(
                md,
                "\n### Ignored / Low-Impact Accesses ({} — safe to ignore)",
                ignored_gaps.len()
            );
            let _ = writeln!(md, "\n| Status | Addr / ID | Name | Calls | First PC | Reason |");
            let _ = writeln!(md, "| --- | --- | --- | ---: | --- | --- |");
            for g in &ignored_gaps {
                let _ = writeln!(
                    md,
                    "| `{}` | `0x{:x}` | {} | {} | `0x{:x}` | {} |",
                    g.status.as_str(),
                    g.address_or_id,
                    g.name,
                    g.count,
                    g.first_guest_pc,
                    g.detail
                );
            }
        }

        // 6. Shim Traps (sorted by impact and frequency matching r.gaps)
        let _ = writeln!(md, "\n## 6. Shim Traps ({})", r.traps.len());
        if r.traps.is_empty() {
            let _ = writeln!(md, "No unimplemented MMIO, syscall, or opcode traps were triggered.");
        } else {
            let mut sorted_traps: Vec<_> = r.traps.iter().collect();
            sorted_traps.sort_by_key(|t| {
                let matched = r.gaps.iter().find(|g| g.address_or_id == t.address_or_id);
                match matched {
                    Some(g) => (g.impact as u8, std::cmp::Reverse(g.count), g.status_rank(), t.address_or_id),
                    None => (2u8, std::cmp::Reverse(1u64), 4u8, t.address_or_id),
                }
            });
            for (i, trap) in sorted_traps.iter().enumerate() {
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

        // 7. Hot Blocks & Final Register Snapshot
        let _ = writeln!(md, "\n## 7. Hot Basic Blocks & Final CPU State");
        if !r.hot_blocks.is_empty() {
            let _ = writeln!(md, "\n**Top {} Hottest Blocks:**", r.hot_blocks.len());
            for (pc, hits) in &r.hot_blocks {
                let _ = writeln!(md, "- `0x{pc:08x}`: `{hits}` entries");
            }
        }
        if !r.final_regs.is_empty() {
            let _ = writeln!(md, "\n**Final Registers / Flags (Interpreter):**");
            let _ = writeln!(md, "```text");
            for (k, v) in &r.final_regs {
                let _ = writeln!(md, "{k:<6} = {v}");
            }
            let _ = writeln!(md, "```");
        }

        // 8. Head & Tail Execution Trace
        let _ = writeln!(md, "\n## 8. Execution Trace (Head & Tail)");
        let _ = writeln!(md, "\n**Head (first {}):**\n```text", r.trace.len().min(20));
        for e in r.trace.iter().take(20) {
            let _ = writeln!(md, "{:>6}  0x{:08x}  {}", e.step, e.pc, e.disasm);
        }
        let _ = writeln!(md, "```");
        if !r.tail_trace.is_empty() {
            let start = r.tail_trace.len().saturating_sub(20);
            let slice = &r.tail_trace[start..];
            let _ = writeln!(md, "\n**Tail (last {} before halt/trap):**\n```text", slice.len());
            for e in slice {
                let _ = writeln!(md, "{:>6}  0x{:08x}  {}", e.step, e.pc, e.disasm);
            }
            let _ = writeln!(md, "```");
        }
    }

    // 9. Framebuffer Spatial Diagnostics
    let _ = writeln!(md, "\n## 9. Framebuffer Spatial Diagnostics");
    if let Some(r) = input.interp_report {
        let _ = writeln!(
            md,
            "- **VBlank frames:** `{}` | **VBlankIntrWait calls:** `{}` | **First visible frame:** `{}`",
            r.vblank_frames,
            r.vblank_intr_wait_calls,
            r.first_visible_frame
                .map(|f| f.to_string())
                .unwrap_or_else(|| "none".into())
        );
    }
    if let Some(fb) = input.framebuffer {
        let _ = writeln!(
            md,
            "- **Dimensions:** `{}x{}` | **Non-black:** `{}` | **Unique colors:** `{}` | **SHA-256:** `{}`",
            fb.width,
            fb.height,
            fb.non_black_pixel_count(),
            fb.unique_color_count(),
            fb.sha256_hex()
        );
        if !input.shareable && !ascii.is_empty() {
            let _ = writeln!(md, "\n**ASCII Luminance Preview (24x8):**\n```text\n{ascii}\n```");
        }
        if !grid.is_empty() {
            let _ = writeln!(md, "\n**4x4 RGB Region Grid:**\n| Cell (row,col) | Avg RGB | Fill % |");
            let _ = writeln!(md, "| --- | --- | ---: |");
            for cell in grid {
                let _ = writeln!(
                    md,
                    "| `({},{})` | `({:>3},{:>3},{:>3})` | {}% |",
                    cell.row, cell.col, cell.avg_r, cell.avg_g, cell.avg_b, cell.fill_pct
                );
            }
        }
    } else {
        let _ = writeln!(md, "No framebuffer was presented by this target.");
    }
    if let Some(r) = input.interp_report {
        if !r.frame_checkpoints.is_empty() {
            let _ = writeln!(md, "\n**Frame Checkpoints:**\n| VBlank Frame | Step | Non-black | Unique colors | First Visible | SHA-256 |");
            let _ = writeln!(md, "| ---: | ---: | ---: | ---: | --- | --- |");
            for cp in &r.frame_checkpoints {
                let sha_short = if cp.sha256.len() > 12 {
                    &cp.sha256[..12]
                } else {
                    &cp.sha256
                };
                let _ = writeln!(
                    md,
                    "| {} | {} | {} | {} | `{}` | `{sha_short}...` |",
                    cp.vblank_frame, cp.step, cp.non_black_pixels, cp.unique_colors, cp.is_first_visible
                );
            }
        }
    }

    // 10. Hypothesis-Driven Loop Protocol (P2)
    let _ = writeln!(md, "\n## 10. Diagnostic Review Tasks (Local AI Session)");
    let _ = writeln!(md, "1. Start from `## 0. Why Is the Program Stopped?`. Do not fix traps one by one in arbitrary order.");
    let _ = writeln!(md, "2. State **one** hypothesis backed by concrete evidence from this report (address, register, value).");
    let _ = writeln!(md, "3. Write a minimal test ROM that **fails before the fix**.");
    let _ = writeln!(md, "4. Implement the smallest clean-room fix across all backends (Interpreter, JIT, AOT C11).");
    let _ = writeln!(md, "5. Run unit/integration tests, reference test ROMs, and the target program; report **before and after** results.");
    let _ = writeln!(md, "6. List explicitly **what was NOT checked**. Never claim \"full compliance\" when only demos were tested.");
    let _ = writeln!(md, "7. If data is missing, ask for a specific additional trace instead of guessing.");

    md
}
