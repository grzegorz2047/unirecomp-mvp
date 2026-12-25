//! Tail-loop stop analyzer answering "Why is the program stopped?" from execution traces and reads.

use crate::engine::TraceEntry;
use crate::platform::gba::IoReadStat;
use crate::platform::gba_mmio::{gba_io_register_name, gba_wait_source_label, lookup_gba_mmio};
use std::collections::{BTreeMap, BTreeSet};
use ur_core::json::JsonValue;
use ur_ir::Width;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopCategory {
    Hang,
    WaitingInput,
    WaitingVBlank,
    NormalProgress,
    Unknown,
}

impl StopCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            StopCategory::Hang => "hang",
            StopCategory::WaitingInput => "waiting_input",
            StopCategory::WaitingVBlank => "waiting_vblank",
            StopCategory::NormalProgress => "normal_progress",
            StopCategory::Unknown => "unknown",
        }
    }

    pub fn label_pl(&self) -> &'static str {
        match self {
            StopCategory::Hang => "zawieszenie",
            StopCategory::WaitingInput => "czeka na wejście",
            StopCategory::WaitingVBlank => "czeka na VBlank",
            StopCategory::NormalProgress => "normalna praca",
            StopCategory::Unknown => "nie wiadomo",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TailRead {
    pub step: u64,
    pub pc: u64,
    pub addr: u64,
    pub width: Option<Width>,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopInsn {
    pub pc: u64,
    pub disasm: String,
}

#[derive(Debug, Clone)]
pub struct LoopReadObservation {
    pub addr: u64,
    pub name: String,
    pub count: u64,
    pub first_value: u64,
    pub last_value: u64,
    pub value_changed: bool,
    pub read_pc: u64,
    pub expected_source: String,
    pub source_status: String,
    pub source_note: String,
}

impl LoopReadObservation {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("addr", JsonValue::String(format!("0x{:x}", self.addr))),
            ("name", JsonValue::String(self.name.clone())),
            ("count", JsonValue::Number(self.count as f64)),
            ("first_value", JsonValue::String(format!("0x{:x}", self.first_value))),
            ("last_value", JsonValue::String(format!("0x{:x}", self.last_value))),
            ("value_changed", JsonValue::Bool(self.value_changed)),
            ("read_pc", JsonValue::String(format!("0x{:x}", self.read_pc))),
            ("expected_source", JsonValue::String(self.expected_source.clone())),
            ("source_status", JsonValue::String(self.source_status.clone())),
            ("source_note", JsonValue::String(self.source_note.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct StopAnalysis {
    pub category: StopCategory,
    pub summary: String,
    pub loop_detected: bool,
    pub loop_start_pc: Option<u64>,
    pub loop_end_pc: Option<u64>,
    pub loop_insns: Vec<LoopInsn>,
    pub polled_reads: Vec<LoopReadObservation>,
    pub exit_condition: Option<String>,
    pub expected_source: Option<String>,
    pub source_status: Option<String>,
}

impl StopAnalysis {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("category", JsonValue::String(self.category.as_str().to_string())),
            ("category_label", JsonValue::String(self.category.label_pl().to_string())),
            ("summary", JsonValue::String(self.summary.clone())),
            ("loop_detected", JsonValue::Bool(self.loop_detected)),
            (
                "loop_start_pc",
                self.loop_start_pc
                    .map(|p| JsonValue::String(format!("0x{p:x}")))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "loop_end_pc",
                self.loop_end_pc
                    .map(|p| JsonValue::String(format!("0x{p:x}")))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "loop_insns",
                JsonValue::Array(
                    self.loop_insns
                        .iter()
                        .map(|i| {
                            JsonValue::obj(vec![
                                ("pc", JsonValue::String(format!("0x{:x}", i.pc))),
                                ("disasm", JsonValue::String(i.disasm.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "polled_reads",
                JsonValue::Array(self.polled_reads.iter().map(|r| r.to_json()).collect()),
            ),
            (
                "exit_condition",
                self.exit_condition
                    .clone()
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "expected_source",
                self.expected_source
                    .clone()
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "source_status",
                self.source_status
                    .clone()
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

pub fn detect_tail_loop(tail_trace: &[TraceEntry]) -> Option<Vec<LoopInsn>> {
    let len = tail_trace.len();
    if len < 2 {
        return None;
    }

    // Pass 1: exact periodic suffix (handles tight polling loops & self-branches cleanly).
    let max_period = (len / 2).min(32);
    for period in 1..=max_period {
        let a = &tail_trace[len - 2 * period..len - period];
        let b = &tail_trace[len - period..len];
        if a.iter().zip(b.iter()).all(|(x, y)| x.pc == y.pc) {
            return Some(
                b.iter()
                    .map(|e| LoopInsn {
                        pc: e.pc,
                        disasm: e.disasm.clone(),
                    })
                    .collect(),
            );
        }
    }

    // Pass 2: fallback for small loops with conditional inner branch or occasional IRQ.
    let win_start = len.saturating_sub(32);
    let window = &tail_trace[win_start..];
    if window.len() < 12 {
        return None;
    }
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for e in window {
        *counts.entry(e.pc).or_insert(0) += 1;
    }
    if counts.len() > 16 {
        return None;
    }
    let tail_8 = &window[window.len().saturating_sub(8)..];
    if !tail_8.iter().all(|e| counts.get(&e.pc).copied().unwrap_or(0) >= 2) {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut insns = Vec::new();
    for e in window {
        if counts.get(&e.pc).copied().unwrap_or(0) >= 2 && seen.insert(e.pc) {
            insns.push(LoopInsn {
                pc: e.pc,
                disasm: e.disasm.clone(),
            });
        }
    }
    if insns.is_empty() {
        None
    } else {
        Some(insns)
    }
}

fn read_priority_bucket(addr: u64) -> u8 {
    let a = addr & 0xFFFF_FFFF;
    if (0x0400_0000..0x0400_0400).contains(&a) {
        0 // MMIO
    } else if a == 0x0300_7FF8 || a == 0x0300_7FF9 || a == 0x03FF_FFF8 || a == 0x03FF_FFF9 {
        1 // BIOS_INTR_CHECK
    } else if !(a < 0x4000 || (0x0200_0000..0x0E02_0000).contains(&a)) {
        2 // Unmapped memory
    } else if (0x0200_0000..0x0400_0000).contains(&a) {
        3 // EWRAM / IWRAM flag
    } else {
        4 // Other mapped memory (e.g. VRAM/PAL/ROM)
    }
}

fn is_rom_addr(addr: u64) -> bool {
    (0x0800_0000..0x0E00_0000).contains(&(addr & 0xFFFF_FFFF))
}

fn collect_loop_reads(
    loop_insns: &[LoopInsn],
    tail_reads: &[TailRead],
    io_stats: &[IoReadStat],
    timer_enabled_mask: u8,
    irq_summary: (bool, u16, u16, bool),
) -> Vec<LoopReadObservation> {
    let loop_pcs: BTreeSet<u64> = loop_insns.iter().map(|i| i.pc).collect();
    let io_map: BTreeMap<u64, &IoReadStat> = io_stats.iter().map(|s| (s.addr, s)).collect();

    struct Acc {
        count: u64,
        first_value: u64,
        last_value: u64,
        changed: bool,
        first_pc: u64,
    }
    let mut grouped: BTreeMap<u64, Acc> = BTreeMap::new();
    for tr in tail_reads {
        if !loop_pcs.contains(&tr.pc) {
            continue;
        }
        let a = tr.addr & 0xFFFF_FFFF;
        grouped
            .entry(a)
            .and_modify(|acc| {
                acc.count = acc.count.saturating_add(1);
                acc.last_value = tr.value;
                if tr.value != acc.first_value {
                    acc.changed = true;
                }
            })
            .or_insert(Acc {
                count: 1,
                first_value: tr.value,
                last_value: tr.value,
                changed: false,
                first_pc: tr.pc,
            });
    }

    let has_non_rom = grouped.keys().any(|&a| !is_rom_addr(a));
    let (ime, ie, if_flags, has_vec) = irq_summary;
    let mut out = Vec::new();

    for (addr, acc) in grouped {
        if has_non_rom && is_rom_addr(addr) {
            continue;
        }
        let (name, count, first_value, last_value, value_changed, read_pc, expected_source, source_status, mut source_note) =
            if (0x0400_0000..0x0400_0400).contains(&addr) {
                let off = addr - 0x0400_0000;
                let (cnt, fv, lv, chg, rpc) = if let Some(st) = io_map.get(&addr) {
                    (st.count, st.first_value, st.last_value, st.changed, st.first_pc)
                } else {
                    (acc.count, acc.first_value, acc.last_value, acc.changed, acc.first_pc)
                };
                let (status, note) = match lookup_gba_mmio(off) {
                    Some(spec) => (spec.status.as_str().to_string(), spec.note.to_string()),
                    None => ("missing".to_string(), "unlisted GBA MMIO register".to_string()),
                };
                (
                    gba_io_register_name(addr).to_string(),
                    cnt,
                    fv,
                    lv,
                    chg,
                    rpc,
                    gba_wait_source_label(addr).to_string(),
                    status,
                    note,
                )
            } else if addr == 0x0300_7FF8 || addr == 0x0300_7FF9 || addr == 0x03FF_FFF8 || addr == 0x03FF_FFF9 {
                (
                    "BIOS_INTR_CHECK".to_string(),
                    acc.count,
                    acc.first_value,
                    acc.last_value,
                    acc.changed,
                    acc.first_pc,
                    "interrupt (BIOS VBlank/IRQ flag)".to_string(),
                    "implemented".to_string(),
                    format!("IME={ime} IE=0x{ie:04x} IF=0x{if_flags:04x} irq_vec={has_vec}"),
                )
            } else if (0x0200_0000..0x0400_0000).contains(&addr) {
                (
                    format!("RAM@0x{addr:08x}"),
                    acc.count,
                    acc.first_value,
                    acc.last_value,
                    acc.changed,
                    acc.first_pc,
                    "interrupt / DMA / CPU state (RAM)".to_string(),
                    "implemented".to_string(),
                    "memory flag in WRAM (typically updated by IRQ handler or DMA)".to_string(),
                )
            } else if addr < 0x4000 || (0x0500_0000..0x0E02_0000).contains(&addr) {
                (
                    format!("MEM@0x{addr:08x}"),
                    acc.count,
                    acc.first_value,
                    acc.last_value,
                    acc.changed,
                    acc.first_pc,
                    gba_wait_source_label(addr).to_string(),
                    "implemented".to_string(),
                    "mapped memory read".to_string(),
                )
            } else {
                (
                    format!("Unmapped@0x{addr:08x}"),
                    acc.count,
                    acc.first_value,
                    acc.last_value,
                    acc.changed,
                    acc.first_pc,
                    "unmapped memory".to_string(),
                    "missing".to_string(),
                    "address outside GBA memory map (reads 0)".to_string(),
                )
            };

        if (0x0400_0100..=0x0400_010D).contains(&addr) && ((addr - 0x0400_0100) % 4) <= 1 && !value_changed {
            let ch = ((addr - 0x0400_0100) / 4) as u8;
            if (timer_enabled_mask & (1u8 << ch)) == 0 {
                source_note.push_str(&format!("; timer enable bit (TM{ch}CNT_H bit 7) is 0"));
            }
        }

        out.push(LoopReadObservation {
            addr,
            name,
            count,
            first_value,
            last_value,
            value_changed,
            read_pc,
            expected_source,
            source_status,
            source_note,
        });
    }

    out.sort_by(|a, b| {
        read_priority_bucket(a.addr)
            .cmp(&read_priority_bucket(b.addr))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.addr.cmp(&b.addr))
    });
    out
}

fn parse_cond_branch_suffix(disasm: &str) -> Option<&'static str> {
    let mnem = disasm.split_whitespace().next()?.to_ascii_lowercase();
    match mnem.as_str() {
        "beq" => Some("eq"),
        "bne" => Some("ne"),
        "bcs" | "bhs" => Some("cs"),
        "bcc" | "blo" => Some("cc"),
        "bmi" => Some("mi"),
        "bpl" => Some("pl"),
        "bhi" => Some("hi"),
        "bls" => Some("ls"),
        "bge" => Some("ge"),
        "blt" => Some("lt"),
        "bgt" => Some("gt"),
        "ble" => Some("le"),
        _ => None,
    }
}

fn parse_last_operand(disasm: &str) -> Option<&str> {
    let no_comment = disasm.split(';').next()?.trim();
    let (_, rhs) = no_comment.rsplit_once(',')?;
    Some(rhs.trim().trim_start_matches('#'))
}

pub fn infer_exit_condition(
    loop_insns: &[LoopInsn],
    primary: Option<&LoopReadObservation>,
) -> Option<String> {
    if loop_insns.is_empty() {
        return None;
    }
    let subject = primary.map(|r| r.name.as_str()).unwrap_or("reg");
    if loop_insns.len() == 1 {
        let lower = loop_insns[0].disasm.to_ascii_lowercase();
        if lower.starts_with("b ") || lower.starts_with("jmp ") {
            return Some("none (unconditional self-branch)".into());
        }
    }

    let mut branch_idx = None;
    let mut branch_cond = None;
    for (i, insn) in loop_insns.iter().enumerate().rev() {
        if let Some(cond) = parse_cond_branch_suffix(&insn.disasm) {
            branch_idx = Some(i);
            branch_cond = Some(cond);
            break;
        }
    }
    let (bi, cond) = (branch_idx?, branch_cond?);

    // Search backwards (wrapping around once if compare was at the end of a rotated slice) for flag setter.
    for step in 1..=loop_insns.len() {
        let idx = (bi + loop_insns.len() - step) % loop_insns.len();
        let dis = &loop_insns[idx].disasm;
        let mnem = dis.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if matches!(mnem.as_str(), "cmp" | "cmp.w" | "cmp.b") {
            if let Some(rhs) = parse_last_operand(dis) {
                let exit_op = match cond {
                    "eq" => "!=",
                    "ne" => "==",
                    "cc" => ">=",
                    "cs" => "<",
                    "ls" => ">",
                    "hi" => "<=",
                    "lt" => ">= (signed)",
                    "ge" => "< (signed)",
                    "le" => "> (signed)",
                    "gt" => "<= (signed)",
                    _ => return Some(format!("branch `{}` not taken", loop_insns[bi].disasm)),
                };
                return Some(format!("{subject} {exit_op} {rhs}"));
            }
        } else if matches!(mnem.as_str(), "tst" | "ands" | "and") {
            if let Some(rhs) = parse_last_operand(dis) {
                return match cond {
                    "ne" => Some(format!("({subject} & {rhs}) == 0")),
                    "eq" => Some(format!("({subject} & {rhs}) != 0")),
                    _ => Some(format!("branch `{}` not taken", loop_insns[bi].disasm)),
                };
            }
        } else if mnem == "teq" {
            if let Some(rhs) = parse_last_operand(dis) {
                return match cond {
                    "ne" => Some(format!("{subject} == {rhs}")),
                    "eq" => Some(format!("{subject} != {rhs}")),
                    _ => Some(format!("branch `{}` not taken", loop_insns[bi].disasm)),
                };
            }
        }
    }

    Some(format!("branch `{}` not taken", loop_insns[bi].disasm))
}

fn loop_has_vblank_swi(loop_insns: &[LoopInsn]) -> bool {
    loop_insns.iter().any(|i| {
        let lower = i.disasm.to_ascii_lowercase();
        lower.contains("swi #0x5")
            || lower.contains("swi #0x50000")
            || lower.contains("swi #0x4")
            || lower.contains("swi #0x40000")
            || lower.contains("swi #0x2")
            || lower.contains("swi #0x20000")
    })
}

fn cond_tests_bit2(exit_cond: Option<&str>) -> bool {
    let Some(c) = exit_cond else { return false };
    let lower = c.to_ascii_lowercase();
    lower.contains("& 0x2)") || lower.contains("& 0x02)") || lower.contains("& 0x0002)")
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_gba_stop(
    halt_reason: &str,
    exit_code: Option<i64>,
    steps_executed: u64,
    vblank_frames: u32,
    tail_trace: &[TraceEntry],
    tail_reads: &[TailRead],
    io_stats: &[IoReadStat],
    timer_enabled_mask: u8,
    irq_summary: (bool, u16, u16, bool),
) -> StopAnalysis {
    if exit_code == Some(0) {
        return StopAnalysis {
            category: StopCategory::NormalProgress,
            summary: format!("Program exited/stopped normally: {halt_reason}."),
            loop_detected: false,
            loop_start_pc: None,
            loop_end_pc: None,
            loop_insns: Vec::new(),
            polled_reads: Vec::new(),
            exit_condition: None,
            expected_source: None,
            source_status: None,
        };
    }

    if halt_reason.contains("unimplemented opcode")
        || halt_reason.contains("strict mode aborted")
        || exit_code.map(|c| c != 0).unwrap_or(false)
    {
        return StopAnalysis {
            category: StopCategory::Hang,
            summary: format!("Execution aborted: {halt_reason}."),
            loop_detected: false,
            loop_start_pc: None,
            loop_end_pc: None,
            loop_insns: Vec::new(),
            polled_reads: Vec::new(),
            exit_condition: None,
            expected_source: None,
            source_status: None,
        };
    }

    if let Some(loop_insns) = detect_tail_loop(tail_trace) {
        let loop_start_pc = loop_insns.iter().map(|i| i.pc).min();
        let loop_end_pc = loop_insns.iter().map(|i| i.pc).max();
        let polled_reads = collect_loop_reads(
            &loop_insns,
            tail_reads,
            io_stats,
            timer_enabled_mask,
            irq_summary,
        );
        let primary = polled_reads.first();
        let exit_condition = infer_exit_condition(&loop_insns, primary);

        let is_uncond_self = loop_insns.len() == 1
            && loop_insns[0].disasm.to_ascii_lowercase().starts_with("b ");

        let (category, expected_source, source_status, summary) = if let Some(p) = primary {
            let a = p.addr & 0xFFFF_FFFF;
            if (0x0400_0130..=0x0400_0131).contains(&a) {
                (
                    StopCategory::WaitingInput,
                    Some(p.expected_source.clone()),
                    Some(p.source_status.clone()),
                    format!(
                        "Loop polls {} (0x{:08x}) {} times (value=0x{:x}, changed={}); waiting for user button input.",
                        p.name, p.addr, p.count, p.last_value, p.value_changed
                    ),
                )
            } else if (0x0400_0004..=0x0400_0005).contains(&a) {
                if cond_tests_bit2(exit_condition.as_deref()) && (p.last_value & 0x2) == 0 {
                    (
                        StopCategory::Hang,
                        Some("PPU / HBlank (DISPSTAT bit 1)".to_string()),
                        Some("partial".to_string()),
                        format!(
                            "Loop stuck polling DISPSTAT HBlank flag (bit 1); read {} times (last=0x{:x}, bit 1 never set). HBlank flag is not implemented (status: partial).",
                            p.count, p.last_value
                        ),
                    )
                } else {
                    (
                        StopCategory::WaitingVBlank,
                        Some(p.expected_source.clone()),
                        Some(p.source_status.clone()),
                        format!(
                            "Loop polls {} (0x{:08x}) {} times (0x{:x} -> 0x{:x}); waiting for VBlank/LCD status.",
                            p.name, p.addr, p.count, p.first_value, p.last_value
                        ),
                    )
                }
            } else if (0x0400_0006..=0x0400_0007).contains(&a) {
                (
                    StopCategory::WaitingVBlank,
                    Some(p.expected_source.clone()),
                    Some(p.source_status.clone()),
                    format!(
                        "Loop polls {} (0x{:08x}) {} times (0x{:x} -> 0x{:x}); waiting for VBlank scanline.",
                        p.name, p.addr, p.count, p.first_value, p.last_value
                    ),
                )
            } else if loop_has_vblank_swi(&loop_insns) {
                (
                    StopCategory::WaitingVBlank,
                    Some("PPU / VBlank (BIOS SWI)".to_string()),
                    Some("implemented".to_string()),
                    "Loop waits in BIOS VBlank/IRQ wait SWI.".to_string(),
                )
            } else if (a == 0x0300_7FF8 || a == 0x0300_7FF9 || a == 0x03FF_FFF8 || a == 0x03FF_FFF9)
                && irq_summary.0
                && (irq_summary.1 & 1) != 0
                && irq_summary.3
                && p.value_changed
            {
                (
                    StopCategory::WaitingVBlank,
                    Some(p.expected_source.clone()),
                    Some(p.source_status.clone()),
                    format!(
                        "Loop polls BIOS_INTR_CHECK (0x{a:08x}) with VBlank IRQ enabled; value changed (0x{:x} -> 0x{:x}).",
                        p.first_value, p.last_value
                    ),
                )
            } else if !p.value_changed {
                (
                    StopCategory::Hang,
                    Some(p.expected_source.clone()),
                    Some(p.source_status.clone()),
                    format!(
                        "Loop stuck reading {} (0x{:08x}) {} times; value stayed constant at 0x{:x} (source: {}, status: {}).",
                        p.name, p.addr, p.count, p.last_value, p.expected_source, p.source_status
                    ),
                )
            } else {
                (
                    StopCategory::NormalProgress,
                    Some(p.expected_source.clone()),
                    Some(p.source_status.clone()),
                    format!(
                        "Loop reads {} (0x{:08x}) {} times and value is changing (0x{:x} -> 0x{:x}).",
                        p.name, p.addr, p.count, p.first_value, p.last_value
                    ),
                )
            }
        } else if loop_has_vblank_swi(&loop_insns) {
            (
                StopCategory::WaitingVBlank,
                Some("PPU / VBlank (BIOS SWI)".to_string()),
                Some("implemented".to_string()),
                "Loop waits in BIOS VBlank/IRQ wait SWI.".to_string(),
            )
        } else if is_uncond_self {
            (
                StopCategory::Hang,
                Some("none (infinite self-branch)".to_string()),
                Some("missing".to_string()),
                format!("CPU is trapped in unconditional self-branch at 0x{:08x}.", loop_insns[0].pc),
            )
        } else if vblank_frames > 0 {
            (
                StopCategory::NormalProgress,
                None,
                None,
                format!("Pure-CPU loop executed across {vblank_frames} hardware VBlank frame(s) before max_steps."),
            )
        } else {
            (
                StopCategory::Unknown,
                None,
                None,
                "Tight loop detected without recognizable MMIO or memory read.".to_string(),
            )
        };

        return StopAnalysis {
            category,
            summary,
            loop_detected: true,
            loop_start_pc,
            loop_end_pc,
            loop_insns,
            polled_reads,
            exit_condition,
            expected_source,
            source_status,
        };
    }

    if vblank_frames > 0 || steps_executed >= 1000 {
        StopAnalysis {
            category: StopCategory::NormalProgress,
            summary: format!(
                "Program was still progressing when max_steps was reached ({steps_executed} steps, {vblank_frames} VBlank frame(s)); increase --max-steps to inspect further."
            ),
            loop_detected: false,
            loop_start_pc: None,
            loop_end_pc: None,
            loop_insns: Vec::new(),
            polled_reads: Vec::new(),
            exit_condition: None,
            expected_source: None,
            source_status: None,
        }
    } else {
        StopAnalysis {
            category: StopCategory::Unknown,
            summary: format!("Stopped after {steps_executed} steps ({halt_reason}) without an identifiable loop."),
            loop_detected: false,
            loop_start_pc: None,
            loop_end_pc: None,
            loop_insns: Vec::new(),
            polled_reads: Vec::new(),
            exit_condition: None,
            expected_source: None,
            source_status: None,
        }
    }
}

pub fn analyze_elf_stop(
    halt_reason: &str,
    exit_code: Option<i64>,
    steps_executed: u64,
    tail_trace: &[TraceEntry],
) -> StopAnalysis {
    if exit_code == Some(0) {
        return StopAnalysis {
            category: StopCategory::NormalProgress,
            summary: format!("Program exited cleanly: {halt_reason}."),
            loop_detected: false,
            loop_start_pc: None,
            loop_end_pc: None,
            loop_insns: Vec::new(),
            polled_reads: Vec::new(),
            exit_condition: None,
            expected_source: None,
            source_status: None,
        };
    }
    if halt_reason.contains("unimplemented opcode")
        || halt_reason.contains("strict mode aborted")
        || exit_code.map(|c| c != 0).unwrap_or(false)
    {
        return StopAnalysis {
            category: StopCategory::Hang,
            summary: format!("Execution aborted: {halt_reason}."),
            loop_detected: false,
            loop_start_pc: None,
            loop_end_pc: None,
            loop_insns: Vec::new(),
            polled_reads: Vec::new(),
            exit_condition: None,
            expected_source: None,
            source_status: None,
        };
    }
    if let Some(loop_insns) = detect_tail_loop(tail_trace) {
        let loop_start_pc = loop_insns.iter().map(|i| i.pc).min();
        let loop_end_pc = loop_insns.iter().map(|i| i.pc).max();
        let exit_condition = infer_exit_condition(&loop_insns, None);
        return StopAnalysis {
            category: StopCategory::Unknown,
            summary: format!("Stopped inside a repeated loop at max_steps ({steps_executed} steps)."),
            loop_detected: true,
            loop_start_pc,
            loop_end_pc,
            loop_insns,
            polled_reads: Vec::new(),
            exit_condition,
            expected_source: None,
            source_status: None,
        };
    }
    StopAnalysis {
        category: if steps_executed >= 1000 {
            StopCategory::NormalProgress
        } else {
            StopCategory::Unknown
        },
        summary: format!("Stopped after {steps_executed} steps: {halt_reason}."),
        loop_detected: false,
        loop_start_pc: None,
        loop_end_pc: None,
        loop_insns: Vec::new(),
        polled_reads: Vec::new(),
        exit_condition: None,
        expected_source: None,
        source_status: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{run_target, RunConfig};
    use ur_core::formats::detect::load_bytes;

    fn make_gba_rom(title: &str, words: &[u32]) -> ur_core::formats::detect::LoadedTarget {
        let mut rom = vec![0u8; 4096];
        rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes()); // b 0x0800_00C0
        let tb = title.as_bytes();
        let n = tb.len().min(12);
        rom[0xA0..0xA0 + n].copy_from_slice(&tb[..n]);
        rom[0xAC..0xB0].copy_from_slice(b"URT4");
        rom[0xB0..0xB2].copy_from_slice(b"UR");
        rom[0xB2] = 0x96;
        let mut chk: u8 = 0;
        for &b in &rom[0xA0..0xBD] {
            chk = chk.wrapping_sub(b);
        }
        rom[0xBD] = chk.wrapping_sub(0x19);
        for (i, w) in words.iter().enumerate() {
            let off = 0xC0 + i * 4;
            rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        load_bytes("mem://stop_test.gba", "stop_test.gba", "gba", rom).unwrap()
    }

    #[test]
    fn key_wait_mini_rom_classifies_as_waiting_input() {
        let target = make_gba_rom(
            "URKEYWAIT",
            &[0xE3A0_0301, 0xE280_0E13, 0xE1D0_10B0, 0xE311_0001, 0x1AFF_FFFC],
        );
        let (rep, _) = run_target(
            &target,
            &RunConfig {
                max_steps: 200,
                ..RunConfig::default()
            },
        )
        .unwrap();
        let sa = rep.stop_analysis.expect("stop_analysis populated");
        assert_eq!(sa.category, StopCategory::WaitingInput, "summary: {}", sa.summary);
        assert_eq!(sa.category.label_pl(), "czeka na wejście");
        let cond = sa.exit_condition.expect("exit_condition present");
        assert!(cond.contains("KEYINPUT") && cond.contains("& 0x1") && cond.contains("== 0"), "cond={cond}");
        assert!(sa.expected_source.as_deref().unwrap_or("").contains("keypad"));
        assert_eq!(sa.source_status.as_deref(), Some("implemented"));
    }

    #[test]
    fn tm3_stuck_loop_simulating_red_diag_v04_classifies_as_hang_and_points_to_tm3() {
        // 1) Write audio SOUNDCNT_X stub (0x0400_0084) + unmapped ROM write (0x0900_0000)
        // 2) Poll disabled TM3CNT_L (0x0400_010C): ldrh r2, [r0]; cmp r2, #0x11; bls loop
        let words = [
            0xE3A0_0301u32, // mov r0, #0x04000000
            0xE280_0F21,    // add r0, r0, #0x84 (SOUNDCNT_X)
            0xE3A0_108F,    // mov r1, #0x8f
            0xE1C0_10B0,    // strh r1, [r0]
            0xE3A0_0409,    // mov r0, #0x09000000
            0xE580_1000,    // str r1, [r0] (unrelated trap)
            0xE3A0_0301,    // mov r0, #0x04000000
            0xE280_0C01,    // add r0, r0, #0x100
            0xE280_000C,    // add r0, r0, #0x0C (TM3CNT_L = 0x0400010C)
            // loop @ +9:
            0xE1D0_20B0,    // ldrh r2, [r0]
            0xE352_0011,    // cmp r2, #0x11
            0x9AFF_FFFC,    // bls loop (back 3 insns -> -16 from pc+8)
        ];
        let target = make_gba_rom("URTM3HANG", &words);
        let (rep, _) = run_target(
            &target,
            &RunConfig {
                max_steps: 200,
                ..RunConfig::default()
            },
        )
        .unwrap();
        let sa = rep.stop_analysis.expect("stop_analysis populated");
        assert_eq!(sa.category, StopCategory::Hang, "summary: {}", sa.summary);
        assert_eq!(sa.category.label_pl(), "zawieszenie");
        assert!(!sa.polled_reads.is_empty());
        let p = &sa.polled_reads[0];
        assert_eq!(p.addr, 0x0400_010C);
        assert_eq!(p.name, "TM3CNT_L");
        assert!(!p.value_changed);
        assert!(p.count >= 20, "expected >= 20 TM3 reads, got {}", p.count);
        assert_eq!(sa.exit_condition.as_deref(), Some("TM3CNT_L > 0x11"));
        assert!(sa.expected_source.as_deref().unwrap_or("").contains("timer"));
        assert_eq!(sa.source_status.as_deref(), Some("implemented"));
        assert!(p.source_note.contains("bit 7"), "expected disabled timer note: {}", p.source_note);
    }

    #[test]
    fn vcount_poll_classifies_as_waiting_vblank_and_counts_vblank_frames_without_swi() {
        // Poll VCOUNT (0x0400_0006) until >= 0xff (never reached, wraps 0..227) across > 1 full frame.
        let target = make_gba_rom(
            "URVCOUNT",
            &[
                0xE3A0_0301, // mov r0, #0x04000000
                0xE280_0006, // add r0, r0, #6 (VCOUNT)
                0xE1D0_10B0, // ldrh r1, [r0]
                0xE351_00FF, // cmp r1, #0xff
                0x3AFF_FFFC, // bcc loop
            ],
        );
        let (rep, _) = run_target(
            &target,
            &RunConfig {
                max_steps: 20_000,
                ..RunConfig::default()
            },
        )
        .unwrap();
        assert!(rep.vblank_frames >= 1, "expected >= 1 hardware VBlank frame, got {}", rep.vblank_frames);
        assert_eq!(rep.vblank_intr_wait_calls, 0);
        let sa = rep.stop_analysis.expect("stop_analysis populated");
        assert_eq!(sa.category, StopCategory::WaitingVBlank, "summary: {}", sa.summary);
        assert_eq!(sa.exit_condition.as_deref(), Some("VCOUNT >= 0xff"));
    }

    #[test]
    fn dispstat_hblank_poll_classifies_as_hang_partial() {
        let target = make_gba_rom(
            "URHBLANK",
            &[
                0xE3A0_0301, // mov r0, #0x04000000
                0xE280_0004, // add r0, r0, #4 (DISPSTAT)
                0xE1D0_10B0, // ldrh r1, [r0]
                0xE311_0002, // tst r1, #0x2 (HBlank flag)
                0x0AFF_FFFC, // beq loop
            ],
        );
        let (rep, _) = run_target(
            &target,
            &RunConfig {
                max_steps: 200,
                ..RunConfig::default()
            },
        )
        .unwrap();
        let sa = rep.stop_analysis.expect("stop_analysis populated");
        assert_eq!(sa.category, StopCategory::Hang, "summary: {}", sa.summary);
        assert_eq!(sa.source_status.as_deref(), Some("partial"));
        assert!(sa.expected_source.as_deref().unwrap_or("").contains("HBlank"));
        assert_eq!(sa.exit_condition.as_deref(), Some("(DISPSTAT & 0x2) != 0"));
    }

    #[test]
    fn frame_checkpoints_record_first_visible_frame() {
        // Frame 1: call SWI 0x05 with black VRAM. Frame 2: enable Mode 3 + paint pixel 0 red, call SWI 0x05.
        let target = make_gba_rom(
            "URSNAPS",
            &[
                0xEF05_0000, // swi 0x05 (frame 1: black)
                0xE3A0_0301, // mov r0, #0x04000000
                0xE3A0_1C04, // mov r1, #0x0400
                0xE281_1003, // add r1, r1, #3 (Mode 3 + BG2)
                0xE1C0_10B0, // strh r1, [r0]
                0xE3A0_0406, // mov r0, #0x06000000 (VRAM)
                0xE3A0_101F, // mov r1, #0x1f (red)
                0xE1C0_10B0, // strh r1, [r0]
                0xEF05_0000, // swi 0x05 (frame 2: visible!)
                0xEAFF_FFFE, // b .
            ],
        );
        let (rep, _) = run_target(
            &target,
            &RunConfig {
                max_frames: 2,
                capture_frame_snapshots: true,
                ..RunConfig::default()
            },
        )
        .unwrap();
        assert_eq!(rep.first_visible_frame, Some(2));
        assert!(
            rep.frame_checkpoints.iter().any(|c| c.vblank_frame == 1 && c.non_black_pixels == 0),
            "expected black frame 1 checkpoint: {:?}",
            rep.frame_checkpoints
        );
        assert!(
            rep.frame_checkpoints.iter().any(|c| c.vblank_frame == 2 && c.is_first_visible && c.non_black_pixels == 1),
            "expected visible frame 2 checkpoint: {:?}",
            rep.frame_checkpoints
        );
    }
}
