//! Deterministic UniIR execution engine with block cache, tracing, and trap reporting.

use crate::cpu::{sign_extend, CpuState};
use crate::platform::gba::{gba_step_irq_hook, GbaPlatform, ROM_BASE};
use crate::platform::gba_audio::AudioSummary;
use crate::platform::posix_orbis::{AbiMode, PosixOrbisPlatform, INITIAL_RSP};
use crate::stop_analysis::{analyze_elf_stop, analyze_gba_stop, StopAnalysis, TailRead};
use crate::trap::{HardwareGap, PlatformEvent, ShimTrap, TrapKind};
use std::collections::{BTreeMap, VecDeque};
use ur_core::formats::detect::{LoadedTarget, TargetKind};
use ur_core::image::Framebuffer;
use ur_core::json::JsonValue;
use ur_ir::{Arch, BranchTarget, IrBlock, IrOp, IrProgram, Operand, RegId, SyscallSource, Width};
use ur_lifter::{lift_block, lift_static_cfg};

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub max_steps: u64,
    pub max_frames: u32,
    pub strict: bool,
    pub trace_limit: usize,
    pub abi_override: Option<String>,
    pub enable_test_trap_mmio: bool,
    pub capture_frame_snapshots: bool,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            max_steps: 20_000_000,
            max_frames: 2,
            strict: false,
            trace_limit: 40,
            abi_override: None,
            enable_test_trap_mmio: false,
            capture_frame_snapshots: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TraceEntry {
    pub step: u64,
    pub pc: u64,
    pub disasm: String,
}

#[derive(Debug, Clone)]
pub struct FramebufferSummary {
    pub width: u32,
    pub height: u32,
    pub sha256: String,
    pub non_black_pixels: usize,
    pub unique_colors: usize,
}

#[derive(Debug, Clone)]
pub struct FrameCheckpoint {
    pub vblank_frame: u32,
    pub step: u64,
    pub sha256: String,
    pub non_black_pixels: usize,
    pub unique_colors: usize,
    pub is_first_visible: bool,
}

impl FrameCheckpoint {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("vblank_frame", JsonValue::Number(self.vblank_frame as f64)),
            ("step", JsonValue::Number(self.step as f64)),
            ("sha256", JsonValue::String(self.sha256.clone())),
            ("non_black_pixels", JsonValue::Number(self.non_black_pixels as f64)),
            ("unique_colors", JsonValue::Number(self.unique_colors as f64)),
            ("is_first_visible", JsonValue::Bool(self.is_first_visible)),
        ])
    }
}

pub struct DiagnosticRunOutput {
    pub report: RunReport,
    pub framebuffer: Option<Framebuffer>,
    pub frame_snapshots: Vec<(FrameCheckpoint, Framebuffer)>,
    pub trace_program: IrProgram,
}

#[derive(Debug, Clone)]
pub struct RunReport {
    pub target_kind: String,
    pub source_path: String,
    pub arch: String,
    pub abi: String,
    pub steps_executed: u64,
    pub frames_rendered: u32,
    pub vblank_frames: u32,
    pub vblank_intr_wait_calls: u32,
    pub first_visible_frame: Option<u32>,
    pub frame_checkpoints: Vec<FrameCheckpoint>,
    pub stop_analysis: Option<StopAnalysis>,
    pub blocks_lifted: usize,
    pub unimplemented_ops: usize,
    pub exit_code: Option<i64>,
    pub halt_reason: String,
    pub stdout: String,
    pub final_regs: Vec<(String, String)>,
    pub ram_sha256: String,
    pub framebuffer: Option<FramebufferSummary>,
    pub audio: Option<AudioSummary>,
    pub trace: Vec<TraceEntry>,
    pub tail_trace: Vec<TraceEntry>,
    pub hot_blocks: Vec<(u64, u64)>,
    pub events: Vec<PlatformEvent>,
    pub gaps: Vec<HardwareGap>,
    pub traps: Vec<ShimTrap>,
}

impl RunReport {
    pub fn to_json(&self) -> JsonValue {
        let fb_json = match &self.framebuffer {
            Some(fb) => JsonValue::obj(vec![
                ("width", JsonValue::Number(fb.width as f64)),
                ("height", JsonValue::Number(fb.height as f64)),
                ("sha256", JsonValue::String(fb.sha256.clone())),
                ("non_black_pixels", JsonValue::Number(fb.non_black_pixels as f64)),
                ("unique_colors", JsonValue::Number(fb.unique_colors as f64)),
            ]),
            None => JsonValue::Null,
        };
        let regs_json = JsonValue::Object(
            self.final_regs
                .iter()
                .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                .collect(),
        );
        let map_trace = |entries: &[TraceEntry]| {
            JsonValue::Array(
                entries
                    .iter()
                    .map(|t| {
                        JsonValue::obj(vec![
                            ("step", JsonValue::Number(t.step as f64)),
                            ("pc", JsonValue::String(format!("0x{:x}", t.pc))),
                            ("disasm", JsonValue::String(t.disasm.clone())),
                        ])
                    })
                    .collect(),
            )
        };
        let hot_json = JsonValue::Array(
            self.hot_blocks
                .iter()
                .map(|(pc, hits)| {
                    JsonValue::obj(vec![
                        ("pc", JsonValue::String(format!("0x{pc:x}"))),
                        ("hits", JsonValue::Number(*hits as f64)),
                    ])
                })
                .collect(),
        );
        let events_json = JsonValue::Array(self.events.iter().map(|e| e.to_json()).collect());
        let gaps_json = JsonValue::Array(self.gaps.iter().map(|g| g.to_json()).collect());
        let traps_json = JsonValue::Array(self.traps.iter().map(|t| t.to_json()).collect());
        let checkpoints_json =
            JsonValue::Array(self.frame_checkpoints.iter().map(|c| c.to_json()).collect());

        JsonValue::obj(vec![
            ("target_kind", JsonValue::String(self.target_kind.clone())),
            ("source_path", JsonValue::String(self.source_path.clone())),
            ("arch", JsonValue::String(self.arch.clone())),
            ("abi", JsonValue::String(self.abi.clone())),
            ("steps_executed", JsonValue::Number(self.steps_executed as f64)),
            ("frames_rendered", JsonValue::Number(self.frames_rendered as f64)),
            ("vblank_frames", JsonValue::Number(self.vblank_frames as f64)),
            ("vblank_intr_wait_calls", JsonValue::Number(self.vblank_intr_wait_calls as f64)),
            (
                "first_visible_frame",
                self.first_visible_frame
                    .map(|f| JsonValue::Number(f as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("frame_checkpoints", checkpoints_json),
            (
                "stop_analysis",
                self.stop_analysis
                    .as_ref()
                    .map(|s| s.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
            ("blocks_lifted", JsonValue::Number(self.blocks_lifted as f64)),
            ("unimplemented_ops", JsonValue::Number(self.unimplemented_ops as f64)),
            (
                "exit_code",
                self.exit_code
                    .map(|c| JsonValue::Number(c as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("halt_reason", JsonValue::String(self.halt_reason.clone())),
            ("stdout", JsonValue::String(self.stdout.clone())),
            ("final_regs", regs_json),
            ("ram_sha256", JsonValue::String(self.ram_sha256.clone())),
            ("framebuffer", fb_json),
            (
                "audio",
                self.audio
                    .as_ref()
                    .map(|a| a.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
            ("trace", map_trace(&self.trace)),
            ("tail_trace", map_trace(&self.tail_trace)),
            ("hot_blocks", hot_json),
            ("events", events_json),
            ("hardware_gaps", gaps_json),
            ("traps", traps_json),
        ])
    }
}

pub fn lift_target_cfg(target: &LoadedTarget, max_insns: usize) -> Result<IrProgram, String> {
    let ep_bytes = target
        .entrypoint_bytes()
        .ok_or_else(|| "target has no executable entrypoint bytes".to_string())?;

    if target.gba.is_some() {
        let bus = GbaPlatform::new(ep_bytes.to_vec());
        let read = |addr: u64| bus.read_byte_pure(addr);
        return Ok(lift_static_cfg(Arch::Arm7Tdmi, &read, ROM_BASE, max_insns));
    }
    if let Some(elf) = &target.elf {
        let abi = resolve_abi(target, None);
        let bus = PosixOrbisPlatform::new(elf, ep_bytes, abi);
        let read = |addr: u64| bus.read_byte_pure(addr);
        return Ok(lift_static_cfg(Arch::X86_64, &read, elf.entry_addr, max_insns));
    }
    Err(format!(
        "static UniIR lifting is not implemented yet for target kind '{}'",
        target.kind.as_str()
    ))
}

pub fn run_target(
    target: &LoadedTarget,
    cfg: &RunConfig,
) -> Result<(RunReport, Option<Framebuffer>), String> {
    run_target_diagnostic(target, cfg).map(|out| (out.report, out.framebuffer))
}

pub fn run_target_with_trace(
    target: &LoadedTarget,
    cfg: &RunConfig,
) -> Result<(RunReport, Option<Framebuffer>, IrProgram), String> {
    run_target_diagnostic(target, cfg)
        .map(|out| (out.report, out.framebuffer, out.trace_program))
}

pub fn run_target_diagnostic(
    target: &LoadedTarget,
    cfg: &RunConfig,
) -> Result<DiagnosticRunOutput, String> {
    let ep_bytes = target
        .entrypoint_bytes()
        .ok_or_else(|| "target has no executable entrypoint bytes".to_string())?;

    if target.gba.is_some() {
        return Ok(run_gba(target, ep_bytes.to_vec(), cfg));
    }
    if let Some(elf) = &target.elf {
        let abi = resolve_abi(target, cfg.abi_override.as_deref());
        return Ok(run_elf(target, elf, ep_bytes, abi, cfg));
    }
    if target.kind == TargetKind::PeExecutable {
        return Err("Win32 PE/COFF inspection works, but runtime HLE execution is not in MVP yet".into());
    }
    Err(format!("cannot execute target kind '{}'", target.kind.as_str()))
}

fn resolve_abi(target: &LoadedTarget, override_abi: Option<&str>) -> AbiMode {
    if let Some(ov) = override_abi {
        return if ov.eq_ignore_ascii_case("orbis") || ov.eq_ignore_ascii_case("orbis-freebsd") {
            AbiMode::OrbisFreeBsd
        } else {
            AbiMode::LinuxSysV
        };
    }
    match target.abi_hint.as_deref() {
        Some("orbis-freebsd") => AbiMode::OrbisFreeBsd,
        _ => AbiMode::LinuxSysV,
    }
}

pub(crate) enum Bus<'a> {
    Gba(&'a mut GbaPlatform),
    Posix(&'a mut PosixOrbisPlatform),
}

impl<'a> Bus<'a> {
    fn read_mem(&mut self, guest_pc: u64, addr: u64, width: Width) -> u64 {
        match self {
            Bus::Gba(g) => g.read_mem(guest_pc, addr, width),
            Bus::Posix(p) => p.read_mem(addr, width),
        }
    }

    fn write_mem(&mut self, guest_pc: u64, addr: u64, width: Width, val: u64) {
        match self {
            Bus::Gba(g) => g.write_mem(guest_pc, addr, width, val),
            Bus::Posix(p) => p.write_mem(addr, width, val),
        }
    }

    fn syscall(&mut self, guest_pc: u64, id: u64, cpu: &mut CpuState, max_frames: u32) {
        match self {
            Bus::Gba(g) => g.handle_swi(guest_pc, id as u32, cpu, max_frames),
            Bus::Posix(p) => p.handle_syscall(guest_pc, id, cpu),
        }
    }

    fn push_trap(&mut self, trap: ShimTrap) {
        match self {
            Bus::Gba(g) => g.traps.push(trap),
            Bus::Posix(p) => p.traps.push(trap),
        }
    }
}

fn top_hot_blocks(hits: &BTreeMap<u64, u64>, limit: usize) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = hits.iter().map(|(&pc, &c)| (pc, c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(limit);
    v
}

fn is_visible_fb(fb: &Framebuffer, dispcnt: u16) -> bool {
    let forced_blank = (dispcnt & 0x0080) != 0;
    fb.non_black_pixel_count() > 0 && !(forced_blank && fb.unique_color_count() == 1)
}

fn is_frame_milestone(vb: u32) -> bool {
    matches!(vb, 1 | 2 | 5 | 15 | 30 | 60 | 120 | 240 | 480 | 960 | 1920)
}

fn reconstruct_tail_reads(buf: &[TailRead; 128], pos: usize, len: usize) -> Vec<TailRead> {
    let mut out = Vec::with_capacity(len);
    let start = if len < buf.len() { 0 } else { pos };
    for i in 0..len {
        out.push(buf[(start + i) % buf.len()]);
    }
    out
}

fn run_gba(target: &LoadedTarget, rom: Vec<u8>, cfg: &RunConfig) -> DiagnosticRunOutput {
    let mut gba = GbaPlatform::new_with_test_traps(rom, cfg.enable_test_trap_mmio);
    let mut cpu = CpuState::new(Arch::Arm7Tdmi, ROM_BASE);
    cpu.gpr[13] = 0x0300_7F00; // Standard GBA user stack in IWRAM

    let mut cache: BTreeMap<(u64, bool), IrBlock> = BTreeMap::new();
    let mut block_hits: BTreeMap<u64, u64> = BTreeMap::new();
    let mut trace = Vec::new();
    let tail_cap = cfg.trace_limit.max(64);
    let mut tail_trace: VecDeque<TraceEntry> = VecDeque::with_capacity(tail_cap);
    let mut tail_reads = [TailRead::default(); 128];
    let mut tr_pos = 0usize;
    let mut tr_len = 0usize;
    let mut steps = 0u64;
    let mut unimpl_ops = 0usize;
    let mut last_sampled_vb = 0u32;
    let mut first_visible_frame: Option<u32> = None;
    let mut snapshots: Vec<(FrameCheckpoint, Framebuffer)> = Vec::new();

    while !cpu.halted && steps < cfg.max_steps {
        gba_step_irq_hook(&mut gba, &mut cpu);
        if cpu.halted {
            break;
        }
        let key = (cpu.pc, cpu.thumb);
        if !cache.contains_key(&key) {
            let block = {
                let read = |a: u64| gba.read_byte_pure(a);
                lift_block(Arch::Arm7Tdmi, &read, cpu.pc, cpu.thumb, 64)
            };
            cache.insert(key, block);
        }
        *block_hits.entry(cpu.pc).or_insert(0) += 1;
        let block = cache.get(&key).expect("block inserted").clone();
        let trap_before = gba.traps.len();
        let steps_before = steps;
        execute_block(
            &block,
            &mut cpu,
            &mut Bus::Gba(&mut gba),
            cfg,
            &mut steps,
            &mut unimpl_ops,
            &mut trace,
            &mut tail_trace,
            tail_cap,
            &mut tail_reads,
            &mut tr_pos,
            &mut tr_len,
        );
        gba.tick(steps - steps_before);

        if cfg.capture_frame_snapshots && gba.vblank_frames > last_sampled_vb {
            let vb = gba.vblank_frames;
            last_sampled_vb = vb;
            let milestone = is_frame_milestone(vb);
            if (first_visible_frame.is_none() && gba.ppu_dirty) || milestone {
                let snap_fb = gba.render_framebuffer();
                gba.ppu_dirty = false;
                let dispcnt = u16::from_le_bytes([gba.io[0], gba.io[1]]);
                let vis = is_visible_fb(&snap_fb, dispcnt);
                let sha = snap_fb.sha256_hex();
                let nb = snap_fb.non_black_pixel_count();
                let uc = snap_fb.unique_color_count();
                if first_visible_frame.is_none() && vis {
                    first_visible_frame = Some(vb);
                    snapshots.push((
                        FrameCheckpoint {
                            vblank_frame: vb,
                            step: steps,
                            sha256: sha,
                            non_black_pixels: nb,
                            unique_colors: uc,
                            is_first_visible: true,
                        },
                        snap_fb,
                    ));
                } else if milestone && snapshots.len() < 6 {
                    let prev_diff = snapshots
                        .last()
                        .map(|(c, _)| c.sha256 != sha)
                        .unwrap_or(true);
                    if prev_diff {
                        snapshots.push((
                            FrameCheckpoint {
                                vblank_frame: vb,
                                step: steps,
                                sha256: sha,
                                non_black_pixels: nb,
                                unique_colors: uc,
                                is_first_visible: false,
                            },
                            snap_fb,
                        ));
                    }
                }
            }
        }

        if cfg.strict && gba.traps.len() > trap_before {
            cpu.halted = true;
            cpu.halt_reason = Some("strict mode aborted on shim trap".into());
        }
    }

    let fb = gba.render_framebuffer();
    let final_sha = fb.sha256_hex();
    let final_nb = fb.non_black_pixel_count();
    let final_uc = fb.unique_color_count();
    let dispcnt = u16::from_le_bytes([gba.io[0], gba.io[1]]);
    let mut final_marked_first = false;
    if first_visible_frame.is_none() && is_visible_fb(&fb, dispcnt) {
        first_visible_frame = Some(gba.vblank_frames);
        final_marked_first = true;
    }
    if cfg.capture_frame_snapshots
        && snapshots.len() < 7
        && snapshots
            .last()
            .map(|(c, _)| c.sha256 != final_sha)
            .unwrap_or(true)
    {
        snapshots.push((
            FrameCheckpoint {
                vblank_frame: gba.vblank_frames,
                step: steps,
                sha256: final_sha.clone(),
                non_black_pixels: final_nb,
                unique_colors: final_uc,
                is_first_visible: final_marked_first,
            },
            fb.clone(),
        ));
    }

    let fb_sum = Some(FramebufferSummary {
        width: fb.width,
        height: fb.height,
        sha256: final_sha,
        non_black_pixels: final_nb,
        unique_colors: final_uc,
    });
    let halt_reason = cpu
        .halt_reason
        .clone()
        .unwrap_or_else(|| format!("reached max_steps ({})", cfg.max_steps));

    let blocks_lifted = cache.len();
    let trace_prog = IrProgram {
        arch: Arch::Arm7Tdmi,
        entry_addr: ROM_BASE,
        blocks: cache.into_iter().map(|((pc, _), blk)| (pc, blk)).collect(),
        insn_limit: None,
        limit_reached: false,
    };
    let tail_vec: Vec<TraceEntry> = tail_trace.into_iter().collect();
    let tr_vec = reconstruct_tail_reads(&tail_reads, tr_pos, tr_len);
    let io_stats = gba.active_io_read_stats();
    let timer_mask = gba.timer_enabled_mask();
    let irq_summary = gba.irq_status_summary();
    let stop_analysis = analyze_gba_stop(
        &halt_reason,
        cpu.exit_code,
        steps,
        gba.vblank_frames,
        &tail_vec,
        &tr_vec,
        &io_stats,
        timer_mask,
        irq_summary,
    );
    let gaps = gba.finalize_gaps(&tail_vec);
    let frame_checkpoints = snapshots.iter().map(|(c, _)| c.clone()).collect();

    let report = RunReport {
        target_kind: target.kind.as_str().to_string(),
        source_path: target.source_path.clone(),
        arch: Arch::Arm7Tdmi.as_str().to_string(),
        abi: "gba-arm7tdmi".to_string(),
        steps_executed: steps,
        frames_rendered: gba.frames_presented,
        vblank_frames: gba.vblank_frames,
        vblank_intr_wait_calls: gba.frames_presented,
        first_visible_frame,
        frame_checkpoints,
        stop_analysis: Some(stop_analysis),
        blocks_lifted,
        unimplemented_ops: unimpl_ops,
        exit_code: cpu.exit_code,
        halt_reason,
        stdout: String::new(),
        final_regs: cpu.snapshot_regs(),
        ram_sha256: gba.ram_sha256_hex(),
        framebuffer: fb_sum,
        audio: Some(gba.audio_summary()),
        trace,
        tail_trace: tail_vec,
        hot_blocks: top_hot_blocks(&block_hits, 8),
        events: gba.events.into_values().collect(),
        gaps,
        traps: gba.traps,
    };
    DiagnosticRunOutput {
        report,
        framebuffer: Some(fb),
        frame_snapshots: snapshots,
        trace_program: trace_prog,
    }
}

fn run_elf(
    target: &LoadedTarget,
    elf: &ur_core::formats::elf::Elf64Info,
    bytes: &[u8],
    abi: AbiMode,
    cfg: &RunConfig,
) -> DiagnosticRunOutput {
    let mut plat = PosixOrbisPlatform::new(elf, bytes, abi);
    let mut cpu = CpuState::new(Arch::X86_64, elf.entry_addr);
    cpu.gpr[4] = INITIAL_RSP; // RSP

    let mut cache: BTreeMap<(u64, bool), IrBlock> = BTreeMap::new();
    let mut block_hits: BTreeMap<u64, u64> = BTreeMap::new();
    let mut trace = Vec::new();
    let tail_cap = cfg.trace_limit.max(64);
    let mut tail_trace: VecDeque<TraceEntry> = VecDeque::with_capacity(tail_cap);
    let mut tail_reads = [TailRead::default(); 128];
    let mut tr_pos = 0usize;
    let mut tr_len = 0usize;
    let mut steps = 0u64;
    let mut unimpl_ops = 0usize;

    while !cpu.halted && steps < cfg.max_steps {
        let key = (cpu.pc, false);
        if !cache.contains_key(&key) {
            let block = {
                let read = |a: u64| plat.read_byte_pure(a);
                lift_block(Arch::X86_64, &read, cpu.pc, false, 64)
            };
            cache.insert(key, block);
        }
        *block_hits.entry(cpu.pc).or_insert(0) += 1;
        let block = cache.get(&key).expect("block inserted").clone();
        let trap_before = plat.traps.len();
        execute_block(
            &block,
            &mut cpu,
            &mut Bus::Posix(&mut plat),
            cfg,
            &mut steps,
            &mut unimpl_ops,
            &mut trace,
            &mut tail_trace,
            tail_cap,
            &mut tail_reads,
            &mut tr_pos,
            &mut tr_len,
        );
        if cfg.strict && plat.traps.len() > trap_before {
            cpu.halted = true;
            cpu.halt_reason = Some("strict mode aborted on shim trap".into());
        }
    }

    let fb_sum = plat.framebuffer.as_ref().map(|fb| FramebufferSummary {
        width: fb.width,
        height: fb.height,
        sha256: fb.sha256_hex(),
        non_black_pixels: fb.non_black_pixel_count(),
        unique_colors: fb.unique_color_count(),
    });
    let frames_rendered = if plat.framebuffer.is_some() { 1 } else { 0 };
    let first_visible_frame = fb_sum.as_ref().and_then(|s| if s.non_black_pixels > 0 { Some(1) } else { None });
    let halt_reason = cpu
        .halt_reason
        .clone()
        .unwrap_or_else(|| format!("reached max_steps ({})", cfg.max_steps));

    let blocks_lifted = cache.len();
    let trace_prog = IrProgram {
        arch: Arch::X86_64,
        entry_addr: elf.entry_addr,
        blocks: cache.into_iter().map(|((pc, _), blk)| (pc, blk)).collect(),
        insn_limit: None,
        limit_reached: false,
    };
    let tail_vec: Vec<TraceEntry> = tail_trace.into_iter().collect();
    let stop_analysis = analyze_elf_stop(&halt_reason, cpu.exit_code, steps, &tail_vec);

    let report = RunReport {
        target_kind: target.kind.as_str().to_string(),
        source_path: target.source_path.clone(),
        arch: Arch::X86_64.as_str().to_string(),
        abi: abi.as_str().to_string(),
        steps_executed: steps,
        frames_rendered,
        vblank_frames: 0,
        vblank_intr_wait_calls: 0,
        first_visible_frame,
        frame_checkpoints: Vec::new(),
        stop_analysis: Some(stop_analysis),
        blocks_lifted,
        unimplemented_ops: unimpl_ops,
        exit_code: cpu.exit_code,
        halt_reason,
        stdout: plat.stdout_lossy(),
        final_regs: cpu.snapshot_regs(),
        ram_sha256: plat.ram_sha256_hex(),
        framebuffer: fb_sum,
        audio: None,
        trace,
        tail_trace: tail_vec,
        hot_blocks: top_hot_blocks(&block_hits, 8),
        events: plat.events.into_values().collect(),
        gaps: Vec::new(),
        traps: plat.traps,
    };
    DiagnosticRunOutput {
        report,
        framebuffer: plat.framebuffer,
        frame_snapshots: Vec::new(),
        trace_program: trace_prog,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_block(
    block: &IrBlock,
    cpu: &mut CpuState,
    bus: &mut Bus<'_>,
    cfg: &RunConfig,
    steps: &mut u64,
    unimpl_ops: &mut usize,
    trace: &mut Vec<TraceEntry>,
    tail_trace: &mut VecDeque<TraceEntry>,
    tail_cap: usize,
    tail_reads: &mut [TailRead; 128],
    tr_pos: &mut usize,
    tr_len: &mut usize,
) {
    let mut jumped = false;
    let mut hit_step_limit = false;

    for gi in &block.guest_insns {
        if cpu.halted {
            break;
        }
        if *steps >= cfg.max_steps {
            cpu.pc = gi.addr;
            hit_step_limit = true;
            break;
        }
        *steps += 1;
        cpu.pc = gi.addr;
        if trace.len() < cfg.trace_limit {
            trace.push(TraceEntry {
                step: *steps,
                pc: gi.addr,
                disasm: gi.disasm.clone(),
            });
        }
        if tail_cap > 0 {
            if tail_trace.len() == tail_cap {
                tail_trace.pop_front();
            }
            tail_trace.push_back(TraceEntry {
                step: *steps,
                pc: gi.addr,
                disasm: gi.disasm.clone(),
            });
        }

        let slice = &block.ops[gi.ir_start..gi.ir_start + gi.ir_len];
        jumped = exec_guest_insn_ops(
            slice,
            gi.addr,
            cpu,
            bus,
            cfg.max_frames,
            *steps,
            unimpl_ops,
            tail_reads,
            tr_pos,
            tr_len,
        );

        if jumped || cpu.halted {
            break;
        }
    }

    if !jumped && !cpu.halted && !hit_step_limit {
        cpu.pc = block.end_addr;
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_guest_insn_ops(
    slice: &[IrOp],
    insn_addr: u64,
    cpu: &mut CpuState,
    bus: &mut Bus<'_>,
    max_frames: u32,
    step_num: u64,
    unimpl_ops: &mut usize,
    tail_reads: &mut [TailRead; 128],
    tr_pos: &mut usize,
    tr_len: &mut usize,
) -> bool {
    let mut jumped = false;
    let mut idx = 0usize;
    while idx < slice.len() {
        let op = &slice[idx];
        idx += 1;
        match op {
            IrOp::MovImm { dst, width, val } => cpu.write_reg(*dst, *width, *val),
            IrOp::MovReg { dst, width, src, set_flags } => {
                let v = cpu.read_reg(*src);
                if *set_flags {
                    let r = cpu.exec_alu(ur_ir::AluOp::Orr, *width, 0, v, true);
                    cpu.write_reg(*dst, *width, r);
                } else {
                    cpu.write_reg(*dst, *width, v);
                }
            }
            IrOp::Alu { op: alu, width, dst, lhs, rhs, set_flags } => {
                let l = read_operand(cpu, *lhs);
                let r = read_operand(cpu, *rhs);
                let res = cpu.exec_alu(*alu, *width, l, r, *set_flags);
                if !matches!(alu, ur_ir::AluOp::Cmp | ur_ir::AluOp::Tst | ur_ir::AluOp::Teq) {
                    cpu.write_reg(*dst, *width, res);
                }
            }
            IrOp::Load { dst, addr, width, signed } => {
                let a = cpu.read_reg(*addr);
                let raw = bus.read_mem(insn_addr, a, *width);
                tail_reads[*tr_pos] = TailRead {
                    step: step_num,
                    pc: insn_addr,
                    addr: a,
                    width: Some(*width),
                    value: raw,
                };
                *tr_pos = (*tr_pos + 1) % tail_reads.len();
                if *tr_len < tail_reads.len() {
                    *tr_len += 1;
                }
                let val = if *signed {
                    let ext_w = if cpu.arch == Arch::Arm7Tdmi && *width == Width::W16 && (a & 1) != 0 {
                        Width::W8
                    } else {
                        *width
                    };
                    sign_extend(raw, ext_w) as u64
                } else {
                    raw
                };
                let write_w = if *signed {
                    Width::W64
                } else if cpu.arch == Arch::Arm7Tdmi {
                    Width::W32
                } else {
                    *width
                };
                cpu.write_reg(*dst, write_w, val);
            }
            IrOp::Store { addr, src, width } => {
                let a = cpu.read_reg(*addr);
                let v = read_operand(cpu, *src);
                bus.write_mem(insn_addr, a, *width, v);
            }
            IrOp::CondGuard { cond, skip_ops } => {
                if !cpu.eval_cond(*cond) {
                    idx = (idx + *skip_ops).min(slice.len());
                }
            }
            IrOp::Branch { cond, target, link, link_ret, exchange_thumb, push_ret_stack } => {
                if cpu.eval_cond(*cond) {
                    if *link {
                        cpu.write_reg(RegId::Guest(14), Width::W32, *link_ret);
                    }
                    if *push_ret_stack {
                        let rsp = cpu.gpr[4].wrapping_sub(8);
                        cpu.gpr[4] = rsp;
                        bus.write_mem(insn_addr, rsp, Width::W64, *link_ret);
                    }
                    let mut next_pc = match target {
                        BranchTarget::Imm(a) => *a,
                        BranchTarget::Reg(r) => cpu.read_reg(*r),
                    };
                    if *exchange_thumb {
                        cpu.thumb = (next_pc & 1) != 0;
                        next_pc &= !1;
                    }
                    cpu.pc = next_pc;
                    jumped = true;
                    break;
                }
            }
            IrOp::Syscall { id_source, ret_addr } => {
                let id = match id_source {
                    SyscallSource::Imm(v) => *v as u64,
                    SyscallSource::Reg(r) => cpu.read_reg(*r),
                };
                bus.syscall(insn_addr, id, cpu, max_frames);
                cpu.pc = *ret_addr;
                jumped = true;
                break;
            }
            IrOp::ReadPsr { dst, spsr } => {
                let v = cpu.read_psr(*spsr) as u64;
                cpu.write_reg(*dst, Width::W32, v);
            }
            IrOp::WritePsr { spsr, field_mask, src } => {
                let v = read_operand(cpu, *src) as u32;
                cpu.write_psr(*spsr, *field_mask, v);
            }
            IrOp::Halt { reason } => {
                cpu.halted = true;
                cpu.halt_reason = Some(reason.clone());
                jumped = true;
                break;
            }
            IrOp::Unimplemented { addr, bytes, reason } => {
                *unimpl_ops += 1;
                bus.push_trap(ShimTrap {
                    kind: TrapKind::UnimplementedOpcode,
                    guest_pc: *addr,
                    address_or_id: *addr,
                    access: "decode".into(),
                    value: None,
                    symbol_hint: format!(
                        "bytes={}",
                        bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
                    ),
                    suggested_rust_stub: format!(
                        "// Add opcode decoder in ur-lifter for 0x{addr:x}: {reason}"
                    ),
                });
                cpu.halted = true;
                cpu.halt_reason = Some(format!("unimplemented opcode at 0x{addr:x}: {reason}"));
                jumped = true;
                break;
            }
        }
    }
    jumped
}

fn read_operand(cpu: &CpuState, op: Operand) -> u64 {
    match op {
        Operand::Reg(r) => cpu.read_reg(r),
        Operand::Imm(v) => v,
    }
}
