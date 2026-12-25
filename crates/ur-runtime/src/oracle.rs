//! External oracle stepping, checkpointing, state-diffing, and framebuffer comparison for GBA.

use crate::cpu::CpuState;
use crate::engine::{exec_guest_insn_ops, Bus};
use crate::platform::gba::{gba_step_irq_hook, GbaPlatform, ROM_BASE};
use crate::stop_analysis::TailRead;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use ur_core::image::Framebuffer;
use ur_core::json::JsonValue;
use ur_core::sha256::sha256_hex;
use ur_ir::{Arch, IrBlock};
use ur_lifter::lift_block;

pub const RAM_REGION_SPECS: &[(&str, u32)] = &[
    ("ewram", 0x0200_0000),
    ("iwram", 0x0300_0000),
    ("pal", 0x0500_0000),
    ("vram", 0x0600_0000),
    ("oam", 0x0700_0000),
];

/// Fast 64-bit FNV-1a over little-endian 64-bit words (matches `tools/mgba_bridge.c`).
pub fn fnv1a64_words(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let word = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        hash ^= word;
        hash = hash.wrapping_mul(PRIME);
    }
    for &b in chunks.remainder() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if clean.len() % 2 != 0 {
        return Err(format!("hex string has odd length ({})", clean.len()));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).map_err(|_| "non-UTF8 hex data".to_string())?;
        let val = u8::from_str_radix(pair, 16).map_err(|e| format!("invalid hex byte '{pair}': {e}"))?;
        out.push(val);
    }
    Ok(out)
}

pub fn parse_hex_u32(s: &str) -> Result<u32, String> {
    let t = s.trim();
    let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u32::from_str_radix(stripped, 16).map_err(|e| format!("invalid hex u32 '{s}': {e}"))
}

pub fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(stripped, 16).map_err(|e| format!("invalid hex u64 '{s}': {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryWatch {
    pub addr: u32,
    pub len: u32,
}

impl MemoryWatch {
    /// Parses `<addr>:<len>` (address is hex with optional `0x`; len is decimal or `0x` hex).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (addr_s, len_s) = spec
            .split_once(':')
            .ok_or_else(|| format!("invalid --watch spec '{spec}' (expected <addr>:<len>)"))?;
        let addr = parse_hex_u32(addr_s)?;
        let lt = len_s.trim();
        let len = if let Some(h) = lt.strip_prefix("0x").or_else(|| lt.strip_prefix("0X")) {
            u32::from_str_radix(h, 16).map_err(|e| format!("invalid watch length '{len_s}': {e}"))?
        } else {
            lt.parse::<u32>()
                .map_err(|e| format!("invalid watch length '{len_s}': {e}"))?
        };
        if len == 0 {
            return Err(format!("watch length must be > 0 in '{spec}'"));
        }
        addr.checked_add(len)
            .ok_or_else(|| format!("watch range overflows u32 in '{spec}'"))?;
        Ok(Self { addr, len })
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("addr", JsonValue::String(format!("0x{:08x}", self.addr))),
            ("len", JsonValue::Number(self.len as f64)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let addr_s = v.get("addr").and_then(|x| x.as_str()).ok_or("watch missing 'addr'")?;
        let len_f = v.get("len").and_then(|x| x.as_f64()).ok_or("watch missing 'len'")?;
        Ok(Self {
            addr: parse_hex_u32(addr_s)?,
            len: len_f as u32,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuSnapshot {
    pub pc: u32,
    pub cpsr: u32,
    pub regs: [u32; 16],
}

impl CpuSnapshot {
    pub fn from_cpu_state(cpu: &CpuState) -> Self {
        let mut regs = [0u32; 16];
        for i in 0..15 {
            regs[i] = cpu.gpr[i] as u32;
        }
        let pc = cpu.pc as u32;
        regs[15] = pc;
        Self {
            pc,
            cpsr: cpu.read_cpsr() & 0xF000_00FF,
            regs,
        }
    }

    pub fn decode_cpsr(cpsr: u32) -> String {
        let n = (cpsr >> 31) & 1;
        let z = (cpsr >> 30) & 1;
        let c = (cpsr >> 29) & 1;
        let v = (cpsr >> 28) & 1;
        let i = (cpsr >> 7) & 1;
        let f = (cpsr >> 6) & 1;
        let t = (cpsr >> 5) & 1;
        let mode = cpsr & 0x1F;
        format!("N={n} Z={z} C={c} V={v} I={i} F={f} T={t} mode=0x{mode:02x}")
    }

    pub fn to_json(&self) -> JsonValue {
        let mut entries = Vec::with_capacity(18);
        entries.push(("pc", JsonValue::String(format!("0x{:08x}", self.pc))));
        entries.push(("cpsr", JsonValue::String(format!("0x{:08x}", self.cpsr))));
        entries.push(("cpsr_decoded", JsonValue::String(Self::decode_cpsr(self.cpsr))));
        let regs_arr = JsonValue::Array(
            self.regs
                .iter()
                .map(|r| JsonValue::String(format!("0x{r:08x}")))
                .collect(),
        );
        entries.push(("regs", regs_arr));
        JsonValue::obj(entries)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let pc = parse_hex_u32(v.get("pc").and_then(|x| x.as_str()).ok_or("cpu missing 'pc'")?)?;
        let cpsr = parse_hex_u32(v.get("cpsr").and_then(|x| x.as_str()).ok_or("cpu missing 'cpsr'")?)?
            & 0xF000_00FF;
        let arr = v.get("regs").and_then(|x| x.as_array()).ok_or("cpu missing 'regs'")?;
        if arr.len() != 16 {
            return Err(format!("cpu 'regs' expected 16 items, got {}", arr.len()));
        }
        let mut regs = [0u32; 16];
        for (i, item) in arr.iter().enumerate() {
            let s = item.as_str().ok_or("cpu reg entry must be hex string")?;
            regs[i] = parse_hex_u32(s)?;
        }
        Ok(Self { pc, cpsr, regs })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryRegionFingerprints {
    pub ewram: u64,
    pub iwram: u64,
    pub pal: u64,
    pub vram: u64,
    pub oam: u64,
}

impl MemoryRegionFingerprints {
    pub fn from_gba(gba: &GbaPlatform) -> Self {
        Self {
            ewram: fnv1a64_words(&gba.ewram),
            iwram: fnv1a64_words(&gba.iwram),
            pal: fnv1a64_words(&gba.pal),
            vram: fnv1a64_words(&gba.vram),
            oam: fnv1a64_words(&gba.oam),
        }
    }

    pub fn get(&self, name: &str) -> Option<u64> {
        match name {
            "ewram" => Some(self.ewram),
            "iwram" => Some(self.iwram),
            "pal" => Some(self.pal),
            "vram" => Some(self.vram),
            "oam" => Some(self.oam),
            _ => None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("ewram", JsonValue::String(format!("0x{:016x}", self.ewram))),
            ("iwram", JsonValue::String(format!("0x{:016x}", self.iwram))),
            ("pal", JsonValue::String(format!("0x{:016x}", self.pal))),
            ("vram", JsonValue::String(format!("0x{:016x}", self.vram))),
            ("oam", JsonValue::String(format!("0x{:016x}", self.oam))),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let g = |k: &str| -> Result<u64, String> {
            let s = v.get(k).and_then(|x| x.as_str()).ok_or_else(|| format!("fingerprints missing '{k}'"))?;
            parse_hex_u64(s)
        };
        Ok(Self {
            ewram: g("ewram")?,
            iwram: g("iwram")?,
            pal: g("pal")?,
            vram: g("vram")?,
            oam: g("oam")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRegionHashes {
    pub ewram_sha256: String,
    pub iwram_sha256: String,
    pub pal_sha256: String,
    pub vram_sha256: String,
    pub oam_sha256: String,
    pub combined_sha256: String,
}

impl MemoryRegionHashes {
    pub fn from_gba(gba: &GbaPlatform) -> Self {
        let ewram_sha256 = sha256_hex(&gba.ewram);
        let iwram_sha256 = sha256_hex(&gba.iwram);
        let pal_sha256 = sha256_hex(&gba.pal);
        let vram_sha256 = sha256_hex(&gba.vram);
        let oam_sha256 = sha256_hex(&gba.oam);
        let combined_sha256 = Self::combine(&ewram_sha256, &iwram_sha256, &pal_sha256, &vram_sha256, &oam_sha256);
        Self {
            ewram_sha256,
            iwram_sha256,
            pal_sha256,
            vram_sha256,
            oam_sha256,
            combined_sha256,
        }
    }

    pub fn from_bytes(ewram: &[u8], iwram: &[u8], pal: &[u8], vram: &[u8], oam: &[u8]) -> Self {
        let ewram_sha256 = sha256_hex(ewram);
        let iwram_sha256 = sha256_hex(iwram);
        let pal_sha256 = sha256_hex(pal);
        let vram_sha256 = sha256_hex(vram);
        let oam_sha256 = sha256_hex(oam);
        let combined_sha256 = Self::combine(&ewram_sha256, &iwram_sha256, &pal_sha256, &vram_sha256, &oam_sha256);
        Self {
            ewram_sha256,
            iwram_sha256,
            pal_sha256,
            vram_sha256,
            oam_sha256,
            combined_sha256,
        }
    }

    pub fn combine(ewram: &str, iwram: &str, pal: &str, vram: &str, oam: &str) -> String {
        let mut h = ur_core::sha256::Sha256::new();
        for s in [ewram, iwram, pal, vram, oam] {
            h.update(s.as_bytes());
            h.update(b":");
        }
        h.finalize_hex()
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        match name {
            "ewram" => Some(&self.ewram_sha256),
            "iwram" => Some(&self.iwram_sha256),
            "pal" => Some(&self.pal_sha256),
            "vram" => Some(&self.vram_sha256),
            "oam" => Some(&self.oam_sha256),
            _ => None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("ewram_sha256", JsonValue::String(self.ewram_sha256.clone())),
            ("iwram_sha256", JsonValue::String(self.iwram_sha256.clone())),
            ("pal_sha256", JsonValue::String(self.pal_sha256.clone())),
            ("vram_sha256", JsonValue::String(self.vram_sha256.clone())),
            ("oam_sha256", JsonValue::String(self.oam_sha256.clone())),
            ("combined_sha256", JsonValue::String(self.combined_sha256.clone())),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let g = |k: &str| -> Result<String, String> {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("ram_hashes missing '{k}'"))
        };
        let ewram_sha256 = g("ewram_sha256")?;
        let iwram_sha256 = g("iwram_sha256")?;
        let pal_sha256 = g("pal_sha256")?;
        let vram_sha256 = g("vram_sha256")?;
        let oam_sha256 = g("oam_sha256")?;
        let combined_sha256 = v
            .get("combined_sha256")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| Self::combine(&ewram_sha256, &iwram_sha256, &pal_sha256, &vram_sha256, &oam_sha256));
        Ok(Self {
            ewram_sha256,
            iwram_sha256,
            pal_sha256,
            vram_sha256,
            oam_sha256,
            combined_sha256,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySliceSnapshot {
    pub addr: u32,
    pub bytes: Vec<u8>,
}

impl MemorySliceSnapshot {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("addr", JsonValue::String(format!("0x{:08x}", self.addr))),
            ("hex", JsonValue::String(hex_encode(&self.bytes))),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let addr = parse_hex_u32(v.get("addr").and_then(|x| x.as_str()).ok_or("mem slice missing 'addr'")?)?;
        let hex = v.get("hex").and_then(|x| x.as_str()).ok_or("mem slice missing 'hex'")?;
        let bytes = hex_decode(hex)?;
        Ok(Self { addr, bytes })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleState {
    pub cpu: CpuSnapshot,
    pub frame_counter: u32,
    pub ram_fingerprints: Option<MemoryRegionFingerprints>,
    pub watches: Vec<MemorySliceSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepSnapshot {
    pub step: u64,
    pub exec_pc: u32,
    pub disasm: String,
    pub oracle_steps: u32,
    pub cpu: CpuSnapshot,
    pub ram_fingerprints: Option<MemoryRegionFingerprints>,
    pub watches: Vec<MemorySliceSnapshot>,
}

impl StepSnapshot {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("step", JsonValue::Number(self.step as f64)),
            ("exec_pc", JsonValue::String(format!("0x{:08x}", self.exec_pc))),
            ("disasm", JsonValue::String(self.disasm.clone())),
            ("oracle_steps", JsonValue::Number(self.oracle_steps as f64)),
            ("cpu", self.cpu.to_json()),
            (
                "ram_fingerprints",
                self.ram_fingerprints
                    .as_ref()
                    .map(|f| f.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "watches",
                JsonValue::Array(self.watches.iter().map(|w| w.to_json()).collect()),
            ),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let step = v.get("step").and_then(|x| x.as_f64()).ok_or("step missing 'step'")? as u64;
        let exec_pc = v
            .get("exec_pc")
            .and_then(|x| x.as_str())
            .map(parse_hex_u32)
            .transpose()?
            .unwrap_or(0);
        let disasm = v
            .get("disasm")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let oracle_steps = v.get("oracle_steps").and_then(|x| x.as_f64()).unwrap_or(1.0) as u32;
        let cpu = CpuSnapshot::from_json(v.get("cpu").ok_or("step missing 'cpu'")?)?;
        let ram_fingerprints = match v.get("ram_fingerprints") {
            Some(JsonValue::Object(_)) => Some(MemoryRegionFingerprints::from_json(v.get("ram_fingerprints").unwrap())?),
            _ => None,
        };
        let watches = match v.get("watches").and_then(|x| x.as_array()) {
            Some(items) => items
                .iter()
                .map(MemorySliceSnapshot::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        Ok(Self {
            step,
            exec_pc,
            disasm,
            oracle_steps,
            cpu,
            ram_fingerprints,
            watches,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegDiff {
    pub reg: String,
    pub unirecomp: u32,
    pub oracle: u32,
}

impl RegDiff {
    pub fn to_json(&self) -> JsonValue {
        let mut entries = vec![
            ("reg", JsonValue::String(self.reg.clone())),
            ("unirecomp", JsonValue::String(format!("0x{:08x}", self.unirecomp))),
            ("oracle", JsonValue::String(format!("0x{:08x}", self.oracle))),
        ];
        if self.reg == "cpsr" {
            entries.push(("unirecomp_decoded", JsonValue::String(CpuSnapshot::decode_cpsr(self.unirecomp))));
            entries.push(("oracle_decoded", JsonValue::String(CpuSnapshot::decode_cpsr(self.oracle))));
        }
        JsonValue::obj(entries)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemByteDiff {
    pub region: String,
    pub addr: u32,
    pub unirecomp: u8,
    pub oracle: u8,
}

impl MemByteDiff {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("region", JsonValue::String(self.region.clone())),
            ("addr", JsonValue::String(format!("0x{:08x}", self.addr))),
            ("unirecomp", JsonValue::String(format!("0x{:02x}", self.unirecomp))),
            ("oracle", JsonValue::String(format!("0x{:02x}", self.oracle))),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepMismatch {
    pub step: u64,
    pub exec_pc: u32,
    pub disasm: String,
    pub reg_diffs: Vec<RegDiff>,
    pub cpsr_diff: Option<RegDiff>,
    pub mem_diffs: Vec<MemByteDiff>,
    pub region_fp_mismatches: Vec<String>,
    pub unirecomp_cpu: CpuSnapshot,
    pub oracle_cpu: CpuSnapshot,
}

impl StepMismatch {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("step", JsonValue::Number(self.step as f64)),
            ("exec_pc", JsonValue::String(format!("0x{:08x}", self.exec_pc))),
            ("disasm", JsonValue::String(self.disasm.clone())),
            (
                "reg_diffs",
                JsonValue::Array(self.reg_diffs.iter().map(|d| d.to_json()).collect()),
            ),
            (
                "cpsr_diff",
                self.cpsr_diff.as_ref().map(|d| d.to_json()).unwrap_or(JsonValue::Null),
            ),
            (
                "mem_diffs",
                JsonValue::Array(self.mem_diffs.iter().map(|d| d.to_json()).collect()),
            ),
            (
                "region_fp_mismatches",
                JsonValue::Array(
                    self.region_fp_mismatches
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            ),
            ("unirecomp_cpu", self.unirecomp_cpu.to_json()),
            ("oracle_cpu", self.oracle_cpu.to_json()),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct StepCompareReport {
    pub oracle_name: String,
    pub passed: bool,
    pub steps_compared: u64,
    pub max_steps: u64,
    pub halted_early: bool,
    pub halt_reason: Option<String>,
    pub irq_enabled_warning: bool,
    pub full_ram_checked: bool,
    pub first_mismatch: Option<StepMismatch>,
}

impl StepCompareReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("mode", JsonValue::String("step_by_step".into())),
            ("oracle", JsonValue::String(self.oracle_name.clone())),
            ("passed", JsonValue::Bool(self.passed)),
            ("steps_compared", JsonValue::Number(self.steps_compared as f64)),
            ("max_steps", JsonValue::Number(self.max_steps as f64)),
            ("halted_early", JsonValue::Bool(self.halted_early)),
            (
                "halt_reason",
                self.halt_reason
                    .as_ref()
                    .map(|s| JsonValue::String(s.clone()))
                    .unwrap_or(JsonValue::Null),
            ),
            ("irq_enabled_warning", JsonValue::Bool(self.irq_enabled_warning)),
            ("full_ram_checked", JsonValue::Bool(self.full_ram_checked)),
            (
                "first_mismatch",
                self.first_mismatch
                    .as_ref()
                    .map(|m| m.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }

    pub fn format_markdown(&self) -> String {
        let mut s = String::new();
        let status = if self.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(s, "# UniRecomp vs {} — Step-by-Step Comparison ({status})\n", self.oracle_name);
        let _ = writeln!(s, "- **Oracle:** `{}`", self.oracle_name);
        let _ = writeln!(s, "- **Steps compared:** {} (limit {})", self.steps_compared, self.max_steps);
        let _ = writeln!(s, "- **Full RAM checked:** {}", if self.full_ram_checked { "yes (ewram, iwram, pal, vram, oam)" } else { "no (watches only)" });
        if self.halted_early {
            let _ = writeln!(s, "- **Early halt:** {}", self.halt_reason.as_deref().unwrap_or("clean halt"));
        }
        if self.irq_enabled_warning {
            let _ = writeln!(s, "- **WARNING:** Program wrote `IME=1`. Step-by-step comparison is only valid for no-IRQ programs; use `--checkpoint-pc` or `--checkpoint-frame` for IRQ-driven code.");
        }
        if let Some(m) = &self.first_mismatch {
            let _ = writeln!(s, "\n## First Difference (step {})\n", m.step);
            let _ = writeln!(s, "- **Executed PC:** `0x{:08x}` (`{}`)", m.exec_pc, m.disasm);
            for rd in &m.reg_diffs {
                let _ = writeln!(s, "- **Register `{}`:** UniRecomp `0x{:08x}` vs Oracle `0x{:08x}`", rd.reg, rd.unirecomp, rd.oracle);
            }
            if let Some(cd) = &m.cpsr_diff {
                let _ = writeln!(
                    s,
                    "- **CPSR:** UniRecomp `0x{:08x}` ({}) vs Oracle `0x{:08x}` ({})",
                    cd.unirecomp,
                    CpuSnapshot::decode_cpsr(cd.unirecomp),
                    cd.oracle,
                    CpuSnapshot::decode_cpsr(cd.oracle)
                );
            }
            if !m.region_fp_mismatches.is_empty() {
                let _ = writeln!(s, "- **RAM regions changed:** {}", m.region_fp_mismatches.join(", "));
            }
            for md in &m.mem_diffs {
                let _ = writeln!(
                    s,
                    "- **Memory `[{}]` `0x{:08x}`:** UniRecomp `0x{:02x}` vs Oracle `0x{:02x}`",
                    md.region, md.addr, md.unirecomp, md.oracle
                );
            }
        } else {
            let _ = writeln!(s, "\nAll compared instructions matched with 0 differences.");
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramebufferDiff {
    pub width: u32,
    pub height: u32,
    pub oracle_width: u32,
    pub oracle_height: u32,
    pub unirecomp_sha256: String,
    pub oracle_sha256: String,
    pub exact_match: bool,
    pub differing_pixels: usize,
    pub total_pixels: usize,
    pub max_channel_diff: u8,
    pub first_diff_xy: Option<(u32, u32)>,
    pub first_diff_unirecomp: Option<[u8; 3]>,
    pub first_diff_oracle: Option<[u8; 3]>,
}

impl FramebufferDiff {
    pub fn to_json(&self) -> JsonValue {
        let first_xy = self
            .first_diff_xy
            .map(|(x, y)| JsonValue::Array(vec![JsonValue::Number(x as f64), JsonValue::Number(y as f64)]))
            .unwrap_or(JsonValue::Null);
        let fmt_rgb = |opt: Option<[u8; 3]>| {
            opt.map(|[r, g, b]| JsonValue::Array(vec![JsonValue::Number(r as f64), JsonValue::Number(g as f64), JsonValue::Number(b as f64)]))
                .unwrap_or(JsonValue::Null)
        };
        JsonValue::obj(vec![
            ("width", JsonValue::Number(self.width as f64)),
            ("height", JsonValue::Number(self.height as f64)),
            ("oracle_width", JsonValue::Number(self.oracle_width as f64)),
            ("oracle_height", JsonValue::Number(self.oracle_height as f64)),
            ("unirecomp_sha256", JsonValue::String(self.unirecomp_sha256.clone())),
            ("oracle_sha256", JsonValue::String(self.oracle_sha256.clone())),
            ("exact_match", JsonValue::Bool(self.exact_match)),
            ("differing_pixels", JsonValue::Number(self.differing_pixels as f64)),
            ("total_pixels", JsonValue::Number(self.total_pixels as f64)),
            ("max_channel_diff", JsonValue::Number(self.max_channel_diff as f64)),
            ("first_diff_xy", first_xy),
            ("first_diff_unirecomp", fmt_rgb(self.first_diff_unirecomp)),
            ("first_diff_oracle", fmt_rgb(self.first_diff_oracle)),
        ])
    }
}

pub fn compare_framebuffers(unirecomp: &Framebuffer, oracle: &Framebuffer) -> FramebufferDiff {
    let u_sha = unirecomp.sha256_hex();
    let o_sha = oracle.sha256_hex();
    if unirecomp.width != oracle.width || unirecomp.height != oracle.height {
        let total = (unirecomp.width as usize * unirecomp.height as usize)
            .max(oracle.width as usize * oracle.height as usize);
        return FramebufferDiff {
            width: unirecomp.width,
            height: unirecomp.height,
            oracle_width: oracle.width,
            oracle_height: oracle.height,
            unirecomp_sha256: u_sha,
            oracle_sha256: o_sha,
            exact_match: false,
            differing_pixels: total,
            total_pixels: total,
            max_channel_diff: 255,
            first_diff_xy: Some((0, 0)),
            first_diff_unirecomp: None,
            first_diff_oracle: None,
        };
    }

    let w = unirecomp.width;
    let h = unirecomp.height;
    let total = (w as usize) * (h as usize);
    let mut diff_px = 0usize;
    let mut max_ch = 0u8;
    let mut first_xy = None;
    let mut first_u = None;
    let mut first_o = None;

    for y in 0..h {
        for x in 0..w {
            let i = ((y * w + x) as usize) * 3;
            let ur = unirecomp.rgb[i];
            let ug = unirecomp.rgb[i + 1];
            let ub = unirecomp.rgb[i + 2];
            let or = oracle.rgb[i];
            let og = oracle.rgb[i + 1];
            let ob = oracle.rgb[i + 2];
            if ur != or || ug != og || ub != ob {
                diff_px += 1;
                let dr = ur.abs_diff(or);
                let dg = ug.abs_diff(og);
                let db = ub.abs_diff(ob);
                max_ch = max_ch.max(dr).max(dg).max(db);
                if first_xy.is_none() {
                    first_xy = Some((x, y));
                    first_u = Some([ur, ug, ub]);
                    first_o = Some([or, og, ob]);
                }
            }
        }
    }

    FramebufferDiff {
        width: w,
        height: h,
        oracle_width: oracle.width,
        oracle_height: oracle.height,
        exact_match: diff_px == 0 && u_sha == o_sha,
        unirecomp_sha256: u_sha,
        oracle_sha256: o_sha,
        differing_pixels: diff_px,
        total_pixels: total,
        max_channel_diff: max_ch,
        first_diff_xy: first_xy,
        first_diff_unirecomp: first_u,
        first_diff_oracle: first_o,
    }
}

/// Produce a visualization framebuffer highlighting differing pixels in bright magenta.
pub fn render_diff_framebuffer(unirecomp: &Framebuffer, oracle: &Framebuffer) -> Framebuffer {
    let w = unirecomp.width;
    let h = unirecomp.height;
    let mut out = Framebuffer::new(w, h);
    if w != oracle.width || h != oracle.height {
        for px in out.rgb.chunks_exact_mut(3) {
            px[0] = 255;
            px[1] = 0;
            px[2] = 255;
        }
        return out;
    }
    for i in (0..unirecomp.rgb.len()).step_by(3) {
        if unirecomp.rgb[i] != oracle.rgb[i]
            || unirecomp.rgb[i + 1] != oracle.rgb[i + 1]
            || unirecomp.rgb[i + 2] != oracle.rgb[i + 2]
        {
            out.rgb[i] = 255;
            out.rgb[i + 1] = 0;
            out.rgb[i + 2] = 255;
        } else {
            out.rgb[i] = unirecomp.rgb[i] / 3;
            out.rgb[i + 1] = unirecomp.rgb[i + 1] / 3;
            out.rgb[i + 2] = unirecomp.rgb[i + 2] / 3;
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct CheckpointSnapshot {
    pub reached: bool,
    pub hits: u32,
    pub steps: u64,
    pub frame_counter: u32,
    pub cpu: CpuSnapshot,
    pub ram_fingerprints: Option<MemoryRegionFingerprints>,
    pub ram_hashes: Option<MemoryRegionHashes>,
    pub watches: Vec<MemorySliceSnapshot>,
    pub framebuffer: Option<Framebuffer>,
}

impl CheckpointSnapshot {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("reached", JsonValue::Bool(self.reached)),
            ("hits", JsonValue::Number(self.hits as f64)),
            ("steps", JsonValue::Number(self.steps as f64)),
            ("frame_counter", JsonValue::Number(self.frame_counter as f64)),
            ("cpu", self.cpu.to_json()),
            (
                "ram_fingerprints",
                self.ram_fingerprints
                    .as_ref()
                    .map(|f| f.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "ram_hashes",
                self.ram_hashes
                    .as_ref()
                    .map(|h| h.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "watches",
                JsonValue::Array(self.watches.iter().map(|w| w.to_json()).collect()),
            ),
            (
                "framebuffer_sha256",
                self.framebuffer
                    .as_ref()
                    .map(|fb| JsonValue::String(fb.sha256_hex()))
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }

    pub fn from_json(v: &JsonValue, fb: Option<Framebuffer>) -> Result<Self, String> {
        let reached = v.get("reached").and_then(|x| x.as_bool()).unwrap_or(true);
        let hits = v.get("hits").and_then(|x| x.as_f64()).unwrap_or(1.0) as u32;
        let steps = v.get("steps").and_then(|x| x.as_f64()).unwrap_or(0.0) as u64;
        let frame_counter = v.get("frame_counter").and_then(|x| x.as_f64()).unwrap_or(0.0) as u32;
        let cpu = CpuSnapshot::from_json(v.get("cpu").ok_or("checkpoint missing 'cpu'")?)?;
        let ram_fingerprints = match v.get("ram_fingerprints") {
            Some(JsonValue::Object(_)) => Some(MemoryRegionFingerprints::from_json(v.get("ram_fingerprints").unwrap())?),
            _ => None,
        };
        let ram_hashes = match v.get("ram_hashes") {
            Some(JsonValue::Object(_)) => Some(MemoryRegionHashes::from_json(v.get("ram_hashes").unwrap())?),
            _ => None,
        };
        let watches = match v.get("watches").and_then(|x| x.as_array()) {
            Some(items) => items
                .iter()
                .map(MemorySliceSnapshot::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        Ok(Self {
            reached,
            hits,
            steps,
            frame_counter,
            cpu,
            ram_fingerprints,
            ram_hashes,
            watches,
            framebuffer: fb,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CheckpointCompareReport {
    pub oracle_name: String,
    pub mode: String,
    pub target_pc: Option<u32>,
    pub target_hit: Option<u32>,
    pub target_frame: Option<u32>,
    pub passed: bool,
    pub watch_only: bool,
    pub unirecomp_reached: bool,
    pub oracle_reached: bool,
    pub reg_diffs: Vec<RegDiff>,
    pub cpsr_diff: Option<RegDiff>,
    pub mem_region_diffs: Vec<String>,
    pub mem_byte_diffs: Vec<MemByteDiff>,
    pub framebuffer_diff: Option<FramebufferDiff>,
    pub unirecomp_checkpoint: CheckpointSnapshot,
    pub oracle_checkpoint: CheckpointSnapshot,
    pub unirecomp_fb: Option<Framebuffer>,
    pub oracle_fb: Option<Framebuffer>,
    pub note: Option<String>,
}

impl CheckpointCompareReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("mode", JsonValue::String(self.mode.clone())),
            ("oracle", JsonValue::String(self.oracle_name.clone())),
            ("passed", JsonValue::Bool(self.passed)),
            ("watch_only", JsonValue::Bool(self.watch_only)),
            (
                "target_pc",
                self.target_pc
                    .map(|p| JsonValue::String(format!("0x{p:08x}")))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "target_hit",
                self.target_hit
                    .map(|h| JsonValue::Number(h as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "target_frame",
                self.target_frame
                    .map(|f| JsonValue::Number(f as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("unirecomp_reached", JsonValue::Bool(self.unirecomp_reached)),
            ("oracle_reached", JsonValue::Bool(self.oracle_reached)),
            (
                "reg_diffs",
                JsonValue::Array(self.reg_diffs.iter().map(|d| d.to_json()).collect()),
            ),
            (
                "cpsr_diff",
                self.cpsr_diff.as_ref().map(|d| d.to_json()).unwrap_or(JsonValue::Null),
            ),
            (
                "mem_region_diffs",
                JsonValue::Array(
                    self.mem_region_diffs
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            ),
            (
                "mem_byte_diffs",
                JsonValue::Array(self.mem_byte_diffs.iter().map(|d| d.to_json()).collect()),
            ),
            (
                "framebuffer_diff",
                self.framebuffer_diff
                    .as_ref()
                    .map(|d| d.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
            ("unirecomp", self.unirecomp_checkpoint.to_json()),
            ("oracle", self.oracle_checkpoint.to_json()),
            (
                "note",
                self.note
                    .as_ref()
                    .map(|s| JsonValue::String(s.clone()))
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }

    pub fn format_markdown(&self) -> String {
        let mut s = String::new();
        let status = if self.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(s, "# UniRecomp vs {} — Checkpoint Comparison ({status})\n", self.oracle_name);
        let _ = writeln!(s, "- **Mode:** `{}`", self.mode);
        let _ = writeln!(s, "- **Oracle:** `{}`", self.oracle_name);
        if let Some(pc) = self.target_pc {
            let _ = writeln!(s, "- **Target PC:** `0x{pc:08x}` (hit #{})", self.target_hit.unwrap_or(1));
        }
        if let Some(frame) = self.target_frame {
            let _ = writeln!(s, "- **Target Frame:** {frame}");
        }
        let _ = writeln!(
            s,
            "- **Reached:** UniRecomp={} (steps={}), Oracle={} (steps={})",
            self.unirecomp_reached,
            self.unirecomp_checkpoint.steps,
            self.oracle_reached,
            self.oracle_checkpoint.steps
        );
        if let Some(note) = &self.note {
            let _ = writeln!(s, "- **Note:** {note}");
        }
        if !self.reg_diffs.is_empty() {
            let _ = writeln!(s, "\n## Register Differences\n");
            for rd in &self.reg_diffs {
                let _ = writeln!(s, "- `{}`: UniRecomp `0x{:08x}` vs Oracle `0x{:08x}`", rd.reg, rd.unirecomp, rd.oracle);
            }
        }
        if let Some(cd) = &self.cpsr_diff {
            let _ = writeln!(
                s,
                "- `cpsr`: UniRecomp `0x{:08x}` ({}) vs Oracle `0x{:08x}` ({})",
                cd.unirecomp,
                CpuSnapshot::decode_cpsr(cd.unirecomp),
                cd.oracle,
                CpuSnapshot::decode_cpsr(cd.oracle)
            );
        }
        if !self.mem_region_diffs.is_empty() {
            let _ = writeln!(s, "\n## RAM Region Differences\n- {}", self.mem_region_diffs.join(", "));
        }
        if !self.mem_byte_diffs.is_empty() {
            let _ = writeln!(s, "\n## First Memory Byte Differences\n");
            for md in &self.mem_byte_diffs {
                let _ = writeln!(s, "- `[{}]` `0x{:08x}`: UniRecomp `0x{:02x}` vs Oracle `0x{:02x}`", md.region, md.addr, md.unirecomp, md.oracle);
            }
        }
        if let Some(fb) = &self.framebuffer_diff {
            let _ = writeln!(s, "\n## Framebuffer Comparison\n");
            let _ = writeln!(s, "- **Exact match:** {}", fb.exact_match);
            let _ = writeln!(s, "- **UniRecomp SHA-256:** `{}`", fb.unirecomp_sha256);
            let _ = writeln!(s, "- **Oracle SHA-256:** `{}`", fb.oracle_sha256);
            let _ = writeln!(s, "- **Differing pixels:** {} / {} (max channel diff: {})", fb.differing_pixels, fb.total_pixels, fb.max_channel_diff);
            if let Some((x, y)) = fb.first_diff_xy {
                let _ = writeln!(
                    s,
                    "- **First diff at ({x}, {y}):** UniRecomp {:?} vs Oracle {:?}",
                    fb.first_diff_unirecomp, fb.first_diff_oracle
                );
            }
        }
        s
    }
}

#[derive(Debug, Clone)]
pub enum RecordedOracleData {
    StepTrace {
        oracle_name: String,
        initial: StepSnapshot,
        steps: Vec<StepSnapshot>,
    },
    Checkpoint {
        oracle_name: String,
        kind: String,
        checkpoint: CheckpointSnapshot,
    },
}

impl RecordedOracleData {
    pub fn to_json(&self) -> JsonValue {
        match self {
            RecordedOracleData::StepTrace { oracle_name, initial, steps } => JsonValue::obj(vec![
                ("format", JsonValue::String("unirecomp.oracle.v1".into())),
                ("kind", JsonValue::String("step_trace".into())),
                ("oracle", JsonValue::String(oracle_name.clone())),
                ("initial", initial.to_json()),
                (
                    "steps",
                    JsonValue::Array(steps.iter().map(|s| s.to_json()).collect()),
                ),
            ]),
            RecordedOracleData::Checkpoint { oracle_name, kind, checkpoint } => JsonValue::obj(vec![
                ("format", JsonValue::String("unirecomp.oracle.v1".into())),
                ("kind", JsonValue::String(kind.clone())),
                ("oracle", JsonValue::String(oracle_name.clone())),
                ("checkpoint", checkpoint.to_json()),
            ]),
        }
    }

    pub fn from_json(v: &JsonValue, oracle_fb: Option<Framebuffer>) -> Result<Self, String> {
        let kind = v.get("kind").and_then(|x| x.as_str()).ok_or("oracle JSON missing 'kind'")?;
        let oracle_name = v
            .get("oracle")
            .and_then(|x| x.as_str())
            .unwrap_or("recorded-json")
            .to_string();
        match kind {
            "step_trace" => {
                let initial = StepSnapshot::from_json(v.get("initial").ok_or("step_trace missing 'initial'")?)?;
                let steps = v
                    .get("steps")
                    .and_then(|x| x.as_array())
                    .ok_or("step_trace missing 'steps'")?
                    .iter()
                    .map(StepSnapshot::from_json)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(RecordedOracleData::StepTrace { oracle_name, initial, steps })
            }
            "checkpoint_pc" | "checkpoint_frame" => {
                let checkpoint = CheckpointSnapshot::from_json(
                    v.get("checkpoint").ok_or("checkpoint JSON missing 'checkpoint'")?,
                    oracle_fb,
                )?;
                Ok(RecordedOracleData::Checkpoint {
                    oracle_name,
                    kind: kind.to_string(),
                    checkpoint,
                })
            }
            other => Err(format!("unsupported oracle JSON kind '{other}'")),
        }
    }
}

pub struct StepOneResult {
    pub exec_pc: u32,
    pub disasm: String,
    pub was_thumb: bool,
    pub insn_bytes_len: usize,
    pub halted_cleanly: bool,
    pub halt_reason: Option<String>,
    pub irq_enabled_warning: bool,
    pub cpu: CpuSnapshot,
    pub ram_fingerprints: MemoryRegionFingerprints,
    pub watches: Vec<MemorySliceSnapshot>,
}

/// Interactive single-step & checkpoint session wrapping UniRecomp's GBA interpreter.
pub struct GbaDebugSession {
    pub gba: GbaPlatform,
    pub cpu: CpuState,
    pub steps: u64,
    pub enable_irqs: bool,
    unimpl_ops: usize,
    tail_reads: [TailRead; 128],
    tr_pos: usize,
    tr_len: usize,
    block_cache: BTreeMap<(u64, bool), IrBlock>,
}

impl GbaDebugSession {
    pub fn new(rom: Vec<u8>, enable_irqs: bool) -> Self {
        let gba = GbaPlatform::new(rom);
        let mut cpu = CpuState::new(Arch::Arm7Tdmi, ROM_BASE);
        cpu.gpr[13] = 0x0300_7F00;
        Self {
            gba,
            cpu,
            steps: 0,
            enable_irqs,
            unimpl_ops: 0,
            tail_reads: [TailRead::default(); 128],
            tr_pos: 0,
            tr_len: 0,
            block_cache: BTreeMap::new(),
        }
    }

    pub fn snapshot_cpu(&self) -> CpuSnapshot {
        CpuSnapshot::from_cpu_state(&self.cpu)
    }

    pub fn snapshot_ram_fingerprints(&self) -> MemoryRegionFingerprints {
        MemoryRegionFingerprints::from_gba(&self.gba)
    }

    pub fn snapshot_ram_hashes(&self) -> MemoryRegionHashes {
        MemoryRegionHashes::from_gba(&self.gba)
    }

    pub fn read_watches(&self, watches: &[MemoryWatch]) -> Vec<MemorySliceSnapshot> {
        watches
            .iter()
            .map(|w| {
                let mut bytes = Vec::with_capacity(w.len as usize);
                for i in 0..w.len {
                    bytes.push(self.gba.read_byte_pure((w.addr as u64) + (i as u64)).unwrap_or(0));
                }
                MemorySliceSnapshot { addr: w.addr, bytes }
            })
            .collect()
    }

    pub fn region_bytes(&self, region: &str) -> Option<&[u8]> {
        match region {
            "ewram" => Some(&self.gba.ewram),
            "iwram" => Some(&self.gba.iwram),
            "pal" => Some(&self.gba.pal),
            "vram" => Some(&self.gba.vram),
            "oam" => Some(&self.gba.oam),
            _ => None,
        }
    }

    pub fn step_one(&mut self, watches: &[MemoryWatch]) -> StepOneResult {
        if self.enable_irqs {
            gba_step_irq_hook(&mut self.gba, &mut self.cpu);
        }
        let was_thumb = self.cpu.thumb;
        let block = {
            let read = |a: u64| self.gba.read_byte_pure(a);
            lift_block(Arch::Arm7Tdmi, &read, self.cpu.pc, was_thumb, 1)
        };
        let (exec_pc, disasm, insn_bytes_len, jumped) = if let Some(gi) = block.guest_insns.first() {
            let pc = gi.addr as u32;
            let dis = gi.disasm.clone();
            let blen = gi.bytes.len();
            self.steps += 1;
            self.cpu.pc = gi.addr;
            let slice = &block.ops[gi.ir_start..gi.ir_start + gi.ir_len];
            let j = exec_guest_insn_ops(
                slice,
                gi.addr,
                &mut self.cpu,
                &mut Bus::Gba(&mut self.gba),
                u32::MAX,
                self.steps,
                &mut self.unimpl_ops,
                &mut self.tail_reads,
                &mut self.tr_pos,
                &mut self.tr_len,
            );
            (pc, dis, blen, j)
        } else {
            self.cpu.halted = true;
            self.cpu.halt_reason = Some(format!("failed to lift instruction at 0x{:08x}", self.cpu.pc));
            (self.cpu.pc as u32, "<fetch_fault>".into(), 0, true)
        };

        if !jumped && !self.cpu.halted {
            self.cpu.pc = block.end_addr;
        }
        self.gba.tick(1);

        let halted_cleanly = self.cpu.halted && self.cpu.exit_code == Some(0);
        let irq_enabled_warning = !self.enable_irqs && (self.gba.io[0x208] & 0x01) != 0;

        StepOneResult {
            exec_pc,
            disasm,
            was_thumb,
            insn_bytes_len,
            halted_cleanly,
            halt_reason: self.cpu.halt_reason.clone(),
            irq_enabled_warning,
            cpu: self.snapshot_cpu(),
            ram_fingerprints: self.snapshot_ram_fingerprints(),
            watches: self.read_watches(watches),
        }
    }

    pub fn run_to_pc(
        &mut self,
        target_pc: u32,
        target_hit: u32,
        max_steps: u64,
        watches: &[MemoryWatch],
        render_fb: bool,
    ) -> CheckpointSnapshot {
        let needed_hits = target_hit.max(1);
        let mut hits = 0u32;
        let mut reached = false;
        let mut hit_limit = false;

        while !self.cpu.halted && self.steps < max_steps && !reached {
            if self.enable_irqs {
                gba_step_irq_hook(&mut self.gba, &mut self.cpu);
                if self.cpu.halted {
                    break;
                }
            }
            let key = (self.cpu.pc, self.cpu.thumb);
            if !self.block_cache.contains_key(&key) {
                let block = {
                    let read = |a: u64| self.gba.read_byte_pure(a);
                    lift_block(Arch::Arm7Tdmi, &read, self.cpu.pc, self.cpu.thumb, 64)
                };
                self.block_cache.insert(key, block);
            }
            let block = self.block_cache.get(&key).expect("block inserted").clone();
            let steps_before = self.steps;
            let mut jumped = false;

            for gi in &block.guest_insns {
                if self.cpu.halted {
                    break;
                }
                if (gi.addr as u32) == target_pc {
                    hits += 1;
                    if hits >= needed_hits {
                        self.cpu.pc = gi.addr;
                        reached = true;
                        break;
                    }
                }
                if self.steps >= max_steps {
                    self.cpu.pc = gi.addr;
                    hit_limit = true;
                    break;
                }
                self.steps += 1;
                self.cpu.pc = gi.addr;
                let slice = &block.ops[gi.ir_start..gi.ir_start + gi.ir_len];
                jumped = exec_guest_insn_ops(
                    slice,
                    gi.addr,
                    &mut self.cpu,
                    &mut Bus::Gba(&mut self.gba),
                    u32::MAX,
                    self.steps,
                    &mut self.unimpl_ops,
                    &mut self.tail_reads,
                    &mut self.tr_pos,
                    &mut self.tr_len,
                );
                if jumped || self.cpu.halted {
                    break;
                }
            }

            if !jumped && !self.cpu.halted && !hit_limit && !reached {
                self.cpu.pc = block.end_addr;
            }
            self.gba.tick(self.steps - steps_before);
            if hit_limit {
                break;
            }
        }

        if !reached && (self.cpu.pc as u32) == target_pc {
            hits += 1;
            if hits >= needed_hits {
                reached = true;
            }
        }

        CheckpointSnapshot {
            reached,
            hits,
            steps: self.steps,
            frame_counter: self.gba.vblank_frames,
            cpu: self.snapshot_cpu(),
            ram_fingerprints: Some(self.snapshot_ram_fingerprints()),
            ram_hashes: Some(self.snapshot_ram_hashes()),
            watches: self.read_watches(watches),
            framebuffer: render_fb.then(|| self.gba.render_framebuffer()),
        }
    }

    pub fn run_to_frame(
        &mut self,
        target_frame: u32,
        max_steps: u64,
        watches: &[MemoryWatch],
    ) -> CheckpointSnapshot {
        while !self.cpu.halted && self.steps < max_steps && self.gba.vblank_frames < target_frame {
            if self.enable_irqs {
                gba_step_irq_hook(&mut self.gba, &mut self.cpu);
                if self.cpu.halted {
                    break;
                }
            }
            let key = (self.cpu.pc, self.cpu.thumb);
            if !self.block_cache.contains_key(&key) {
                let block = {
                    let read = |a: u64| self.gba.read_byte_pure(a);
                    lift_block(Arch::Arm7Tdmi, &read, self.cpu.pc, self.cpu.thumb, 64)
                };
                self.block_cache.insert(key, block);
            }
            let block = self.block_cache.get(&key).expect("block inserted").clone();
            let steps_before = self.steps;
            let mut jumped = false;
            let mut hit_limit = false;

            for gi in &block.guest_insns {
                if self.cpu.halted {
                    break;
                }
                if self.steps >= max_steps {
                    self.cpu.pc = gi.addr;
                    hit_limit = true;
                    break;
                }
                self.steps += 1;
                self.cpu.pc = gi.addr;
                let slice = &block.ops[gi.ir_start..gi.ir_start + gi.ir_len];
                jumped = exec_guest_insn_ops(
                    slice,
                    gi.addr,
                    &mut self.cpu,
                    &mut Bus::Gba(&mut self.gba),
                    u32::MAX,
                    self.steps,
                    &mut self.unimpl_ops,
                    &mut self.tail_reads,
                    &mut self.tr_pos,
                    &mut self.tr_len,
                );
                if jumped || self.cpu.halted {
                    break;
                }
            }

            if !jumped && !self.cpu.halted && !hit_limit {
                self.cpu.pc = block.end_addr;
            }
            self.gba.tick(self.steps - steps_before);
            if hit_limit {
                break;
            }
        }

        let reached = self.gba.vblank_frames >= target_frame;
        CheckpointSnapshot {
            reached,
            hits: self.gba.vblank_frames,
            steps: self.steps,
            frame_counter: self.gba.vblank_frames,
            cpu: self.snapshot_cpu(),
            ram_fingerprints: Some(self.snapshot_ram_fingerprints()),
            ram_hashes: Some(self.snapshot_ram_hashes()),
            watches: self.read_watches(watches),
            framebuffer: Some(self.gba.render_framebuffer()),
        }
    }
}

pub trait OracleBackend {
    fn oracle_name(&self) -> String;
    fn supports_full_ram_fingerprints(&self) -> bool;
    fn supports_framebuffer(&self) -> bool;
    fn initial_state(&mut self, watches: &[MemoryWatch]) -> Result<OracleState, String>;
    fn step(&mut self, count: u32, watches: &[MemoryWatch]) -> Result<OracleState, String>;
    fn read_region_bytes(&mut self, region: &str) -> Result<Vec<u8>, String>;
    fn run_to_pc(
        &mut self,
        target_pc: u32,
        target_hit: u32,
        max_steps: u64,
        watches: &[MemoryWatch],
        capture_fb: bool,
    ) -> Result<CheckpointSnapshot, String>;
    fn run_to_frame(
        &mut self,
        target_frame: u32,
        max_steps: u64,
        watches: &[MemoryWatch],
    ) -> Result<CheckpointSnapshot, String>;
}

fn diff_cpu_regs(uni: &CpuSnapshot, ora: &CpuSnapshot) -> (Vec<RegDiff>, Option<RegDiff>) {
    let mut reg_diffs = Vec::new();
    for i in 0..16 {
        let name = match i {
            13 => "sp".to_string(),
            14 => "lr".to_string(),
            15 => "pc".to_string(),
            n => format!("r{n}"),
        };
        let uv = if i == 15 { uni.pc } else { uni.regs[i] };
        let ov = if i == 15 { ora.pc } else { ora.regs[i] };
        if uv != ov {
            reg_diffs.push(RegDiff {
                reg: name,
                unirecomp: uv,
                oracle: ov,
            });
        }
    }
    let cpsr_diff = if uni.cpsr != ora.cpsr {
        Some(RegDiff {
            reg: "cpsr".into(),
            unirecomp: uni.cpsr,
            oracle: ora.cpsr,
        })
    } else {
        None
    };
    (reg_diffs, cpsr_diff)
}

fn diff_byte_slices(region: &str, base_addr: u32, uni: &[u8], ora: &[u8], out: &mut Vec<MemByteDiff>, limit: usize) {
    let len = uni.len().min(ora.len());
    for i in 0..len {
        if uni[i] != ora[i] {
            if out.len() >= limit {
                break;
            }
            out.push(MemByteDiff {
                region: region.to_string(),
                addr: base_addr.wrapping_add(i as u32),
                unirecomp: uni[i],
                oracle: ora[i],
            });
        }
    }
}

fn diff_watches(uni: &[MemorySliceSnapshot], ora: &[MemorySliceSnapshot], out: &mut Vec<MemByteDiff>, limit: usize) {
    for (u, o) in uni.iter().zip(ora.iter()) {
        let label = format!("watch@0x{:08x}", u.addr);
        diff_byte_slices(&label, u.addr, &u.bytes, &o.bytes, out, limit);
    }
}

fn check_state_diff(
    step: u64,
    exec_pc: u32,
    disasm: &str,
    session: &GbaDebugSession,
    uni_cpu: &CpuSnapshot,
    uni_fps: &MemoryRegionFingerprints,
    uni_watches: &[MemorySliceSnapshot],
    ora: &OracleState,
    check_full_ram: bool,
    oracle: &mut dyn OracleBackend,
) -> Result<Option<StepMismatch>, String> {
    let (reg_diffs, cpsr_diff) = diff_cpu_regs(uni_cpu, &ora.cpu);
    let mut mem_diffs = Vec::new();
    diff_watches(uni_watches, &ora.watches, &mut mem_diffs, 16);

    let mut region_fp_mismatches = Vec::new();
    if check_full_ram {
        if let Some(ora_fps) = ora.ram_fingerprints {
            for &(name, base_addr) in RAM_REGION_SPECS {
                let u_fp = uni_fps.get(name).unwrap_or(0);
                let o_fp = ora_fps.get(name).unwrap_or(0);
                if u_fp != o_fp {
                    region_fp_mismatches.push(name.to_string());
                    if mem_diffs.len() < 16 {
                        if let (Some(u_bytes), Ok(o_bytes)) = (session.region_bytes(name), oracle.read_region_bytes(name)) {
                            diff_byte_slices(name, base_addr, u_bytes, &o_bytes, &mut mem_diffs, 16);
                        }
                    }
                }
            }
        }
    }

    if reg_diffs.is_empty() && cpsr_diff.is_none() && mem_diffs.is_empty() && region_fp_mismatches.is_empty() {
        return Ok(None);
    }

    Ok(Some(StepMismatch {
        step,
        exec_pc,
        disasm: disasm.to_string(),
        reg_diffs,
        cpsr_diff,
        mem_diffs,
        region_fp_mismatches,
        unirecomp_cpu: uni_cpu.clone(),
        oracle_cpu: ora.cpu.clone(),
    }))
}

pub fn compare_step_by_step(
    rom: &[u8],
    oracle: &mut dyn OracleBackend,
    max_steps: u64,
    watches: &[MemoryWatch],
    check_full_ram: bool,
    mut recorder: Option<&mut RecordedOracleData>,
) -> Result<StepCompareReport, String> {
    let mut session = GbaDebugSession::new(rom.to_vec(), false);
    let full_ram = check_full_ram && oracle.supports_full_ram_fingerprints();
    let oracle_name = oracle.oracle_name();

    let init_ora = oracle.initial_state(watches)?;
    let init_uni_cpu = session.snapshot_cpu();
    let init_uni_fps = session.snapshot_ram_fingerprints();
    let init_uni_watches = session.read_watches(watches);

    let mut rec_steps = Vec::new();
    let init_snap = StepSnapshot {
        step: 0,
        exec_pc: init_ora.cpu.pc,
        disasm: "<initial>".into(),
        oracle_steps: 0,
        cpu: init_ora.cpu.clone(),
        ram_fingerprints: init_ora.ram_fingerprints,
        watches: init_ora.watches.clone(),
    };

    if let Some(m) = check_state_diff(
        0,
        init_uni_cpu.pc,
        "<initial>",
        &session,
        &init_uni_cpu,
        &init_uni_fps,
        &init_uni_watches,
        &init_ora,
        full_ram,
        oracle,
    )? {
        if let Some(rec) = recorder.as_deref_mut() {
            *rec = RecordedOracleData::StepTrace {
                oracle_name: oracle_name.clone(),
                initial: init_snap,
                steps: rec_steps,
            };
        }
        return Ok(StepCompareReport {
            oracle_name,
            passed: false,
            steps_compared: 0,
            max_steps,
            halted_early: false,
            halt_reason: None,
            irq_enabled_warning: false,
            full_ram_checked: full_ram,
            first_mismatch: Some(m),
        });
    }

    let mut irq_warn = false;
    let mut steps_compared = 0u64;
    let mut halted_early = false;
    let mut halt_reason = None;

    for step in 1..=max_steps {
        let uni = session.step_one(watches);
        if uni.irq_enabled_warning {
            irq_warn = true;
        }
        // Stop cleanly on SoftReset (SWI 0x00) or explicit Halt before stepping the oracle into reset.
        if uni.halted_cleanly {
            halted_early = true;
            halt_reason = uni.halt_reason;
            break;
        }
        let oracle_steps = if uni.was_thumb && uni.insn_bytes_len == 4 { 2 } else { 1 };
        let ora = oracle.step(oracle_steps, watches)?;
        if recorder.is_some() {
            rec_steps.push(StepSnapshot {
                step,
                exec_pc: uni.exec_pc,
                disasm: uni.disasm.clone(),
                oracle_steps,
                cpu: ora.cpu.clone(),
                ram_fingerprints: ora.ram_fingerprints,
                watches: ora.watches.clone(),
            });
        }
        if let Some(m) = check_state_diff(
            step,
            uni.exec_pc,
            &uni.disasm,
            &session,
            &uni.cpu,
            &uni.ram_fingerprints,
            &uni.watches,
            &ora,
            full_ram,
            oracle,
        )? {
            if let Some(rec) = recorder.as_deref_mut() {
                *rec = RecordedOracleData::StepTrace {
                    oracle_name: oracle_name.clone(),
                    initial: init_snap,
                    steps: rec_steps,
                };
            }
            return Ok(StepCompareReport {
                oracle_name,
                passed: false,
                steps_compared: step,
                max_steps,
                halted_early: false,
                halt_reason: None,
                irq_enabled_warning: irq_warn,
                full_ram_checked: full_ram,
                first_mismatch: Some(m),
            });
        }
        steps_compared = step;
        if session.cpu.halted {
            halted_early = true;
            halt_reason = session.cpu.halt_reason.clone();
            break;
        }
    }

    if let Some(rec) = recorder.as_deref_mut() {
        *rec = RecordedOracleData::StepTrace {
            oracle_name: oracle_name.clone(),
            initial: init_snap,
            steps: rec_steps,
        };
    }

    Ok(StepCompareReport {
        oracle_name,
        passed: true,
        steps_compared,
        max_steps,
        halted_early,
        halt_reason,
        irq_enabled_warning: irq_warn,
        full_ram_checked: full_ram,
        first_mismatch: None,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn compare_checkpoint_pc(
    rom: &[u8],
    oracle: &mut dyn OracleBackend,
    target_pc: u32,
    target_hit: u32,
    max_steps: u64,
    watches: &[MemoryWatch],
    watch_only: bool,
    compare_fb: bool,
    max_pixel_diff: usize,
    max_channel_diff: u8,
) -> Result<CheckpointCompareReport, String> {
    let oracle_name = oracle.oracle_name();
    let mut session = GbaDebugSession::new(rom.to_vec(), true);
    let capture_fb = compare_fb && oracle.supports_framebuffer();
    let uni_cp = session.run_to_pc(target_pc, target_hit, max_steps, watches, compare_fb);
    let ora_cp = oracle.run_to_pc(target_pc, target_hit, max_steps, watches, capture_fb)?;

    let (reg_diffs, cpsr_diff) = diff_cpu_regs(&uni_cp.cpu, &ora_cp.cpu);
    let mut mem_region_diffs = Vec::new();
    let mut mem_byte_diffs = Vec::new();
    diff_watches(&uni_cp.watches, &ora_cp.watches, &mut mem_byte_diffs, 16);

    if !watch_only {
        if let (Some(u_fps), Some(o_fps)) = (uni_cp.ram_fingerprints, ora_cp.ram_fingerprints) {
            for &(name, base_addr) in RAM_REGION_SPECS {
                if u_fps.get(name) != o_fps.get(name) {
                    mem_region_diffs.push(name.to_string());
                    if mem_byte_diffs.len() < 16 {
                        if let (Some(u_bytes), Ok(o_bytes)) = (session.region_bytes(name), oracle.read_region_bytes(name)) {
                            diff_byte_slices(name, base_addr, u_bytes, &o_bytes, &mut mem_byte_diffs, 16);
                        }
                    }
                }
            }
        } else if let (Some(u_h), Some(o_h)) = (&uni_cp.ram_hashes, &ora_cp.ram_hashes) {
            for &(name, _) in RAM_REGION_SPECS {
                if u_h.get(name) != o_h.get(name) {
                    mem_region_diffs.push(name.to_string());
                }
            }
        }
    }

    let (fb_diff, uni_fb, ora_fb) = match (&uni_cp.framebuffer, &ora_cp.framebuffer) {
        (Some(uf), Some(of)) if compare_fb => (Some(compare_framebuffers(uf, of)), Some(uf.clone()), Some(of.clone())),
        _ => (None, uni_cp.framebuffer.clone(), ora_cp.framebuffer.clone()),
    };
    let fb_ok = match &fb_diff {
        Some(d) => d.differing_pixels <= max_pixel_diff && d.max_channel_diff <= max_channel_diff,
        None => !compare_fb,
    };
    let note = if compare_fb && fb_diff.is_none() {
        Some("oracle backend did not supply a rendered framebuffer for --compare-fb".into())
    } else {
        None
    };

    let passed = uni_cp.reached
        && ora_cp.reached
        && reg_diffs.is_empty()
        && cpsr_diff.is_none()
        && mem_region_diffs.is_empty()
        && mem_byte_diffs.is_empty()
        && fb_ok;

    Ok(CheckpointCompareReport {
        oracle_name,
        mode: "checkpoint_pc".into(),
        target_pc: Some(target_pc),
        target_hit: Some(target_hit.max(1)),
        target_frame: None,
        passed,
        watch_only,
        unirecomp_reached: uni_cp.reached,
        oracle_reached: ora_cp.reached,
        reg_diffs,
        cpsr_diff,
        mem_region_diffs,
        mem_byte_diffs,
        framebuffer_diff: fb_diff,
        unirecomp_checkpoint: uni_cp,
        oracle_checkpoint: ora_cp,
        unirecomp_fb: uni_fb,
        oracle_fb: ora_fb,
        note,
    })
}

pub fn compare_checkpoint_frame(
    rom: &[u8],
    oracle: &mut dyn OracleBackend,
    target_frame: u32,
    max_steps: u64,
    watches: &[MemoryWatch],
    max_pixel_diff: usize,
    max_channel_diff: u8,
) -> Result<CheckpointCompareReport, String> {
    let oracle_name = oracle.oracle_name();
    let mut session = GbaDebugSession::new(rom.to_vec(), true);
    let uni_cp = session.run_to_frame(target_frame, max_steps, watches);
    let ora_cp = oracle.run_to_frame(target_frame, max_steps, watches)?;

    let (reg_diffs, cpsr_diff) = diff_cpu_regs(&uni_cp.cpu, &ora_cp.cpu);
    let mut mem_region_diffs = Vec::new();
    if let (Some(u_fps), Some(o_fps)) = (uni_cp.ram_fingerprints, ora_cp.ram_fingerprints) {
        for &(name, _) in RAM_REGION_SPECS {
            if u_fps.get(name) != o_fps.get(name) {
                mem_region_diffs.push(name.to_string());
            }
        }
    } else if let (Some(u_h), Some(o_h)) = (&uni_cp.ram_hashes, &ora_cp.ram_hashes) {
        for &(name, _) in RAM_REGION_SPECS {
            if u_h.get(name) != o_h.get(name) {
                mem_region_diffs.push(name.to_string());
            }
        }
    }

    let (fb_diff, uni_fb, ora_fb) = match (&uni_cp.framebuffer, &ora_cp.framebuffer) {
        (Some(uf), Some(of)) => (Some(compare_framebuffers(uf, of)), Some(uf.clone()), Some(of.clone())),
        _ => (None, uni_cp.framebuffer.clone(), ora_cp.framebuffer.clone()),
    };

    let passed = uni_cp.reached
        && ora_cp.reached
        && fb_diff
            .as_ref()
            .map(|d| d.differing_pixels <= max_pixel_diff && d.max_channel_diff <= max_channel_diff)
            .unwrap_or(false);

    let note = if fb_diff.is_none() {
        Some("oracle backend did not provide a rendered framebuffer for scene comparison".into())
    } else if !reg_diffs.is_empty() || cpsr_diff.is_some() {
        Some("CPU register differences at frame boundary are reported as diagnostic only (cycle timing differs between backends)".into())
    } else {
        None
    };

    Ok(CheckpointCompareReport {
        oracle_name,
        mode: "checkpoint_frame".into(),
        target_pc: None,
        target_hit: None,
        target_frame: Some(target_frame),
        passed,
        watch_only: false,
        unirecomp_reached: uni_cp.reached,
        oracle_reached: ora_cp.reached,
        reg_diffs,
        cpsr_diff,
        mem_region_diffs,
        mem_byte_diffs: Vec::new(),
        framebuffer_diff: fb_diff,
        unirecomp_checkpoint: uni_cp,
        oracle_checkpoint: ora_cp,
        unirecomp_fb: uni_fb,
        oracle_fb: ora_fb,
        note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a64_and_watch_parse_basics() {
        assert_eq!(fnv1a64_words(&[]), 0xcbf2_9ce4_8422_2325);
        let w = MemoryWatch::parse("0x02000000:64").unwrap();
        assert_eq!(w.addr, 0x0200_0000);
        assert_eq!(w.len, 64);
        let w2 = MemoryWatch::parse("03000100:0x10").unwrap();
        assert_eq!(w2.addr, 0x0300_0100);
        assert_eq!(w2.len, 16);
        assert!(MemoryWatch::parse("0x02000000:0").is_err());
    }

    #[test]
    fn framebuffer_diff_exact_and_single_pixel() {
        let mut a = Framebuffer::new(4, 2);
        let mut b = Framebuffer::new(4, 2);
        a.set_pixel(1, 0, 10, 20, 30);
        b.set_pixel(1, 0, 10, 20, 30);
        let d0 = compare_framebuffers(&a, &b);
        assert!(d0.exact_match);
        assert_eq!(d0.differing_pixels, 0);

        b.set_pixel(2, 1, 10, 25, 30);
        let d1 = compare_framebuffers(&a, &b);
        assert!(!d1.exact_match);
        assert_eq!(d1.differing_pixels, 1);
        assert_eq!(d1.max_channel_diff, 30);
        assert_eq!(d1.first_diff_xy, Some((2, 1)));
    }
}
