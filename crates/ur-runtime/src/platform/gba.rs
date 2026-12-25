//! Clean-room GBA platform bus, mirrors, hardware timers TM0-3, DMA0-3 (Immediate/VBlank/HBlank),
//! generic IRQ/VCount hook, SIO/RCNT, Audio MMIO, Flash 128 KB, BIOS HLE, and PPU Mode 0-4/OBJ/Fade.

use crate::cpu::CpuState;
use crate::platform::gba_clock::{
    GBA_CYCLES_PER_AUDIO_SAMPLE, GBA_CYCLES_PER_FRAME, GBA_CYCLES_PER_HBLANK,
    GBA_CYCLES_PER_SCANLINE, GBA_CYCLES_PER_STEP, GBA_TIMER_PRESCALERS, GBA_TOTAL_SCANLINES,
    GBA_VBLANK_OFFSET, GBA_VBLANK_START_CYCLE, GBA_VISIBLE_SCANLINES,
};
use crate::platform::gba_mmio::{
    is_agbprint_addr, is_test_trap_mmio, lookup_gba_mmio, test_trap_mmio_hint, MmioStatus,
    TEST_TRAP_SWI,
};
use crate::trap::{
    gba_swi_hint, GapImpact, HardwareGap, PlatformEvent, ShimTrap, TrapKind,
};
use std::collections::{BTreeMap, BTreeSet};
use ur_core::image::Framebuffer;
use ur_ir::{RegId, Width};

pub const ROM_BASE: u64 = 0x0800_0000;
pub const BIOS_IRQ_RET: u64 = 0x0000_0138;
const EWRAM_BASE: u64 = 0x0200_0000;
const IWRAM_BASE: u64 = 0x0300_0000;
const IO_BASE: u64 = 0x0400_0000;
const PAL_BASE: u64 = 0x0500_0000;
const VRAM_BASE: u64 = 0x0600_0000;
const OAM_BASE: u64 = 0x0700_0000;
const SRAM_BASE: u64 = 0x0E00_0000;

/// Exact 65-entry quarter-wave sine LUT: round(16384 * sin(i * pi / 128)).
const SIN_Q64: [i16; 65] = [
    0, 402, 804, 1205, 1606, 2006, 2404, 2801, 3196, 3590, 3981, 4370, 4756, 5139, 5520, 5897,
    6270, 6639, 7005, 7366, 7723, 8076, 8423, 8765, 9102, 9434, 9760, 10080, 10394, 10702, 11003,
    11297, 11585, 11866, 12140, 12406, 12665, 12916, 13160, 13395, 13623, 13842, 14053, 14256,
    14449, 14635, 14811, 14978, 15137, 15286, 15426, 15557, 15679, 15791, 15893, 15986, 16069,
    16143, 16207, 16261, 16305, 16340, 16364, 16379, 16384,
];

/// Exact 13-entry inverse semitone LUT: round(65536 * 2^(-k/12)) for k=0..=12.
const INV_SEMITONE_Q16: [u32; 13] = [
    65536, 61858, 58386, 55109, 52016, 49097, 46341, 43740, 41285, 38968, 36781, 34716, 32768,
];

fn sin_first_quad(pos: i32) -> i32 {
    if pos <= 0 {
        return 0;
    }
    let idx = (pos >> 8) as usize;
    if idx >= 64 {
        return SIN_Q64[64] as i32;
    }
    let frac = pos & 0xFF;
    let a = SIN_Q64[idx] as i32;
    let b = SIN_Q64[idx + 1] as i32;
    a + (((b - a) * frac) >> 8)
}

fn sin_q14(angle16: u16) -> i32 {
    let q = (angle16 >> 14) & 3;
    let within = (angle16 & 0x3FFF) as i32;
    match q {
        0 => sin_first_quad(within),
        1 => sin_first_quad(16384 - within),
        2 => -sin_first_quad(within),
        _ => -sin_first_quad(16384 - within),
    }
}

fn cos_q14(angle16: u16) -> i32 {
    sin_q14(angle16.wrapping_add(0x4000))
}

fn apply_bldy(c: u16, layer_bit: u16, bldcnt: u16, evy: u16) -> u16 {
    let eff = (bldcnt >> 6) & 3;
    if (eff != 2 && eff != 3) || evy == 0 || (bldcnt & (1 << layer_bit)) == 0 {
        return c;
    }
    let mut r = (c & 0x1F) as u16;
    let mut g = ((c >> 5) & 0x1F) as u16;
    let mut b = ((c >> 10) & 0x1F) as u16;
    if eff == 2 {
        r = r + ((31 - r) * evy) / 16;
        g = g + ((31 - g) * evy) / 16;
        b = b + ((31 - b) * evy) / 16;
    } else {
        r = r - (r * evy) / 16;
        g = g - (g * evy) / 16;
        b = b - (b * evy) / 16;
    }
    (r & 0x1F) | ((g & 0x1F) << 5) | ((b & 0x1F) << 10)
}

#[derive(Debug, Clone, Default)]
pub struct IoReadStat {
    pub addr: u64,
    pub count: u64,
    pub first_value: u64,
    pub last_value: u64,
    pub min_value: u64,
    pub max_value: u64,
    pub changed: bool,
    pub first_pc: u64,
    pub last_pc: u64,
}

pub struct GbaPlatform {
    pub ewram: Vec<u8>,
    pub iwram: Vec<u8>,
    pub io: Vec<u8>,
    pub pal: Vec<u8>,
    pub vram: Vec<u8>,
    pub oam: Vec<u8>,
    pub flash: Vec<u8>,
    pub flash_bank: u8,
    pub flash_state: u8,
    pub flash_id_mode: bool,
    pub rom: Vec<u8>,
    pub timer_reload: [u16; 4],
    pub timer_counter: [u16; 4],
    pub timer_ctrl: [u16; 4],
    pub timer_sub: [u32; 4],
    pub dma_sad_cur: [u32; 4],
    pub dma_dad_cur: [u32; 4],
    pub frames_presented: u32,
    pub vblank_frames: u32,
    pub ppu_dirty: bool,
    pub vcount: u16,
    pub cycles: u64,
    pub enable_test_trap_mmio: bool,
    pub traps: Vec<ShimTrap>,
    pub events: BTreeMap<(String, u64), PlatformEvent>,
    pub gaps: BTreeMap<(MmioStatus, String, u64), HardwareGap>,
    io_read_stats: Vec<IoReadStat>,
}

impl GbaPlatform {
    pub fn new(rom: Vec<u8>) -> Self {
        Self::new_with_test_traps(rom, false)
    }

    pub fn new_with_test_traps(rom: Vec<u8>, enable_test_trap_mmio: bool) -> Self {
        let mut io = vec![0u8; 0x400];
        // SOUNDBIAS (0x0400_0088) defaults to 0x0200.
        io[0x88] = 0x00;
        io[0x89] = 0x02;
        // KEYINPUT (0x0400_0130) defaults to all buttons released (0x03FF).
        io[0x130] = 0xFF;
        io[0x131] = 0x03;
        Self {
            ewram: vec![0u8; 256 * 1024],
            iwram: vec![0u8; 32 * 1024],
            io,
            pal: vec![0u8; 1024],
            vram: vec![0u8; 96 * 1024],
            oam: vec![0u8; 1024],
            flash: vec![0xFFu8; 128 * 1024],
            flash_bank: 0,
            flash_state: 0,
            flash_id_mode: false,
            rom,
            timer_reload: [0; 4],
            timer_counter: [0; 4],
            timer_ctrl: [0; 4],
            timer_sub: [0; 4],
            dma_sad_cur: [0; 4],
            dma_dad_cur: [0; 4],
            frames_presented: 0,
            vblank_frames: 0,
            ppu_dirty: false,
            vcount: 0,
            cycles: 0,
            enable_test_trap_mmio,
            traps: Vec::new(),
            events: BTreeMap::new(),
            gaps: BTreeMap::new(),
            io_read_stats: vec![IoReadStat::default(); 0x400],
        }
    }

    pub fn active_io_read_stats(&self) -> Vec<IoReadStat> {
        self.io_read_stats
            .iter()
            .filter(|s| s.count > 0)
            .cloned()
            .collect()
    }

    pub fn timer_enabled_mask(&self) -> u8 {
        let mut mask = 0u8;
        for ch in 0..4usize {
            if (self.timer_ctrl[ch] & 0x80) != 0 {
                mask |= 1u8 << ch;
            }
        }
        mask
    }

    pub fn irq_status_summary(&self) -> (bool, u16, u16, bool) {
        let ime = (self.io[0x208] & 0x01) != 0;
        let ie = u16::from_le_bytes([self.io[0x200], self.io[0x201]]);
        let if_flags = u16::from_le_bytes([self.io[0x202], self.io[0x203]]);
        let has_vec = self.read_u32_pure(0x0300_7FFC) != 0;
        (ime, ie, if_flags, has_vec)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_gap(
        &mut self,
        status: MmioStatus,
        category: &str,
        addr: u64,
        name: &str,
        detail: &str,
        guest_pc: u64,
        value: Option<u64>,
    ) {
        let key = (status, category.to_string(), addr);
        if let Some(g) = self.gaps.get_mut(&key) {
            g.count = g.count.saturating_add(1);
            g.last_guest_pc = guest_pc;
            if value.is_some() {
                g.last_value = value;
            }
        } else {
            let impact = match status {
                MmioStatus::Missing | MmioStatus::Partial => GapImpact::High,
                MmioStatus::Stub => GapImpact::Medium,
                MmioStatus::Ignored | MmioStatus::Implemented => GapImpact::Low,
            };
            self.gaps.insert(
                key,
                HardwareGap {
                    status,
                    category: category.to_string(),
                    address_or_id: addr,
                    name: name.to_string(),
                    detail: detail.to_string(),
                    count: 1,
                    first_guest_pc: guest_pc,
                    last_guest_pc: guest_pc,
                    last_value: value,
                    impact,
                },
            );
        }
    }

    pub fn finalize_gaps(&self, tail_trace: &[crate::engine::TraceEntry]) -> Vec<HardwareGap> {
        let tail_pcs: BTreeSet<u64> = tail_trace.iter().map(|e| e.pc).collect();
        let mut out: Vec<HardwareGap> = self
            .gaps
            .values()
            .cloned()
            .map(|mut g| {
                if g.is_active()
                    && (tail_pcs.contains(&g.last_guest_pc) || tail_pcs.contains(&g.first_guest_pc))
                {
                    g.impact = GapImpact::LoopBlocker;
                }
                g
            })
            .collect();
        out.sort_by(|a, b| {
            a.impact
                .cmp(&b.impact)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.status_rank().cmp(&b.status_rank()))
                .then_with(|| a.address_or_id.cmp(&b.address_or_id))
        });
        out
    }

    pub fn ram_sha256_hex(&self) -> String {
        let mut h = ur_core::sha256::Sha256::new();
        h.update(&self.ewram);
        h.update(&self.iwram);
        h.update(&self.io);
        h.update(&self.pal);
        h.update(&self.vram);
        h.update(&self.oam);
        h.update(&self.flash);
        h.finalize_hex()
    }

    /// Returns true when IME=1, (IE & IF) != 0, and a BIOS IRQ vector is installed.
    pub fn has_pending_irq(&self) -> bool {
        if (self.io[0x208] & 0x01) == 0 {
            return false;
        }
        let ie = u16::from_le_bytes([self.io[0x200], self.io[0x201]]);
        let if_flags = u16::from_le_bytes([self.io[0x202], self.io[0x203]]);
        (ie & if_flags) != 0 && self.read_u32_pure(0x0300_7FFC) != 0
    }

    pub fn record_event(&mut self, kind: &str, id: u64, name: &str, val: Option<u64>) {
        let key = (kind.to_string(), id);
        if let Some(ev) = self.events.get_mut(&key) {
            ev.count += 1;
            if val.is_some() {
                ev.last_value = val;
            }
        } else {
            self.events.insert(
                key,
                PlatformEvent {
                    kind: kind.to_string(),
                    address_or_id: id,
                    name: name.to_string(),
                    count: 1,
                    last_value: val,
                },
            );
        }
    }

    fn sync_timer_io(&mut self, ch: usize) {
        let off = 0x100 + ch * 4;
        let bytes = self.timer_counter[ch].to_le_bytes();
        self.io[off] = bytes[0];
        self.io[off + 1] = bytes[1];
    }

    pub fn audio_samples_elapsed(&self) -> u64 {
        self.cycles / GBA_CYCLES_PER_AUDIO_SAMPLE
    }

    pub fn scanline_cycle(&self) -> u16 {
        (self.cycles % GBA_CYCLES_PER_SCANLINE) as u16
    }

    pub fn frame_cycle(&self) -> u32 {
        (self.cycles % GBA_CYCLES_PER_FRAME) as u32
    }

    fn has_active_dma_timing(&self, expected_timing: u16) -> bool {
        for ch in 0..4usize {
            let base = 0xB0 + ch * 12;
            let cnt_h = u16::from_le_bytes([self.io[base + 10], self.io[base + 11]]);
            if (cnt_h & 0x8000) != 0 && ((cnt_h >> 12) & 3) == expected_timing {
                return true;
            }
        }
        false
    }

    fn tick_timers(&mut self, cycles: u64) {
        let mut prev_overflows = 0u64;
        for ch in 0..4usize {
            let ctrl = self.timer_ctrl[ch];
            if (ctrl & 0x80) == 0 {
                prev_overflows = 0;
                continue;
            }
            let inc = if ch > 0 && (ctrl & 0x04) != 0 {
                prev_overflows
            } else {
                let prescaler = GBA_TIMER_PRESCALERS[(ctrl & 3) as usize];
                let total = (self.timer_sub[ch] as u64).saturating_add(cycles);
                self.timer_sub[ch] = (total % prescaler) as u32;
                total / prescaler
            };
            if inc == 0 {
                prev_overflows = 0;
                continue;
            }
            let cur = self.timer_counter[ch] as u64;
            let sum = cur.saturating_add(inc);
            if sum < 0x1_0000 {
                self.timer_counter[ch] = sum as u16;
                prev_overflows = 0;
            } else {
                let first = 0x1_0000u64 - cur;
                let rem = inc - first;
                let reload = self.timer_reload[ch] as u64;
                let period = (0x1_0000u64 - reload).max(1);
                let ov = 1 + (rem / period);
                self.timer_counter[ch] = (reload + (rem % period)) as u16;
                prev_overflows = ov;
                if (ctrl & 0x40) != 0 {
                    self.io[0x202] |= 1u8 << (3 + ch);
                }
            }
            self.sync_timer_io(ch);
        }
    }

    /// Advances the single canonical GBA master cycle counter and derives PPU, VBlank, VCount IRQ, DMA, and timers from it.
    pub fn advance_cycles(&mut self, delta: u64) {
        if delta == 0 {
            return;
        }
        let prev = self.cycles;
        let next = prev.wrapping_add(delta);
        self.cycles = next;

        let prev_total_lines = prev / GBA_CYCLES_PER_SCANLINE;
        let next_total_lines = next / GBA_CYCLES_PER_SCANLINE;
        let lines_crossed = next_total_lines.saturating_sub(prev_total_lines);
        let prev_line = (prev_total_lines % GBA_TOTAL_SCANLINES) as u16;
        let new_line = (next_total_lines % GBA_TOTAL_SCANLINES) as u16;

        let prev_vb = prev.saturating_add(GBA_VBLANK_OFFSET) / GBA_CYCLES_PER_FRAME;
        let next_vb = next.saturating_add(GBA_VBLANK_OFFSET) / GBA_CYCLES_PER_FRAME;
        let vblanks_crossed = next_vb.saturating_sub(prev_vb);
        self.vblank_frames = self.vblank_frames.saturating_add(vblanks_crossed as u32);

        self.vcount = new_line;
        self.io[0x06] = (new_line & 0xFF) as u8;
        self.io[0x07] = ((new_line >> 8) & 0xFF) as u8;

        let lyc = self.io[0x05] as u16;
        if new_line >= GBA_VISIBLE_SCANLINES as u16 {
            self.io[0x04] |= 0x01;
        } else {
            self.io[0x04] &= !0x01;
        }
        if new_line == lyc {
            self.io[0x04] |= 0x04;
        } else {
            self.io[0x04] &= !0x04;
        }

        if lines_crossed > 0 && lyc < GBA_TOTAL_SCANLINES as u16 && (self.io[0x04] & 0x20) != 0 {
            let dist = ((lyc as u64) + GBA_TOTAL_SCANLINES - (prev_line as u64)) % GBA_TOTAL_SCANLINES;
            if lines_crossed >= GBA_TOTAL_SCANLINES || (dist > 0 && dist <= lines_crossed) {
                self.io[0x202] |= 0x04; // IF VCount Match
            }
        }

        let prev_hb = prev.saturating_add(GBA_CYCLES_PER_HBLANK) / GBA_CYCLES_PER_SCANLINE;
        let next_hb = next.saturating_add(GBA_CYCLES_PER_HBLANK) / GBA_CYCLES_PER_SCANLINE;
        if next_hb > prev_hb && self.has_active_dma_timing(2) {
            let end_hb = next_hb.min(prev_hb.saturating_add(GBA_TOTAL_SCANLINES));
            for hb in (prev_hb + 1)..=end_hb {
                if (hb - 1) % GBA_TOTAL_SCANLINES < GBA_VISIBLE_SCANLINES {
                    self.run_dma_for_timing(2); // HBlank DMA
                    if !self.has_active_dma_timing(2) {
                        break;
                    }
                }
            }
        }

        if vblanks_crossed > 0 {
            let n = vblanks_crossed.min(4);
            for _ in 0..n {
                self.run_dma_for_timing(1); // VBlank DMA
            }
            if (self.io[0x04] & 0x08) != 0 {
                self.io[0x202] |= 0x01; // IF VBlank
            }
        }

        self.tick_timers(delta);
    }

    pub fn tick(&mut self, steps: u64) {
        self.advance_cycles(steps.saturating_mul(GBA_CYCLES_PER_STEP));
    }

    fn flash_read_byte(&self, off: usize) -> u8 {
        if self.flash_id_mode {
            return match off {
                0 => 0x62, // Sanyo 128 KB manufacturer ID
                1 => 0x13, // Sanyo 128 KB device ID (0x1362)
                _ => 0xFF,
            };
        }
        let idx = (self.flash_bank as usize) * 0x10000 + (off & 0xFFFF);
        self.flash.get(idx).copied().unwrap_or(0xFF)
    }

    fn flash_write_byte(&mut self, off: usize, b: u8) {
        let off = off & 0xFFFF;
        match self.flash_state {
            3 => {
                // Single-byte program
                let idx = (self.flash_bank as usize) * 0x10000 + off;
                if idx < self.flash.len() {
                    self.flash[idx] = b;
                }
                self.flash_state = 0;
            }
            4 => {
                // Bank switch (128 KB)
                if off == 0 {
                    self.flash_bank = b & 1;
                }
                self.flash_state = 0;
            }
            0 => {
                if off == 0x5555 && b == 0xAA {
                    self.flash_state = 1;
                } else if b == 0xF0 {
                    self.flash_id_mode = false;
                }
            }
            1 => {
                if off == 0x2AAA && b == 0x55 {
                    self.flash_state = 2;
                } else {
                    self.flash_state = 0;
                }
            }
            2 => {
                if off == 0x5555 {
                    match b {
                        0x90 => {
                            self.flash_id_mode = true;
                            self.flash_state = 0;
                        }
                        0xF0 => {
                            self.flash_id_mode = false;
                            self.flash_state = 0;
                        }
                        0x80 => self.flash_state = 5,
                        0xA0 => self.flash_state = 3,
                        0xB0 => self.flash_state = 4,
                        _ => self.flash_state = 0,
                    }
                } else {
                    self.flash_state = 0;
                }
            }
            5 => {
                if off == 0x5555 && b == 0xAA {
                    self.flash_state = 6;
                } else {
                    self.flash_state = 0;
                }
            }
            6 => {
                if off == 0x2AAA && b == 0x55 {
                    self.flash_state = 7;
                } else {
                    self.flash_state = 0;
                }
            }
            7 => {
                if off == 0x5555 && b == 0x10 {
                    self.flash.fill(0xFF);
                } else if (off & 0x0FFF) == 0 && b == 0x30 {
                    let base = (self.flash_bank as usize) * 0x10000 + (off & 0xF000);
                    if base + 0x1000 <= self.flash.len() {
                        self.flash[base..base + 0x1000].fill(0xFF);
                    }
                }
                self.flash_state = 0;
            }
            _ => {
                self.flash_state = 0;
            }
        }
    }

    pub fn read_byte_pure(&self, addr: u64) -> Option<u8> {
        let a = addr & 0xFFFF_FFFF;
        if a < 0x4000 {
            Some(0)
        } else if (EWRAM_BASE..0x0300_0000).contains(&a) {
            Some(self.ewram[((a - EWRAM_BASE) & 0x3FFFF) as usize])
        } else if (IWRAM_BASE..0x0400_0000).contains(&a) {
            Some(self.iwram[((a - IWRAM_BASE) & 0x7FFF) as usize])
        } else if (IO_BASE..IO_BASE + 0x400).contains(&a) {
            self.io.get((a - IO_BASE) as usize).copied()
        } else if (PAL_BASE..0x0600_0000).contains(&a) {
            Some(self.pal[((a - PAL_BASE) & 0x3FF) as usize])
        } else if (VRAM_BASE..0x0700_0000).contains(&a) {
            let mut off = ((a - VRAM_BASE) & 0x1FFFF) as usize;
            if off >= 0x18000 {
                off -= 0x8000;
            }
            Some(self.vram[off])
        } else if (OAM_BASE..0x0800_0000).contains(&a) {
            Some(self.oam[((a - OAM_BASE) & 0x3FF) as usize])
        } else if (ROM_BASE..0x0E00_0000).contains(&a) {
            let off = ((a - ROM_BASE) & 0x01FF_FFFF) as usize;
            self.rom.get(off).copied().or(Some(0))
        } else if (SRAM_BASE..0x0E02_0000).contains(&a) {
            Some(self.flash_read_byte(((a - SRAM_BASE) & 0xFFFF) as usize))
        } else {
            None
        }
    }

    pub fn read_u32_pure(&self, addr: u64) -> u32 {
        u32::from_le_bytes([
            self.read_byte_pure(addr).unwrap_or(0),
            self.read_byte_pure(addr + 1).unwrap_or(0),
            self.read_byte_pure(addr + 2).unwrap_or(0),
            self.read_byte_pure(addr + 3).unwrap_or(0),
        ])
    }

    fn inspect_io_write_lane(
        &mut self,
        guest_pc: u64,
        lane_off: u64,
        lane_val16: u16,
        lane_mask16: u16,
        raw_val: u64,
    ) {
        let addr = IO_BASE + lane_off;
        if self.enable_test_trap_mmio && is_test_trap_mmio(addr) {
            let hint = test_trap_mmio_hint(addr).unwrap_or("UR_TEST_TRAP");
            self.record_mmio_trap_custom(guest_pc, addr, "write", Some(raw_val), hint);
            self.record_gap(
                MmioStatus::Missing,
                "mmio",
                addr,
                hint,
                "synthetic test-only trap register",
                guest_pc,
                Some(raw_val),
            );
            return;
        }
        match lookup_gba_mmio(lane_off) {
            None => {
                self.record_mmio_trap_custom(
                    guest_pc,
                    addr,
                    "write",
                    Some(raw_val),
                    "Unknown GBA MMIO Register (consult GBATEK)",
                );
                self.record_gap(
                    MmioStatus::Missing,
                    "mmio",
                    addr,
                    "Unknown GBA MMIO",
                    "unlisted GBA MMIO write",
                    guest_pc,
                    Some(raw_val),
                );
            }
            Some(spec) => match spec.status {
                MmioStatus::Missing => {
                    self.record_mmio_trap_custom(
                        guest_pc,
                        addr,
                        "write",
                        Some(raw_val),
                        spec.name,
                    );
                    self.record_gap(
                        MmioStatus::Missing,
                        "mmio",
                        addr,
                        spec.name,
                        spec.note,
                        guest_pc,
                        Some(raw_val),
                    );
                }
                MmioStatus::Stub => {
                    self.record_gap(
                        MmioStatus::Stub,
                        "mmio",
                        addr,
                        spec.name,
                        spec.note,
                        guest_pc,
                        Some(raw_val),
                    );
                }
                MmioStatus::Ignored => {
                    self.record_gap(
                        MmioStatus::Ignored,
                        "mmio",
                        addr,
                        spec.name,
                        spec.note,
                        guest_pc,
                        Some(raw_val),
                    );
                }
                MmioStatus::Implemented => {
                    self.record_event("mmio_write", addr, spec.name, Some(raw_val));
                }
                MmioStatus::Partial => {
                    let unsupported = (lane_val16 & lane_mask16) & !spec.supported_mask;
                    let special_mode = (lane_off <= 1 && (lane_val16 & 7) == 5)
                        || ((0x50..=0x51).contains(&lane_off) && ((lane_val16 >> 6) & 3) == 1);
                    if unsupported != 0 || special_mode {
                        self.record_gap(
                            MmioStatus::Partial,
                            "mmio",
                            IO_BASE + spec.start as u64,
                            spec.name,
                            &format!("{}; unsupported_bits=0x{unsupported:04x}", spec.note),
                            guest_pc,
                            Some(raw_val),
                        );
                    }
                    self.record_event("mmio_write", addr, spec.name, Some(raw_val));
                }
            },
        }
    }

    pub fn read_mem(&mut self, guest_pc: u64, addr: u64, width: Width) -> u64 {
        let raw_a = addr & 0xFFFF_FFFF;
        let a = match width {
            Width::W32 => raw_a & !3,
            Width::W16 => raw_a & !1,
            _ => raw_a,
        };
        let is_io = (IO_BASE..IO_BASE + 0x400).contains(&a);
        let mut val = 0u64;
        let mut any_unmapped = false;
        for i in 0..width.bytes() {
            match self.read_byte_pure(a.wrapping_add(i as u64)) {
                Some(b) => val |= (b as u64) << (i * 8),
                None => any_unmapped = true,
            }
        }
        if is_io {
            let st = &mut self.io_read_stats[(a - IO_BASE) as usize];
            if st.count == 0 {
                st.addr = a;
                st.count = 1;
                st.first_value = val;
                st.last_value = val;
                st.min_value = val;
                st.max_value = val;
                st.changed = false;
                st.first_pc = guest_pc;
                st.last_pc = guest_pc;
            } else {
                st.count = st.count.saturating_add(1);
                st.last_value = val;
                if val < st.min_value {
                    st.min_value = val;
                }
                if val > st.max_value {
                    st.max_value = val;
                }
                if val != st.first_value {
                    st.changed = true;
                }
                st.last_pc = guest_pc;
            }
            if self.enable_test_trap_mmio && is_test_trap_mmio(a) {
                let hint = test_trap_mmio_hint(a).unwrap_or("UR_TEST_TRAP");
                self.record_mmio_trap_custom(guest_pc, a, "read", None, hint);
                self.record_gap(
                    MmioStatus::Missing,
                    "mmio",
                    a,
                    hint,
                    "synthetic test-only trap register",
                    guest_pc,
                    None,
                );
            } else {
                match lookup_gba_mmio(a - IO_BASE) {
                    None => {
                        self.record_mmio_trap_custom(
                            guest_pc,
                            a,
                            "read",
                            None,
                            "Unknown GBA MMIO Register (consult GBATEK)",
                        );
                        self.record_gap(
                            MmioStatus::Missing,
                            "mmio",
                            a,
                            "Unknown GBA MMIO",
                            "unlisted GBA MMIO read",
                            guest_pc,
                            None,
                        );
                    }
                    Some(spec) => match spec.status {
                        MmioStatus::Missing => {
                            self.record_mmio_trap_custom(guest_pc, a, "read", None, spec.name);
                            self.record_gap(
                                MmioStatus::Missing,
                                "mmio",
                                a,
                                spec.name,
                                spec.note,
                                guest_pc,
                                None,
                            );
                        }
                        MmioStatus::Stub => {
                            self.record_gap(
                                MmioStatus::Stub,
                                "mmio",
                                a,
                                spec.name,
                                spec.note,
                                guest_pc,
                                Some(val),
                            );
                        }
                        MmioStatus::Ignored => {
                            self.record_gap(
                                MmioStatus::Ignored,
                                "mmio",
                                a,
                                spec.name,
                                spec.note,
                                guest_pc,
                                Some(val),
                            );
                        }
                        MmioStatus::Implemented | MmioStatus::Partial => {
                            self.record_event("mmio_read", a, spec.name, Some(val));
                        }
                    },
                }
            }
        } else if any_unmapped && self.read_byte_pure(a).is_none() {
            let access = format!("read.{}", width.as_str());
            self.record_unmapped_trap(guest_pc, a, &access, None, "Unmapped GBA bus read");
            self.record_gap(
                MmioStatus::Missing,
                "memory",
                a,
                "Unmapped GBA bus read",
                &format!("{access} from unmapped address 0x{a:08x} returned 0"),
                guest_pc,
                None,
            );
        }
        let rot = match width {
            Width::W32 => ((raw_a & 3) * 8) as u32,
            Width::W16 => ((raw_a & 1) * 8) as u32,
            _ => 0,
        };
        if rot != 0 {
            (val as u32).rotate_right(rot) as u64
        } else {
            val
        }
    }

    pub fn write_mem(&mut self, guest_pc: u64, addr: u64, width: Width, val: u64) {
        let a = match width {
            Width::W32 => (addr & 0xFFFF_FFFF) & !3,
            Width::W16 => (addr & 0xFFFF_FFFF) & !1,
            _ => addr & 0xFFFF_FFFF,
        };
        let bytes = val.to_le_bytes();

        if (IO_BASE..IO_BASE + 0x400).contains(&a) {
            let off = (a - IO_BASE) as usize;
            if off <= 0x55 {
                self.ppu_dirty = true;
            }
            let raw_val = val & width.mask();
            match width {
                Width::W32 => {
                    self.inspect_io_write_lane(guest_pc, off as u64, val as u16, 0xFFFF, raw_val);
                    if off + 2 < 0x400 {
                        let t1 = self.enable_test_trap_mmio && is_test_trap_mmio(a);
                        let t2 = self.enable_test_trap_mmio && is_test_trap_mmio(a + 2);
                        let same_test = t1 && t2 && test_trap_mmio_hint(a) == test_trap_mmio_hint(a + 2);
                        let s1 = lookup_gba_mmio(off as u64);
                        let s2 = lookup_gba_mmio((off + 2) as u64);
                        let same_non_partial = !t1 && !t2 && match (s1, s2) {
                            (Some(x), Some(y)) => x.start == y.start && x.status != MmioStatus::Partial,
                            (None, None) => true,
                            _ => false,
                        };
                        if !same_test && !same_non_partial {
                            self.inspect_io_write_lane(
                                guest_pc,
                                (off + 2) as u64,
                                (val >> 16) as u16,
                                0xFFFF,
                                raw_val,
                            );
                        }
                    }
                }
                Width::W16 => {
                    self.inspect_io_write_lane(guest_pc, off as u64, val as u16, 0xFFFF, raw_val);
                }
                Width::W8 => {
                    let sh = ((off & 1) * 8) as u32;
                    let lane_val16 = ((val & 0xFF) as u16) << sh;
                    let lane_mask16 = 0x00FFu16 << sh;
                    self.inspect_io_write_lane(guest_pc, off as u64, lane_val16, lane_mask16, raw_val);
                }
                Width::W64 => {
                    self.inspect_io_write_lane(guest_pc, off as u64, val as u16, 0xFFFF, raw_val);
                }
            }

            let old_timer_en = [
                (self.timer_ctrl[0] & 0x80) != 0,
                (self.timer_ctrl[1] & 0x80) != 0,
                (self.timer_ctrl[2] & 0x80) != 0,
                (self.timer_ctrl[3] & 0x80) != 0,
            ];
            let old_dma_en = [
                (self.io[0xB0 + 11] & 0x80) != 0,
                (self.io[0xB0 + 12 + 11] & 0x80) != 0,
                (self.io[0xB0 + 24 + 11] & 0x80) != 0,
                (self.io[0xB0 + 36 + 11] & 0x80) != 0,
            ];

            let n = width.bytes();
            for i in 0..n {
                let idx = off + i;
                if idx >= self.io.len() {
                    continue;
                }
                if idx == 0x04 {
                    // DISPSTAT low byte: preserve read-only status bits 0..2.
                    self.io[0x04] = (self.io[0x04] & 0x07) | (bytes[i] & 0xF8);
                } else if idx == 0x202 || idx == 0x203 {
                    // IF (0x0400_0202..0x203) is write-1-to-clear.
                    self.io[idx] &= !bytes[i];
                } else if (0x100..0x110).contains(&idx) {
                    let ch = (idx - 0x100) / 4;
                    let lane = (idx - 0x100) % 4;
                    match lane {
                        0 => self.timer_reload[ch] = (self.timer_reload[ch] & 0xFF00) | (bytes[i] as u16),
                        1 => self.timer_reload[ch] = (self.timer_reload[ch] & 0x00FF) | ((bytes[i] as u16) << 8),
                        2 => {
                            self.timer_ctrl[ch] = (self.timer_ctrl[ch] & 0xFF00) | (bytes[i] as u16);
                            self.io[idx] = bytes[i];
                        }
                        _ => {
                            self.timer_ctrl[ch] = (self.timer_ctrl[ch] & 0x00FF) | ((bytes[i] as u16) << 8);
                            self.io[idx] = bytes[i];
                        }
                    }
                } else {
                    self.io[idx] = bytes[i];
                }
            }

            // Timer 0 -> 1 enable rising edge (after reload bytes have been updated).
            for ch in 0..4usize {
                if !old_timer_en[ch] && (self.timer_ctrl[ch] & 0x80) != 0 {
                    self.timer_counter[ch] = self.timer_reload[ch];
                    self.timer_sub[ch] = 0;
                    self.sync_timer_io(ch);
                }
            }

            // SIO disconnected transfer on SIOCNT (0x128..=0x129) Start bit when RCNT bit 15 == 0.
            if off <= 0x129 && off + n > 0x128 && (self.io[0x128] & 0x80) != 0 && (self.io[0x135] & 0x80) == 0 {
                self.io[0x128] &= !0x80;
                self.io[0x120..0x128].fill(0xFF);
                self.io[0x12A] = 0xFF;
                if (self.io[0x129] & 0x40) != 0 {
                    self.io[0x202] |= 0x80; // Serial IRQ
                }
                self.record_gap(
                    MmioStatus::Partial,
                    "mmio",
                    0x0400_0128,
                    "SIOCNT",
                    "disconnected SIO transfer simulated (no link cable peer)",
                    guest_pc,
                    Some(raw_val),
                );
            }

            // DMA0..DMA3 enable rising edge.
            for ch in 0..4usize {
                let base = 0xB0 + ch * 12;
                let now_en = (self.io[base + 11] & 0x80) != 0;
                if !old_dma_en[ch] && now_en {
                    self.dma_sad_cur[ch] = u32::from_le_bytes([
                        self.io[base],
                        self.io[base + 1],
                        self.io[base + 2],
                        self.io[base + 3],
                    ]);
                    self.dma_dad_cur[ch] = u32::from_le_bytes([
                        self.io[base + 4],
                        self.io[base + 5],
                        self.io[base + 6],
                        self.io[base + 7],
                    ]);
                    let timing = (self.io[base + 11] >> 4) & 3;
                    if timing == 0 {
                        self.run_dma_channel(ch, 0);
                    } else if timing == 3 {
                        let dma_cnt_addr = IO_BASE + (base as u64) + 10;
                        let cnt_h = u16::from_le_bytes([self.io[base + 10], self.io[base + 11]]) as u64;
                        self.record_mmio_trap_custom(
                            guest_pc,
                            dma_cnt_addr,
                            "dma_timing_3",
                            Some(cnt_h),
                            &format!("DMA{ch}CNT_H (start timing 3: Special / Sound FIFO)"),
                        );
                        self.record_gap(
                            MmioStatus::Missing,
                            "dma",
                            dma_cnt_addr,
                            &format!("DMA{ch}CNT_H (timing 3: Special / Sound FIFO)"),
                            "DMA start timing 3 (Sound FIFO / Video Capture) is not implemented; transfer never starts",
                            guest_pc,
                            Some(cnt_h),
                        );
                    }
                }
            }
            return;
        }

        for i in 0..width.bytes() {
            let ea = a.wrapping_add(i as u64) & 0xFFFF_FFFF;
            let b = bytes[i];
            if (EWRAM_BASE..0x0300_0000).contains(&ea) {
                self.ewram[((ea - EWRAM_BASE) & 0x3FFFF) as usize] = b;
            } else if (IWRAM_BASE..0x0400_0000).contains(&ea) {
                self.iwram[((ea - IWRAM_BASE) & 0x7FFF) as usize] = b;
            } else if (PAL_BASE..0x0600_0000).contains(&ea) {
                self.ppu_dirty = true;
                self.pal[((ea - PAL_BASE) & 0x3FF) as usize] = b;
            } else if (VRAM_BASE..0x0700_0000).contains(&ea) {
                self.ppu_dirty = true;
                let mut off = ((ea - VRAM_BASE) & 0x1FFFF) as usize;
                if off >= 0x18000 {
                    off -= 0x8000;
                }
                self.vram[off] = b;
            } else if (OAM_BASE..0x0800_0000).contains(&ea) {
                self.ppu_dirty = true;
                self.oam[((ea - OAM_BASE) & 0x3FF) as usize] = b;
            } else if (SRAM_BASE..0x0E02_0000).contains(&ea) {
                self.flash_write_byte(((ea - SRAM_BASE) & 0xFFFF) as usize, b);
            } else if i == 0 {
                let raw_val = val & width.mask();
                if is_agbprint_addr(a) {
                    self.record_gap(
                        MmioStatus::Ignored,
                        "debug_io",
                        a,
                        "AGBPrint (ROM debug print channel)",
                        "write to devkit debug print channel in ROM space (0x09FE2xxx/0x09FFFxxx); safe to ignore",
                        guest_pc,
                        Some(raw_val),
                    );
                } else if (ROM_BASE..0x0E00_0000).contains(&a) {
                    let access = format!("write.{}", width.as_str());
                    self.record_unmapped_trap(
                        guest_pc,
                        a,
                        &access,
                        Some(raw_val),
                        "Cartridge ROM-space write (GPIO/RTC or read-only ROM)",
                    );
                    self.record_gap(
                        MmioStatus::Missing,
                        "memory",
                        a,
                        "Cartridge ROM-space write",
                        "write to read-only ROM or unimplemented cartridge GPIO/RTC",
                        guest_pc,
                        Some(raw_val),
                    );
                } else {
                    let access = format!("write.{}", width.as_str());
                    self.record_unmapped_trap(
                        guest_pc,
                        a,
                        &access,
                        Some(raw_val),
                        "Unmapped GBA bus write",
                    );
                    self.record_gap(
                        MmioStatus::Missing,
                        "memory",
                        a,
                        "Unmapped GBA bus write",
                        &format!("{access} to unmapped address 0x{a:08x}"),
                        guest_pc,
                        Some(raw_val),
                    );
                }
            }
        }
    }

    fn run_dma_for_timing(&mut self, expected_timing: u16) {
        for ch in 0..4usize {
            self.run_dma_channel(ch, expected_timing);
        }
    }

    fn run_dma_channel(&mut self, ch: usize, expected_timing: u16) {
        let base = 0xB0 + ch * 12;
        let cnt_l = u16::from_le_bytes([self.io[base + 8], self.io[base + 9]]) as u32;
        let cnt_h = u16::from_le_bytes([self.io[base + 10], self.io[base + 11]]);
        if (cnt_h & 0x8000) == 0 {
            return;
        }
        let timing = (cnt_h >> 12) & 3;
        if timing != expected_timing {
            return;
        }
        let max_cnt = if ch == 3 { 0x10000u32 } else { 0x4000u32 };
        let count = if cnt_l == 0 { max_cnt } else { cnt_l & (max_cnt - 1) };
        let count = if count == 0 { max_cnt } else { count };
        let word_32 = (cnt_h & 0x0400) != 0;
        let step = if word_32 { 4i64 } else { 2i64 };
        let w = if word_32 { Width::W32 } else { Width::W16 };
        let align_mask = if word_32 { !3u64 } else { !1u64 };
        let dst_ctrl = (cnt_h >> 5) & 3;
        let src_ctrl = (cnt_h >> 7) & 3;
        let src_delta = match src_ctrl {
            1 => -step,
            2 => 0,
            _ => step,
        };
        let dst_delta = match dst_ctrl {
            1 => -step,
            2 => 0,
            _ => step,
        };
        let mut s_addr = self.dma_sad_cur[ch] as u64;
        let mut d_addr = self.dma_dad_cur[ch] as u64;
        for _ in 0..count {
            let v = self.read_mem(0, s_addr & align_mask, w);
            self.write_mem(0, d_addr, w, v);
            s_addr = (s_addr as i64).wrapping_add(src_delta) as u32 as u64;
            d_addr = (d_addr as i64).wrapping_add(dst_delta) as u32 as u64;
        }
        self.dma_sad_cur[ch] = s_addr as u32;
        if dst_ctrl == 3 {
            self.dma_dad_cur[ch] = u32::from_le_bytes([
                self.io[base + 4],
                self.io[base + 5],
                self.io[base + 6],
                self.io[base + 7],
            ]);
        } else {
            self.dma_dad_cur[ch] = d_addr as u32;
        }
        if (cnt_h & 0x4000) != 0 {
            self.io[0x203] |= 1u8 << ch;
        }
        if expected_timing == 0 || (cnt_h & 0x0200) == 0 {
            self.io[base + 11] &= !0x80;
        }
    }

    fn write_decomp_byte(&mut self, dst: u64, off: usize, b: u8, vram_mode: bool, pending: &mut Option<u8>) {
        if !vram_mode {
            self.write_mem(0, dst.wrapping_add(off as u64), Width::W8, b as u64);
        } else if let Some(lo) = pending.take() {
            let hw = (lo as u64) | ((b as u64) << 8);
            self.write_mem(0, dst.wrapping_add((off - 1) as u64), Width::W16, hw);
        } else {
            *pending = Some(b);
        }
    }

    fn swi_lz77(&mut self, src: u64, dst: u64, vram_mode: bool) {
        let hdr = self.read_u32_pure(src);
        let decomp_len = (hdr >> 8) as usize;
        if decomp_len == 0 || decomp_len > 256 * 1024 {
            return;
        }
        let mut out = vec![0u8; decomp_len];
        let mut s = src.wrapping_add(4);
        let mut written = 0usize;
        let mut pending: Option<u8> = None;

        while written < decomp_len {
            let flags = self.read_byte_pure(s).unwrap_or(0);
            s = s.wrapping_add(1);
            for bit in 0..8 {
                if written >= decomp_len {
                    break;
                }
                if (flags & (0x80 >> bit)) == 0 {
                    let b = self.read_byte_pure(s).unwrap_or(0);
                    s = s.wrapping_add(1);
                    out[written] = b;
                    self.write_decomp_byte(dst, written, b, vram_mode, &mut pending);
                    written += 1;
                } else {
                    let b1 = self.read_byte_pure(s).unwrap_or(0) as usize;
                    let b2 = self.read_byte_pure(s.wrapping_add(1)).unwrap_or(0) as usize;
                    s = s.wrapping_add(2);
                    let len = (b1 >> 4) + 3;
                    let disp = (((b1 & 0x0F) << 8) | b2) + 1;
                    for _ in 0..len {
                        if written >= decomp_len {
                            break;
                        }
                        let b = if disp <= written { out[written - disp] } else { 0 };
                        out[written] = b;
                        self.write_decomp_byte(dst, written, b, vram_mode, &mut pending);
                        written += 1;
                    }
                }
            }
        }
    }

    fn swi_rl(&mut self, src: u64, dst: u64, vram_mode: bool) {
        let hdr = self.read_u32_pure(src);
        let decomp_len = (hdr >> 8) as usize;
        if decomp_len == 0 || decomp_len > 256 * 1024 {
            return;
        }
        let mut s = src.wrapping_add(4);
        let mut written = 0usize;
        let mut pending: Option<u8> = None;

        while written < decomp_len {
            let flag = self.read_byte_pure(s).unwrap_or(0);
            s = s.wrapping_add(1);
            if (flag & 0x80) == 0 {
                let len = (flag & 0x7F) as usize + 1;
                for _ in 0..len {
                    if written >= decomp_len {
                        break;
                    }
                    let b = self.read_byte_pure(s).unwrap_or(0);
                    s = s.wrapping_add(1);
                    self.write_decomp_byte(dst, written, b, vram_mode, &mut pending);
                    written += 1;
                }
            } else {
                let len = (flag & 0x7F) as usize + 3;
                let b = self.read_byte_pure(s).unwrap_or(0);
                s = s.wrapping_add(1);
                for _ in 0..len {
                    if written >= decomp_len {
                        break;
                    }
                    self.write_decomp_byte(dst, written, b, vram_mode, &mut pending);
                    written += 1;
                }
            }
        }
    }

    fn swi_bg_affine_set(&mut self, guest_pc: u64, mut src: u64, mut dst: u64, count: u32) {
        for _ in 0..count {
            let orig_x = self.read_u32_pure(src) as i32;
            let orig_y = self.read_u32_pure(src + 4) as i32;
            let disp_x = self.read_mem(guest_pc, (src + 8) & !1, Width::W16) as u16 as i16 as i32;
            let disp_y = self.read_mem(guest_pc, (src + 10) & !1, Width::W16) as u16 as i16 as i32;
            let sx = self.read_mem(guest_pc, (src + 12) & !1, Width::W16) as u16 as i16 as i32;
            let sy = self.read_mem(guest_pc, (src + 14) & !1, Width::W16) as u16 as i16 as i32;
            let angle = self.read_mem(guest_pc, (src + 16) & !1, Width::W16) as u16;
            let s = sin_q14(angle);
            let c = cos_q14(angle);
            let pa = (c * sx) >> 14;
            let pb = (-s * sx) >> 14;
            let pc = (s * sy) >> 14;
            let pd = (c * sy) >> 14;
            let start_x = orig_x.wrapping_sub(pa.wrapping_mul(disp_x)).wrapping_sub(pb.wrapping_mul(disp_y));
            let start_y = orig_y.wrapping_sub(pc.wrapping_mul(disp_x)).wrapping_sub(pd.wrapping_mul(disp_y));
            self.write_mem(guest_pc, dst, Width::W16, (pa as u16) as u64);
            self.write_mem(guest_pc, dst + 2, Width::W16, (pb as u16) as u64);
            self.write_mem(guest_pc, dst + 4, Width::W16, (pc as u16) as u64);
            self.write_mem(guest_pc, dst + 6, Width::W16, (pd as u16) as u64);
            self.write_mem(guest_pc, dst + 8, Width::W32, (start_x as u32) as u64);
            self.write_mem(guest_pc, dst + 12, Width::W32, (start_y as u32) as u64);
            src = src.wrapping_add(20);
            dst = dst.wrapping_add(16);
        }
    }

    fn swi_obj_affine_set(&mut self, guest_pc: u64, mut src: u64, mut dst: u64, count: u32, stride: u32) {
        let step = stride as u64;
        for _ in 0..count {
            let sx = self.read_mem(guest_pc, src & !1, Width::W16) as u16 as i16 as i32;
            let sy = self.read_mem(guest_pc, (src + 2) & !1, Width::W16) as u16 as i16 as i32;
            let angle = self.read_mem(guest_pc, (src + 4) & !1, Width::W16) as u16;
            let s = sin_q14(angle);
            let c = cos_q14(angle);
            let pa = (c * sx) >> 14;
            let pb = (-s * sx) >> 14;
            let pc = (s * sy) >> 14;
            let pd = (c * sy) >> 14;
            self.write_mem(guest_pc, dst, Width::W16, (pa as u16) as u64);
            self.write_mem(guest_pc, dst + step, Width::W16, (pb as u16) as u64);
            self.write_mem(guest_pc, dst + step * 2, Width::W16, (pc as u16) as u64);
            self.write_mem(guest_pc, dst + step * 3, Width::W16, (pd as u16) as u64);
            src = src.wrapping_add(8);
            dst = dst.wrapping_add(step * 4);
        }
    }

    fn swi_bit_unpack(&mut self, guest_pc: u64, src: u64, dst: u64, info_ptr: u64) {
        let len = (self.read_byte_pure(info_ptr).unwrap_or(0) as u16)
            | ((self.read_byte_pure(info_ptr + 1).unwrap_or(0) as u16) << 8);
        let src_w = self.read_byte_pure(info_ptr + 2).unwrap_or(0);
        let dst_w = self.read_byte_pure(info_ptr + 3).unwrap_or(0);
        let raw_off = self.read_u32_pure(info_ptr + 4);
        if len == 0 || !matches!(src_w, 1 | 2 | 4 | 8) || !matches!(dst_w, 1 | 2 | 4 | 8 | 16 | 32) {
            return;
        }
        let data_off = raw_off & 0x7FFF_FFFF;
        let zero_flag = (raw_off & 0x8000_0000) != 0;
        let src_mask = (1u32 << src_w) - 1;
        let dst_mask = if dst_w == 32 { 0xFFFF_FFFFu32 } else { (1u32 << dst_w) - 1 };

        let mut out_word = 0u32;
        let mut out_bits = 0u32;
        let mut dst_off = 0u64;
        for i in 0..len as u64 {
            let b = self.read_byte_pure(src.wrapping_add(i)).unwrap_or(0) as u32;
            let mut bit = 0u32;
            while bit < 8 {
                let mut val = (b >> bit) & src_mask;
                if val != 0 || zero_flag {
                    val = val.wrapping_add(data_off);
                }
                out_word |= (val & dst_mask) << out_bits;
                out_bits += dst_w as u32;
                if out_bits >= 32 {
                    self.write_mem(guest_pc, dst.wrapping_add(dst_off), Width::W32, out_word as u64);
                    dst_off += 4;
                    out_word = 0;
                    out_bits = 0;
                }
                bit += src_w as u32;
            }
        }
        if out_bits > 0 {
            self.write_mem(guest_pc, dst.wrapping_add(dst_off), Width::W32, out_word as u64);
        }
    }

    fn trigger_vblank_state(&mut self) {
        let pos = self.cycles % GBA_CYCLES_PER_FRAME;
        let delta = if pos < GBA_VBLANK_START_CYCLE {
            GBA_VBLANK_START_CYCLE - pos
        } else {
            GBA_CYCLES_PER_FRAME - pos + GBA_VBLANK_START_CYCLE
        };
        self.advance_cycles(delta);
        self.io[0x202] |= 0x01;
    }

    pub fn handle_swi(&mut self, guest_pc: u64, swi_num: u32, cpu: &mut CpuState, max_frames: u32) {
        // ARM encodes the SWI comment in bits 16..23 (swi 0x050000 == SWI 0x05); Thumb uses bits 0..7.
        let masked = if (swi_num & 0xFF) == 0 && ((swi_num >> 16) & 0xFF) != 0 {
            (swi_num >> 16) & 0xFF
        } else {
            swi_num & 0xFF
        };
        match masked {
            0x00 => {
                // SoftReset
                self.record_event("swi", 0x00, gba_swi_hint(0x00), Some(0));
                cpu.halted = true;
                cpu.exit_code = Some(0);
                cpu.halt_reason = Some("SoftReset (SWI 0x00)".into());
            }
            0x01 => {
                // RegisterRamReset
                let flags = cpu.gpr[0] as u8;
                if (flags & 0x01) != 0 {
                    self.ewram.fill(0);
                }
                if (flags & 0x02) != 0 {
                    self.iwram[..0x7E00].fill(0); // preserve top stack / IRQ vector
                }
                if (flags & 0x04) != 0 {
                    self.pal.fill(0);
                }
                if (flags & 0x08) != 0 {
                    self.vram.fill(0);
                }
                if (flags & 0x10) != 0 {
                    self.oam.fill(0);
                }
                if (flags & 0x20) != 0 {
                    self.io[0x120..0x130].fill(0);
                }
                if (flags & 0x40) != 0 {
                    self.io[0x60..0xA8].fill(0);
                    self.io[0x88] = 0x00;
                    self.io[0x89] = 0x02;
                }
                if (flags & 0x80) != 0 {
                    self.io[0x00..0x60].fill(0);
                    self.io[0xB0..0x120].fill(0);
                    self.io[0x200..0x20A].fill(0);
                    self.timer_reload = [0; 4];
                    self.timer_counter = [0; 4];
                    self.timer_ctrl = [0; 4];
                    self.timer_sub = [0; 4];
                    self.dma_sad_cur = [0; 4];
                    self.dma_dad_cur = [0; 4];
                }
                self.record_event("swi", 0x01, gba_swi_hint(0x01), Some(flags as u64));
            }
            0x02 => {
                // Halt
                self.trigger_vblank_state();
                let ie = u16::from_le_bytes([self.io[0x200], self.io[0x201]]);
                let if_flags = u16::from_le_bytes([self.io[0x202], self.io[0x203]]);
                if (ie & if_flags) == 0 && ie != 0 {
                    let wake_bit = 1u16 << ie.trailing_zeros();
                    let wb = wake_bit.to_le_bytes();
                    self.io[0x202] |= wb[0];
                    self.io[0x203] |= wb[1];
                }
                self.record_event("swi", 0x02, gba_swi_hint(0x02), Some(1));
            }
            0x04 => {
                // IntrWait(r0=discard, r1=flags)
                let flags = cpu.gpr[1] as u16;
                let fb = flags.to_le_bytes();
                self.iwram[0x7FF8] |= fb[0];
                self.iwram[0x7FF9] |= fb[1];
                self.io[0x202] |= fb[0];
                self.io[0x203] |= fb[1];
                if (flags & 1) != 0 {
                    self.trigger_vblank_state();
                    self.frames_presented = self.frames_presented.saturating_add(1);
                }
                self.record_event("swi", 0x04, gba_swi_hint(0x04), Some(flags as u64));
                if self.frames_presented >= max_frames {
                    cpu.halted = true;
                    cpu.exit_code = Some(0);
                    cpu.halt_reason = Some(format!("reached max_frames ({max_frames})"));
                }
            }
            0x05 => {
                // VBlankIntrWait
                self.frames_presented = self.frames_presented.saturating_add(1);
                self.trigger_vblank_state();
                self.iwram[0x7FF8] |= 0x01;
                self.record_event("swi", 0x05, gba_swi_hint(0x05), Some(self.frames_presented as u64));
                if self.frames_presented >= max_frames {
                    cpu.halted = true;
                    cpu.exit_code = Some(0);
                    cpu.halt_reason = Some(format!("reached max_frames ({max_frames})"));
                }
            }
            0x06 | 0x07 => {
                // Div(r0, r1) / DivArm(r1, r0) -> r0=quot, r1=rem, r3=abs(quot)
                let (num, den) = if masked == 0x07 {
                    (cpu.gpr[1] as u32 as i32, cpu.gpr[0] as u32 as i32)
                } else {
                    (cpu.gpr[0] as u32 as i32, cpu.gpr[1] as u32 as i32)
                };
                if den != 0 {
                    let q = num.wrapping_div(den);
                    let r = num.wrapping_rem(den);
                    cpu.write_reg(RegId::Guest(0), Width::W32, q as u32 as u64);
                    cpu.write_reg(RegId::Guest(1), Width::W32, r as u32 as u64);
                    cpu.write_reg(RegId::Guest(3), Width::W32, q.unsigned_abs() as u64);
                }
                self.record_event("swi", masked as u64, gba_swi_hint(masked), Some(cpu.gpr[0]));
            }
            0x08 => {
                // Sqrt(r0) -> r0
                let v = cpu.gpr[0] as u32;
                let s = (v as f64).sqrt() as u32;
                cpu.write_reg(RegId::Guest(0), Width::W32, s as u64);
                self.record_event("swi", 0x08, gba_swi_hint(0x08), Some(s as u64));
            }
            0x0B | 0x0C => {
                // CpuSet / CpuFastSet
                let src = cpu.gpr[0] & 0xFFFF_FFFF;
                let dst = cpu.gpr[1] & 0xFFFF_FFFF;
                let ctrl = cpu.gpr[2] as u32;
                let count = (ctrl & 0x001F_FFFF) as u64;
                let fixed = (ctrl & (1 << 24)) != 0;
                let w = if masked == 0x0C || (ctrl & (1 << 26)) != 0 {
                    Width::W32
                } else {
                    Width::W16
                };
                let step = w.bytes() as u64;
                let align_mask = if w == Width::W32 { !3u64 } else { !1u64 };
                let fill = if fixed { self.read_mem(guest_pc, src & align_mask, w) } else { 0 };
                for i in 0..count {
                    let val = if fixed { fill } else { self.read_mem(guest_pc, (src + i * step) & align_mask, w) };
                    self.write_mem(guest_pc, dst + i * step, w, val);
                }
                self.record_event("swi", masked as u64, gba_swi_hint(masked), Some(count));
            }
            0x0E => {
                let src = cpu.gpr[0] & 0xFFFF_FFFF;
                let dst = cpu.gpr[1] & 0xFFFF_FFFF;
                let count = cpu.gpr[2] as u32;
                self.swi_bg_affine_set(guest_pc, src, dst, count);
                self.record_event("swi", 0x0E, gba_swi_hint(0x0E), Some(count as u64));
            }
            0x0F => {
                let src = cpu.gpr[0] & 0xFFFF_FFFF;
                let dst = cpu.gpr[1] & 0xFFFF_FFFF;
                let count = cpu.gpr[2] as u32;
                let stride = cpu.gpr[3] as u32;
                self.swi_obj_affine_set(guest_pc, src, dst, count, stride);
                self.record_event("swi", 0x0F, gba_swi_hint(0x0F), Some(count as u64));
            }
            0x10 => {
                let src = cpu.gpr[0] & 0xFFFF_FFFF;
                let dst = cpu.gpr[1] & 0xFFFF_FFFF;
                let info = cpu.gpr[2] & 0xFFFF_FFFF;
                self.swi_bit_unpack(guest_pc, src, dst, info);
                self.record_event("swi", 0x10, gba_swi_hint(0x10), Some(dst));
            }
            0x11 | 0x12 => {
                let src = cpu.gpr[0] & 0xFFFF_FFFF;
                let dst = cpu.gpr[1] & 0xFFFF_FFFF;
                self.swi_lz77(src, dst, masked == 0x12);
                self.record_event("swi", masked as u64, gba_swi_hint(masked), Some(dst));
            }
            0x14 | 0x15 => {
                let src = cpu.gpr[0] & 0xFFFF_FFFF;
                let dst = cpu.gpr[1] & 0xFFFF_FFFF;
                self.swi_rl(src, dst, masked == 0x15);
                self.record_event("swi", masked as u64, gba_swi_hint(masked), Some(dst));
            }
            0x19 => {
                // SoundBias(r0): 0 => 0x0000, non-zero => 0x0200
                let val = if cpu.gpr[0] != 0 { 0x0200u16 } else { 0x0000u16 };
                let b = val.to_le_bytes();
                self.io[0x88] = b[0];
                self.io[0x89] = b[1];
                self.record_event("swi", 0x19, gba_swi_hint(0x19), Some(val as u64));
            }
            0x1F => {
                // MidiKey2Freq(wave_ptr=r0, mk=r1, fp=r2) -> r0 (pure integer Q16 LUT)
                let wave_ptr = cpu.gpr[0] & 0xFFFF_FFFF;
                let mk = cpu.gpr[1] as u8;
                let fp = cpu.gpr[2] as u8;
                let base = self.read_u32_pure(wave_ptr.wrapping_add(4)) as u64;
                let diff_256 = (180i32 - (mk as i32)) * 256 - (fp as i32);
                let octaves = diff_256.div_euclid(3072);
                let rem = diff_256.rem_euclid(3072);
                let semi = (rem / 256) as usize;
                let frac = (rem % 256) as u64;
                let a = INV_SEMITONE_Q16[semi] as u64;
                let b = INV_SEMITONE_Q16[semi + 1] as u64;
                let scale_q16 = a - ((a - b) * frac) / 256;
                let mut freq = (base.wrapping_mul(scale_q16)) >> 16;
                if octaves >= 0 {
                    freq = if octaves >= 64 { 0 } else { freq >> (octaves as u32) };
                } else {
                    let neg = -octaves;
                    freq = if neg >= 32 { 0 } else { freq << (neg as u32) };
                }
                cpu.write_reg(RegId::Guest(0), Width::W32, (freq as u32) as u64);
                self.record_event("swi", 0x1F, gba_swi_hint(0x1F), Some((freq as u32) as u64));
            }
            other => {
                let hint = if self.enable_test_trap_mmio && other == TEST_TRAP_SWI {
                    "UR_TEST_TRAP_SWI (Synthetic test-only SWI)"
                } else {
                    gba_swi_hint(other)
                };
                self.record_gap(
                    MmioStatus::Missing,
                    "swi",
                    other as u64,
                    hint,
                    "BIOS SWI not implemented",
                    guest_pc,
                    Some(cpu.gpr[0]),
                );
                self.traps.push(ShimTrap {
                    kind: TrapKind::UnimplementedSyscall,
                    guest_pc,
                    address_or_id: other as u64,
                    access: "swi".into(),
                    value: Some(cpu.gpr[0]),
                    symbol_hint: hint.to_string(),
                    suggested_rust_stub: format!(
                        "0x{other:02x} => {{ /* {hint} (r0=0x{:x}, r1=0x{:x}) */ todo!(\"implement SWI 0x{other:02x}\"); }}",
                        cpu.gpr[0], cpu.gpr[1]
                    ),
                });
            }
        }
    }

    fn record_mmio_trap_custom(
        &mut self,
        guest_pc: u64,
        addr: u64,
        access: &str,
        value: Option<u64>,
        hint: &str,
    ) {
        if self.traps.iter().any(|t| {
            t.kind == TrapKind::UnimplementedMmio && t.address_or_id == addr && t.access == access
        }) {
            return;
        }
        let off = addr.saturating_sub(IO_BASE);
        let stub = format!(
            "0x{off:04x} => {{ /* {hint} ({access}) val={:?} */ }}",
            value.map(|v| format!("0x{v:x}"))
        );
        self.traps.push(ShimTrap {
            kind: TrapKind::UnimplementedMmio,
            guest_pc,
            address_or_id: addr,
            access: access.to_string(),
            value,
            symbol_hint: hint.to_string(),
            suggested_rust_stub: stub,
        });
    }

    fn record_unmapped_trap(
        &mut self,
        guest_pc: u64,
        addr: u64,
        access: &str,
        value: Option<u64>,
        hint: &str,
    ) {
        if self.traps.iter().any(|t| {
            t.kind == TrapKind::UnmappedMemory && t.address_or_id == addr && t.access == access
        }) {
            return;
        }
        let stub = format!(
            "/* {hint} @0x{addr:08x} ({access}) val={:?} */",
            value.map(|v| format!("0x{v:x}"))
        );
        self.traps.push(ShimTrap {
            kind: TrapKind::UnmappedMemory,
            guest_pc,
            address_or_id: addr,
            access: access.to_string(),
            value,
            symbol_hint: hint.to_string(),
            suggested_rust_stub: stub,
        });
    }

    /// Render the current 240x160 GBA framebuffer from VRAM (Forced Blank, Modes 0-4, OBJ, BLDY fade).
    pub fn render_framebuffer(&self) -> Framebuffer {
        let dispcnt = u16::from_le_bytes([self.io[0], self.io[1]]);
        let mut fb = Framebuffer::new(240, 160);
        // Forced Blank (bit 7): LCD outputs pure white.
        if (dispcnt & 0x0080) != 0 {
            for y in 0..160u32 {
                for x in 0..240u32 {
                    fb.set_pixel(x, y, 255, 255, 255);
                }
            }
            return fb;
        }
        let bldcnt = u16::from_le_bytes([self.io[0x50], self.io[0x51]]);
        let evy = ((self.io[0x54] & 0x1F) as u16).min(16);
        let mode = dispcnt & 0x7;
        match mode {
            0..=2 => self.render_tiled_mode(&mut fb, dispcnt, mode, bldcnt, evy),
            4 => {
                let page_off = if (dispcnt & 0x10) != 0 { 0xA000 } else { 0 };
                for y in 0..160u32 {
                    for x in 0..240u32 {
                        let idx = self.vram[page_off + (y * 240 + x) as usize] as usize;
                        let raw = u16::from_le_bytes([self.pal[idx * 2], self.pal[idx * 2 + 1]]);
                        let p = apply_bldy(raw, 2, bldcnt, evy);
                        let (r, g, b) = rgb555_to_rgb888(p);
                        fb.set_pixel(x, y, r, g, b);
                    }
                }
            }
            _ => {
                // Default / Mode 3 direct RGB555 bitmap
                for y in 0..160u32 {
                    for x in 0..240u32 {
                        let off = ((y * 240 + x) * 2) as usize;
                        let raw = u16::from_le_bytes([self.vram[off], self.vram[off + 1]]);
                        let p = apply_bldy(raw, 2, bldcnt, evy);
                        let (r, g, b) = rgb555_to_rgb888(p);
                        fb.set_pixel(x, y, r, g, b);
                    }
                }
            }
        }
        fb
    }

    fn render_tiled_mode(&self, fb: &mut Framebuffer, dispcnt: u16, mode: u16, bldcnt: u16, evy: u16) {
        let backdrop_raw = u16::from_le_bytes([self.pal[0], self.pal[1]]);
        let backdrop = apply_bldy(backdrop_raw, 5, bldcnt, evy);
        let (br, bg_g, bb) = rgb555_to_rgb888(backdrop);
        for y in 0..160u32 {
            for x in 0..240u32 {
                fb.set_pixel(x, y, br, bg_g, bb);
            }
        }

        // Draw BG0..BG3 and OBJ from lowest priority (3) to highest (0).
        for prio in (0..=3u16).rev() {
            for bg in (0..4usize).rev() {
                if (dispcnt & (1 << (8 + bg))) == 0 {
                    continue;
                }
                let bgcnt_off = 0x08 + bg * 2;
                let bgcnt = u16::from_le_bytes([self.io[bgcnt_off], self.io[bgcnt_off + 1]]);
                if (bgcnt & 0x3) != prio {
                    continue;
                }
                match (mode, bg) {
                    (0, _) | (1, 0..=1) => self.render_regular_bg(fb, bg, bgcnt, bldcnt, evy),
                    (1, 2) | (2, 2..=3) => self.render_affine_bg(fb, bg, bgcnt, bldcnt, evy),
                    _ => {}
                }
            }
            if (dispcnt & 0x1000) != 0 {
                self.render_objs(fb, dispcnt, prio, bldcnt, evy);
            }
        }
    }

    fn render_regular_bg(&self, fb: &mut Framebuffer, bg: usize, bgcnt: u16, bldcnt: u16, evy: u16) {
        let char_base = (((bgcnt >> 2) & 0x3) as usize) * 0x4000;
        let is_8bpp = (bgcnt & 0x0080) != 0;
        let screen_base = (((bgcnt >> 8) & 0x1F) as usize) * 0x0800;
        let screen_size = (bgcnt >> 14) & 0x3;
        let (w_px, h_px) = match screen_size {
            1 => (512u32, 256u32),
            2 => (256u32, 512u32),
            3 => (512u32, 512u32),
            _ => (256u32, 256u32),
        };
        let hofs_off = 0x10 + bg * 4;
        let hofs = u16::from_le_bytes([self.io[hofs_off], self.io[hofs_off + 1]]) as u32;
        let vofs = u16::from_le_bytes([self.io[hofs_off + 2], self.io[hofs_off + 3]]) as u32;

        for y in 0..160u32 {
            let wy = (y + vofs) % h_px;
            let ty_global = wy / 8;
            let py = wy % 8;
            for x in 0..240u32 {
                let wx = (x + hofs) % w_px;
                let tx_global = wx / 8;
                let px = wx % 8;

                let mut block = 0usize;
                if tx_global >= 32 {
                    block += 1;
                }
                if ty_global >= 32 {
                    block += if w_px == 512 { 2 } else { 1 };
                }
                let tx = tx_global % 32;
                let ty = ty_global % 32;
                let entry_off = screen_base + block * 0x800 + ((ty * 32 + tx) as usize) * 2;
                if entry_off + 1 >= self.vram.len() {
                    continue;
                }
                let entry = u16::from_le_bytes([self.vram[entry_off], self.vram[entry_off + 1]]);
                let tile_idx = (entry & 0x03FF) as usize;
                let hflip = (entry & 0x0400) != 0;
                let vflip = (entry & 0x0800) != 0;
                let pal_bank = ((entry >> 12) & 0xF) as usize;
                let sx = if hflip { 7 - px } else { px } as usize;
                let sy = if vflip { 7 - py } else { py } as usize;

                let color_idx = if is_8bpp {
                    let off = char_base + tile_idx * 64 + sy * 8 + sx;
                    if off >= self.vram.len() { continue; }
                    self.vram[off] as usize
                } else {
                    let off = char_base + tile_idx * 32 + sy * 4 + (sx / 2);
                    if off >= self.vram.len() { continue; }
                    let raw = self.vram[off];
                    let nib = if (sx & 1) == 0 { raw & 0xF } else { raw >> 4 } as usize;
                    if nib == 0 { 0 } else { pal_bank * 16 + nib }
                };
                if color_idx == 0 {
                    continue;
                }
                let raw_p = u16::from_le_bytes([self.pal[color_idx * 2], self.pal[color_idx * 2 + 1]]);
                let p = apply_bldy(raw_p, bg as u16, bldcnt, evy);
                let (r, g, b) = rgb555_to_rgb888(p);
                fb.set_pixel(x, y, r, g, b);
            }
        }
    }

    fn render_affine_bg(&self, fb: &mut Framebuffer, bg: usize, bgcnt: u16, bldcnt: u16, evy: u16) {
        let char_base = (((bgcnt >> 2) & 0x3) as usize) * 0x4000;
        let screen_base = (((bgcnt >> 8) & 0x1F) as usize) * 0x0800;
        let wrap = (bgcnt & 0x2000) != 0;
        let size_tiles = 16usize << ((bgcnt >> 14) & 0x3);
        let size_px = (size_tiles * 8) as i32;
        let aff_off = 0x20 + (bg - 2) * 16;
        let pa = i16::from_le_bytes([self.io[aff_off], self.io[aff_off + 1]]) as i32;
        let pb = i16::from_le_bytes([self.io[aff_off + 2], self.io[aff_off + 3]]) as i32;
        let pc = i16::from_le_bytes([self.io[aff_off + 4], self.io[aff_off + 5]]) as i32;
        let pd = i16::from_le_bytes([self.io[aff_off + 6], self.io[aff_off + 7]]) as i32;
        let raw_x = u32::from_le_bytes([
            self.io[aff_off + 8],
            self.io[aff_off + 9],
            self.io[aff_off + 10],
            self.io[aff_off + 11],
        ]);
        let raw_y = u32::from_le_bytes([
            self.io[aff_off + 12],
            self.io[aff_off + 13],
            self.io[aff_off + 14],
            self.io[aff_off + 15],
        ]);
        let ref_x = ((raw_x << 4) as i32) >> 4;
        let ref_y = ((raw_y << 4) as i32) >> 4;

        for y in 0..160i32 {
            for x in 0..240i32 {
                let mut px = ref_x
                    .wrapping_add(pa.wrapping_mul(x))
                    .wrapping_add(pb.wrapping_mul(y))
                    >> 8;
                let mut py = ref_y
                    .wrapping_add(pc.wrapping_mul(x))
                    .wrapping_add(pd.wrapping_mul(y))
                    >> 8;
                if wrap {
                    px = px.rem_euclid(size_px);
                    py = py.rem_euclid(size_px);
                } else if px < 0 || py < 0 || px >= size_px || py >= size_px {
                    continue;
                }
                let tile_off = screen_base + ((py as usize) / 8) * size_tiles + ((px as usize) / 8);
                if tile_off >= self.vram.len() {
                    continue;
                }
                let tile_idx = self.vram[tile_off] as usize;
                let pix_off = char_base + tile_idx * 64 + ((py as usize) % 8) * 8 + ((px as usize) % 8);
                if pix_off >= self.vram.len() {
                    continue;
                }
                let color_idx = self.vram[pix_off] as usize;
                if color_idx == 0 {
                    continue;
                }
                let raw_p = u16::from_le_bytes([self.pal[color_idx * 2], self.pal[color_idx * 2 + 1]]);
                let p = apply_bldy(raw_p, bg as u16, bldcnt, evy);
                let (r, g, b) = rgb555_to_rgb888(p);
                fb.set_pixel(x as u32, y as u32, r, g, b);
            }
        }
    }

    fn render_objs(&self, fb: &mut Framebuffer, dispcnt: u16, target_prio: u16, bldcnt: u16, evy: u16) {
        let map_1d = (dispcnt & 0x0040) != 0;
        let obj_char_base = 0x10000usize;
        for i in (0..128usize).rev() {
            let base = i * 8;
            let attr0 = u16::from_le_bytes([self.oam[base], self.oam[base + 1]]);
            let attr1 = u16::from_le_bytes([self.oam[base + 2], self.oam[base + 3]]);
            let attr2 = u16::from_le_bytes([self.oam[base + 4], self.oam[base + 5]]);
            if ((attr0 >> 8) & 0x3) == 2 {
                continue; // disabled sprite
            }
            let prio = (attr2 >> 10) & 0x3;
            if prio != target_prio {
                continue;
            }
            let shape = (attr0 >> 14) & 0x3;
            let size = (attr1 >> 14) & 0x3;
            let (sw, sh) = match (shape, size) {
                (0, 0) => (8, 8), (0, 1) => (16, 16), (0, 2) => (32, 32), (0, 3) => (64, 64),
                (1, 0) => (16, 8), (1, 1) => (32, 8), (1, 2) => (32, 16), (1, 3) => (64, 32),
                (2, 0) => (8, 16), (2, 1) => (8, 32), (2, 2) => (16, 32), (2, 3) => (32, 64),
                _ => continue,
            };
            let is_8bpp = (attr0 & 0x2000) != 0;
            let obj_y = (attr0 & 0xFF) as i32;
            let obj_y = if obj_y >= 160 { obj_y - 256 } else { obj_y };
            let obj_x = (attr1 & 0x1FF) as i32;
            let obj_x = if obj_x >= 240 { obj_x - 512 } else { obj_x };
            let hflip = (attr1 & 0x1000) != 0;
            let vflip = (attr1 & 0x2000) != 0;
            let base_tile = (attr2 & 0x03FF) as usize;
            let pal_bank = ((attr2 >> 12) & 0xF) as usize;
            let tiles_per_row = sw / 8;

            for py in 0..sh {
                let dy = obj_y + py as i32;
                if !(0..160).contains(&dy) {
                    continue;
                }
                let sy_all = if vflip { sh - 1 - py } else { py };
                let ty = sy_all / 8;
                let sy = sy_all % 8;
                for px in 0..sw {
                    let dx = obj_x + px as i32;
                    if !(0..240).contains(&dx) {
                        continue;
                    }
                    let sx_all = if hflip { sw - 1 - px } else { px };
                    let tx = sx_all / 8;
                    let sx = sx_all % 8;
                    let color_idx = if is_8bpp {
                        let t = if map_1d {
                            base_tile + (ty * tiles_per_row + tx) * 2
                        } else {
                            base_tile + ty * 32 + tx * 2
                        };
                        let off = obj_char_base + t * 32 + sy * 8 + sx;
                        if off >= self.vram.len() { continue; }
                        let c = self.vram[off] as usize;
                        if c == 0 { 0 } else { 256 + c }
                    } else {
                        let t = if map_1d {
                            base_tile + ty * tiles_per_row + tx
                        } else {
                            base_tile + ty * 32 + tx
                        };
                        let off = obj_char_base + t * 32 + sy * 4 + (sx / 2);
                        if off >= self.vram.len() { continue; }
                        let raw = self.vram[off];
                        let nib = if (sx & 1) == 0 { raw & 0xF } else { raw >> 4 } as usize;
                        if nib == 0 { 0 } else { 256 + pal_bank * 16 + nib }
                    };
                    if color_idx == 0 {
                        continue;
                    }
                    let raw_p = u16::from_le_bytes([self.pal[color_idx * 2], self.pal[color_idx * 2 + 1]]);
                    let p = apply_bldy(raw_p, 4, bldcnt, evy);
                    let (r, g, b) = rgb555_to_rgb888(p);
                    fb.set_pixel(dx as u32, dy as u32, r, g, b);
                }
            }
        }
    }
}

/// Shared GBA BIOS IRQ dispatch/return hook invoked identically by Interpreter, JIT, and AOT C11.
pub fn gba_step_irq_hook(gba: &mut GbaPlatform, cpu: &mut CpuState) {
    if cpu.pc == BIOS_IRQ_RET {
        let sp = cpu.gpr[13];
        cpu.gpr[0] = gba.read_u32_pure(sp) as u64;
        cpu.gpr[1] = gba.read_u32_pure(sp + 4) as u64;
        cpu.gpr[2] = gba.read_u32_pure(sp + 8) as u64;
        cpu.gpr[3] = gba.read_u32_pure(sp + 12) as u64;
        cpu.gpr[12] = gba.read_u32_pure(sp + 16) as u64;
        let orig_pc = gba.read_u32_pure(sp + 20) as u64;
        cpu.gpr[13] = sp.wrapping_add(24) & 0xFFFF_FFFF;
        let spsr = cpu.spsr_irq;
        cpu.write_psr(false, 0x19, spsr);
        cpu.pc = orig_pc;
        return;
    }

    if !cpu.halted && !cpu.cpsr_irq_disable && (gba.io[0x208] & 0x01) != 0 {
        let ie = u16::from_le_bytes([gba.io[0x200], gba.io[0x201]]);
        let if_flags = u16::from_le_bytes([gba.io[0x202], gba.io[0x203]]);
        let pending = ie & if_flags;
        if pending != 0 {
            let handler = gba.read_u32_pure(0x0300_7FFC) as u64;
            if handler != 0 {
                let saved_cpsr = cpu.read_cpsr();
                let orig_pc = cpu.pc;
                cpu.switch_mode(0x12);
                cpu.spsr_irq = saved_cpsr;
                cpu.cpsr_irq_disable = true;
                cpu.thumb = false;
                let sp = cpu.gpr[13].wrapping_sub(24) & 0xFFFF_FFFF;
                cpu.gpr[13] = sp;
                gba.write_mem(0, sp, Width::W32, cpu.gpr[0]);
                gba.write_mem(0, sp + 4, Width::W32, cpu.gpr[1]);
                gba.write_mem(0, sp + 8, Width::W32, cpu.gpr[2]);
                gba.write_mem(0, sp + 12, Width::W32, cpu.gpr[3]);
                gba.write_mem(0, sp + 16, Width::W32, cpu.gpr[12]);
                gba.write_mem(0, sp + 20, Width::W32, orig_pc);
                cpu.gpr[14] = BIOS_IRQ_RET;
                cpu.pc = handler & !3;
                let label = if (pending & 0x0001) != 0 {
                    "VBlank IRQ -> IntrMain"
                } else if (pending & 0x0004) != 0 {
                    "VCount IRQ -> IntrMain"
                } else if (pending & 0x0078) != 0 {
                    "Timer IRQ -> IntrMain"
                } else if (pending & 0x0080) != 0 {
                    "Serial IRQ -> IntrMain"
                } else if (pending & 0x0F00) != 0 {
                    "DMA IRQ -> IntrMain"
                } else {
                    "GBA IRQ -> IntrMain"
                };
                gba.record_event("irq", pending as u64, label, Some(handler));
            }
        }
    }
}

fn rgb555_to_rgb888(c: u16) -> (u8, u8, u8) {
    let r5 = (c & 0x1F) as u8;
    let g5 = ((c >> 5) & 0x1F) as u8;
    let b5 = ((c >> 10) & 0x1F) as u8;
    let r = (r5 << 3) | (r5 >> 2);
    let g = (g5 << 3) | (g5 >> 2);
    let b = (b5 << 3) | (b5 >> 2);
    (r, g, b)
}
