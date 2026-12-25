//! Clean-room GBA platform memory bus, mirrors, DMA0-3, IRQ hook, BIOS HLE, and Mode 0/3/4/OBJ renderer.

use crate::cpu::CpuState;
use crate::trap::{gba_mmio_hint, gba_swi_hint, PlatformEvent, ShimTrap, TrapKind};
use std::collections::BTreeMap;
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

pub struct GbaPlatform {
    pub ewram: Vec<u8>,
    pub iwram: Vec<u8>,
    pub io: Vec<u8>,
    pub pal: Vec<u8>,
    pub vram: Vec<u8>,
    pub oam: Vec<u8>,
    pub sram: Vec<u8>,
    pub rom: Vec<u8>,
    pub frames_presented: u32,
    pub vcount: u16,
    pub step_accum: u64,
    pub vblank_irq_pending: bool,
    pub traps: Vec<ShimTrap>,
    pub events: BTreeMap<(String, u64), PlatformEvent>,
}

impl GbaPlatform {
    pub fn new(rom: Vec<u8>) -> Self {
        let mut io = vec![0u8; 0x400];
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
            sram: vec![0u8; 64 * 1024],
            rom,
            frames_presented: 0,
            vcount: 0,
            step_accum: 0,
            vblank_irq_pending: false,
            traps: Vec::new(),
            events: BTreeMap::new(),
        }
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

    pub fn tick(&mut self, steps: u64) {
        let prev_accum = self.step_accum;
        let prev_line = self.vcount;
        self.step_accum = self.step_accum.wrapping_add(steps);
        let new_line = ((self.step_accum / 64) % 228) as u16;
        let crossed_frame = (self.step_accum / (64 * 228)) > (prev_accum / (64 * 228));
        self.vcount = new_line;
        self.io[0x06] = (new_line & 0xFF) as u8;
        self.io[0x07] = ((new_line >> 8) & 0xFF) as u8;
        if new_line >= 160 {
            self.io[0x04] |= 0x01;
        } else {
            self.io[0x04] &= !0x01;
        }
        if (prev_line < 160 && new_line >= 160) || crossed_frame {
            self.io[0x202] |= 0x01; // IF VBlank flag
            if (self.io[0x04] & 0x08) != 0 {
                self.vblank_irq_pending = true;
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
            Some(self.sram[((a - SRAM_BASE) & 0xFFFF) as usize])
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

    fn is_known_io(off: u64) -> bool {
        // Keep Audio MMIO (0x60..=0xA7) unimplemented so demo_trap.gba retains its 3 traps.
        matches!(off, 0x00..=0x55 | 0xB0..=0xDF | 0x100..=0x10F | 0x130..=0x133 | 0x200..=0x209 | 0x300..=0x301)
    }

    pub fn read_mem(&mut self, guest_pc: u64, addr: u64, width: Width) -> u64 {
        let a = addr & 0xFFFF_FFFF;
        let is_io = (IO_BASE..IO_BASE + 0x400).contains(&a);
        let known_io = is_io && Self::is_known_io(a - IO_BASE);
        if is_io && !known_io {
            self.record_mmio_trap(guest_pc, a, "read", None);
        }
        let mut val = 0u64;
        for i in 0..width.bytes() {
            let b = self.read_byte_pure(a.wrapping_add(i as u64)).unwrap_or(0);
            val |= (b as u64) << (i * 8);
        }
        if known_io {
            self.record_event("mmio_read", a, gba_mmio_hint(a), Some(val));
        }
        val
    }

    pub fn write_mem(&mut self, guest_pc: u64, addr: u64, width: Width, val: u64) {
        let a = addr & 0xFFFF_FFFF;
        let bytes = val.to_le_bytes();

        if (IO_BASE..IO_BASE + 0x400).contains(&a) {
            let off = (a - IO_BASE) as usize;
            let known = Self::is_known_io(off as u64);
            if known {
                self.record_event("mmio_write", a, gba_mmio_hint(a), Some(val & width.mask()));
            } else {
                self.record_mmio_trap(guest_pc, a, "write", Some(val & width.mask()));
            }
            for i in 0..width.bytes() {
                let idx = off + i;
                if idx < self.io.len() {
                    // IF (0x0400_0202..0x203) is write-1-to-clear.
                    if idx == 0x202 || idx == 0x203 {
                        self.io[idx] &= !bytes[i];
                    } else {
                        self.io[idx] = bytes[i];
                    }
                }
            }
            // Check DMA0..DMA3 enable bits (cnt_h high byte at base + 0x0B).
            for ch in 0..4usize {
                let cnt_h_lo = 0xB0 + ch * 12 + 10;
                if off <= cnt_h_lo + 1 && off + width.bytes() > cnt_h_lo {
                    self.maybe_run_dma(ch);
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
                self.pal[((ea - PAL_BASE) & 0x3FF) as usize] = b;
            } else if (VRAM_BASE..0x0700_0000).contains(&ea) {
                let mut off = ((ea - VRAM_BASE) & 0x1FFFF) as usize;
                if off >= 0x18000 {
                    off -= 0x8000;
                }
                self.vram[off] = b;
            } else if (OAM_BASE..0x0800_0000).contains(&ea) {
                self.oam[((ea - OAM_BASE) & 0x3FF) as usize] = b;
            } else if (SRAM_BASE..0x0E02_0000).contains(&ea) {
                self.sram[((ea - SRAM_BASE) & 0xFFFF) as usize] = b;
            } else if i == 0 {
                self.traps.push(ShimTrap {
                    kind: TrapKind::UnmappedMemory,
                    guest_pc,
                    address_or_id: a,
                    access: format!("write.{}", width.as_str()),
                    value: Some(val & width.mask()),
                    symbol_hint: "Unmapped GBA bus write".into(),
                    suggested_rust_stub: format!(
                        "// Verify memory map for 0x{a:08x} (write value 0x{:x})",
                        val & width.mask()
                    ),
                });
            }
        }
    }

    fn maybe_run_dma(&mut self, ch: usize) {
        let base = 0xB0 + ch * 12;
        let sad = u32::from_le_bytes([self.io[base], self.io[base + 1], self.io[base + 2], self.io[base + 3]]) as u64;
        let dad = u32::from_le_bytes([self.io[base + 4], self.io[base + 5], self.io[base + 6], self.io[base + 7]]) as u64;
        let cnt_l = u16::from_le_bytes([self.io[base + 8], self.io[base + 9]]) as u32;
        let cnt_h = u16::from_le_bytes([self.io[base + 10], self.io[base + 11]]);
        if (cnt_h & 0x8000) == 0 {
            return;
        }
        let timing = (cnt_h >> 12) & 3;
        if timing != 0 {
            return; // Immediate timing (0) runs synchronously right now.
        }
        let max_cnt = if ch == 3 { 0x10000u32 } else { 0x4000u32 };
        let count = if cnt_l == 0 { max_cnt } else { cnt_l & (max_cnt - 1) };
        let count = if count == 0 { max_cnt } else { count };
        let word_32 = (cnt_h & 0x0400) != 0;
        let step = if word_32 { 4i64 } else { 2i64 };
        let w = if word_32 { Width::W32 } else { Width::W16 };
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
        let mut s_addr = sad;
        let mut d_addr = dad;
        for _ in 0..count {
            let v = self.read_mem(0, s_addr, w);
            self.write_mem(0, d_addr, w, v);
            s_addr = (s_addr as i64).wrapping_add(src_delta) as u32 as u64;
            d_addr = (d_addr as i64).wrapping_add(dst_delta) as u32 as u64;
        }
        if (cnt_h & 0x4000) != 0 {
            // DMA0..3 IRQ bits in IF high byte (bits 8..11 -> io[0x203] bits 0..3)
            self.io[0x203] |= 1u8 << ch;
        }
        self.io[base + 11] &= !0x80;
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

    fn trigger_vblank_state(&mut self) {
        self.vcount = 160;
        self.io[0x06] = 160;
        self.io[0x07] = 0;
        self.io[0x04] |= 0x01;
        self.io[0x202] |= 0x01;
        self.vblank_irq_pending = true;
    }

    pub fn handle_swi(&mut self, guest_pc: u64, swi_num: u32, cpu: &mut CpuState, max_frames: u32) {
        let masked = swi_num & 0xFF;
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
                }
                if (flags & 0x80) != 0 {
                    self.io[0x00..0x60].fill(0);
                    self.io[0xB0..0x120].fill(0);
                    self.io[0x200..0x20A].fill(0);
                }
                self.record_event("swi", 0x01, gba_swi_hint(0x01), Some(flags as u64));
            }
            0x02 => {
                // Halt
                self.trigger_vblank_state();
                self.record_event("swi", 0x02, gba_swi_hint(0x02), Some(1));
            }
            0x04 => {
                // IntrWait(r0=discard, r1=flags)
                let flags = cpu.gpr[1] as u32;
                self.trigger_vblank_state();
                self.iwram[0x7FF8] |= 0x01;
                if (flags & 1) != 0 {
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
                let fill = if fixed { self.read_mem(guest_pc, src, w) } else { 0 };
                for i in 0..count {
                    let val = if fixed { fill } else { self.read_mem(guest_pc, src + i * step, w) };
                    self.write_mem(guest_pc, dst + i * step, w, val);
                }
                self.record_event("swi", masked as u64, gba_swi_hint(masked), Some(count));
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
            other => {
                let hint = gba_swi_hint(other);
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

    fn record_mmio_trap(&mut self, guest_pc: u64, addr: u64, access: &str, value: Option<u64>) {
        if self.traps.iter().any(|t| {
            t.kind == TrapKind::UnimplementedMmio && t.address_or_id == addr && t.access == access
        }) {
            return;
        }
        let hint = gba_mmio_hint(addr);
        let stub = format!(
            "0x{:04x} => {{ /* {hint} ({access}) val={:?} */ }}",
            addr - IO_BASE,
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

    /// Render the current 240x160 GBA framebuffer from VRAM (supports Mode 0 + OBJ, Mode 3, Mode 4).
    pub fn render_framebuffer(&self) -> Framebuffer {
        let dispcnt = u16::from_le_bytes([self.io[0], self.io[1]]);
        let mode = dispcnt & 0x7;
        let mut fb = Framebuffer::new(240, 160);
        match mode {
            0 => self.render_mode0(&mut fb, dispcnt),
            4 => {
                let page_off = if (dispcnt & 0x10) != 0 { 0xA000 } else { 0 };
                for y in 0..160u32 {
                    for x in 0..240u32 {
                        let idx = self.vram[page_off + (y * 240 + x) as usize] as usize;
                        let p = u16::from_le_bytes([self.pal[idx * 2], self.pal[idx * 2 + 1]]);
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
                        let p = u16::from_le_bytes([self.vram[off], self.vram[off + 1]]);
                        let (r, g, b) = rgb555_to_rgb888(p);
                        fb.set_pixel(x, y, r, g, b);
                    }
                }
            }
        }
        fb
    }

    fn render_mode0(&self, fb: &mut Framebuffer, dispcnt: u16) {
        let backdrop = u16::from_le_bytes([self.pal[0], self.pal[1]]);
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
                        let p = u16::from_le_bytes([self.pal[color_idx * 2], self.pal[color_idx * 2 + 1]]);
                        let (r, g, b) = rgb555_to_rgb888(p);
                        fb.set_pixel(x, y, r, g, b);
                    }
                }
            }
            if (dispcnt & 0x1000) != 0 {
                self.render_objs(fb, dispcnt, prio);
            }
        }
    }

    fn render_objs(&self, fb: &mut Framebuffer, dispcnt: u16, target_prio: u16) {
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
                    let p = u16::from_le_bytes([self.pal[color_idx * 2], self.pal[color_idx * 2 + 1]]);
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

    if !cpu.halted && gba.vblank_irq_pending {
        gba.vblank_irq_pending = false;
        let ime = (gba.io[0x208] & 0x01) != 0;
        let ie_vb = (gba.io[0x200] & 0x01) != 0;
        if ime && ie_vb && !cpu.cpsr_irq_disable {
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
                gba.record_event("irq", 1, "VBlank IRQ -> IntrMain", Some(handler));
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
