//! Clean-room GBA platform memory bus, MMIO/DMA3/BIOS-HLE shims, and Mode 3/4 renderer.

use crate::cpu::CpuState;
use crate::trap::{gba_mmio_hint, gba_swi_hint, PlatformEvent, ShimTrap, TrapKind};
use std::collections::BTreeMap;
use ur_core::image::Framebuffer;
use ur_ir::{RegId, Width};

pub const ROM_BASE: u64 = 0x0800_0000;
const EWRAM_BASE: u64 = 0x0200_0000;
const IWRAM_BASE: u64 = 0x0300_0000;
const IO_BASE: u64 = 0x0400_0000;
const PAL_BASE: u64 = 0x0500_0000;
const VRAM_BASE: u64 = 0x0600_0000;
const OAM_BASE: u64 = 0x0700_0000;

pub struct GbaPlatform {
    pub ewram: Vec<u8>,
    pub iwram: Vec<u8>,
    pub io: Vec<u8>,
    pub pal: Vec<u8>,
    pub vram: Vec<u8>,
    pub oam: Vec<u8>,
    pub rom: Vec<u8>,
    pub frames_presented: u32,
    pub vcount: u16,
    pub step_accum: u64,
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
            rom,
            frames_presented: 0,
            vcount: 0,
            step_accum: 0,
            traps: Vec::new(),
            events: BTreeMap::new(),
        }
    }

    fn record_event(&mut self, kind: &str, id: u64, name: &str, val: Option<u64>) {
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
        self.step_accum = self.step_accum.wrapping_add(steps);
        let line = ((self.step_accum / 64) % 228) as u16;
        self.vcount = line;
        self.io[0x06] = (line & 0xFF) as u8;
        self.io[0x07] = ((line >> 8) & 0xFF) as u8;
        // Set VBlank bit in DISPSTAT when VCOUNT >= 160
        if line >= 160 {
            self.io[0x04] |= 0x01;
        } else {
            self.io[0x04] &= !0x01;
        }
    }

    pub fn read_byte_pure(&self, addr: u64) -> Option<u8> {
        let a = addr & 0xFFFF_FFFF;
        if (ROM_BASE..ROM_BASE + 0x0200_0000).contains(&a) {
            self.rom.get((a - ROM_BASE) as usize).copied().or(Some(0))
        } else if (EWRAM_BASE..EWRAM_BASE + 0x40000).contains(&a) {
            self.ewram.get((a - EWRAM_BASE) as usize).copied()
        } else if (IWRAM_BASE..IWRAM_BASE + 0x8000).contains(&a) {
            self.iwram.get((a - IWRAM_BASE) as usize).copied()
        } else if (IO_BASE..IO_BASE + 0x400).contains(&a) {
            self.io.get((a - IO_BASE) as usize).copied()
        } else if (PAL_BASE..PAL_BASE + 0x400).contains(&a) {
            self.pal.get((a - PAL_BASE) as usize).copied()
        } else if (VRAM_BASE..VRAM_BASE + 0x18000).contains(&a) {
            self.vram.get((a - VRAM_BASE) as usize).copied()
        } else if (OAM_BASE..OAM_BASE + 0x400).contains(&a) {
            self.oam.get((a - OAM_BASE) as usize).copied()
        } else {
            None
        }
    }

    pub fn read_mem(&mut self, guest_pc: u64, addr: u64, width: Width) -> u64 {
        let a = addr & 0xFFFF_FFFF;
        let is_io = (IO_BASE..IO_BASE + 0x400).contains(&a);
        let known_io = is_io && matches!(a - IO_BASE, 0x00..=0x07 | 0xD4..=0xDF | 0x130..=0x131);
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
            let known = matches!(off, 0x00..=0x07 | 0xD4..=0xDF | 0x130..=0x131);
            if known {
                self.record_event("mmio_write", a, gba_mmio_hint(a), Some(val & width.mask()));
            } else {
                self.record_mmio_trap(guest_pc, a, "write", Some(val & width.mask()));
            }
            for i in 0..width.bytes() {
                if off + i < self.io.len() {
                    self.io[off + i] = bytes[i];
                }
            }
            // Check DMA3 enable bit (DMA3CNT_H bit 15 at 0x0400_00DE..0xDF)
            if off <= 0xDF && off + width.bytes() > 0xDE {
                self.maybe_run_dma3();
            }
            return;
        }

        for i in 0..width.bytes() {
            let ea = a.wrapping_add(i as u64);
            let b = bytes[i];
            if (EWRAM_BASE..EWRAM_BASE + 0x40000).contains(&ea) {
                self.ewram[(ea - EWRAM_BASE) as usize] = b;
            } else if (IWRAM_BASE..IWRAM_BASE + 0x8000).contains(&ea) {
                self.iwram[(ea - IWRAM_BASE) as usize] = b;
            } else if (PAL_BASE..PAL_BASE + 0x400).contains(&ea) {
                self.pal[(ea - PAL_BASE) as usize] = b;
            } else if (VRAM_BASE..VRAM_BASE + 0x18000).contains(&ea) {
                self.vram[(ea - VRAM_BASE) as usize] = b;
            } else if (OAM_BASE..OAM_BASE + 0x400).contains(&ea) {
                self.oam[(ea - OAM_BASE) as usize] = b;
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

    fn maybe_run_dma3(&mut self) {
        let sad = u32::from_le_bytes([self.io[0xD4], self.io[0xD5], self.io[0xD6], self.io[0xD7]]) as u64;
        let dad = u32::from_le_bytes([self.io[0xD8], self.io[0xD9], self.io[0xDA], self.io[0xDB]]) as u64;
        let cnt_l = u16::from_le_bytes([self.io[0xDC], self.io[0xDD]]) as u32;
        let cnt_h = u16::from_le_bytes([self.io[0xDE], self.io[0xDF]]);
        if (cnt_h & 0x8000) == 0 {
            return;
        }
        let count = if cnt_l == 0 { 0x10000 } else { cnt_l };
        let word_32 = (cnt_h & 0x0400) != 0;
        let step = if word_32 { 4u64 } else { 2u64 };
        let w = if word_32 { Width::W32 } else { Width::W16 };
        for i in 0..count as u64 {
            let v = self.read_mem(0, sad + i * step, w);
            self.write_mem(0, dad + i * step, w, v);
        }
        // Clear enable bit
        self.io[0xDF] &= !0x80;
    }

    pub fn handle_swi(&mut self, guest_pc: u64, swi_num: u32, cpu: &mut CpuState, max_frames: u32) {
        let masked = swi_num & 0xFF;
        match masked {
            0x05 => {
                // VBlankIntrWait
                self.frames_presented = self.frames_presented.saturating_add(1);
                self.vcount = 160;
                self.io[0x06] = 160;
                self.io[0x07] = 0;
                self.io[0x04] |= 0x01;
                self.record_event("swi", 0x05, gba_swi_hint(0x05), Some(self.frames_presented as u64));
                if self.frames_presented >= max_frames {
                    cpu.halted = true;
                    cpu.exit_code = Some(0);
                    cpu.halt_reason = Some(format!("reached max_frames ({max_frames})"));
                }
            }
            0x06 => {
                // Div(r0, r1) -> r0=quot, r1=rem, r3=abs(quot)
                let num = cpu.gpr[0] as u32 as i32;
                let den = cpu.gpr[1] as u32 as i32;
                if den != 0 {
                    let q = num.wrapping_div(den);
                    let r = num.wrapping_rem(den);
                    cpu.write_reg(RegId::Guest(0), Width::W32, q as u32 as u64);
                    cpu.write_reg(RegId::Guest(1), Width::W32, r as u32 as u64);
                    cpu.write_reg(RegId::Guest(3), Width::W32, q.unsigned_abs() as u64);
                }
                self.record_event("swi", 0x06, gba_swi_hint(0x06), Some(cpu.gpr[0]));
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
                let w = if swi_num == 0x0C || (ctrl & (1 << 26)) != 0 {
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
        // Deduplicate by (address, access) so loops do not flood the report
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

    /// Render the current 240x160 GBA framebuffer from VRAM (supports Mode 3 & Mode 4).
    pub fn render_framebuffer(&self) -> Framebuffer {
        let dispcnt = u16::from_le_bytes([self.io[0], self.io[1]]);
        let mode = dispcnt & 0x7;
        let mut fb = Framebuffer::new(240, 160);
        match mode {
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
