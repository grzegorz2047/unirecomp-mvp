//! Single canonical GBA MMIO status & bitmask table shared between Rust and generated ISO C11.

use std::fmt::Write as FmtWrite;

pub const TEST_TRAP_MMIO_0: u64 = 0x0400_03F0;
pub const TEST_TRAP_MMIO_1: u64 = 0x0400_03F4;
pub const TEST_TRAP_SWI: u32 = 0xFE;

pub const AGBPRINT_START_1: u64 = 0x09FE_2000;
pub const AGBPRINT_END_1: u64 = 0x09FE_2FFF;
pub const AGBPRINT_START_2: u64 = 0x09FF_F600;
pub const AGBPRINT_END_2: u64 = 0x09FF_FFFF;

pub fn is_test_trap_mmio(addr: u64) -> bool {
    (TEST_TRAP_MMIO_0..=TEST_TRAP_MMIO_1 + 3).contains(&addr)
}

pub fn test_trap_mmio_hint(addr: u64) -> Option<&'static str> {
    if (TEST_TRAP_MMIO_0..=TEST_TRAP_MMIO_0 + 3).contains(&addr) {
        Some("UR_TEST_TRAP_0 (Synthetic test-only trap register)")
    } else if (TEST_TRAP_MMIO_1..=TEST_TRAP_MMIO_1 + 3).contains(&addr) {
        Some("UR_TEST_TRAP_1 (Synthetic test-only trap register)")
    } else {
        None
    }
}

pub fn is_agbprint_addr(addr: u64) -> bool {
    (AGBPRINT_START_1..=AGBPRINT_END_1).contains(&addr)
        || (AGBPRINT_START_2..=AGBPRINT_END_2).contains(&addr)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MmioStatus {
    Implemented,
    Partial,
    Stub,
    Ignored,
    Missing,
}

impl MmioStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            MmioStatus::Implemented => "implemented",
            MmioStatus::Partial => "partial",
            MmioStatus::Stub => "stub",
            MmioStatus::Ignored => "ignored",
            MmioStatus::Missing => "missing",
        }
    }

    pub fn c_const(&self) -> &'static str {
        match self {
            MmioStatus::Implemented => "UR_MMIO_IMPLEMENTED",
            MmioStatus::Partial => "UR_MMIO_PARTIAL",
            MmioStatus::Stub => "UR_MMIO_STUB",
            MmioStatus::Ignored => "UR_MMIO_IGNORED",
            MmioStatus::Missing => "UR_MMIO_MISSING",
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            MmioStatus::Missing => 0,
            MmioStatus::Partial => 1,
            MmioStatus::Stub => 2,
            MmioStatus::Ignored => 3,
            MmioStatus::Implemented => 4,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct GbaMmioSpec {
    pub start: u16,
    pub end: u16,
    pub name: &'static str,
    pub status: MmioStatus,
    pub supported_mask: u16,
    pub note: &'static str,
}

/// Canonical, sorted, non-overlapping GBA MMIO table (offsets relative to `0x0400_0000`).
pub const GBA_MMIO_TABLE: &[GbaMmioSpec] = &[
    GbaMmioSpec {
        start: 0x000,
        end: 0x001,
        name: "DISPCNT",
        status: MmioStatus::Partial,
        supported_mask: 0x1FF7,
        note: "WIN0/WIN1/OBJWIN (bits 13-15) and Mode 5 not rendered",
    },
    GbaMmioSpec {
        start: 0x002,
        end: 0x003,
        name: "GREENSWP",
        status: MmioStatus::Ignored,
        supported_mask: 0xFFFF,
        note: "undocumented green-swap display effect; safe to ignore",
    },
    GbaMmioSpec {
        start: 0x004,
        end: 0x005,
        name: "DISPSTAT",
        status: MmioStatus::Partial,
        supported_mask: 0xFFEF,
        note: "HBlank flag (bit 1) and HBlank IRQ enable (bit 4) not implemented",
    },
    GbaMmioSpec {
        start: 0x006,
        end: 0x007,
        name: "VCOUNT",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "scanline counter 0..227",
    },
    GbaMmioSpec {
        start: 0x008,
        end: 0x00F,
        name: "BGxCNT",
        status: MmioStatus::Partial,
        supported_mask: 0xFFBF,
        note: "BG mosaic enable (bit 6) not rendered",
    },
    GbaMmioSpec {
        start: 0x010,
        end: 0x01F,
        name: "BGxHOFS/VOFS",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "regular BG scroll offsets",
    },
    GbaMmioSpec {
        start: 0x020,
        end: 0x03F,
        name: "BG2/BG3 Affine",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "Mode 1/2 affine matrix and reference coordinates",
    },
    GbaMmioSpec {
        start: 0x040,
        end: 0x04B,
        name: "WIN0/WIN1/WININ/WINOUT",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "window coordinates/masks stored only; window clipping not rendered",
    },
    GbaMmioSpec {
        start: 0x04C,
        end: 0x04D,
        name: "MOSAIC",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "mosaic sizes stored only; mosaic effect not rendered",
    },
    GbaMmioSpec {
        start: 0x050,
        end: 0x051,
        name: "BLDCNT",
        status: MmioStatus::Partial,
        supported_mask: 0x00FF,
        note: "fade-to-white/black (modes 2-3) implemented; alpha blending (mode 1) and 2nd-target bits 8-13 not rendered",
    },
    GbaMmioSpec {
        start: 0x052,
        end: 0x053,
        name: "BLDALPHA",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "alpha blend coefficients stored only; alpha blending not rendered",
    },
    GbaMmioSpec {
        start: 0x054,
        end: 0x055,
        name: "BLDY",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "brightness fade coefficient",
    },
    GbaMmioSpec {
        start: 0x060,
        end: 0x07F,
        name: "PSG Sound Ch1-4",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "PSG audio registers stored only; sound synthesis not implemented",
    },
    GbaMmioSpec {
        start: 0x080,
        end: 0x081,
        name: "SOUNDCNT_L",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "sound L/R control stored only; audio output not implemented",
    },
    GbaMmioSpec {
        start: 0x082,
        end: 0x083,
        name: "SOUNDCNT_H",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "Direct Sound control stored only; audio mixing not implemented",
    },
    GbaMmioSpec {
        start: 0x084,
        end: 0x085,
        name: "SOUNDCNT_X",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "master sound enable stored only; audio output not implemented",
    },
    GbaMmioSpec {
        start: 0x088,
        end: 0x089,
        name: "SOUNDBIAS",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "sound PWM bias stored only; audio output not implemented",
    },
    GbaMmioSpec {
        start: 0x090,
        end: 0x09F,
        name: "WAVE_RAM",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "PSG Ch3 wave pattern RAM stored only; audio output not implemented",
    },
    GbaMmioSpec {
        start: 0x0A0,
        end: 0x0A3,
        name: "FIFO_A",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "Direct Sound FIFO A writes stored only; audio FIFO not implemented",
    },
    GbaMmioSpec {
        start: 0x0A4,
        end: 0x0A7,
        name: "FIFO_B",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "Direct Sound FIFO B writes stored only; audio FIFO not implemented",
    },
    GbaMmioSpec {
        start: 0x0B0,
        end: 0x0DF,
        name: "DMA0-DMA3",
        status: MmioStatus::Partial,
        supported_mask: 0xFFFF,
        note: "timings 0/1/2 implemented; start timing 3 (Special / Sound FIFO / Video Capture) missing",
    },
    GbaMmioSpec {
        start: 0x100,
        end: 0x10F,
        name: "TM0-TM3",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "hardware timers with prescalers, cascade, and overflow IRQs",
    },
    GbaMmioSpec {
        start: 0x120,
        end: 0x12F,
        name: "SIO",
        status: MmioStatus::Partial,
        supported_mask: 0xFFFF,
        note: "disconnected SIO stub only; linked multiplayer transfers not implemented",
    },
    GbaMmioSpec {
        start: 0x130,
        end: 0x131,
        name: "KEYINPUT",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "button input status (0x03FF all released)",
    },
    GbaMmioSpec {
        start: 0x132,
        end: 0x133,
        name: "KEYCNT",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "keypad IRQ control stored only; keypad interrupt not wired",
    },
    GbaMmioSpec {
        start: 0x134,
        end: 0x135,
        name: "RCNT",
        status: MmioStatus::Partial,
        supported_mask: 0x8000,
        note: "bit 15 SIO mode select handled; GPIO and Joy Bus pin modes stored only",
    },
    GbaMmioSpec {
        start: 0x140,
        end: 0x141,
        name: "JOYCNT",
        status: MmioStatus::Missing,
        supported_mask: 0x0000,
        note: "Joy Bus control not implemented",
    },
    GbaMmioSpec {
        start: 0x150,
        end: 0x153,
        name: "JOY_RECV",
        status: MmioStatus::Missing,
        supported_mask: 0x0000,
        note: "Joy Bus receive not implemented",
    },
    GbaMmioSpec {
        start: 0x154,
        end: 0x157,
        name: "JOY_TRANS",
        status: MmioStatus::Missing,
        supported_mask: 0x0000,
        note: "Joy Bus transmit not implemented",
    },
    GbaMmioSpec {
        start: 0x158,
        end: 0x159,
        name: "JOYSTAT",
        status: MmioStatus::Missing,
        supported_mask: 0x0000,
        note: "Joy Bus status not implemented",
    },
    GbaMmioSpec {
        start: 0x200,
        end: 0x201,
        name: "IE",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "interrupt enable mask",
    },
    GbaMmioSpec {
        start: 0x202,
        end: 0x203,
        name: "IF",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "write-1-to-clear interrupt request flags",
    },
    GbaMmioSpec {
        start: 0x204,
        end: 0x205,
        name: "WAITCNT",
        status: MmioStatus::Ignored,
        supported_mask: 0xFFFF,
        note: "bus waitstate timing register; safe to ignore in functional runtime",
    },
    GbaMmioSpec {
        start: 0x208,
        end: 0x209,
        name: "IME",
        status: MmioStatus::Implemented,
        supported_mask: 0xFFFF,
        note: "interrupt master enable",
    },
    GbaMmioSpec {
        start: 0x300,
        end: 0x300,
        name: "POSTFLG",
        status: MmioStatus::Ignored,
        supported_mask: 0xFFFF,
        note: "BIOS post-boot flag; safe to ignore after direct ROM boot",
    },
    GbaMmioSpec {
        start: 0x301,
        end: 0x301,
        name: "HALTCNT",
        status: MmioStatus::Stub,
        supported_mask: 0x0000,
        note: "power-down HALTCNT write stored only; low-power wait-for-IRQ not modeled",
    },
];

pub fn lookup_gba_mmio(off: u64) -> Option<&'static GbaMmioSpec> {
    if off > 0x3FF {
        return None;
    }
    let o = off as u16;
    GBA_MMIO_TABLE
        .iter()
        .find(|spec| o >= spec.start && o <= spec.end)
}

/// Exact GBA MMIO sub-register name for diagnostic loop/read reporting.
pub fn gba_io_register_name(addr: u64) -> &'static str {
    if !(0x0400_0000..0x0400_0400).contains(&addr) {
        return "Unknown GBA MMIO";
    }
    let off = addr - 0x0400_0000;
    match off {
        0x100..=0x101 => "TM0CNT_L",
        0x102..=0x103 => "TM0CNT_H",
        0x104..=0x105 => "TM1CNT_L",
        0x106..=0x107 => "TM1CNT_H",
        0x108..=0x109 => "TM2CNT_L",
        0x10A..=0x10B => "TM2CNT_H",
        0x10C..=0x10D => "TM3CNT_L",
        0x10E..=0x10F => "TM3CNT_H",
        0x0B0..=0x0DF => {
            let ch = (off - 0x0B0) / 12;
            let lane = (off - 0x0B0) % 12;
            match (ch, lane) {
                (0, 0..=3) => "DMA0SAD",
                (0, 4..=7) => "DMA0DAD",
                (0, 8..=9) => "DMA0CNT_L",
                (0, 10..=11) => "DMA0CNT_H",
                (1, 0..=3) => "DMA1SAD",
                (1, 4..=7) => "DMA1DAD",
                (1, 8..=9) => "DMA1CNT_L",
                (1, 10..=11) => "DMA1CNT_H",
                (2, 0..=3) => "DMA2SAD",
                (2, 4..=7) => "DMA2DAD",
                (2, 8..=9) => "DMA2CNT_L",
                (2, 10..=11) => "DMA2CNT_H",
                (3, 0..=3) => "DMA3SAD",
                (3, 4..=7) => "DMA3DAD",
                (3, 8..=9) => "DMA3CNT_L",
                (3, 10..=11) => "DMA3CNT_H",
                _ => "DMAx",
            }
        }
        0x120..=0x127 => "SIODATA",
        0x128..=0x129 => "SIOCNT",
        0x12A..=0x12B => "SIODATA8",
        _ => lookup_gba_mmio(off).map(|s| s.name).unwrap_or("Unknown GBA MMIO"),
    }
}

/// Human-readable label for what hardware/software event should update an address.
pub fn gba_wait_source_label(addr: u64) -> &'static str {
    let a = addr & 0xFFFF_FFFF;
    match a {
        0x0400_0130..=0x0400_0131 => "keypad (klawisz)",
        0x0400_0004..=0x0400_0007 => "PPU / VBlank (obraz)",
        0x0400_0100..=0x0400_010F => "timer (TM0-TM3)",
        0x0400_00B0..=0x0400_00DF => "DMA (DMA0-DMA3)",
        0x0400_0200..=0x0400_0209 => "interrupt (przerwanie)",
        0x0400_0120..=0x0400_012F | 0x0400_0134..=0x0400_0135 => "serial / SIO",
        0x0400_0140..=0x0400_0159 => "Joy Bus",
        0x0400_0060..=0x0400_00A7 => "audio",
        0x0300_7FF8..=0x0300_7FF9 | 0x03FF_FFF8..=0x03FF_FFF9 => "interrupt (BIOS VBlank/IRQ flag)",
        0x0200_0000..0x0400_0000 => "interrupt / DMA / CPU state (RAM)",
        0x0400_0000..0x0400_0400 => "unimplemented MMIO",
        _ if a < 0x4000
            || (0x0500_0000..0x0E02_0000).contains(&a) => "memory",
        _ => "unmapped memory",
    }
}

fn escape_c_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

/// Generates the ISO C11 GBA MMIO status table and test-trap/AGBPrint constants from Rust.
pub fn generate_c11_gba_mmio_table() -> String {
    let mut out = String::new();
    let _ = writeln!(out, "/* Generated from crates/ur-runtime/src/platform/gba_mmio.rs */");
    let _ = writeln!(out, "#define UR_GBA_TEST_TRAP_MMIO_0 0x{TEST_TRAP_MMIO_0:08x}ULL");
    let _ = writeln!(out, "#define UR_GBA_TEST_TRAP_MMIO_1 0x{TEST_TRAP_MMIO_1:08x}ULL");
    let _ = writeln!(out, "#define UR_GBA_TEST_TRAP_SWI    0x{TEST_TRAP_SWI:02x}u\n");
    let _ = writeln!(out, "static inline bool ur_gba_is_agbprint(uint64_t addr) {{");
    let _ = writeln!(
        out,
        "    return (addr >= 0x{AGBPRINT_START_1:08x}ULL && addr <= 0x{AGBPRINT_END_1:08x}ULL)"
    );
    let _ = writeln!(
        out,
        "        || (addr >= 0x{AGBPRINT_START_2:08x}ULL && addr <= 0x{AGBPRINT_END_2:08x}ULL);"
    );
    let _ = writeln!(out, "}}\n");
    let _ = writeln!(out, "typedef enum {{");
    let _ = writeln!(out, "    UR_MMIO_IMPLEMENTED = 0,");
    let _ = writeln!(out, "    UR_MMIO_PARTIAL = 1,");
    let _ = writeln!(out, "    UR_MMIO_STUB = 2,");
    let _ = writeln!(out, "    UR_MMIO_IGNORED = 3,");
    let _ = writeln!(out, "    UR_MMIO_MISSING = 4");
    let _ = writeln!(out, "}} UrMmioStatus;\n");
    let _ = writeln!(out, "typedef struct {{");
    let _ = writeln!(out, "    uint16_t start;");
    let _ = writeln!(out, "    uint16_t end;");
    let _ = writeln!(out, "    const char *name;");
    let _ = writeln!(out, "    UrMmioStatus status;");
    let _ = writeln!(out, "    uint16_t supported_mask;");
    let _ = writeln!(out, "    const char *note;");
    let _ = writeln!(out, "}} UrGbaMmioSpec;\n");
    let _ = writeln!(out, "static const UrGbaMmioSpec UR_GBA_MMIO_TABLE[] = {{");
    for s in GBA_MMIO_TABLE {
        let _ = writeln!(
            out,
            "    {{ 0x{:03x}u, 0x{:03x}u, \"{}\", {}, 0x{:04x}u, \"{}\" }},",
            s.start,
            s.end,
            escape_c_str(s.name),
            s.status.c_const(),
            s.supported_mask,
            escape_c_str(s.note),
        );
    }
    let _ = writeln!(out, "}};");
    let _ = writeln!(
        out,
        "static const size_t UR_GBA_MMIO_TABLE_LEN = {}u;",
        GBA_MMIO_TABLE.len()
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gba_mmio_table_is_sorted_and_non_overlapping() {
        assert!(!GBA_MMIO_TABLE.is_empty());
        let mut prev_end: Option<u16> = None;
        for spec in GBA_MMIO_TABLE {
            assert!(
                spec.start <= spec.end,
                "invalid range for {}: 0x{:x}..=0x{:x}",
                spec.name,
                spec.start,
                spec.end
            );
            assert!(spec.end <= 0x3FF, "offset out of IO range for {}", spec.name);
            if let Some(pe) = prev_end {
                assert!(
                    spec.start > pe,
                    "overlapping or unsorted entry {} (start=0x{:x} <= prev_end=0x{:x})",
                    spec.name,
                    spec.start,
                    pe
                );
            }
            prev_end = Some(spec.end);
        }
        assert_eq!(lookup_gba_mmio(0x84).unwrap().status, MmioStatus::Stub);
        assert_eq!(lookup_gba_mmio(0x140).unwrap().status, MmioStatus::Missing);
        assert!(is_agbprint_addr(0x09FE_2000));
        assert!(is_agbprint_addr(0x09FF_F780));
        assert!(!is_agbprint_addr(0x0800_00C0));
    }

    #[test]
    fn generated_c11_table_contains_every_rust_entry() {
        let c = generate_c11_gba_mmio_table();
        assert!(c.contains("UR_GBA_MMIO_TABLE[]"));
        assert!(c.contains(&format!("UR_GBA_MMIO_TABLE_LEN = {}u;", GBA_MMIO_TABLE.len())));
        assert!(c.contains("UR_GBA_TEST_TRAP_MMIO_0"));
        assert!(c.contains("UR_GBA_TEST_TRAP_SWI"));
        assert!(c.contains("ur_gba_is_agbprint"));
        for spec in GBA_MMIO_TABLE {
            let needle = format!(
                "{{ 0x{:03x}u, 0x{:03x}u, \"{}\", {}, 0x{:04x}u,",
                spec.start,
                spec.end,
                spec.name,
                spec.status.c_const(),
                spec.supported_mask
            );
            assert!(c.contains(&needle), "missing generated C11 entry: {needle}");
        }
    }
}
