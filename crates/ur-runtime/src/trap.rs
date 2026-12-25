//! Structured shim trap records with platform symbol hints and generated Rust stub skeletons.

use crate::platform::gba_mmio::{lookup_gba_mmio, MmioStatus};
use ur_core::json::JsonValue;

pub type GapStatus = MmioStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapImpact {
    LoopBlocker = 0,
    High = 1,
    Medium = 2,
    Low = 3,
}

impl GapImpact {
    pub fn as_str(&self) -> &'static str {
        match self {
            GapImpact::LoopBlocker => "loop_blocker",
            GapImpact::High => "high",
            GapImpact::Medium => "medium",
            GapImpact::Low => "low",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HardwareGap {
    pub status: MmioStatus,
    pub category: String,
    pub address_or_id: u64,
    pub name: String,
    pub detail: String,
    pub count: u64,
    pub first_guest_pc: u64,
    pub last_guest_pc: u64,
    pub last_value: Option<u64>,
    pub impact: GapImpact,
}

impl HardwareGap {
    pub fn is_active(&self) -> bool {
        matches!(
            self.status,
            MmioStatus::Missing | MmioStatus::Partial | MmioStatus::Stub
        )
    }

    pub fn status_rank(&self) -> u8 {
        self.status.rank()
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("impact", JsonValue::String(self.impact.as_str().to_string())),
            ("status", JsonValue::String(self.status.as_str().to_string())),
            ("category", JsonValue::String(self.category.clone())),
            ("address_or_id", JsonValue::String(format!("0x{:x}", self.address_or_id))),
            ("address_or_id_dec", JsonValue::Number(self.address_or_id as f64)),
            ("name", JsonValue::String(self.name.clone())),
            ("detail", JsonValue::String(self.detail.clone())),
            ("count", JsonValue::Number(self.count as f64)),
            ("first_guest_pc", JsonValue::String(format!("0x{:x}", self.first_guest_pc))),
            ("last_guest_pc", JsonValue::String(format!("0x{:x}", self.last_guest_pc))),
            (
                "last_value",
                self.last_value
                    .map(|v| JsonValue::String(format!("0x{v:x}")))
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    UnimplementedMmio,
    UnimplementedSyscall,
    UnimplementedOpcode,
    UnmappedMemory,
}

impl TrapKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrapKind::UnimplementedMmio => "unimplemented_mmio",
            TrapKind::UnimplementedSyscall => "unimplemented_syscall",
            TrapKind::UnimplementedOpcode => "unimplemented_opcode",
            TrapKind::UnmappedMemory => "unmapped_memory",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShimTrap {
    pub kind: TrapKind,
    pub guest_pc: u64,
    pub address_or_id: u64,
    pub access: String,
    pub value: Option<u64>,
    pub symbol_hint: String,
    pub suggested_rust_stub: String,
}

impl ShimTrap {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("kind", JsonValue::String(self.kind.as_str().to_string())),
            ("guest_pc", JsonValue::String(format!("0x{:x}", self.guest_pc))),
            ("address_or_id", JsonValue::String(format!("0x{:x}", self.address_or_id))),
            ("address_or_id_dec", JsonValue::Number(self.address_or_id as f64)),
            ("access", JsonValue::String(self.access.clone())),
            (
                "value",
                self.value
                    .map(|v| JsonValue::String(format!("0x{v:x}")))
                    .unwrap_or(JsonValue::Null),
            ),
            ("symbol_hint", JsonValue::String(self.symbol_hint.clone())),
            ("suggested_rust_stub", JsonValue::String(self.suggested_rust_stub.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct PlatformEvent {
    pub kind: String,
    pub address_or_id: u64,
    pub name: String,
    pub count: u64,
    pub last_value: Option<u64>,
}

impl PlatformEvent {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("kind", JsonValue::String(self.kind.clone())),
            ("address_or_id", JsonValue::String(format!("0x{:x}", self.address_or_id))),
            ("name", JsonValue::String(self.name.clone())),
            ("count", JsonValue::Number(self.count as f64)),
            (
                "last_value",
                self.last_value
                    .map(|v| JsonValue::String(format!("0x{v:x}")))
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

pub fn gba_mmio_hint(addr: u64) -> &'static str {
    if (0x0400_0000..0x0400_0400).contains(&addr) {
        if let Some(spec) = lookup_gba_mmio(addr - 0x0400_0000) {
            return spec.name;
        }
    }
    "Unknown GBA MMIO Register (consult GBATEK)"
}

pub fn gba_swi_hint(id: u32) -> &'static str {
    match id {
        0x00 => "SoftReset",
        0x01 => "RegisterRamReset",
        0x02 => "Halt",
        0x04 => "IntrWait",
        0x05 => "VBlankIntrWait",
        0x06 => "Div",
        0x07 => "DivArm",
        0x08 => "Sqrt",
        0x0B => "CpuSet",
        0x0C => "CpuFastSet",
        0x0E => "BgAffineSet",
        0x0F => "ObjAffineSet",
        0x10 => "BitUnPack",
        0x11 => "LZ77UnCompWram",
        0x12 => "LZ77UnCompVram",
        0x14 => "RLUnCompWram",
        0x15 => "RLUnCompVram",
        0x19 => "SoundBias",
        0x1F => "MidiKey2Freq (Audio BIOS)",
        0x25 => "MultiBoot",
        _ => "Unknown GBA BIOS SWI",
    }
}

pub fn orbis_syscall_hint(id: u64) -> &'static str {
    match id {
        1 => "sys_exit",
        3 => "sys_read",
        4 => "sys_write",
        5 => "sys_open",
        6 => "sys_close",
        20 => "sys_getpid",
        477 => "sys_mmap",
        532 => "sys_orbis_regmgr_call / custom homebrew extension",
        533 => "sys_orbis_dynlib_load_prx",
        589 => "sys_orbis_randomized_path",
        0x2000 => "unirecomp_fb_present (MVP virtual framebuffer)",
        _ => "Unknown FreeBSD/Orbis syscall",
    }
}

pub fn linux_syscall_hint(id: u64) -> &'static str {
    match id {
        0 => "sys_read",
        1 => "sys_write",
        2 => "sys_open",
        3 => "sys_close",
        9 => "sys_mmap",
        12 => "sys_brk",
        39 => "sys_getpid",
        60 => "sys_exit",
        231 => "sys_exit_group",
        _ => "Unknown Linux x86-64 syscall",
    }
}
