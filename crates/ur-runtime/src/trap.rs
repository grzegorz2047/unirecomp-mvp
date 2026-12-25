//! Structured shim trap records with platform symbol hints and generated Rust stub skeletons.

use ur_core::json::JsonValue;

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
    match addr {
        0x0400_0000 => "DISPCNT (LCD Control)",
        0x0400_0004 => "DISPSTAT (General LCD Status)",
        0x0400_0006 => "VCOUNT (Vertical Counter)",
        0x0400_0008..=0x0400_000F => "BGxCNT (Background Control)",
        0x0400_0010..=0x0400_001F => "BGxHOFS/VOFS (Background Scroll)",
        0x0400_0020..=0x0400_003F => "BG2/BG3 Affine Parameters",
        0x0400_0040..=0x0400_004B => "WIN0/WIN1/WININ/WINOUT (Windowing)",
        0x0400_004C..=0x0400_004D => "MOSAIC (Mosaic Size)",
        0x0400_0050..=0x0400_0055 => "BLDCNT/BLDALPHA/BLDY (Color Blending)",
        0x0400_0060..=0x0400_007F => "PSG Sound Channel 1-4",
        0x0400_0080 => "SOUNDCNT_L (Sound Control L/R)",
        0x0400_0082 => "SOUNDCNT_H (Direct Sound Control)",
        0x0400_0084 => "SOUNDCNT_X (Master Sound Control)",
        0x0400_0088..=0x0400_0089 => "SOUNDBIAS (Sound PWM Control)",
        0x0400_0090..=0x0400_009F => "WAVE_RAM (Channel 3 Wave Pattern RAM)",
        0x0400_00A0..=0x0400_00A3 => "FIFO_A (Direct Sound A FIFO)",
        0x0400_00A4..=0x0400_00A7 => "FIFO_B (Direct Sound B FIFO)",
        0x0400_00B0..=0x0400_00DF => "DMA0-DMA3 Registers",
        0x0400_0100..=0x0400_010F => "TM0-TM3 Timer Registers",
        0x0400_0120..=0x0400_012F => "SIO (Serial Communication)",
        0x0400_0130 => "KEYINPUT (Button Status)",
        0x0400_0132 => "KEYCNT (Keypad Interrupt Control)",
        0x0400_0134..=0x0400_0135 => "RCNT (SIO Mode Select / General Purpose)",
        0x0400_0140..=0x0400_0141 => "JOYCNT (Joy Bus Control)",
        0x0400_0150..=0x0400_0153 => "JOY_RECV (Joy Bus Receive)",
        0x0400_0154..=0x0400_0157 => "JOY_TRANS (Joy Bus Transmit)",
        0x0400_0158..=0x0400_0159 => "JOYSTAT (Joy Bus Status)",
        0x0400_0200 => "IE (Interrupt Enable)",
        0x0400_0202 => "IF (Interrupt Request Flags)",
        0x0400_0204 => "WAITCNT (Game Pak Waitstate Control)",
        0x0400_0208 => "IME (Interrupt Master Enable)",
        0x0400_0300 => "POSTFLG (Post Boot Flag)",
        0x0400_0301 => "HALTCNT (Power Down Control)",
        _ => "Unknown GBA MMIO Register (consult GBATEK)",
    }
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
