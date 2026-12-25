//! Sparse 64-bit POSIX / Orbis HLE runtime for unencrypted ELF64 executables and PKG eboots.

use crate::cpu::CpuState;
use crate::trap::{linux_syscall_hint, orbis_syscall_hint, PlatformEvent, ShimTrap, TrapKind};
use std::collections::BTreeMap;
use ur_core::formats::elf::Elf64Info;
use ur_core::image::Framebuffer;
use ur_ir::{RegId, Width};

const PT_LOAD: u32 = 1;
const PAGE_SIZE: u64 = 4096;
pub const INITIAL_RSP: u64 = 0x0000_7FFF_FF00_0000;
const HEAP_START: u64 = 0x0000_0001_0000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiMode {
    LinuxSysV,
    OrbisFreeBsd,
}

impl AbiMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AbiMode::LinuxSysV => "linux-sysv",
            AbiMode::OrbisFreeBsd => "orbis-freebsd",
        }
    }
}

pub struct PosixOrbisPlatform {
    pub abi: AbiMode,
    pages: BTreeMap<u64, Box<[u8; 4096]>>,
    heap_cursor: u64,
    pub stdout: Vec<u8>,
    pub framebuffer: Option<Framebuffer>,
    pub traps: Vec<ShimTrap>,
    pub events: BTreeMap<(String, u64), PlatformEvent>,
}

impl PosixOrbisPlatform {
    pub fn new(elf: &Elf64Info, bytes: &[u8], abi: AbiMode) -> Self {
        let mut p = Self {
            abi,
            pages: BTreeMap::new(),
            heap_cursor: HEAP_START,
            stdout: Vec::new(),
            framebuffer: None,
            traps: Vec::new(),
            events: BTreeMap::new(),
        };

        for seg in &elf.segments {
            if seg.p_type != PT_LOAD {
                continue;
            }
            let src_start = seg.p_offset as usize;
            let src_end = src_start.saturating_add(seg.p_filesz as usize).min(bytes.len());
            if src_start < src_end {
                let data = &bytes[src_start..src_end];
                for (i, &b) in data.iter().enumerate() {
                    p.write_byte(seg.p_vaddr.wrapping_add(i as u64), b);
                }
            }
            // Zero-fill trailing BSS bytes inside memsz
            for i in seg.p_filesz..seg.p_memsz {
                p.write_byte(seg.p_vaddr.wrapping_add(i), 0);
            }
        }

        // Pre-map 64 KB stack below INITIAL_RSP
        for k in 0..16u64 {
            let page_base = INITIAL_RSP.wrapping_sub((k + 1) * PAGE_SIZE);
            p.pages.entry(page_base).or_insert_with(|| Box::new([0u8; 4096]));
        }

        p
    }

    fn record_event(&mut self, id: u64, name: &str, val: Option<u64>) {
        let key = ("syscall".to_string(), id);
        if let Some(ev) = self.events.get_mut(&key) {
            ev.count += 1;
            if val.is_some() {
                ev.last_value = val;
            }
        } else {
            self.events.insert(
                key,
                PlatformEvent {
                    kind: "syscall".to_string(),
                    address_or_id: id,
                    name: name.to_string(),
                    count: 1,
                    last_value: val,
                },
            );
        }
    }

    pub fn read_byte_pure(&self, addr: u64) -> Option<u8> {
        let page = addr & !(PAGE_SIZE - 1);
        let off = (addr & (PAGE_SIZE - 1)) as usize;
        self.pages.get(&page).map(|b| b[off])
    }

    fn write_byte(&mut self, addr: u64, val: u8) {
        let page = addr & !(PAGE_SIZE - 1);
        let off = (addr & (PAGE_SIZE - 1)) as usize;
        let buf = self.pages.entry(page).or_insert_with(|| Box::new([0u8; 4096]));
        buf[off] = val;
    }

    pub fn read_mem(&self, addr: u64, width: Width) -> u64 {
        let mut val = 0u64;
        for i in 0..width.bytes() {
            let b = self.read_byte_pure(addr.wrapping_add(i as u64)).unwrap_or(0);
            val |= (b as u64) << (i * 8);
        }
        val
    }

    pub fn write_mem(&mut self, addr: u64, width: Width, val: u64) {
        let bytes = val.to_le_bytes();
        for i in 0..width.bytes() {
            self.write_byte(addr.wrapping_add(i as u64), bytes[i]);
        }
    }

    pub fn handle_syscall(&mut self, guest_pc: u64, num: u64, cpu: &mut CpuState) {
        let rdi = cpu.gpr[7];
        let rsi = cpu.gpr[6];
        let rdx = cpu.gpr[2];
        let r10 = cpu.gpr[10];

        match self.abi {
            AbiMode::LinuxSysV => match num {
                1 => {
                    // sys_write(fd, buf, count)
                    let mut buf = Vec::with_capacity(rdx.min(65536) as usize);
                    for i in 0..rdx.min(65536) {
                        buf.push(self.read_byte_pure(rsi.wrapping_add(i)).unwrap_or(0));
                    }
                    if rdi == 1 || rdi == 2 {
                        self.stdout.extend_from_slice(&buf);
                    }
                    self.record_event(num, "sys_write", Some(buf.len() as u64));
                    cpu.write_reg(RegId::Guest(0), Width::W64, buf.len() as u64);
                }
                9 => {
                    // sys_mmap (bump allocator)
                    let len = (rsi.max(PAGE_SIZE) + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
                    let base = self.heap_cursor;
                    self.heap_cursor = self.heap_cursor.wrapping_add(len);
                    self.record_event(num, "sys_mmap", Some(len));
                    cpu.write_reg(RegId::Guest(0), Width::W64, base);
                }
                60 | 231 => {
                    self.record_event(num, "sys_exit", Some(rdi));
                    cpu.halted = true;
                    cpu.exit_code = Some(rdi as i64);
                    cpu.halt_reason = Some(format!("linux sys_exit({rdi})"));
                }
                _ => self.record_syscall_trap(guest_pc, num, rdi, rsi, rdx, r10),
            },
            AbiMode::OrbisFreeBsd => match num {
                1 => {
                    // FreeBSD/Orbis sys_exit(status)
                    self.record_event(num, "sys_exit", Some(rdi));
                    cpu.halted = true;
                    cpu.exit_code = Some(rdi as i64);
                    cpu.halt_reason = Some(format!("orbis sys_exit({rdi})"));
                }
                4 => {
                    // FreeBSD/Orbis sys_write(fd, buf, count)
                    let mut buf = Vec::with_capacity(rdx.min(65536) as usize);
                    for i in 0..rdx.min(65536) {
                        buf.push(self.read_byte_pure(rsi.wrapping_add(i)).unwrap_or(0));
                    }
                    if rdi == 1 || rdi == 2 {
                        self.stdout.extend_from_slice(&buf);
                    }
                    self.record_event(num, "sys_write", Some(buf.len() as u64));
                    cpu.write_reg(RegId::Guest(0), Width::W64, buf.len() as u64);
                }
                477 => {
                    let len = (rsi.max(PAGE_SIZE) + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
                    let base = self.heap_cursor;
                    self.heap_cursor = self.heap_cursor.wrapping_add(len);
                    self.record_event(num, "sys_mmap", Some(len));
                    cpu.write_reg(RegId::Guest(0), Width::W64, base);
                }
                0x2000 => {
                    // UniRecomp HLE virtual framebuffer present: rdi=rgb_ptr, rsi=width, rdx=height
                    let w = (rsi as u32).min(1920);
                    let h = (rdx as u32).min(1080);
                    let byte_len = (w as usize) * (h as usize) * 3;
                    let mut rgb = Vec::with_capacity(byte_len);
                    for i in 0..byte_len {
                        rgb.push(self.read_byte_pure(rdi.wrapping_add(i as u64)).unwrap_or(0));
                    }
                    if let Some(fb) = Framebuffer::from_rgb(w, h, rgb) {
                        self.framebuffer = Some(fb);
                    }
                    self.record_event(num, "unirecomp_fb_present", Some(((w as u64) << 16) | (h as u64)));
                    cpu.write_reg(RegId::Guest(0), Width::W64, 0);
                }
                _ => self.record_syscall_trap(guest_pc, num, rdi, rsi, rdx, r10),
            },
        }
    }

    fn record_syscall_trap(
        &mut self,
        guest_pc: u64,
        num: u64,
        rdi: u64,
        rsi: u64,
        rdx: u64,
        r10: u64,
    ) {
        let hint = match self.abi {
            AbiMode::LinuxSysV => linux_syscall_hint(num),
            AbiMode::OrbisFreeBsd => orbis_syscall_hint(num),
        };
        let stub = format!(
            "{num} => {{ /* {hint} (rdi=0x{rdi:x}, rsi=0x{rsi:x}, rdx=0x{rdx:x}, r10=0x{r10:x}) */\n    cpu.write_reg(RegId::Guest(0), Width::W64, 0); // return OK placeholder\n}}"
        );
        self.traps.push(ShimTrap {
            kind: TrapKind::UnimplementedSyscall,
            guest_pc,
            address_or_id: num,
            access: format!("syscall({})", self.abi.as_str()),
            value: Some(rdi),
            symbol_hint: hint.to_string(),
            suggested_rust_stub: stub,
        });
    }

    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).to_string()
    }

    pub fn ram_sha256_hex(&self) -> String {
        let mut h = ur_core::sha256::Sha256::new();
        for (&base, buf) in &self.pages {
            if buf.iter().all(|&b| b == 0) {
                continue;
            }
            h.update(&base.to_le_bytes());
            h.update(&buf[..]);
        }
        h.finalize_hex()
    }
}
