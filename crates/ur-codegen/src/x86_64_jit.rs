//! Pure-Rust native x86-64 JIT compiler for UniIR with W^X executable memory (zero external crates).
//!
//! Supports both Linux System V AMD64 ABI and Windows x64 ABI by keeping every runtime callback
//! at <= 4 integer arguments and reserving 48 bytes of aligned stack/shadow space in the prologue.

#[cfg(target_arch = "x86_64")]
mod imp {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::ptr;
    use ur_core::formats::detect::{LoadedTarget, TargetKind};
    use ur_core::image::Framebuffer;
    use ur_ir::{
        AluOp, Arch, BranchTarget, Cond, IrBlock, IrOp, Operand, RegId, SyscallSource, Width,
    };
    use ur_lifter::lift_block;
    use ur_runtime::cpu::{CpuState, Flags};
    use ur_runtime::platform::gba::{gba_step_irq_hook, GbaPlatform, BIOS_IRQ_RET, ROM_BASE};
    use ur_runtime::platform::posix_orbis::{AbiMode, PosixOrbisPlatform, INITIAL_RSP};
    use ur_runtime::{FramebufferSummary, RunConfig, RunReport, ShimTrap, TraceEntry, TrapKind};

    // --- JitCpu layout (must stay in sync with OFF_* constants below) ---

    #[repr(C)]
    pub struct JitCpu {
        pub gpr: [u64; 16],       // 0..128
        pub temp: [u64; 4],       // 128..160
        pub pc: u64,              // 160
        pub steps: u64,           // 168
        pub max_steps: u64,       // 176
        pub exit_code: i64,       // 184
        pub arch: u32,            // 192 (0 = Arm7Tdmi/GBA, 1 = X86_64/POSIX-Orbis)
        pub flags_z: u8,          // 196
        pub flags_n: u8,          // 197
        pub flags_v: u8,          // 198
        pub flags_c: u8,          // 199
        pub thumb: u8,            // 200
        pub halted: u8,           // 201
        pub has_exit_code: u8,    // 202
        pub halt_kind: u8,        // 203
        pub _pad: [u8; 4],        // 204..208
        pub cpsr_mode: u8,        // 208
        pub cpsr_irq_disable: u8, // 209
        pub cpsr_fiq_disable: u8, // 210
        pub _pad2: u8,            // 211
        pub spsr_irq: u32,        // 212
        pub spsr_svc: u32,        // 216
        pub banked_sp_usr: u32,   // 220
        pub banked_lr_usr: u32,   // 224
        pub banked_sp_irq: u32,   // 228
        pub banked_lr_irq: u32,   // 232
        pub banked_sp_svc: u32,   // 236
        pub banked_lr_svc: u32,   // 240
    }

    const OFF_GPR: i32 = 0;
    const OFF_TEMP: i32 = 128;
    const OFF_PC: i32 = 160;
    const OFF_STEPS: i32 = 168;
    const OFF_MAX_STEPS: i32 = 176;
    const OFF_FLAGS_Z: i32 = 196;
    const OFF_FLAGS_N: i32 = 197;
    const OFF_FLAGS_V: i32 = 198;
    const OFF_FLAGS_C: i32 = 199;
    const OFF_THUMB: i32 = 200;
    const OFF_HALTED: i32 = 201;

    impl JitCpu {
        fn new(arch: Arch, entry_pc: u64, max_steps: u64) -> Self {
            Self {
                gpr: [0; 16],
                temp: [0; 4],
                pc: entry_pc,
                steps: 0,
                max_steps,
                exit_code: 0,
                arch: match arch {
                    Arch::Arm7Tdmi => 0,
                    Arch::X86_64 => 1,
                },
                flags_z: 0,
                flags_n: 0,
                flags_v: 0,
                flags_c: 0,
                thumb: 0,
                halted: 0,
                has_exit_code: 0,
                halt_kind: 0,
                _pad: [0; 4],
                cpsr_mode: 0x1F,
                cpsr_irq_disable: 0,
                cpsr_fiq_disable: 0,
                _pad2: 0,
                spsr_irq: 0x1F,
                spsr_svc: 0x1F,
                banked_sp_usr: 0x0300_7F00,
                banked_lr_usr: 0,
                banked_sp_irq: 0x0300_7FA0,
                banked_lr_irq: 0,
                banked_sp_svc: 0x0300_7FE0,
                banked_lr_svc: 0,
            }
        }

        fn arch_enum(&self) -> Arch {
            if self.arch == 0 { Arch::Arm7Tdmi } else { Arch::X86_64 }
        }

        fn to_cpu_state(&self) -> CpuState {
            let mut st = CpuState::new(self.arch_enum(), self.pc);
            st.gpr = self.gpr;
            st.temp = self.temp;
            st.thumb = self.thumb != 0;
            st.flags = Flags {
                z: self.flags_z != 0,
                n: self.flags_n != 0,
                v: self.flags_v != 0,
                c: self.flags_c != 0,
            };
            st.cpsr_mode = self.cpsr_mode;
            st.cpsr_irq_disable = self.cpsr_irq_disable != 0;
            st.cpsr_fiq_disable = self.cpsr_fiq_disable != 0;
            st.spsr_irq = self.spsr_irq;
            st.spsr_svc = self.spsr_svc;
            st.banked_sp_usr = self.banked_sp_usr;
            st.banked_lr_usr = self.banked_lr_usr;
            st.banked_sp_irq = self.banked_sp_irq;
            st.banked_lr_irq = self.banked_lr_irq;
            st.banked_sp_svc = self.banked_sp_svc;
            st.banked_lr_svc = self.banked_lr_svc;
            st.halted = self.halted != 0;
            st.exit_code = if self.has_exit_code != 0 { Some(self.exit_code) } else { None };
            st
        }

        fn sync_from_cpu_state(&mut self, st: &CpuState) {
            self.gpr = st.gpr;
            self.pc = st.pc;
            self.thumb = st.thumb as u8;
            self.flags_z = st.flags.z as u8;
            self.flags_n = st.flags.n as u8;
            self.flags_v = st.flags.v as u8;
            self.flags_c = st.flags.c as u8;
            self.cpsr_mode = st.cpsr_mode;
            self.cpsr_irq_disable = st.cpsr_irq_disable as u8;
            self.cpsr_fiq_disable = st.cpsr_fiq_disable as u8;
            self.spsr_irq = st.spsr_irq;
            self.spsr_svc = st.spsr_svc;
            self.banked_sp_usr = st.banked_sp_usr;
            self.banked_lr_usr = st.banked_lr_usr;
            self.banked_sp_irq = st.banked_sp_irq;
            self.banked_lr_irq = st.banked_lr_irq;
            self.banked_sp_svc = st.banked_sp_svc;
            self.banked_lr_svc = st.banked_lr_svc;
            self.halted = st.halted as u8;
            if let Some(reason) = st.halt_reason.as_deref() {
                self.halt_kind = if reason.starts_with("reached max_frames") {
                    1
                } else if reason.starts_with("SoftReset") {
                    2
                } else if reason.starts_with("strict mode") {
                    3
                } else if reason.starts_with("unimplemented opcode") {
                    4
                } else if reason.starts_with("linux sys_exit") {
                    5
                } else if reason.starts_with("orbis sys_exit") {
                    6
                } else {
                    0
                };
            }
            if let Some(code) = st.exit_code {
                self.has_exit_code = 1;
                self.exit_code = code;
            }
        }
    }

    // --- Runtime callbacks (each takes <= 4 integer arguments for zero-stack-arg SysV/Win64 ABI) ---

    #[repr(C)]
    struct JitCallbacks {
        alu_op: extern "C" fn(*mut JitCpu, u64, u64, u64) -> u64,          // offset 0
        read_mem: extern "C" fn(*mut c_void, *mut JitCpu, u64, u64) -> u64,// offset 8
        write_mem8: extern "C" fn(*mut c_void, *mut JitCpu, u64, u64),     // offset 16
        write_mem16: extern "C" fn(*mut c_void, *mut JitCpu, u64, u64),    // offset 24
        write_mem32: extern "C" fn(*mut c_void, *mut JitCpu, u64, u64),    // offset 32
        write_mem64: extern "C" fn(*mut c_void, *mut JitCpu, u64, u64),    // offset 40
        syscall_op: extern "C" fn(*mut c_void, *mut JitCpu, u64, u64),     // offset 48
        unimpl_op: extern "C" fn(*mut c_void, *mut JitCpu, u64, u64),      // offset 56
        psr_op: extern "C" fn(*mut JitCpu, u64, u64, u64) -> u64,          // offset 64
    }

    const CB_ALU: u8 = 0;
    const CB_READ: u8 = 8;
    const CB_WRITE8: u8 = 16;
    const CB_WRITE16: u8 = 24;
    const CB_WRITE32: u8 = 32;
    const CB_WRITE64: u8 = 40;
    const CB_SYSCALL: u8 = 48;
    const CB_UNIMPL: u8 = 56;
    const CB_PSR: u8 = 64;

    fn pack_alu(op: AluOp, width: Width, set_flags: bool) -> u64 {
        let op_id = match op {
            AluOp::Add => 0u64,
            AluOp::Sub => 1,
            AluOp::Rsb => 2,
            AluOp::Mul => 3,
            AluOp::And => 4,
            AluOp::Orr => 5,
            AluOp::Xor => 6,
            AluOp::Bic => 7,
            AluOp::Shl => 8,
            AluOp::Shr => 9,
            AluOp::Sar => 10,
            AluOp::Ror => 11,
            AluOp::Cmp => 12,
            AluOp::Tst => 13,
            AluOp::Not => 14,
            AluOp::Adc => 15,
            AluOp::Sbc => 16,
            AluOp::Rsc => 17,
            AluOp::Teq => 18,
        };
        let w_id = match width {
            Width::W8 => 0u64,
            Width::W16 => 1,
            Width::W32 => 2,
            Width::W64 => 3,
        };
        op_id | (w_id << 8) | ((set_flags as u64) << 16)
    }

    fn width_from_bits(bits: u64) -> Width {
        match bits {
            8 => Width::W8,
            16 => Width::W16,
            32 => Width::W32,
            _ => Width::W64,
        }
    }

    extern "C" fn cb_alu_op(cpu: *mut JitCpu, packed: u64, lhs: u64, rhs: u64) -> u64 {
        unsafe {
            let c = &mut *cpu;
            let op = match packed & 0xFF {
                0 => AluOp::Add,
                1 => AluOp::Sub,
                2 => AluOp::Rsb,
                3 => AluOp::Mul,
                4 => AluOp::And,
                5 => AluOp::Orr,
                6 => AluOp::Xor,
                7 => AluOp::Bic,
                8 => AluOp::Shl,
                9 => AluOp::Shr,
                10 => AluOp::Sar,
                11 => AluOp::Ror,
                12 => AluOp::Cmp,
                13 => AluOp::Tst,
                15 => AluOp::Adc,
                16 => AluOp::Sbc,
                17 => AluOp::Rsc,
                18 => AluOp::Teq,
                _ => AluOp::Not,
            };
            let width = match (packed >> 8) & 0x3 {
                0 => Width::W8,
                1 => Width::W16,
                2 => Width::W32,
                _ => Width::W64,
            };
            let set_flags = ((packed >> 16) & 1) != 0;
            let mut st = c.to_cpu_state();
            let res = st.exec_alu(op, width, lhs, rhs, set_flags);
            c.sync_from_cpu_state(&st);
            res
        }
    }

    extern "C" fn cb_psr_op(cpu: *mut JitCpu, is_write: u64, packed_meta: u64, val: u64) -> u64 {
        unsafe {
            let c = &mut *cpu;
            let mut st = c.to_cpu_state();
            let spsr = (packed_meta & 1) != 0;
            if is_write != 0 {
                let field_mask = ((packed_meta >> 8) & 0x1F) as u8;
                st.write_psr(spsr, field_mask, val as u32);
                c.sync_from_cpu_state(&st);
                0
            } else {
                st.read_psr(spsr) as u64
            }
        }
    }

    extern "C" fn cb_read_mem(bus: *mut c_void, cpu: *mut JitCpu, addr: u64, width_bits: u64) -> u64 {
        unsafe {
            let c = &*cpu;
            let w = width_from_bits(width_bits);
            if c.arch == 0 {
                let gba = &mut *(bus as *mut GbaPlatform);
                gba.read_mem(c.pc, addr, w)
            } else {
                let posix = &mut *(bus as *mut PosixOrbisPlatform);
                posix.read_mem(addr, w)
            }
        }
    }

    extern "C" fn cb_write_mem8(bus: *mut c_void, cpu: *mut JitCpu, addr: u64, val: u64) {
        cb_write_common(bus, cpu, addr, Width::W8, val);
    }
    extern "C" fn cb_write_mem16(bus: *mut c_void, cpu: *mut JitCpu, addr: u64, val: u64) {
        cb_write_common(bus, cpu, addr, Width::W16, val);
    }
    extern "C" fn cb_write_mem32(bus: *mut c_void, cpu: *mut JitCpu, addr: u64, val: u64) {
        cb_write_common(bus, cpu, addr, Width::W32, val);
    }
    extern "C" fn cb_write_mem64(bus: *mut c_void, cpu: *mut JitCpu, addr: u64, val: u64) {
        cb_write_common(bus, cpu, addr, Width::W64, val);
    }

    #[inline]
    fn cb_write_common(bus: *mut c_void, cpu: *mut JitCpu, addr: u64, w: Width, val: u64) {
        unsafe {
            let c = &*cpu;
            if c.arch == 0 {
                let gba = &mut *(bus as *mut GbaPlatform);
                gba.write_mem(c.pc, addr, w, val);
            } else {
                let posix = &mut *(bus as *mut PosixOrbisPlatform);
                posix.write_mem(addr, w, val);
            }
        }
    }

    extern "C" fn cb_syscall_op(bus: *mut c_void, cpu: *mut JitCpu, id: u64, max_frames: u64) {
        unsafe {
            let c = &mut *cpu;
            let mut st = c.to_cpu_state();
            if c.arch == 0 {
                let gba = &mut *(bus as *mut GbaPlatform);
                gba.handle_swi(c.pc, id as u32, &mut st, max_frames as u32);
            } else {
                let posix = &mut *(bus as *mut PosixOrbisPlatform);
                posix.handle_syscall(c.pc, id, &mut st);
            }
            c.sync_from_cpu_state(&st);
        }
    }

    extern "C" fn cb_unimpl_op(bus: *mut c_void, cpu: *mut JitCpu, addr: u64, _raw: u64) {
        unsafe {
            let c = &mut *cpu;
            c.halted = 1;
            c.halt_kind = 4;
            let trap = ShimTrap {
                kind: TrapKind::UnimplementedOpcode,
                guest_pc: addr,
                address_or_id: addr,
                access: "decode".into(),
                value: None,
                symbol_hint: "unimplemented opcode reached in native x86-64 JIT".into(),
                suggested_rust_stub: format!("// Add opcode decoder in ur-lifter for 0x{addr:x}"),
            };
            if c.arch == 0 {
                let gba = &mut *(bus as *mut GbaPlatform);
                gba.traps.push(trap);
            } else {
                let posix = &mut *(bus as *mut PosixOrbisPlatform);
                posix.traps.push(trap);
            }
        }
    }

    const CALLBACKS: JitCallbacks = JitCallbacks {
        alu_op: cb_alu_op,
        read_mem: cb_read_mem,
        write_mem8: cb_write_mem8,
        write_mem16: cb_write_mem16,
        write_mem32: cb_write_mem32,
        write_mem64: cb_write_mem64,
        syscall_op: cb_syscall_op,
        unimpl_op: cb_unimpl_op,
        psr_op: cb_psr_op,
    };

    // --- W^X executable memory allocation (pure OS FFI, zero crates) ---

    #[cfg(not(windows))]
    mod os_mem {
        use std::ffi::c_void;
        const PROT_READ: i32 = 1;
        const PROT_WRITE: i32 = 2;
        const PROT_EXEC: i32 = 4;
        const MAP_PRIVATE: i32 = 0x02;
        #[cfg(target_os = "macos")]
        const MAP_ANONYMOUS: i32 = 0x1000;
        #[cfg(not(target_os = "macos"))]
        const MAP_ANONYMOUS: i32 = 0x20;
        const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

        extern "C" {
            fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: isize) -> *mut c_void;
            fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
            fn munmap(addr: *mut c_void, len: usize) -> i32;
        }

        pub fn alloc_exec(code: &[u8]) -> Result<(*mut u8, usize), String> {
            let size = code.len().max(1).next_multiple_of(4096);
            unsafe {
                let ptr = mmap(std::ptr::null_mut(), size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if ptr == MAP_FAILED || ptr.is_null() {
                    return Err("mmap(RW) failed for JIT buffer".into());
                }
                std::ptr::copy_nonoverlapping(code.as_ptr(), ptr as *mut u8, code.len());
                if mprotect(ptr, size, PROT_READ | PROT_EXEC) != 0 {
                    munmap(ptr, size);
                    return Err("mprotect(RX) failed for JIT buffer".into());
                }
                Ok((ptr as *mut u8, size))
            }
        }

        pub fn free_exec(ptr: *mut u8, size: usize) {
            unsafe {
                munmap(ptr as *mut c_void, size);
            }
        }
    }

    #[cfg(windows)]
    mod os_mem {
        use std::ffi::c_void;
        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        const MEM_RELEASE: u32 = 0x8000;
        const PAGE_READWRITE: u32 = 0x04;
        const PAGE_EXECUTE_READ: u32 = 0x20;

        #[link(name = "kernel32")]
        extern "system" {
            fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
            fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old_protect: *mut u32) -> i32;
            fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
        }

        pub fn alloc_exec(code: &[u8]) -> Result<(*mut u8, usize), String> {
            let size = code.len().max(1).next_multiple_of(4096);
            unsafe {
                let ptr = VirtualAlloc(std::ptr::null_mut(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if ptr.is_null() {
                    return Err("VirtualAlloc(RW) failed for JIT buffer".into());
                }
                std::ptr::copy_nonoverlapping(code.as_ptr(), ptr as *mut u8, code.len());
                let mut old = 0u32;
                if VirtualProtect(ptr, size, PAGE_EXECUTE_READ, &mut old) == 0 {
                    VirtualFree(ptr, 0, MEM_RELEASE);
                    return Err("VirtualProtect(RX) failed for JIT buffer".into());
                }
                Ok((ptr as *mut u8, size))
            }
        }

        pub fn free_exec(ptr: *mut u8, _size: usize) {
            unsafe {
                VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE);
            }
        }
    }

    type BlockFn = extern "C" fn(*mut JitCpu, *mut c_void, *const JitCallbacks) -> u64;

    struct CompiledBlock {
        ptr: *mut u8,
        size: usize,
        func: BlockFn,
    }

    impl Drop for CompiledBlock {
        fn drop(&mut self) {
            os_mem::free_exec(self.ptr, self.size);
        }
    }

    impl CompiledBlock {
        fn from_bytes(code: &[u8]) -> Result<Self, String> {
            let (ptr, size) = os_mem::alloc_exec(code)?;
            let func: BlockFn = unsafe { std::mem::transmute(ptr) };
            Ok(Self { ptr, size, func })
        }
    }

    // --- Minimal x86-64 machine-code assembler ---

    const RAX: u8 = 0;
    const RCX: u8 = 1;
    const RDX: u8 = 2;
    const RBX: u8 = 3;
    #[cfg(not(windows))]
    const RSI: u8 = 6;
    #[cfg(not(windows))]
    const RDI: u8 = 7;
    #[cfg(windows)]
    const R8: u8 = 8;
    #[cfg(windows)]
    const R9: u8 = 9;
    const R10: u8 = 10;
    const R11: u8 = 11;
    const R12: u8 = 12;
    const R13: u8 = 13;
    const R14: u8 = 14;
    const R15: u8 = 15;

    #[cfg(not(windows))]
    const ARG0: u8 = RDI;
    #[cfg(not(windows))]
    const ARG1: u8 = RSI;
    #[cfg(not(windows))]
    const ARG2: u8 = RDX;
    #[cfg(not(windows))]
    const ARG3: u8 = RCX;

    #[cfg(windows)]
    const ARG0: u8 = RCX;
    #[cfg(windows)]
    const ARG1: u8 = RDX;
    #[cfg(windows)]
    const ARG2: u8 = R8;
    #[cfg(windows)]
    const ARG3: u8 = R9;

    struct X64Asm {
        code: Vec<u8>,
    }

    impl X64Asm {
        fn new() -> Self {
            Self { code: Vec::with_capacity(512) }
        }

        fn emit_u8(&mut self, b: u8) { self.code.push(b); }
        fn emit_i32(&mut self, v: i32) { self.code.extend_from_slice(&v.to_le_bytes()); }
        fn emit_u64(&mut self, v: u64) { self.code.extend_from_slice(&v.to_le_bytes()); }

        fn rex(&mut self, w: bool, r: u8, x: u8, b: u8) {
            let v = 0x40 | ((w as u8) << 3) | (((r >> 3) & 1) << 2) | (((x >> 3) & 1) << 1) | ((b >> 3) & 1);
            self.emit_u8(v);
        }

        fn push_reg(&mut self, r: u8) {
            if r >= 8 { self.emit_u8(0x41); }
            self.emit_u8(0x50 + (r & 7));
        }

        fn pop_reg(&mut self, r: u8) {
            if r >= 8 { self.emit_u8(0x41); }
            self.emit_u8(0x58 + (r & 7));
        }

        fn ret(&mut self) { self.emit_u8(0xC3); }

        /// mov dst, src (64-bit)
        fn mov_rr(&mut self, dst: u8, src: u8) {
            self.rex(true, src, 0, dst);
            self.emit_u8(0x89);
            self.emit_u8(0xC0 | ((src & 7) << 3) | (dst & 7));
        }

        /// mov dst, imm64
        fn mov_ri64(&mut self, dst: u8, imm: u64) {
            self.rex(true, 0, 0, dst);
            self.emit_u8(0xB8 + (dst & 7));
            self.emit_u64(imm);
        }

        /// mov dst, qword ptr [r12 + disp32]
        fn load_cpu_u64(&mut self, dst: u8, disp: i32) {
            self.rex(true, dst, 0, R12);
            self.emit_u8(0x8B);
            self.emit_u8(0x80 | ((dst & 7) << 3) | 4); // mod=10, rm=4 (SIB)
            self.emit_u8(0x24);                         // base=r12, no index
            self.emit_i32(disp);
        }

        /// mov qword ptr [r12 + disp32], src
        fn store_cpu_u64(&mut self, disp: i32, src: u8) {
            self.rex(true, src, 0, R12);
            self.emit_u8(0x89);
            self.emit_u8(0x80 | ((src & 7) << 3) | 4);
            self.emit_u8(0x24);
            self.emit_i32(disp);
        }

        /// mov byte ptr [r12 + disp32], src8
        fn store_cpu_u8(&mut self, disp: i32, src: u8) {
            self.rex(false, src, 0, R12);
            self.emit_u8(0x88);
            self.emit_u8(0x80 | ((src & 7) << 3) | 4);
            self.emit_u8(0x24);
            self.emit_i32(disp);
        }

        /// mov word ptr [r12 + disp32], src16
        fn store_cpu_u16(&mut self, disp: i32, src: u8) {
            self.emit_u8(0x66);
            self.rex(false, src, 0, R12);
            self.emit_u8(0x89);
            self.emit_u8(0x80 | ((src & 7) << 3) | 4);
            self.emit_u8(0x24);
            self.emit_i32(disp);
        }

        /// movzx dst64, byte ptr [r12 + disp32]
        fn load_cpu_u8(&mut self, dst: u8, disp: i32) {
            self.rex(true, dst, 0, R12);
            self.emit_u8(0x0F);
            self.emit_u8(0xB6);
            self.emit_u8(0x80 | ((dst & 7) << 3) | 4);
            self.emit_u8(0x24);
            self.emit_i32(disp);
        }

        fn inc_r64(&mut self, r: u8) {
            self.rex(true, 0, 0, r);
            self.emit_u8(0xFF);
            self.emit_u8(0xC0 | (r & 7));
        }

        fn sub_rsp_i8(&mut self, imm: u8) {
            self.code.extend_from_slice(&[0x48, 0x83, 0xEC, imm]);
        }

        fn add_rsp_i8(&mut self, imm: u8) {
            self.code.extend_from_slice(&[0x48, 0x83, 0xC4, imm]);
        }

        fn xor_r32_self(&mut self, r: u8) {
            self.rex(false, r, 0, r);
            self.emit_u8(0x31);
            self.emit_u8(0xC0 | ((r & 7) << 3) | (r & 7));
        }

        fn xor_r64(&mut self, dst: u8, src: u8) {
            self.rex(true, src, 0, dst);
            self.emit_u8(0x31);
            self.emit_u8(0xC0 | ((src & 7) << 3) | (dst & 7));
        }

        fn or_r64(&mut self, dst: u8, src: u8) {
            self.rex(true, src, 0, dst);
            self.emit_u8(0x09);
            self.emit_u8(0xC0 | ((src & 7) << 3) | (dst & 7));
        }

        fn and_r64(&mut self, dst: u8, src: u8) {
            self.rex(true, src, 0, dst);
            self.emit_u8(0x21);
            self.emit_u8(0xC0 | ((src & 7) << 3) | (dst & 7));
        }

        fn add_r64(&mut self, dst: u8, src: u8) {
            self.rex(true, src, 0, dst);
            self.emit_u8(0x01);
            self.emit_u8(0xC0 | ((src & 7) << 3) | (dst & 7));
        }

        fn sub_r64(&mut self, dst: u8, src: u8) {
            self.rex(true, src, 0, dst);
            self.emit_u8(0x29);
            self.emit_u8(0xC0 | ((src & 7) << 3) | (dst & 7));
        }

        fn imul_r64(&mut self, dst: u8, src: u8) {
            self.rex(true, dst, 0, src);
            self.emit_u8(0x0F);
            self.emit_u8(0xAF);
            self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
        }

        fn cmp_r64(&mut self, a: u8, b: u8) {
            self.rex(true, b, 0, a);
            self.emit_u8(0x39);
            self.emit_u8(0xC0 | ((b & 7) << 3) | (a & 7));
        }

        fn test_r8_self(&mut self, r: u8) {
            self.rex(false, r, 0, r);
            self.emit_u8(0x84);
            self.emit_u8(0xC0 | ((r & 7) << 3) | (r & 7));
        }

        /// mov r32, r32 (zero-extends into 64-bit)
        fn zext_u32(&mut self, r: u8) {
            self.rex(false, r, 0, r);
            self.emit_u8(0x89);
            self.emit_u8(0xC0 | ((r & 7) << 3) | (r & 7));
        }

        /// call qword ptr [r14 + disp8]
        fn call_cb(&mut self, disp: u8) {
            self.code.extend_from_slice(&[0x41, 0xFF, 0x56, disp]);
        }

        /// jmp rel32, returns patch offset of disp32
        fn jmp_placeholder(&mut self) -> usize {
            self.emit_u8(0xE9);
            let patch = self.code.len();
            self.emit_i32(0);
            patch
        }

        /// jz rel32 (0x0F 0x84)
        fn jz_placeholder(&mut self) -> usize {
            self.code.extend_from_slice(&[0x0F, 0x84]);
            let patch = self.code.len();
            self.emit_i32(0);
            patch
        }

        /// jnz rel32 (0x0F 0x85)
        fn jnz_placeholder(&mut self) -> usize {
            self.code.extend_from_slice(&[0x0F, 0x85]);
            let patch = self.code.len();
            self.emit_i32(0);
            patch
        }

        /// jae rel32 (unsigned >=, 0x0F 0x83)
        fn jae_placeholder(&mut self) -> usize {
            self.code.extend_from_slice(&[0x0F, 0x83]);
            let patch = self.code.len();
            self.emit_i32(0);
            patch
        }

        fn patch_here(&mut self, patch_off: usize) {
            let target = self.code.len() as isize;
            let end_of_disp = (patch_off + 4) as isize;
            let rel = (target - end_of_disp) as i32;
            self.code[patch_off..patch_off + 4].copy_from_slice(&rel.to_le_bytes());
        }
    }

    fn reg_offset(reg: RegId) -> i32 {
        match reg {
            RegId::Guest(i) => OFF_GPR + ((i & 15) as i32) * 8,
            RegId::Temp(i) => OFF_TEMP + ((i & 3) as i32) * 8,
        }
    }

    fn emit_load_operand(a: &mut X64Asm, dst: u8, op: Operand) {
        match op {
            Operand::Reg(r) => a.load_cpu_u64(dst, reg_offset(r)),
            Operand::Imm(v) => a.mov_ri64(dst, v),
        }
    }

    fn emit_write_reg(a: &mut X64Asm, arch: Arch, reg: RegId, width: Width, src: u8) {
        let off = reg_offset(reg);
        match reg {
            RegId::Temp(_) => {
                if width != Width::W64 {
                    a.mov_ri64(R11, width.mask());
                    a.and_r64(src, R11);
                }
                a.store_cpu_u64(off, src);
            }
            RegId::Guest(_) => match (arch, width) {
                (Arch::Arm7Tdmi, _) => {
                    a.zext_u32(src);
                    a.store_cpu_u64(off, src);
                }
                (Arch::X86_64, Width::W64) => {
                    a.store_cpu_u64(off, src);
                }
                (Arch::X86_64, Width::W32) => {
                    a.zext_u32(src);
                    a.store_cpu_u64(off, src);
                }
                (Arch::X86_64, Width::W16) => {
                    a.store_cpu_u16(off, src);
                }
                (Arch::X86_64, Width::W8) => {
                    a.store_cpu_u8(off, src);
                }
            },
        }
    }

    /// Emits jumps to a skip-label when `cond` is FALSE; returns list of patch offsets.
    fn emit_branch_if_false(a: &mut X64Asm, cond: Cond) -> Vec<usize> {
        let mut patches = Vec::new();
        match cond {
            Cond::Al => {}
            Cond::Eq => { a.load_cpu_u8(RAX, OFF_FLAGS_Z); a.test_r8_self(RAX); patches.push(a.jz_placeholder()); }
            Cond::Ne => { a.load_cpu_u8(RAX, OFF_FLAGS_Z); a.test_r8_self(RAX); patches.push(a.jnz_placeholder()); }
            Cond::Cs => { a.load_cpu_u8(RAX, OFF_FLAGS_C); a.test_r8_self(RAX); patches.push(a.jz_placeholder()); }
            Cond::Cc => { a.load_cpu_u8(RAX, OFF_FLAGS_C); a.test_r8_self(RAX); patches.push(a.jnz_placeholder()); }
            Cond::Mi => { a.load_cpu_u8(RAX, OFF_FLAGS_N); a.test_r8_self(RAX); patches.push(a.jz_placeholder()); }
            Cond::Pl => { a.load_cpu_u8(RAX, OFF_FLAGS_N); a.test_r8_self(RAX); patches.push(a.jnz_placeholder()); }
            Cond::Vs => { a.load_cpu_u8(RAX, OFF_FLAGS_V); a.test_r8_self(RAX); patches.push(a.jz_placeholder()); }
            Cond::Vc => { a.load_cpu_u8(RAX, OFF_FLAGS_V); a.test_r8_self(RAX); patches.push(a.jnz_placeholder()); }
            Cond::Hi => {
                // c && !z
                a.load_cpu_u8(RAX, OFF_FLAGS_C); a.test_r8_self(RAX); patches.push(a.jz_placeholder());
                a.load_cpu_u8(RAX, OFF_FLAGS_Z); a.test_r8_self(RAX); patches.push(a.jnz_placeholder());
            }
            Cond::Ls => {
                // !c || z  ->  ((c ^ 1) | z) != 0
                a.load_cpu_u8(RAX, OFF_FLAGS_C);
                a.mov_ri64(RBX, 1);
                a.xor_r64(RAX, RBX);
                a.load_cpu_u8(RBX, OFF_FLAGS_Z);
                a.or_r64(RAX, RBX);
                a.test_r8_self(RAX);
                patches.push(a.jz_placeholder());
            }
            Cond::Ge => {
                // n == v -> (n ^ v) == 0
                a.load_cpu_u8(RAX, OFF_FLAGS_N);
                a.load_cpu_u8(RBX, OFF_FLAGS_V);
                a.xor_r64(RAX, RBX);
                a.test_r8_self(RAX);
                patches.push(a.jnz_placeholder());
            }
            Cond::Lt => {
                // n != v -> (n ^ v) != 0
                a.load_cpu_u8(RAX, OFF_FLAGS_N);
                a.load_cpu_u8(RBX, OFF_FLAGS_V);
                a.xor_r64(RAX, RBX);
                a.test_r8_self(RAX);
                patches.push(a.jz_placeholder());
            }
            Cond::Gt => {
                // !z && (n == v) -> ((n ^ v) | z) == 0
                a.load_cpu_u8(RAX, OFF_FLAGS_N);
                a.load_cpu_u8(RBX, OFF_FLAGS_V);
                a.xor_r64(RAX, RBX);
                a.load_cpu_u8(RBX, OFF_FLAGS_Z);
                a.or_r64(RAX, RBX);
                a.test_r8_self(RAX);
                patches.push(a.jnz_placeholder());
            }
            Cond::Le => {
                // z || (n != v) -> ((n ^ v) | z) != 0
                a.load_cpu_u8(RAX, OFF_FLAGS_N);
                a.load_cpu_u8(RBX, OFF_FLAGS_V);
                a.xor_r64(RAX, RBX);
                a.load_cpu_u8(RBX, OFF_FLAGS_Z);
                a.or_r64(RAX, RBX);
                a.test_r8_self(RAX);
                patches.push(a.jz_placeholder());
            }
        }
        patches
    }

    /// Calls `alu_op(cpu=r12, packed, lhs, rhs) -> rax`.
    fn emit_call_alu(a: &mut X64Asm, op: AluOp, width: Width, set_flags: bool, lhs: Operand, rhs: Operand) {
        let packed = pack_alu(op, width, set_flags);
        emit_load_operand(a, R10, lhs);
        emit_load_operand(a, R11, rhs);
        a.mov_ri64(RBX, packed);
        a.mov_rr(ARG0, R12);
        a.mov_rr(ARG1, RBX);
        a.mov_rr(ARG2, R10);
        a.mov_rr(ARG3, R11);
        a.call_cb(CB_ALU);
    }

    fn emit_call_bus(a: &mut X64Asm, cb_off: u8, arg2_reg: u8, arg3_reg: u8) {
        // Safely stage arg2/arg3 via caller/saved regs before writing ARG0..ARG3.
        a.mov_rr(R10, arg2_reg);
        if arg3_reg != R11 {
            a.mov_rr(R11, arg3_reg);
        }
        a.mov_rr(ARG0, R13);
        a.mov_rr(ARG1, R12);
        a.mov_rr(ARG2, R10);
        a.mov_rr(ARG3, R11);
        a.call_cb(cb_off);
    }

    fn compile_block(arch: Arch, block: &IrBlock) -> Result<CompiledBlock, String> {
        let mut a = X64Asm::new();
        let mut epilogue_jumps = Vec::new();

        // Prologue (RSP % 16 == 8 on entry -> push 5 regs (40B) -> RSP % 16 == 0 -> sub 48 -> aligned + shadow space)
        a.push_reg(RBX);
        a.push_reg(R12);
        a.push_reg(R13);
        a.push_reg(R14);
        a.push_reg(R15);
        a.sub_rsp_i8(48);

        // Pin args into callee-saved regs (SysV: rdi,rsi,rdx | Win64: rcx,rdx,r8)
        #[cfg(not(windows))]
        {
            a.mov_rr(R12, RDI); // cpu
            a.mov_rr(R13, RSI); // bus
            a.mov_rr(R14, RDX); // cbs
        }
        #[cfg(windows)]
        {
            a.mov_rr(R12, RCX); // cpu
            a.mov_rr(R13, RDX); // bus
            a.mov_rr(R14, R8);  // cbs
        }
        a.xor_r32_self(R15); // block_steps = 0

        let mut fell_through = true;

        for gi in &block.guest_insns {
            // Check halted first so a halting instruction's pc is preserved.
            a.load_cpu_u8(RAX, OFF_HALTED);
            a.test_r8_self(RAX);
            epilogue_jumps.push(a.jnz_placeholder());

            // Canonical stop PC: point cpu.pc to this instruction before the
            // max_steps check so hitting max_steps mid-block leaves cpu.pc at
            // the next unexecuted instruction (matching Interpreter & AOT C11).
            a.mov_ri64(RAX, gi.addr);
            a.store_cpu_u64(OFF_PC, RAX);

            a.load_cpu_u64(RAX, OFF_STEPS);
            a.load_cpu_u64(RBX, OFF_MAX_STEPS);
            a.cmp_r64(RAX, RBX);
            epilogue_jumps.push(a.jae_placeholder());

            a.inc_r64(RAX);
            a.store_cpu_u64(OFF_STEPS, RAX);
            a.inc_r64(R15);

            let ops = &block.ops[gi.ir_start..gi.ir_start + gi.ir_len];
            let mut idx = 0usize;
            while idx < ops.len() {
                let op = &ops[idx];
                idx += 1;
                match op {
                    IrOp::CondGuard { cond, skip_ops } => {
                        let skip_patches = emit_branch_if_false(&mut a, *cond);
                        let end = (idx + *skip_ops).min(ops.len());
                        while idx < end {
                            let stop = emit_ir_op(&mut a, arch, gi.addr, &ops[idx], &mut epilogue_jumps);
                            if stop && *cond == Cond::Al {
                                fell_through = false;
                            }
                            idx += 1;
                        }
                        for p in skip_patches {
                            a.patch_here(p);
                        }
                    }
                    other => {
                        let stop = emit_ir_op(&mut a, arch, gi.addr, other, &mut epilogue_jumps);
                        if stop {
                            fell_through = false;
                        }
                    }
                }
            }
        }

        if fell_through {
            a.mov_ri64(RAX, block.end_addr);
            a.store_cpu_u64(OFF_PC, RAX);
        }

        for p in epilogue_jumps {
            a.patch_here(p);
        }

        // Epilogue
        a.mov_rr(RAX, R15);
        a.add_rsp_i8(48);
        a.pop_reg(R15);
        a.pop_reg(R14);
        a.pop_reg(R13);
        a.pop_reg(R12);
        a.pop_reg(RBX);
        a.ret();

        CompiledBlock::from_bytes(&a.code)
    }

    fn emit_ir_op(
        a: &mut X64Asm,
        arch: Arch,
        insn_addr: u64,
        op: &IrOp,
        epilogue_jumps: &mut Vec<usize>,
    ) -> bool {
        match op {
            IrOp::MovImm { dst, width, val } => {
                a.mov_ri64(RAX, *val);
                emit_write_reg(a, arch, *dst, *width, RAX);
                false
            }
            IrOp::MovReg { dst, width, src, set_flags } => {
                if *set_flags {
                    emit_call_alu(a, AluOp::Orr, *width, true, Operand::Imm(0), Operand::Reg(*src));
                    emit_write_reg(a, arch, *dst, *width, RAX);
                } else {
                    a.load_cpu_u64(RAX, reg_offset(*src));
                    emit_write_reg(a, arch, *dst, *width, RAX);
                }
                false
            }
            IrOp::Alu { op: alu, width, dst, lhs, rhs, set_flags } => {
                let can_inline = !*set_flags
                    && matches!(width, Width::W32 | Width::W64)
                    && matches!(alu, AluOp::Add | AluOp::Sub | AluOp::And | AluOp::Orr | AluOp::Xor | AluOp::Mul);
                if can_inline {
                    emit_load_operand(a, RAX, *lhs);
                    emit_load_operand(a, RBX, *rhs);
                    match alu {
                        AluOp::Add => a.add_r64(RAX, RBX),
                        AluOp::Sub => a.sub_r64(RAX, RBX),
                        AluOp::And => a.and_r64(RAX, RBX),
                        AluOp::Orr => a.or_r64(RAX, RBX),
                        AluOp::Xor => a.xor_r64(RAX, RBX),
                        AluOp::Mul => a.imul_r64(RAX, RBX),
                        _ => unreachable!(),
                    }
                    emit_write_reg(a, arch, *dst, *width, RAX);
                } else {
                    emit_call_alu(a, *alu, *width, *set_flags, *lhs, *rhs);
                    if !matches!(alu, AluOp::Cmp | AluOp::Tst | AluOp::Teq) {
                        emit_write_reg(a, arch, *dst, *width, RAX);
                    }
                }
                false
            }
            IrOp::Load { dst, addr, width, signed } => {
                a.load_cpu_u64(RAX, reg_offset(*addr));
                a.mov_ri64(RBX, width.bits() as u64);
                emit_call_bus(a, CB_READ, RAX, RBX);
                if *signed {
                    // Sign-extend inline via shifts or keep exact width parity with ur-runtime
                    match width {
                        Width::W8 => {
                            a.code.extend_from_slice(&[0x48, 0x0F, 0xBE, 0xC0]); // movsx rax, al
                        }
                        Width::W16 if arch == Arch::Arm7Tdmi => {
                            // Odd-address LDRSH acts as LDRSB on ARM7TDMI (addr is still unmodified).
                            a.load_cpu_u64(RBX, reg_offset(*addr));
                            a.mov_ri64(R11, 1);
                            a.and_r64(RBX, R11);
                            a.test_r8_self(RBX);
                            let jz_even = a.jz_placeholder();
                            a.code.extend_from_slice(&[0x48, 0x0F, 0xBE, 0xC0]); // movsx rax, al
                            let jmp_done = a.jmp_placeholder();
                            a.patch_here(jz_even);
                            a.code.extend_from_slice(&[0x48, 0x0F, 0xBF, 0xC0]); // movsx rax, ax
                            a.patch_here(jmp_done);
                        }
                        Width::W16 => {
                            a.code.extend_from_slice(&[0x48, 0x0F, 0xBF, 0xC0]); // movsx rax, ax
                        }
                        Width::W32 => {
                            a.code.extend_from_slice(&[0x48, 0x63, 0xC0]); // movsxd rax, eax
                        }
                        Width::W64 => {}
                    }
                    emit_write_reg(a, arch, *dst, Width::W64, RAX);
                } else {
                    let write_w = if arch == Arch::Arm7Tdmi { Width::W32 } else { *width };
                    emit_write_reg(a, arch, *dst, write_w, RAX);
                }
                false
            }
            IrOp::Store { addr, src, width } => {
                a.load_cpu_u64(RAX, reg_offset(*addr));
                emit_load_operand(a, RBX, *src);
                let cb = match width {
                    Width::W8 => CB_WRITE8,
                    Width::W16 => CB_WRITE16,
                    Width::W32 => CB_WRITE32,
                    Width::W64 => CB_WRITE64,
                };
                emit_call_bus(a, cb, RAX, RBX);
                false
            }
            IrOp::CondGuard { .. } => false,
            IrOp::Branch { cond, target, link, link_ret, exchange_thumb, push_ret_stack } => {
                let skip_patches = emit_branch_if_false(a, *cond);
                if *link {
                    a.mov_ri64(RAX, *link_ret);
                    emit_write_reg(a, arch, RegId::Guest(14), Width::W32, RAX);
                }
                if *push_ret_stack {
                    a.load_cpu_u64(RAX, OFF_GPR + 4 * 8);
                    a.mov_ri64(RBX, 8);
                    a.sub_r64(RAX, RBX);
                    a.store_cpu_u64(OFF_GPR + 4 * 8, RAX);
                    a.mov_ri64(RBX, *link_ret);
                    emit_call_bus(a, CB_WRITE64, RAX, RBX);
                }
                match target {
                    BranchTarget::Imm(t) => a.mov_ri64(RAX, *t),
                    BranchTarget::Reg(r) => a.load_cpu_u64(RAX, reg_offset(*r)),
                }
                if *exchange_thumb {
                    a.mov_rr(RBX, RAX);
                    a.mov_ri64(R10, 1);
                    a.and_r64(RBX, R10);
                    a.store_cpu_u8(OFF_THUMB, RBX);
                    a.mov_ri64(R10, !1u64);
                    a.and_r64(RAX, R10);
                }
                a.store_cpu_u64(OFF_PC, RAX);
                epilogue_jumps.push(a.jmp_placeholder());
                for p in skip_patches {
                    a.patch_here(p);
                }
                *cond == Cond::Al
            }
            IrOp::Syscall { id_source, ret_addr } => {
                match id_source {
                    SyscallSource::Imm(v) => a.mov_ri64(RAX, *v as u64),
                    SyscallSource::Reg(r) => a.load_cpu_u64(RAX, reg_offset(*r)),
                }
                // max_frames is stashed in RBX by reading from a fixed temp? Use cpu.temp[3] or store in call wrapper.
                // Better: pass max_frames through temp? Even simpler: keep max_frames in a static thread-local!
                let mf = JIT_MAX_FRAMES.with(|c| c.get());
                a.mov_ri64(RBX, mf as u64);
                emit_call_bus(a, CB_SYSCALL, RAX, RBX);
                a.mov_ri64(RAX, *ret_addr);
                a.store_cpu_u64(OFF_PC, RAX);
                epilogue_jumps.push(a.jmp_placeholder());
                true
            }
            IrOp::ReadPsr { dst, spsr } => {
                a.mov_ri64(R10, 0);
                a.mov_ri64(R11, *spsr as u64);
                a.mov_rr(ARG0, R12);
                a.mov_rr(ARG1, R10);
                a.mov_rr(ARG2, R11);
                a.mov_rr(ARG3, R10);
                a.call_cb(CB_PSR);
                emit_write_reg(a, arch, *dst, Width::W32, RAX);
                false
            }
            IrOp::WritePsr { spsr, field_mask, src } => {
                emit_load_operand(a, R11, *src);
                a.mov_ri64(R10, 1);
                a.mov_ri64(RBX, (*spsr as u64) | ((*field_mask as u64) << 8));
                a.mov_rr(ARG0, R12);
                a.mov_rr(ARG1, R10);
                a.mov_rr(ARG2, RBX);
                a.mov_rr(ARG3, R11);
                a.call_cb(CB_PSR);
                false
            }
            IrOp::Halt { .. } => {
                a.mov_ri64(RAX, 1);
                a.store_cpu_u8(OFF_HALTED, RAX);
                epilogue_jumps.push(a.jmp_placeholder());
                true
            }
            IrOp::Unimplemented { addr, .. } => {
                a.mov_ri64(RAX, *addr);
                a.mov_ri64(RBX, insn_addr);
                emit_call_bus(a, CB_UNIMPL, RAX, RBX);
                epilogue_jumps.push(a.jmp_placeholder());
                true
            }
        }
    }

    thread_local! {
        static JIT_MAX_FRAMES: std::cell::Cell<u32> = const { std::cell::Cell::new(2) };
    }

    pub fn jit_self_check() -> Result<String, String> {
        let mut a = X64Asm::new();
        a.mov_ri64(RAX, 0x1337u64);
        a.ret();
        let blk = CompiledBlock::from_bytes(&a.code)?;
        let mut cpu = JitCpu::new(Arch::X86_64, 0, 1);
        let got = (blk.func)(&mut cpu, ptr::null_mut(), &CALLBACKS);
        if got == 0x1337 {
            Ok("native x86-64 W^X JIT self-check OK (0x1337)".into())
        } else {
            Err(format!("JIT self-check returned unexpected value 0x{got:x}"))
        }
    }

    pub fn run_target_jit(
        target: &LoadedTarget,
        cfg: &RunConfig,
    ) -> Result<(RunReport, Option<Framebuffer>), String> {
        let ep_bytes = target
            .entrypoint_bytes()
            .ok_or_else(|| "target has no executable entrypoint bytes".to_string())?;
        JIT_MAX_FRAMES.with(|c| c.set(cfg.max_frames));

        if target.gba.is_some() {
            return run_gba_jit(target, ep_bytes.to_vec(), cfg);
        }
        if let Some(elf) = &target.elf {
            let abi = resolve_abi(target, cfg.abi_override.as_deref());
            return run_elf_jit(target, elf, ep_bytes, abi, cfg);
        }
        if target.kind == TargetKind::PeExecutable {
            return Err("Win32 PE/COFF inspection works, but runtime execution is not in v0.2.1 yet".into());
        }
        Err(format!("cannot JIT-execute target kind '{}'", target.kind.as_str()))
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

    fn top_hot_blocks(hits: &BTreeMap<u64, u64>, limit: usize) -> Vec<(u64, u64)> {
        let mut v: Vec<(u64, u64)> = hits.iter().map(|(&pc, &c)| (pc, c)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(limit);
        v
    }

    fn run_gba_jit(
        target: &LoadedTarget,
        rom: Vec<u8>,
        cfg: &RunConfig,
    ) -> Result<(RunReport, Option<Framebuffer>), String> {
        let mut gba = GbaPlatform::new_with_test_traps(rom, cfg.enable_test_trap_mmio);
        let mut cpu = JitCpu::new(Arch::Arm7Tdmi, ROM_BASE, cfg.max_steps);
        cpu.gpr[13] = 0x0300_7F00;
        let mut cache: BTreeMap<(u64, bool), CompiledBlock> = BTreeMap::new();
        let mut block_hits: BTreeMap<u64, u64> = BTreeMap::new();
        let mut trace = Vec::new();
        let mut unimpl_ops = 0usize;

        while cpu.halted == 0 && cpu.steps < cfg.max_steps {
            if cpu.pc == BIOS_IRQ_RET || (cpu.cpsr_irq_disable == 0 && gba.has_pending_irq()) {
                let mut st = cpu.to_cpu_state();
                gba_step_irq_hook(&mut gba, &mut st);
                cpu.sync_from_cpu_state(&st);
                if cpu.halted != 0 {
                    break;
                }
            }
            let key = (cpu.pc, cpu.thumb != 0);
            if !cache.contains_key(&key) {
                let block = {
                    let read = |a: u64| gba.read_byte_pure(a);
                    lift_block(Arch::Arm7Tdmi, &read, cpu.pc, cpu.thumb != 0, 64)
                };
                if trace.len() < cfg.trace_limit {
                    for gi in &block.guest_insns {
                        if trace.len() >= cfg.trace_limit { break; }
                        trace.push(TraceEntry { step: cpu.steps, pc: gi.addr, disasm: gi.disasm.clone() });
                    }
                }
                unimpl_ops += block.unimplemented_count;
                let compiled = compile_block(Arch::Arm7Tdmi, &block)?;
                cache.insert(key, compiled);
            }
            *block_hits.entry(cpu.pc).or_insert(0) += 1;
            let trap_before = gba.traps.len();
            let blk = cache.get(&key).expect("compiled block present");
            let executed = (blk.func)(&mut cpu, (&mut gba as *mut GbaPlatform) as *mut c_void, &CALLBACKS);
            gba.tick(executed);
            if cfg.strict && gba.traps.len() > trap_before {
                cpu.halted = 1;
                cpu.halt_kind = 3;
            }
        }

        let fb = gba.render_framebuffer();
        let fb_sum = Some(FramebufferSummary {
            width: fb.width,
            height: fb.height,
            sha256: fb.sha256_hex(),
            non_black_pixels: fb.non_black_pixel_count(),
            unique_colors: fb.unique_color_count(),
        });
        let exit_code = if cpu.has_exit_code != 0 { Some(cpu.exit_code) } else { None };
        let halt_reason = format_jit_halt_reason(&cpu, cfg);
        let st = cpu.to_cpu_state();
        let gaps = gba.finalize_gaps(&[]);
        Ok((
            RunReport {
                target_kind: target.kind.as_str().to_string(),
                source_path: target.source_path.clone(),
                arch: Arch::Arm7Tdmi.as_str().to_string(),
                abi: "gba-arm7tdmi".to_string(),
                steps_executed: cpu.steps,
                frames_rendered: gba.frames_presented,
                vblank_frames: gba.vblank_frames,
                vblank_intr_wait_calls: gba.frames_presented,
                first_visible_frame: None,
                frame_checkpoints: Vec::new(),
                stop_analysis: None,
                blocks_lifted: cache.len(),
                unimplemented_ops: unimpl_ops,
                exit_code,
                halt_reason,
                stdout: String::new(),
                final_regs: st.snapshot_regs(),
                ram_sha256: gba.ram_sha256_hex(),
                framebuffer: fb_sum,
                audio: Some(gba.audio_summary()),
                trace,
                tail_trace: Vec::new(),
                hot_blocks: top_hot_blocks(&block_hits, 8),
                events: gba.events.into_values().collect(),
                gaps,
                traps: gba.traps,
            },
            Some(fb),
        ))
    }

    fn format_jit_halt_reason(cpu: &JitCpu, cfg: &RunConfig) -> String {
        if cpu.halted == 0 {
            return format!("reached max_steps ({})", cfg.max_steps);
        }
        match cpu.halt_kind {
            1 => format!("reached max_frames ({})", cfg.max_frames),
            2 => "SoftReset (SWI 0x00)".into(),
            3 => "strict mode aborted on shim trap".into(),
            4 => format!("unimplemented opcode at 0x{:x}", cpu.pc),
            5 => format!("linux sys_exit({})", cpu.exit_code as u64),
            6 => format!("orbis sys_exit({})", cpu.exit_code as u64),
            _ => "halted".into(),
        }
    }

    fn run_elf_jit(
        target: &LoadedTarget,
        elf: &ur_core::formats::elf::Elf64Info,
        bytes: &[u8],
        abi: AbiMode,
        cfg: &RunConfig,
    ) -> Result<(RunReport, Option<Framebuffer>), String> {
        let mut plat = PosixOrbisPlatform::new(elf, bytes, abi);
        let mut cpu = JitCpu::new(Arch::X86_64, elf.entry_addr, cfg.max_steps);
        cpu.gpr[4] = INITIAL_RSP;
        let mut cache: BTreeMap<(u64, bool), CompiledBlock> = BTreeMap::new();
        let mut block_hits: BTreeMap<u64, u64> = BTreeMap::new();
        let mut trace = Vec::new();
        let mut unimpl_ops = 0usize;

        while cpu.halted == 0 && cpu.steps < cfg.max_steps {
            let key = (cpu.pc, false);
            if !cache.contains_key(&key) {
                let block = {
                    let read = |a: u64| plat.read_byte_pure(a);
                    lift_block(Arch::X86_64, &read, cpu.pc, false, 64)
                };
                if trace.len() < cfg.trace_limit {
                    for gi in &block.guest_insns {
                        if trace.len() >= cfg.trace_limit { break; }
                        trace.push(TraceEntry { step: cpu.steps, pc: gi.addr, disasm: gi.disasm.clone() });
                    }
                }
                unimpl_ops += block.unimplemented_count;
                let compiled = compile_block(Arch::X86_64, &block)?;
                cache.insert(key, compiled);
            }
            *block_hits.entry(cpu.pc).or_insert(0) += 1;
            let trap_before = plat.traps.len();
            let blk = cache.get(&key).expect("compiled block present");
            let _ = (blk.func)(&mut cpu, (&mut plat as *mut PosixOrbisPlatform) as *mut c_void, &CALLBACKS);
            if cfg.strict && plat.traps.len() > trap_before {
                cpu.halted = 1;
                cpu.halt_kind = 3;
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
        let exit_code = if cpu.has_exit_code != 0 { Some(cpu.exit_code) } else { None };
        let halt_reason = format_jit_halt_reason(&cpu, cfg);
        let st = cpu.to_cpu_state();
        Ok((
            RunReport {
                target_kind: target.kind.as_str().to_string(),
                source_path: target.source_path.clone(),
                arch: Arch::X86_64.as_str().to_string(),
                abi: abi.as_str().to_string(),
                steps_executed: cpu.steps,
                frames_rendered,
                vblank_frames: 0,
                vblank_intr_wait_calls: 0,
                first_visible_frame: None,
                frame_checkpoints: Vec::new(),
                stop_analysis: None,
                blocks_lifted: cache.len(),
                unimplemented_ops: unimpl_ops,
                exit_code,
                halt_reason,
                stdout: plat.stdout_lossy(),
                final_regs: st.snapshot_regs(),
                ram_sha256: plat.ram_sha256_hex(),
                framebuffer: fb_sum,
                audio: None,
                trace,
                tail_trace: Vec::new(),
                hot_blocks: top_hot_blocks(&block_hits, 8),
                events: plat.events.into_values().collect(),
                gaps: Vec::new(),
                traps: plat.traps,
            },
            plat.framebuffer,
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::collections::BTreeSet;
        use ur_core::fixtures::*;
        use ur_runtime::run_target;

        #[test]
        fn jit_cpu_offsets_match() {
            assert_eq!(std::mem::offset_of!(JitCpu, gpr), OFF_GPR as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, temp), OFF_TEMP as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, pc), OFF_PC as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, steps), OFF_STEPS as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, max_steps), OFF_MAX_STEPS as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, flags_z), OFF_FLAGS_Z as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, flags_n), OFF_FLAGS_N as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, flags_v), OFF_FLAGS_V as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, flags_c), OFF_FLAGS_C as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, thumb), OFF_THUMB as usize);
            assert_eq!(std::mem::offset_of!(JitCpu, halted), OFF_HALTED as usize);
        }

        #[test]
        fn jit_self_check_passes() {
            let msg = jit_self_check().expect("JIT self-check must succeed");
            assert!(msg.contains("0x1337"));
        }

        #[test]
        fn jit_matches_interpreter_on_all_four_fixtures() {
            let cases = vec![
                ("mode3", load_demo_mode3_gba().unwrap()),
                ("trap", load_demo_trap_gba().unwrap()),
                ("crt0_thumb", load_demo_crt0_thumb_gba().unwrap()),
                ("pkg", load_demo_homebrew_pkg().unwrap()),
                ("folder", load_demo_folder().unwrap()),
            ];
            for (name, target) in cases {
                let cfg = RunConfig::default();
                let (interp, _) = run_target(&target, &cfg).unwrap();
                let (jit, _) = run_target_jit(&target, &cfg).unwrap();
                assert_eq!(interp.exit_code, jit.exit_code, "exit_code mismatch on {name}");
                assert_eq!(interp.stdout, jit.stdout, "stdout mismatch on {name}");
                assert_eq!(
                    interp.framebuffer.as_ref().map(|f| &f.sha256),
                    jit.framebuffer.as_ref().map(|f| &f.sha256),
                    "fb sha mismatch on {name}"
                );
                let t_i: BTreeSet<_> = interp.traps.iter().map(|t| (t.kind.as_str(), t.address_or_id)).collect();
                let t_j: BTreeSet<_> = jit.traps.iter().map(|t| (t.kind.as_str(), t.address_or_id)).collect();
                assert_eq!(t_i, t_j, "traps mismatch on {name}");
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub use imp::{jit_self_check, run_target_jit};

#[cfg(not(target_arch = "x86_64"))]
pub fn jit_self_check() -> Result<String, String> {
    Err("built-in native x86-64 JIT requires an x86-64 host CPU".into())
}

#[cfg(not(target_arch = "x86_64"))]
pub fn run_target_jit(
    _target: &ur_core::formats::detect::LoadedTarget,
    _cfg: &ur_runtime::RunConfig,
) -> Result<(ur_runtime::RunReport, Option<ur_core::image::Framebuffer>), String> {
    Err("built-in native x86-64 JIT requires an x86-64 host CPU".into())
}
