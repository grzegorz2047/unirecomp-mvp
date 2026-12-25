//! x86-64 machine-code lifter into UniIR (with REX, ModR/M, SIB, RIP-relative addressing).

use ur_ir::{
    AluOp, BranchTarget, Cond, GuestInsn, IrBlock, IrOp, Operand, RegId, SyscallSource, Width,
};

const T0: RegId = RegId::Temp(0);
const T1: RegId = RegId::Temp(1);
const T2: RegId = RegId::Temp(2);
const RAX: RegId = RegId::Guest(0);
const RSP: RegId = RegId::Guest(4);

struct Cursor<'a> {
    read_byte: &'a dyn Fn(u64) -> Option<u8>,
    base: u64,
    pos: usize,
    bytes: Vec<u8>,
}

impl<'a> Cursor<'a> {
    fn new(read_byte: &'a dyn Fn(u64) -> Option<u8>, base: u64) -> Self {
        Self { read_byte, base, pos: 0, bytes: Vec::new() }
    }

    fn u8(&mut self) -> Option<u8> {
        let b = (self.read_byte)(self.base.wrapping_add(self.pos as u64))?;
        self.pos += 1;
        self.bytes.push(b);
        Some(b)
    }

    fn i8(&mut self) -> Option<i8> {
        Some(self.u8()? as i8)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.u8()?, self.u8()?]))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes([self.u8()?, self.u8()?, self.u8()?, self.u8()?]))
    }

    fn i32(&mut self) -> Option<i32> {
        Some(self.u32()? as i32)
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes([
            self.u8()?, self.u8()?, self.u8()?, self.u8()?,
            self.u8()?, self.u8()?, self.u8()?, self.u8()?,
        ]))
    }
}

pub fn lift_x86_64_block(
    read_byte: &dyn Fn(u64) -> Option<u8>,
    start_addr: u64,
    max_insns: usize,
) -> IrBlock {
    let mut ops = Vec::new();
    let mut guest_insns = Vec::new();
    let mut unimplemented_count = 0usize;
    let mut pc = start_addr;

    for _ in 0..max_insns {
        let ir_start = ops.len();
        let mut cur = Cursor::new(read_byte, pc);
        let (disasm, ends_block, is_unimpl) = lift_one(&mut cur, pc, &mut ops);
        if cur.bytes.is_empty() {
            if !is_unimpl {
                unimplemented_count += 1;
            }
            guest_insns.push(GuestInsn {
                addr: pc,
                bytes: Vec::new(),
                disasm,
                ir_start,
                ir_len: ops.len() - ir_start,
            });
            break;
        }
        let next_pc = pc.wrapping_add(cur.bytes.len() as u64);
        if is_unimpl {
            unimplemented_count += 1;
        }
        guest_insns.push(GuestInsn {
            addr: pc,
            bytes: cur.bytes,
            disasm,
            ir_start,
            ir_len: ops.len() - ir_start,
        });
        pc = next_pc;
        if ends_block {
            break;
        }
    }

    IrBlock {
        start_addr,
        end_addr: pc,
        thumb: false,
        guest_insns,
        ops,
        unimplemented_count,
    }
}

#[derive(Debug, Clone, Copy)]
struct Rex {
    w: bool,
    r: u8,
    x: u8,
    b: u8,
}

impl Rex {
    const NONE: Rex = Rex { w: false, r: 0, x: 0, b: 0 };
}

enum ModRmTarget {
    Reg(u8),
    Mem {
        /// Effective address stored in `T0`, or `rip_disp` resolved later.
        rip_rel: Option<i32>,
        desc: String,
    },
}

fn decode_modrm(cur: &mut Cursor<'_>, rex: Rex, ops: &mut Vec<IrOp>) -> Option<(u8, ModRmTarget)> {
    let modrm = cur.u8()?;
    let m = (modrm >> 6) & 3;
    let reg = ((modrm >> 3) & 7) | (rex.r << 3);
    let rm_low = modrm & 7;
    if m == 3 {
        return Some((reg, ModRmTarget::Reg(rm_low | (rex.b << 3))));
    }

    if m == 0 && rm_low == 5 {
        let disp = cur.i32()?;
        return Some((
            reg,
            ModRmTarget::Mem {
                rip_rel: Some(disp),
                desc: format!("[rip + {disp:#x}]"),
            },
        ));
    }

    let (base_reg, index_reg, scale, has_base) = if rm_low == 4 {
        let sib = cur.u8()?;
        let s = (sib >> 6) & 3;
        let idx_raw = ((sib >> 3) & 7) | (rex.x << 3);
        let base_raw = sib & 7;
        let base_is_none = m == 0 && base_raw == 5;
        let idx = if idx_raw == 4 { None } else { Some(idx_raw) };
        (base_raw | (rex.b << 3), idx, 1u64 << s, !base_is_none)
    } else {
        (rm_low | (rex.b << 3), None, 1u64, true)
    };

    let disp: i64 = match m {
        0 if !has_base => cur.i32()? as i64,
        0 => 0,
        1 => cur.i8()? as i64,
        _ => cur.i32()? as i64,
    };

    // Build effective address inside T0
    if has_base {
        ops.push(IrOp::MovReg { dst: T0, width: Width::W64, src: RegId::Guest(base_reg), set_flags: false });
    } else {
        ops.push(IrOp::MovImm { dst: T0, width: Width::W64, val: 0 });
    }
    if let Some(idx) = index_reg {
        ops.push(IrOp::Alu {
            op: AluOp::Shl,
            width: Width::W64,
            dst: T1,
            lhs: Operand::Reg(RegId::Guest(idx)),
            rhs: Operand::Imm(scale.trailing_zeros() as u64),
            set_flags: false,
        });
        ops.push(IrOp::Alu {
            op: AluOp::Add,
            width: Width::W64,
            dst: T0,
            lhs: Operand::Reg(T0),
            rhs: Operand::Reg(T1),
            set_flags: false,
        });
    }
    if disp > 0 {
        ops.push(IrOp::Alu {
            op: AluOp::Add,
            width: Width::W64,
            dst: T0,
            lhs: Operand::Reg(T0),
            rhs: Operand::Imm(disp as u64),
            set_flags: false,
        });
    } else if disp < 0 {
        ops.push(IrOp::Alu {
            op: AluOp::Sub,
            width: Width::W64,
            dst: T0,
            lhs: Operand::Reg(T0),
            rhs: Operand::Imm((-disp) as u64),
            set_flags: false,
        });
    }

    let desc = if has_base {
        format!("[r{base_reg} + {disp:#x}]")
    } else {
        format!("[{disp:#x}]")
    };
    Some((reg, ModRmTarget::Mem { rip_rel: None, desc }))
}

fn finalize_rip_rel(cur: &Cursor<'_>, insn_addr: u64, ops: &mut Vec<IrOp>, rip_rel: Option<i32>) {
    if let Some(disp) = rip_rel {
        let next_pc = insn_addr.wrapping_add(cur.bytes.len() as u64);
        let eff = (next_pc as i64).wrapping_add(disp as i64) as u64;
        ops.push(IrOp::MovImm { dst: T0, width: Width::W64, val: eff });
    }
}

fn op_width(rex: Rex, p66: bool) -> Width {
    if rex.w {
        Width::W64
    } else if p66 {
        Width::W16
    } else {
        Width::W32
    }
}

fn alu_from_ext(ext: u8) -> Option<AluOp> {
    match ext & 7 {
        0 => Some(AluOp::Add),
        1 => Some(AluOp::Orr),
        4 => Some(AluOp::And),
        5 => Some(AluOp::Sub),
        6 => Some(AluOp::Xor),
        7 => Some(AluOp::Cmp),
        _ => None,
    }
}

fn lift_one(cur: &mut Cursor<'_>, addr: u64, ops: &mut Vec<IrOp>) -> (String, bool, bool) {
    let mut rex = Rex::NONE;
    let mut p66 = false;
    let mut op = match cur.u8() {
        Some(b) => b,
        None => {
            ops.push(IrOp::Unimplemented { addr, bytes: Vec::new(), reason: "unreadable x86-64 fetch".into() });
            return ("fetch_fault".into(), true, true);
        }
    };

    // Consume legacy operand-size / REX prefixes
    loop {
        if op == 0x66 {
            p66 = true;
            op = match cur.u8() { Some(b) => b, None => return unimpl(cur, addr, ops, "truncated prefix") };
        } else if (0x40..=0x4F).contains(&op) {
            rex = Rex {
                w: (op & 0x08) != 0,
                r: (op >> 2) & 1,
                x: (op >> 1) & 1,
                b: op & 1,
            };
            op = match cur.u8() { Some(b) => b, None => return unimpl(cur, addr, ops, "truncated REX") };
        } else {
            break;
        }
    }

    let width = op_width(rex, p66);

    match op {
        0x90 => ("nop".into(), false, false),
        0xF4 => {
            ops.push(IrOp::Halt { reason: "hlt".into() });
            ("hlt".into(), true, false)
        }
        0xCC => {
            ops.push(IrOp::Halt { reason: "int3".into() });
            ("int3".into(), true, false)
        }
        // PUSH r64 (50+rd)
        0x50..=0x57 => {
            let rd = (op - 0x50) | (rex.b << 3);
            ops.push(IrOp::Alu { op: AluOp::Sub, width: Width::W64, dst: RSP, lhs: Operand::Reg(RSP), rhs: Operand::Imm(8), set_flags: false });
            ops.push(IrOp::Store { addr: RSP, src: Operand::Reg(RegId::Guest(rd)), width: Width::W64 });
            (format!("push r{rd}"), false, false)
        }
        // POP r64 (58+rd)
        0x58..=0x5F => {
            let rd = (op - 0x58) | (rex.b << 3);
            ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: RSP, width: Width::W64, signed: false });
            ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W64, dst: RSP, lhs: Operand::Reg(RSP), rhs: Operand::Imm(8), set_flags: false });
            (format!("pop r{rd}"), false, false)
        }
        // RET
        0xC3 => {
            ops.push(IrOp::Load { dst: T2, addr: RSP, width: Width::W64, signed: false });
            ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W64, dst: RSP, lhs: Operand::Reg(RSP), rhs: Operand::Imm(8), set_flags: false });
            ops.push(IrOp::Branch {
                cond: Cond::Al,
                target: BranchTarget::Reg(T2),
                link: false,
                link_ret: 0,
                exchange_thumb: false,
                push_ret_stack: false,
            });
            ("ret".into(), true, false)
        }
        // CALL rel32
        0xE8 => {
            let rel = match cur.i32() { Some(v) => v, None => return unimpl(cur, addr, ops, "truncated call rel32") };
            let ret_addr = addr.wrapping_add(cur.bytes.len() as u64);
            let target = (ret_addr as i64).wrapping_add(rel as i64) as u64;
            ops.push(IrOp::Branch {
                cond: Cond::Al,
                target: BranchTarget::Imm(target),
                link: false,
                link_ret: ret_addr,
                exchange_thumb: false,
                push_ret_stack: true,
            });
            (format!("call 0x{target:x}"), true, false)
        }
        // JMP rel8 / rel32
        0xEB => {
            let rel = match cur.i8() { Some(v) => v as i64, None => return unimpl(cur, addr, ops, "truncated jmp rel8") };
            let target = (addr.wrapping_add(cur.bytes.len() as u64) as i64).wrapping_add(rel) as u64;
            ops.push(IrOp::Branch { cond: Cond::Al, target: BranchTarget::Imm(target), link: false, link_ret: 0, exchange_thumb: false, push_ret_stack: false });
            (format!("jmp 0x{target:x}"), true, false)
        }
        0xE9 => {
            let rel = match cur.i32() { Some(v) => v as i64, None => return unimpl(cur, addr, ops, "truncated jmp rel32") };
            let target = (addr.wrapping_add(cur.bytes.len() as u64) as i64).wrapping_add(rel) as u64;
            ops.push(IrOp::Branch { cond: Cond::Al, target: BranchTarget::Imm(target), link: false, link_ret: 0, exchange_thumb: false, push_ret_stack: false });
            (format!("jmp 0x{target:x}"), true, false)
        }
        // Jcc rel8
        0x70..=0x7F => {
            let cond = Cond::from_x86(op & 0xF);
            let rel = match cur.i8() { Some(v) => v as i64, None => return unimpl(cur, addr, ops, "truncated jcc rel8") };
            let target = (addr.wrapping_add(cur.bytes.len() as u64) as i64).wrapping_add(rel) as u64;
            ops.push(IrOp::Branch { cond, target: BranchTarget::Imm(target), link: false, link_ret: 0, exchange_thumb: false, push_ret_stack: false });
            (format!("j{} 0x{target:x}", cond.as_str()), true, false)
        }
        // MOV r, imm (B8+rd)
        0xB8..=0xBF => {
            let rd = (op - 0xB8) | (rex.b << 3);
            let val = if rex.w {
                match cur.u64() { Some(v) => v, None => return unimpl(cur, addr, ops, "truncated imm64") }
            } else if p66 {
                match cur.u16() { Some(v) => v as u64, None => return unimpl(cur, addr, ops, "truncated imm16") }
            } else {
                match cur.u32() { Some(v) => v as u64, None => return unimpl(cur, addr, ops, "truncated imm32") }
            };
            ops.push(IrOp::MovImm { dst: RegId::Guest(rd), width, val });
            (format!("mov r{rd}, 0x{val:x}"), false, false)
        }
        // MOV r/m8, imm8 (C6 /0)
        0xC6 => {
            let (ext, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm C6"),
            };
            if (ext & 7) != 0 {
                return unimpl(cur, addr, ops, "unsupported C6 extension");
            }
            let imm = match cur.u8() { Some(v) => v as u64, None => return unimpl(cur, addr, ops, "truncated imm8") };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::MovImm { dst: RegId::Guest(rm), width: Width::W8, val: imm });
                    (format!("mov byte r{rm}, 0x{imm:x}"), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Store { addr: T0, src: Operand::Imm(imm), width: Width::W8 });
                    (format!("mov byte {desc}, 0x{imm:x}"), false, false)
                }
            }
        }
        // MOV r/m, imm32 (C7 /0)
        0xC7 => {
            let (ext, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm C7"),
            };
            if (ext & 7) != 0 {
                return unimpl(cur, addr, ops, "unsupported C7 extension");
            }
            let imm = match cur.i32() { Some(v) => v as i64 as u64, None => return unimpl(cur, addr, ops, "truncated imm32") };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::MovImm { dst: RegId::Guest(rm), width, val: imm & width.mask() });
                    (format!("mov r{rm}, 0x{imm:x}"), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Store { addr: T0, src: Operand::Imm(imm & width.mask()), width });
                    (format!("mov {desc}, 0x{imm:x}"), false, false)
                }
            }
        }
        // MOV r/m8, r8 (88)
        0x88 => {
            let (reg, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm 88"),
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::MovReg { dst: RegId::Guest(rm), width: Width::W8, src: RegId::Guest(reg), set_flags: false });
                    (format!("mov byte r{rm}, r{reg}"), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(reg)), width: Width::W8 });
                    (format!("mov byte {desc}, r{reg}"), false, false)
                }
            }
        }
        // MOV r/m, r (89)
        0x89 => {
            let (reg, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm 89"),
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::MovReg { dst: RegId::Guest(rm), width, src: RegId::Guest(reg), set_flags: false });
                    (format!("mov r{rm}, r{reg}"), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(reg)), width });
                    (format!("mov {desc}, r{reg}"), false, false)
                }
            }
        }
        // MOV r, r/m (8B)
        0x8B => {
            let (reg, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm 8B"),
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::MovReg { dst: RegId::Guest(reg), width, src: RegId::Guest(rm), set_flags: false });
                    (format!("mov r{reg}, r{rm}"), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Load { dst: RegId::Guest(reg), addr: T0, width, signed: false });
                    (format!("mov r{reg}, {desc}"), false, false)
                }
            }
        }
        // LEA r, [mem] (8D)
        0x8D => {
            let (reg, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm 8D"),
            };
            match target {
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::MovReg { dst: RegId::Guest(reg), width, src: T0, set_flags: false });
                    (format!("lea r{reg}, {desc}"), false, false)
                }
                ModRmTarget::Reg(rm) => unimpl(cur, addr, ops, &format!("invalid LEA reg r{rm}")),
            }
        }
        // ALU r/m, r (ADD=01, OR=09, AND=21, SUB=29, XOR=31, CMP=39)
        0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39 => {
            let alu = match op {
                0x01 => AluOp::Add,
                0x09 => AluOp::Orr,
                0x21 => AluOp::And,
                0x29 => AluOp::Sub,
                0x31 => AluOp::Xor,
                _ => AluOp::Cmp,
            };
            let (reg, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm ALU"),
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::Alu {
                        op: alu,
                        width,
                        dst: if alu == AluOp::Cmp { T2 } else { RegId::Guest(rm) },
                        lhs: Operand::Reg(RegId::Guest(rm)),
                        rhs: Operand::Reg(RegId::Guest(reg)),
                        set_flags: true,
                    });
                    (format!("{} r{rm}, r{reg}", alu.as_str()), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Load { dst: T1, addr: T0, width, signed: false });
                    ops.push(IrOp::Alu {
                        op: alu,
                        width,
                        dst: T2,
                        lhs: Operand::Reg(T1),
                        rhs: Operand::Reg(RegId::Guest(reg)),
                        set_flags: true,
                    });
                    if alu != AluOp::Cmp {
                        ops.push(IrOp::Store { addr: T0, src: Operand::Reg(T2), width });
                    }
                    (format!("{} {desc}, r{reg}", alu.as_str()), false, false)
                }
            }
        }
        // ALU r, r/m (ADD=03, SUB=2B, XOR=33, CMP=3B)
        0x03 | 0x2B | 0x33 | 0x3B => {
            let alu = match op {
                0x03 => AluOp::Add,
                0x2B => AluOp::Sub,
                0x33 => AluOp::Xor,
                _ => AluOp::Cmp,
            };
            let (reg, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm ALU r,rm"),
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::Alu {
                        op: alu,
                        width,
                        dst: if alu == AluOp::Cmp { T2 } else { RegId::Guest(reg) },
                        lhs: Operand::Reg(RegId::Guest(reg)),
                        rhs: Operand::Reg(RegId::Guest(rm)),
                        set_flags: true,
                    });
                    (format!("{} r{reg}, r{rm}", alu.as_str()), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Load { dst: T1, addr: T0, width, signed: false });
                    ops.push(IrOp::Alu {
                        op: alu,
                        width,
                        dst: if alu == AluOp::Cmp { T2 } else { RegId::Guest(reg) },
                        lhs: Operand::Reg(RegId::Guest(reg)),
                        rhs: Operand::Reg(T1),
                        set_flags: true,
                    });
                    (format!("{} r{reg}, {desc}", alu.as_str()), false, false)
                }
            }
        }
        // Group 1: 81 /ext imm32, 83 /ext imm8
        0x81 | 0x83 => {
            let (ext, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm 81/83"),
            };
            let alu = match alu_from_ext(ext) {
                Some(a) => a,
                None => return unimpl(cur, addr, ops, &format!("unsupported grp1 ext {ext}")),
            };
            let imm = if op == 0x83 {
                match cur.i8() { Some(v) => v as i64 as u64, None => return unimpl(cur, addr, ops, "truncated imm8") }
            } else {
                match cur.i32() { Some(v) => v as i64 as u64, None => return unimpl(cur, addr, ops, "truncated imm32") }
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::Alu {
                        op: alu,
                        width,
                        dst: if alu == AluOp::Cmp { T2 } else { RegId::Guest(rm) },
                        lhs: Operand::Reg(RegId::Guest(rm)),
                        rhs: Operand::Imm(imm & width.mask()),
                        set_flags: true,
                    });
                    (format!("{} r{rm}, 0x{imm:x}", alu.as_str()), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Load { dst: T1, addr: T0, width, signed: false });
                    ops.push(IrOp::Alu {
                        op: alu,
                        width,
                        dst: T2,
                        lhs: Operand::Reg(T1),
                        rhs: Operand::Imm(imm & width.mask()),
                        set_flags: true,
                    });
                    if alu != AluOp::Cmp {
                        ops.push(IrOp::Store { addr: T0, src: Operand::Reg(T2), width });
                    }
                    (format!("{} {desc}, 0x{imm:x}", alu.as_str()), false, false)
                }
            }
        }
        // TEST r/m, r (85)
        0x85 => {
            let (reg, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm 85"),
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::Alu { op: AluOp::Tst, width, dst: T2, lhs: Operand::Reg(RegId::Guest(rm)), rhs: Operand::Reg(RegId::Guest(reg)), set_flags: true });
                    (format!("test r{rm}, r{reg}"), false, false)
                }
                ModRmTarget::Mem { rip_rel, desc } => {
                    finalize_rip_rel(cur, addr, ops, rip_rel);
                    ops.push(IrOp::Load { dst: T1, addr: T0, width, signed: false });
                    ops.push(IrOp::Alu { op: AluOp::Tst, width, dst: T2, lhs: Operand::Reg(T1), rhs: Operand::Reg(RegId::Guest(reg)), set_flags: true });
                    (format!("test {desc}, r{reg}"), false, false)
                }
            }
        }
        // SHL / SHR / SAR r/m, imm8 (C1 /4,/5,/7) or by 1 (D1 /4,/5,/7)
        0xC1 | 0xD1 => {
            let (ext, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm C1/D1"),
            };
            let alu = match ext & 7 {
                4 => AluOp::Shl,
                5 => AluOp::Shr,
                7 => AluOp::Sar,
                _ => return unimpl(cur, addr, ops, &format!("unsupported shift ext {ext}")),
            };
            let imm = if op == 0xD1 {
                1u64
            } else {
                match cur.u8() { Some(v) => (v & 63) as u64, None => return unimpl(cur, addr, ops, "truncated shift imm8") }
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::Alu { op: alu, width, dst: RegId::Guest(rm), lhs: Operand::Reg(RegId::Guest(rm)), rhs: Operand::Imm(imm), set_flags: true });
                    (format!("{} r{rm}, {imm}", alu.as_str()), false, false)
                }
                ModRmTarget::Mem { .. } => unimpl(cur, addr, ops, "memory shift C1/D1 not implemented"),
            }
        }
        // INC / DEC r/m (FF /0, /1)
        0xFF => {
            let (ext, target) = match decode_modrm(cur, rex, ops) {
                Some(v) => v,
                None => return unimpl(cur, addr, ops, "truncated modrm FF"),
            };
            let alu = match ext & 7 {
                0 => AluOp::Add,
                1 => AluOp::Sub,
                _ => return unimpl(cur, addr, ops, &format!("unsupported FF extension {ext}")),
            };
            match target {
                ModRmTarget::Reg(rm) => {
                    ops.push(IrOp::Alu { op: alu, width, dst: RegId::Guest(rm), lhs: Operand::Reg(RegId::Guest(rm)), rhs: Operand::Imm(1), set_flags: true });
                    (format!("{} r{rm}", if alu == AluOp::Add { "inc" } else { "dec" }), false, false)
                }
                ModRmTarget::Mem { .. } => unimpl(cur, addr, ops, "memory inc/dec not implemented"),
            }
        }
        // Two-byte escape 0x0F
        0x0F => {
            let op2 = match cur.u8() { Some(b) => b, None => return unimpl(cur, addr, ops, "truncated 0F opcode") };
            match op2 {
                // SYSCALL
                0x05 => {
                    let ret_addr = addr.wrapping_add(cur.bytes.len() as u64);
                    ops.push(IrOp::Syscall { id_source: SyscallSource::Reg(RAX), ret_addr });
                    ("syscall".into(), true, false)
                }
                // Jcc rel32
                0x80..=0x8F => {
                    let cond = Cond::from_x86(op2 & 0xF);
                    let rel = match cur.i32() { Some(v) => v as i64, None => return unimpl(cur, addr, ops, "truncated jcc rel32") };
                    let target = (addr.wrapping_add(cur.bytes.len() as u64) as i64).wrapping_add(rel) as u64;
                    ops.push(IrOp::Branch { cond, target: BranchTarget::Imm(target), link: false, link_ret: 0, exchange_thumb: false, push_ret_stack: false });
                    (format!("j{} 0x{target:x}", cond.as_str()), true, false)
                }
                // IMUL r, r/m
                0xAF => {
                    let (reg, target) = match decode_modrm(cur, rex, ops) {
                        Some(v) => v,
                        None => return unimpl(cur, addr, ops, "truncated 0F AF"),
                    };
                    match target {
                        ModRmTarget::Reg(rm) => {
                            ops.push(IrOp::Alu { op: AluOp::Mul, width, dst: RegId::Guest(reg), lhs: Operand::Reg(RegId::Guest(reg)), rhs: Operand::Reg(RegId::Guest(rm)), set_flags: false });
                            (format!("imul r{reg}, r{rm}"), false, false)
                        }
                        ModRmTarget::Mem { .. } => unimpl(cur, addr, ops, "memory imul not implemented"),
                    }
                }
                // MOVZX r, r/m8 or r/m16
                0xB6 | 0xB7 => {
                    let src_w = if op2 == 0xB6 { Width::W8 } else { Width::W16 };
                    let (reg, target) = match decode_modrm(cur, rex, ops) {
                        Some(v) => v,
                        None => return unimpl(cur, addr, ops, "truncated movzx"),
                    };
                    match target {
                        ModRmTarget::Reg(rm) => {
                            ops.push(IrOp::Alu { op: AluOp::And, width, dst: RegId::Guest(reg), lhs: Operand::Reg(RegId::Guest(rm)), rhs: Operand::Imm(src_w.mask()), set_flags: false });
                            (format!("movzx r{reg}, r{rm}"), false, false)
                        }
                        ModRmTarget::Mem { rip_rel, desc } => {
                            finalize_rip_rel(cur, addr, ops, rip_rel);
                            ops.push(IrOp::Load { dst: RegId::Guest(reg), addr: T0, width: src_w, signed: false });
                            (format!("movzx r{reg}, {desc}"), false, false)
                        }
                    }
                }
                // multi-byte NOP
                0x1F => {
                    let _ = decode_modrm(cur, rex, ops);
                    ("nop".into(), false, false)
                }
                _ => unimpl(cur, addr, ops, &format!("unsupported 0F {op2:02x}")),
            }
        }
        _ => unimpl(cur, addr, ops, &format!("unsupported opcode 0x{op:02x}")),
    }
}

fn unimpl(cur: &Cursor<'_>, addr: u64, ops: &mut Vec<IrOp>, reason: &str) -> (String, bool, bool) {
    ops.push(IrOp::Unimplemented {
        addr,
        bytes: cur.bytes.clone(),
        reason: reason.to_string(),
    });
    (format!("unimpl: {reason}"), true, true)
}
