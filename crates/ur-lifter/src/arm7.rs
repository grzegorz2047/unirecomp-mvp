//! ARM7TDMI (ARMv4T 32-bit ARM + core 16-bit Thumb) lifter into UniIR.

use ur_ir::{
    AluOp, BranchTarget, Cond, GuestInsn, IrBlock, IrOp, Operand, RegId, SyscallSource, Width,
};

const T0: RegId = RegId::Temp(0);
const T1: RegId = RegId::Temp(1);
const T2: RegId = RegId::Temp(2);
const SP: RegId = RegId::Guest(13);
const LR: RegId = RegId::Guest(14);
const PC_REG: u8 = 15;

pub fn lift_arm_block(
    read_byte: &dyn Fn(u64) -> Option<u8>,
    start_addr: u64,
    thumb: bool,
    max_insns: usize,
) -> IrBlock {
    let mut ops = Vec::new();
    let mut guest_insns = Vec::new();
    let mut unimplemented_count = 0usize;
    let mut pc = start_addr;

    for _ in 0..max_insns {
        let ir_start = ops.len();
        let (bytes, disasm, ends_block, is_unimpl) = if thumb {
            match read_u16(read_byte, pc) {
                Some(insn) => {
                    let (d, end, un) = lift_thumb_insn(pc, insn, &mut ops);
                    (insn.to_le_bytes().to_vec(), d, end, un)
                }
                None => {
                    ops.push(IrOp::Unimplemented {
                        addr: pc,
                        bytes: Vec::new(),
                        reason: "unreadable Thumb instruction fetch".into(),
                    });
                    (Vec::new(), "fetch_fault".into(), true, true)
                }
            }
        } else {
            match read_u32(read_byte, pc) {
                Some(insn) => {
                    let (d, end, un) = lift_arm_insn(pc, insn, &mut ops);
                    (insn.to_le_bytes().to_vec(), d, end, un)
                }
                None => {
                    ops.push(IrOp::Unimplemented {
                        addr: pc,
                        bytes: Vec::new(),
                        reason: "unreadable ARM instruction fetch".into(),
                    });
                    (Vec::new(), "fetch_fault".into(), true, true)
                }
            }
        };
        let step = bytes.len() as u64;
        if is_unimpl {
            unimplemented_count += 1;
        }
        guest_insns.push(GuestInsn {
            addr: pc,
            bytes,
            disasm,
            ir_start,
            ir_len: ops.len() - ir_start,
        });
        pc = pc.wrapping_add(step.max(if thumb { 2 } else { 4 }));
        if ends_block {
            break;
        }
    }

    IrBlock {
        start_addr,
        end_addr: pc,
        thumb,
        guest_insns,
        ops,
        unimplemented_count,
    }
}

fn read_u16(read_byte: &dyn Fn(u64) -> Option<u8>, addr: u64) -> Option<u16> {
    Some(u16::from_le_bytes([read_byte(addr)?, read_byte(addr + 1)?]))
}

fn read_u32(read_byte: &dyn Fn(u64) -> Option<u8>, addr: u64) -> Option<u32> {
    Some(u32::from_le_bytes([
        read_byte(addr)?,
        read_byte(addr + 1)?,
        read_byte(addr + 2)?,
        read_byte(addr + 3)?,
    ]))
}

/// Materialize a guest register read, substituting `addr + 8` (ARM) or `addr + 4` (Thumb) for PC.
fn read_arm_reg(ops: &mut Vec<IrOp>, reg: u8, pc_val: u64, tmp: RegId) -> RegId {
    if reg == PC_REG {
        ops.push(IrOp::MovImm { dst: tmp, width: Width::W32, val: pc_val });
        tmp
    } else {
        RegId::Guest(reg)
    }
}

fn lift_arm_insn(addr: u64, insn: u32, ops: &mut Vec<IrOp>) -> (String, bool, bool) {
    let cond = Cond::from_arm((insn >> 28) as u8);
    let cond_sfx = if cond == Cond::Al { "" } else { cond.as_str() };
    let pc_val = addr.wrapping_add(8) & 0xFFFF_FFFF;

    // SWI #imm24
    if (insn & 0x0F00_0000) == 0x0F00_0000 {
        let imm = insn & 0x00FF_FFFF;
        let guard_idx = maybe_guard(ops, cond);
        ops.push(IrOp::Syscall {
            id_source: SyscallSource::Imm(imm),
            ret_addr: addr.wrapping_add(4),
        });
        patch_guard(ops, guard_idx);
        return (format!("swi{cond_sfx} #0x{imm:x}"), true, false);
    }

    // BX Rn
    if (insn & 0x0FFF_FFF0) == 0x012F_FF10 {
        let rn = (insn & 0xF) as u8;
        let guard_idx = maybe_guard(ops, cond);
        let src = read_arm_reg(ops, rn, pc_val, T0);
        ops.push(IrOp::Branch {
            cond: Cond::Al,
            target: BranchTarget::Reg(src),
            link: false,
            link_ret: addr.wrapping_add(4),
            exchange_thumb: true,
            push_ret_stack: false,
        });
        patch_guard(ops, guard_idx);
        return (format!("bx{cond_sfx} r{rn}"), true, false);
    }

    // B / BL imm24
    if (insn & 0x0E00_0000) == 0x0A00_0000 {
        let link = (insn & 0x0100_0000) != 0;
        let imm24 = insn & 0x00FF_FFFF;
        let offset = ((imm24 << 8) as i32) >> 6;
        let target = (pc_val as i64).wrapping_add(offset as i64) as u32 as u64;
        ops.push(IrOp::Branch {
            cond,
            target: BranchTarget::Imm(target),
            link,
            link_ret: addr.wrapping_add(4),
            exchange_thumb: false,
            push_ret_stack: false,
        });
        let mnem = if link { "bl" } else { "b" };
        return (format!("{mnem}{cond_sfx} 0x{target:x}"), true, false);
    }

    // MUL / MLA
    if (insn & 0x0FC0_00F0) == 0x0000_0090 {
        let acc = (insn & 0x0020_0000) != 0;
        let s = (insn & 0x0010_0000) != 0;
        let rd = ((insn >> 16) & 0xF) as u8;
        let rn = ((insn >> 12) & 0xF) as u8;
        let rs = ((insn >> 8) & 0xF) as u8;
        let rm = (insn & 0xF) as u8;
        let guard_idx = maybe_guard(ops, cond);
        if acc {
            ops.push(IrOp::Alu {
                op: AluOp::Mul,
                width: Width::W32,
                dst: T0,
                lhs: Operand::Reg(RegId::Guest(rm)),
                rhs: Operand::Reg(RegId::Guest(rs)),
                set_flags: false,
            });
            ops.push(IrOp::Alu {
                op: AluOp::Add,
                width: Width::W32,
                dst: RegId::Guest(rd),
                lhs: Operand::Reg(T0),
                rhs: Operand::Reg(RegId::Guest(rn)),
                set_flags: s,
            });
        } else {
            ops.push(IrOp::Alu {
                op: AluOp::Mul,
                width: Width::W32,
                dst: RegId::Guest(rd),
                lhs: Operand::Reg(RegId::Guest(rm)),
                rhs: Operand::Reg(RegId::Guest(rs)),
                set_flags: s,
            });
        }
        patch_guard(ops, guard_idx);
        let mnem = if acc { "mla" } else { "mul" };
        return (format!("{mnem}{cond_sfx} r{rd}, r{rm}, r{rs}"), false, false);
    }

    // Halfword / signed byte transfer (LDRH, STRH, LDRSB, LDRSH)
    if (insn & 0x0E00_0090) == 0x0000_0090 && ((insn >> 5) & 0x3) != 0 {
        let p = (insn & 0x0100_0000) != 0;
        let u = (insn & 0x0080_0000) != 0;
        let imm_flag = (insn & 0x0040_0000) != 0;
        let w = (insn & 0x0020_0000) != 0;
        let l = (insn & 0x0010_0000) != 0;
        let rn = ((insn >> 16) & 0xF) as u8;
        let rd = ((insn >> 12) & 0xF) as u8;
        let sh = (insn >> 5) & 0x3;
        let (width, signed, kind_name) = match (l, sh) {
            (false, 1) => (Width::W16, false, "strh"),
            (true, 1) => (Width::W16, false, "ldrh"),
            (true, 2) => (Width::W8, true, "ldrsb"),
            (true, 3) => (Width::W16, true, "ldrsh"),
            _ => {
                ops.push(IrOp::Unimplemented {
                    addr,
                    bytes: insn.to_le_bytes().to_vec(),
                    reason: format!("unsupported halfword encoding 0x{insn:08x}"),
                });
                return (format!("unimpl 0x{insn:08x}"), true, true);
            }
        };

        let guard_idx = maybe_guard(ops, cond);
        let base_reg = read_arm_reg(ops, rn, pc_val, T0);
        let off_op = if imm_flag {
            let imm8 = (((insn >> 8) & 0xF) << 4) | (insn & 0xF);
            Operand::Imm(imm8 as u64)
        } else {
            Operand::Reg(RegId::Guest((insn & 0xF) as u8))
        };
        let alu_op = if u { AluOp::Add } else { AluOp::Sub };
        let eff_addr = if p {
            ops.push(IrOp::Alu {
                op: alu_op,
                width: Width::W32,
                dst: T1,
                lhs: Operand::Reg(base_reg),
                rhs: off_op,
                set_flags: false,
            });
            T1
        } else {
            ops.push(IrOp::MovReg { dst: T1, width: Width::W32, src: base_reg, set_flags: false });
            T1
        };

        if l {
            ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: eff_addr, width, signed });
        } else {
            ops.push(IrOp::Store { addr: eff_addr, src: Operand::Reg(RegId::Guest(rd)), width });
        }

        if (!p || w) && rn != PC_REG {
            ops.push(IrOp::Alu {
                op: alu_op,
                width: Width::W32,
                dst: RegId::Guest(rn),
                lhs: Operand::Reg(RegId::Guest(rn)),
                rhs: off_op,
                set_flags: false,
            });
        }
        patch_guard(ops, guard_idx);
        let ends = l && rd == PC_REG;
        return (format!("{kind_name}{cond_sfx} r{rd}, [r{rn}]"), ends, false);
    }

    // Block data transfer (LDM / STM)
    if (insn & 0x0E00_0000) == 0x0800_0000 {
        let p = (insn & 0x0100_0000) != 0;
        let u = (insn & 0x0080_0000) != 0;
        let w = (insn & 0x0020_0000) != 0;
        let l = (insn & 0x0010_0000) != 0;
        let rn = ((insn >> 16) & 0xF) as u8;
        let reg_list = (insn & 0xFFFF) as u16;
        let count = reg_list.count_ones() as u64;
        let base_start = if u {
            if p { 4 } else { 0 }
        } else if p {
            -(count as i64 * 4)
        } else {
            -(count as i64 * 4) + 4
        };
        let guard_idx = maybe_guard(ops, cond);
        let base_reg = RegId::Guest(rn);
        if base_start >= 0 {
            ops.push(IrOp::Alu {
                op: AluOp::Add,
                width: Width::W32,
                dst: T0,
                lhs: Operand::Reg(base_reg),
                rhs: Operand::Imm(base_start as u64),
                set_flags: false,
            });
        } else {
            ops.push(IrOp::Alu {
                op: AluOp::Sub,
                width: Width::W32,
                dst: T0,
                lhs: Operand::Reg(base_reg),
                rhs: Operand::Imm((-base_start) as u64),
                set_flags: false,
            });
        }
        let mut idx = 0u64;
        let mut wrote_pc = false;
        for r in 0..16u8 {
            if (reg_list & (1 << r)) != 0 {
                ops.push(IrOp::Alu {
                    op: AluOp::Add,
                    width: Width::W32,
                    dst: T1,
                    lhs: Operand::Reg(T0),
                    rhs: Operand::Imm(idx * 4),
                    set_flags: false,
                });
                if l {
                    if r == PC_REG {
                        ops.push(IrOp::Load { dst: T2, addr: T1, width: Width::W32, signed: false });
                        wrote_pc = true;
                    } else {
                        ops.push(IrOp::Load {
                            dst: RegId::Guest(r),
                            addr: T1,
                            width: Width::W32,
                            signed: false,
                        });
                    }
                } else {
                    ops.push(IrOp::Store {
                        addr: T1,
                        src: Operand::Reg(RegId::Guest(r)),
                        width: Width::W32,
                    });
                }
                idx += 1;
            }
        }
        if w {
            ops.push(IrOp::Alu {
                op: if u { AluOp::Add } else { AluOp::Sub },
                width: Width::W32,
                dst: base_reg,
                lhs: Operand::Reg(base_reg),
                rhs: Operand::Imm(count * 4),
                set_flags: false,
            });
        }
        if wrote_pc {
            ops.push(IrOp::Branch {
                cond: Cond::Al,
                target: BranchTarget::Reg(T2),
                link: false,
                link_ret: addr.wrapping_add(4),
                exchange_thumb: false,
                push_ret_stack: false,
            });
        }
        patch_guard(ops, guard_idx);
        let mnem = if l { "ldm" } else { "stm" };
        return (format!("{mnem}{cond_sfx} r{rn}, {{0x{reg_list:04x}}}"), wrote_pc, false);
    }

    // Single data transfer (LDR / STR / LDRB / STRB)
    if (insn & 0x0C00_0000) == 0x0400_0000 {
        let reg_offset = (insn & 0x0200_0000) != 0;
        let p = (insn & 0x0100_0000) != 0;
        let u = (insn & 0x0080_0000) != 0;
        let b = (insn & 0x0040_0000) != 0;
        let w = (insn & 0x0020_0000) != 0;
        let l = (insn & 0x0010_0000) != 0;
        let rn = ((insn >> 16) & 0xF) as u8;
        let rd = ((insn >> 12) & 0xF) as u8;
        let width = if b { Width::W8 } else { Width::W32 };
        let alu_op = if u { AluOp::Add } else { AluOp::Sub };

        let guard_idx = maybe_guard(ops, cond);
        let base_reg = read_arm_reg(ops, rn, pc_val, T0);
        let off_op = if !reg_offset {
            Operand::Imm((insn & 0xFFF) as u64)
        } else {
            let rm = (insn & 0xF) as u8;
            let shift_amt = (insn >> 7) & 0x1F;
            let shift_type = (insn >> 5) & 0x3;
            emit_imm_shift(ops, RegId::Guest(rm), shift_type, shift_amt, T2);
            Operand::Reg(T2)
        };

        let eff_addr = if p {
            ops.push(IrOp::Alu {
                op: alu_op,
                width: Width::W32,
                dst: T1,
                lhs: Operand::Reg(base_reg),
                rhs: off_op,
                set_flags: false,
            });
            T1
        } else {
            ops.push(IrOp::MovReg { dst: T1, width: Width::W32, src: base_reg, set_flags: false });
            T1
        };

        if l {
            if rd == PC_REG {
                ops.push(IrOp::Load { dst: T2, addr: eff_addr, width, signed: false });
            } else {
                ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: eff_addr, width, signed: false });
            }
        } else {
            ops.push(IrOp::Store { addr: eff_addr, src: Operand::Reg(RegId::Guest(rd)), width });
        }

        if (!p || w) && rn != PC_REG {
            ops.push(IrOp::Alu {
                op: alu_op,
                width: Width::W32,
                dst: RegId::Guest(rn),
                lhs: Operand::Reg(RegId::Guest(rn)),
                rhs: off_op,
                set_flags: false,
            });
        }
        if l && rd == PC_REG {
            ops.push(IrOp::Branch {
                cond: Cond::Al,
                target: BranchTarget::Reg(T2),
                link: false,
                link_ret: addr.wrapping_add(4),
                exchange_thumb: false,
                push_ret_stack: false,
            });
        }
        patch_guard(ops, guard_idx);
        let mnem = match (l, b) {
            (true, false) => "ldr",
            (true, true) => "ldrb",
            (false, false) => "str",
            (false, true) => "strb",
        };
        let dis = if !reg_offset && rn == PC_REG && u {
            format!("{mnem}{cond_sfx} r{rd}, [pc, #0x{:x}] ; =0x{:x}", insn & 0xFFF, pc_val.wrapping_add((insn & 0xFFF) as u64))
        } else if !reg_offset {
            let sign = if u { "" } else { "-" };
            format!("{mnem}{cond_sfx} r{rd}, [r{rn}, #{sign}0x{:x}]", insn & 0xFFF)
        } else {
            format!("{mnem}{cond_sfx} r{rd}, [r{rn}, r{}]", insn & 0xF)
        };
        return (dis, l && rd == PC_REG, false);
    }

    // Data processing
    if (insn & 0x0C00_0000) == 0x0000_0000 {
        let imm_flag = (insn & 0x0200_0000) != 0;
        let opcode = ((insn >> 21) & 0xF) as u8;
        let s = (insn & 0x0010_0000) != 0;
        let rn = ((insn >> 16) & 0xF) as u8;
        let rd = ((insn >> 12) & 0xF) as u8;

        let guard_idx = maybe_guard(ops, cond);
        let (rhs, rhs_desc) = if imm_flag {
            let imm8 = insn & 0xFF;
            let rot = ((insn >> 8) & 0xF) * 2;
            let val = imm8.rotate_right(rot);
            (Operand::Imm(val as u64), format!("#0x{val:x}"))
        } else {
            let rm = (insn & 0xF) as u8;
            let shift_type = (insn >> 5) & 0x3;
            let rm_reg = read_arm_reg(ops, rm, pc_val, T2);
            if (insn & 0x10) == 0 {
                let shift_amt = (insn >> 7) & 0x1F;
                if shift_amt == 0 && shift_type == 0 {
                    (Operand::Reg(rm_reg), format!("r{rm}"))
                } else {
                    emit_imm_shift(ops, rm_reg, shift_type, shift_amt, T1);
                    let sh_name = shift_name(shift_type);
                    (Operand::Reg(T1), format!("r{rm}, {sh_name} #{shift_amt}"))
                }
            } else {
                let rs = ((insn >> 8) & 0xF) as u8;
                let alu = match shift_type {
                    0 => AluOp::Shl,
                    1 => AluOp::Shr,
                    2 => AluOp::Sar,
                    _ => AluOp::Ror,
                };
                ops.push(IrOp::Alu {
                    op: alu,
                    width: Width::W32,
                    dst: T1,
                    lhs: Operand::Reg(rm_reg),
                    rhs: Operand::Reg(RegId::Guest(rs)),
                    set_flags: false,
                });
                (Operand::Reg(T1), format!("r{rm}, {} r{rs}", shift_name(shift_type)))
            }
        };

        let lhs_reg = read_arm_reg(ops, rn, pc_val, T0);
        let dst = if rd == PC_REG && !matches!(opcode, 0x8..=0xB) {
            T2
        } else {
            RegId::Guest(rd)
        };

        let (mnem, writes_dst) = match opcode {
            0x0 => {
                ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: s });
                ("and", true)
            }
            0x1 => {
                ops.push(IrOp::Alu { op: AluOp::Xor, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: s });
                ("eor", true)
            }
            0x2 => {
                ops.push(IrOp::Alu { op: AluOp::Sub, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: s });
                ("sub", true)
            }
            0x3 => {
                ops.push(IrOp::Alu { op: AluOp::Rsb, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: s });
                ("rsb", true)
            }
            0x4 => {
                ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: s });
                ("add", true)
            }
            0x8 => {
                ops.push(IrOp::Alu { op: AluOp::Tst, width: Width::W32, dst: T2, lhs: Operand::Reg(lhs_reg), rhs, set_flags: true });
                ("tst", false)
            }
            0xA => {
                ops.push(IrOp::Alu { op: AluOp::Cmp, width: Width::W32, dst: T2, lhs: Operand::Reg(lhs_reg), rhs, set_flags: true });
                ("cmp", false)
            }
            0xB => {
                ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: T2, lhs: Operand::Reg(lhs_reg), rhs, set_flags: true });
                ("cmn", false)
            }
            0xC => {
                ops.push(IrOp::Alu { op: AluOp::Orr, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: s });
                ("orr", true)
            }
            0xD => {
                match rhs {
                    Operand::Imm(v) if !s => ops.push(IrOp::MovImm { dst, width: Width::W32, val: v }),
                    Operand::Imm(v) => ops.push(IrOp::Alu { op: AluOp::Orr, width: Width::W32, dst, lhs: Operand::Imm(0), rhs: Operand::Imm(v), set_flags: true }),
                    Operand::Reg(src) => ops.push(IrOp::MovReg { dst, width: Width::W32, src, set_flags: s }),
                }
                ("mov", true)
            }
            0xE => {
                ops.push(IrOp::Alu { op: AluOp::Bic, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: s });
                ("bic", true)
            }
            0xF => {
                ops.push(IrOp::Alu { op: AluOp::Not, width: Width::W32, dst, lhs: rhs, rhs: Operand::Imm(0), set_flags: s });
                ("mvn", true)
            }
            _ => {
                ops.push(IrOp::Unimplemented {
                    addr,
                    bytes: insn.to_le_bytes().to_vec(),
                    reason: format!("ARM DP opcode {opcode} not yet implemented"),
                });
                patch_guard(ops, guard_idx);
                return (format!("dp_{opcode} 0x{insn:08x}"), true, true);
            }
        };

        let wrote_pc = writes_dst && rd == PC_REG;
        if wrote_pc {
            ops.push(IrOp::Branch {
                cond: Cond::Al,
                target: BranchTarget::Reg(T2),
                link: false,
                link_ret: addr.wrapping_add(4),
                exchange_thumb: false,
                push_ret_stack: false,
            });
        }
        patch_guard(ops, guard_idx);
        let s_sfx = if s && writes_dst { "s" } else { "" };
        let dis = if matches!(opcode, 0xD | 0xF) {
            format!("{mnem}{cond_sfx}{s_sfx} r{rd}, {rhs_desc}")
        } else if !writes_dst {
            format!("{mnem}{cond_sfx} r{rn}, {rhs_desc}")
        } else {
            format!("{mnem}{cond_sfx}{s_sfx} r{rd}, r{rn}, {rhs_desc}")
        };
        return (dis, wrote_pc, false);
    }

    ops.push(IrOp::Unimplemented {
        addr,
        bytes: insn.to_le_bytes().to_vec(),
        reason: format!("unhandled ARMv4T opcode 0x{insn:08x}"),
    });
    (format!("unimpl 0x{insn:08x}"), true, true)
}

fn lift_thumb_insn(addr: u64, insn: u16, ops: &mut Vec<IrOp>) -> (String, bool, bool) {
    let pc_val = addr.wrapping_add(4) & 0xFFFF_FFFF;

    // SWI #imm8
    if (insn & 0xFF00) == 0xDF00 {
        let imm = (insn & 0xFF) as u32;
        ops.push(IrOp::Syscall {
            id_source: SyscallSource::Imm(imm),
            ret_addr: addr.wrapping_add(2),
        });
        return (format!("swi #0x{imm:x}"), true, false);
    }

    // MOV / CMP / ADD / SUB immediate (format 3)
    if (insn & 0xE000) == 0x2000 {
        let op = (insn >> 11) & 0x3;
        let rd = ((insn >> 8) & 0x7) as u8;
        let imm = (insn & 0xFF) as u64;
        match op {
            0 => {
                ops.push(IrOp::MovImm { dst: RegId::Guest(rd), width: Width::W32, val: imm });
                return (format!("mov r{rd}, #0x{imm:x}"), false, false);
            }
            1 => {
                ops.push(IrOp::Alu {
                    op: AluOp::Cmp,
                    width: Width::W32,
                    dst: T0,
                    lhs: Operand::Reg(RegId::Guest(rd)),
                    rhs: Operand::Imm(imm),
                    set_flags: true,
                });
                return (format!("cmp r{rd}, #0x{imm:x}"), false, false);
            }
            2 => {
                ops.push(IrOp::Alu {
                    op: AluOp::Add,
                    width: Width::W32,
                    dst: RegId::Guest(rd),
                    lhs: Operand::Reg(RegId::Guest(rd)),
                    rhs: Operand::Imm(imm),
                    set_flags: true,
                });
                return (format!("add r{rd}, #0x{imm:x}"), false, false);
            }
            _ => {
                ops.push(IrOp::Alu {
                    op: AluOp::Sub,
                    width: Width::W32,
                    dst: RegId::Guest(rd),
                    lhs: Operand::Reg(RegId::Guest(rd)),
                    rhs: Operand::Imm(imm),
                    set_flags: true,
                });
                return (format!("sub r{rd}, #0x{imm:x}"), false, false);
            }
        }
    }

    // PC-relative LDR Rd, [PC, #imm8*4]
    if (insn & 0xF800) == 0x4800 {
        let rd = ((insn >> 8) & 0x7) as u8;
        let imm = ((insn & 0xFF) as u64) << 2;
        let eff = (pc_val & !3).wrapping_add(imm);
        ops.push(IrOp::MovImm { dst: T0, width: Width::W32, val: eff });
        ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W32, signed: false });
        return (format!("ldr r{rd}, [pc, #0x{imm:x}]"), false, false);
    }

    // BX Rs
    if (insn & 0xFF80) == 0x4700 {
        let rs = ((insn >> 3) & 0xF) as u8;
        ops.push(IrOp::Branch {
            cond: Cond::Al,
            target: BranchTarget::Reg(RegId::Guest(rs)),
            link: false,
            link_ret: addr.wrapping_add(2),
            exchange_thumb: true,
            push_ret_stack: false,
        });
        return (format!("bx r{rs}"), true, false);
    }

    // LDRH / STRH immediate
    if (insn & 0xF000) == 0x8000 {
        let load = (insn & 0x0800) != 0;
        let imm = (((insn >> 6) & 0x1F) as u64) << 1;
        let rb = ((insn >> 3) & 0x7) as u8;
        let rd = (insn & 0x7) as u8;
        ops.push(IrOp::Alu {
            op: AluOp::Add,
            width: Width::W32,
            dst: T0,
            lhs: Operand::Reg(RegId::Guest(rb)),
            rhs: Operand::Imm(imm),
            set_flags: false,
        });
        if load {
            ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W16, signed: false });
            return (format!("ldrh r{rd}, [r{rb}, #0x{imm:x}]"), false, false);
        }
        ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(rd)), width: Width::W16 });
        return (format!("strh r{rd}, [r{rb}, #0x{imm:x}]"), false, false);
    }

    // Conditional branch Bcc
    if (insn & 0xF000) == 0xD000 && (insn & 0x0F00) != 0x0F00 && (insn & 0x0F00) != 0x0E00 {
        let cond = Cond::from_arm(((insn >> 8) & 0xF) as u8);
        let off = ((insn & 0xFF) as i8 as i64) * 2;
        let target = (pc_val as i64).wrapping_add(off) as u32 as u64;
        ops.push(IrOp::Branch {
            cond,
            target: BranchTarget::Imm(target),
            link: false,
            link_ret: addr.wrapping_add(2),
            exchange_thumb: false,
            push_ret_stack: false,
        });
        return (format!("b{} 0x{target:x}", cond.as_str()), true, false);
    }

    // Unconditional branch B
    if (insn & 0xF800) == 0xE000 {
        let imm11 = (insn & 0x07FF) as i32;
        let off = ((imm11 << 21) >> 20) as i64;
        let target = (pc_val as i64).wrapping_add(off) as u32 as u64;
        ops.push(IrOp::Branch {
            cond: Cond::Al,
            target: BranchTarget::Imm(target),
            link: false,
            link_ret: addr.wrapping_add(2),
            exchange_thumb: false,
            push_ret_stack: false,
        });
        return (format!("b 0x{target:x}"), true, false);
    }

    // PUSH / POP
    if (insn & 0xF600) == 0xB400 {
        let is_pop = (insn & 0x0800) != 0;
        let rbit = (insn & 0x0100) != 0;
        let rlist = (insn & 0xFF) as u8;
        if !is_pop {
            if rbit {
                ops.push(IrOp::Alu { op: AluOp::Sub, width: Width::W32, dst: SP, lhs: Operand::Reg(SP), rhs: Operand::Imm(4), set_flags: false });
                ops.push(IrOp::Store { addr: SP, src: Operand::Reg(LR), width: Width::W32 });
            }
            for r in (0..8u8).rev() {
                if (rlist & (1 << r)) != 0 {
                    ops.push(IrOp::Alu { op: AluOp::Sub, width: Width::W32, dst: SP, lhs: Operand::Reg(SP), rhs: Operand::Imm(4), set_flags: false });
                    ops.push(IrOp::Store { addr: SP, src: Operand::Reg(RegId::Guest(r)), width: Width::W32 });
                }
            }
            return (format!("push {{0x{rlist:02x}}}"), false, false);
        } else {
            for r in 0..8u8 {
                if (rlist & (1 << r)) != 0 {
                    ops.push(IrOp::Load { dst: RegId::Guest(r), addr: SP, width: Width::W32, signed: false });
                    ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: SP, lhs: Operand::Reg(SP), rhs: Operand::Imm(4), set_flags: false });
                }
            }
            if rbit {
                ops.push(IrOp::Load { dst: T0, addr: SP, width: Width::W32, signed: false });
                ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: SP, lhs: Operand::Reg(SP), rhs: Operand::Imm(4), set_flags: false });
                ops.push(IrOp::Branch {
                    cond: Cond::Al,
                    target: BranchTarget::Reg(T0),
                    link: false,
                    link_ret: addr.wrapping_add(2),
                    exchange_thumb: true,
                    push_ret_stack: false,
                });
            }
            return (format!("pop {{0x{rlist:02x}}}"), rbit, false);
        }
    }

    ops.push(IrOp::Unimplemented {
        addr,
        bytes: insn.to_le_bytes().to_vec(),
        reason: format!("unhandled Thumb opcode 0x{insn:04x}"),
    });
    (format!("unimpl.thumb 0x{insn:04x}"), true, true)
}

fn emit_imm_shift(ops: &mut Vec<IrOp>, src: RegId, shift_type: u32, amt: u32, dst: RegId) {
    let (alu, eff_amt) = match shift_type {
        0 => (AluOp::Shl, amt),
        1 => (AluOp::Shr, if amt == 0 { 32 } else { amt }),
        2 => (AluOp::Sar, if amt == 0 { 32 } else { amt }),
        _ => (AluOp::Ror, if amt == 0 { 1 } else { amt }),
    };
    ops.push(IrOp::Alu {
        op: alu,
        width: Width::W32,
        dst,
        lhs: Operand::Reg(src),
        rhs: Operand::Imm(eff_amt as u64),
        set_flags: false,
    });
}

fn shift_name(shift_type: u32) -> &'static str {
    match shift_type {
        0 => "lsl",
        1 => "lsr",
        2 => "asr",
        _ => "ror",
    }
}

fn maybe_guard(ops: &mut Vec<IrOp>, cond: Cond) -> Option<usize> {
    if cond == Cond::Al {
        None
    } else {
        let idx = ops.len();
        ops.push(IrOp::CondGuard { cond, skip_ops: 0 });
        Some(idx)
    }
}

fn patch_guard(ops: &mut [IrOp], guard_idx: Option<usize>) {
    if let Some(idx) = guard_idx {
        let count = ops.len() - idx - 1;
        if let IrOp::CondGuard { skip_ops, .. } = &mut ops[idx] {
            *skip_ops = count;
        }
    }
}
