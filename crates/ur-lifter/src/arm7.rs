//! ARM7TDMI (ARMv4T 32-bit ARM + core 16-bit Thumb) lifter into UniIR.

use ur_ir::{
    AluOp, BranchTarget, Cond, GuestInsn, IrBlock, IrOp, Operand, RegId, SyscallSource, Width,
};

const T0: RegId = RegId::Temp(0);
const T1: RegId = RegId::Temp(1);
const T2: RegId = RegId::Temp(2);
const T3: RegId = RegId::Temp(3);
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
                    // Fuse Thumb Format 19 two-halfword BL into one 4-byte branch-with-link.
                    if (insn & 0xF800) == 0xF000 {
                        if let Some(next) = read_u16(read_byte, pc.wrapping_add(2)) {
                            if (next & 0xF800) == 0xF800 {
                                let imm_hi = (((insn & 0x07FF) as i32) << 21) >> 9;
                                let imm_lo = ((next & 0x07FF) as u32) << 1;
                                let pc_val = pc.wrapping_add(4) & 0xFFFF_FFFF;
                                let target = (pc_val as i64)
                                    .wrapping_add(imm_hi as i64)
                                    .wrapping_add(imm_lo as i64)
                                    as u32 as u64;
                                ops.push(IrOp::Branch {
                                    cond: Cond::Al,
                                    target: BranchTarget::Imm(target),
                                    link: true,
                                    link_ret: pc_val | 1,
                                    exchange_thumb: false,
                                    push_ret_stack: false,
                                });
                                let mut b = insn.to_le_bytes().to_vec();
                                b.extend_from_slice(&next.to_le_bytes());
                                (b, format!("bl 0x{target:x}"), true, false)
                            } else {
                                let (d, end, un) = lift_thumb_insn(pc, insn, &mut ops);
                                (insn.to_le_bytes().to_vec(), d, end, un)
                            }
                        } else {
                            let (d, end, un) = lift_thumb_insn(pc, insn, &mut ops);
                            (insn.to_le_bytes().to_vec(), d, end, un)
                        }
                    } else {
                        let (d, end, un) = lift_thumb_insn(pc, insn, &mut ops);
                        (insn.to_le_bytes().to_vec(), d, end, un)
                    }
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

    // MRS Rd, CPSR/SPSR
    if (insn & 0x0FBF_0FFF) == 0x010F_0000 {
        let spsr = (insn & (1 << 22)) != 0;
        let rd = ((insn >> 12) & 0xF) as u8;
        let guard_idx = maybe_guard(ops, cond);
        ops.push(IrOp::ReadPsr { dst: RegId::Guest(rd), spsr });
        patch_guard(ops, guard_idx);
        let reg_name = if spsr { "spsr" } else { "cpsr" };
        return (format!("mrs{cond_sfx} r{rd}, {reg_name}"), false, false);
    }

    // MSR CPSR/SPSR, Rm
    if (insn & 0x0FB0_FFF0) == 0x0120_F000 {
        let spsr = (insn & (1 << 22)) != 0;
        let field_mask = ((insn >> 16) & 0xF) as u8;
        let rm = (insn & 0xF) as u8;
        let guard_idx = maybe_guard(ops, cond);
        let src_reg = read_arm_reg(ops, rm, pc_val, T0);
        ops.push(IrOp::WritePsr { spsr, field_mask, src: Operand::Reg(src_reg) });
        patch_guard(ops, guard_idx);
        let reg_name = if spsr { "spsr" } else { "cpsr" };
        return (format!("msr{cond_sfx} {reg_name}_0x{field_mask:x}, r{rm}"), false, false);
    }

    // MSR CPSR/SPSR, #imm
    if (insn & 0x0FB0_F000) == 0x0320_F000 {
        let spsr = (insn & (1 << 22)) != 0;
        let field_mask = ((insn >> 16) & 0xF) as u8;
        let imm8 = insn & 0xFF;
        let rot = ((insn >> 8) & 0xF) * 2;
        let val = imm8.rotate_right(rot);
        let guard_idx = maybe_guard(ops, cond);
        ops.push(IrOp::WritePsr { spsr, field_mask, src: Operand::Imm(val as u64) });
        patch_guard(ops, guard_idx);
        let reg_name = if spsr { "spsr" } else { "cpsr" };
        return (format!("msr{cond_sfx} {reg_name}_0x{field_mask:x}, #0x{val:x}"), false, false);
    }

    // SWP / SWPB
    if (insn & 0x0FB0_0FF0) == 0x0100_0090 {
        let byte = (insn & (1 << 22)) != 0;
        let rn = ((insn >> 16) & 0xF) as u8;
        let rd = ((insn >> 12) & 0xF) as u8;
        let rm = (insn & 0xF) as u8;
        let width = if byte { Width::W8 } else { Width::W32 };
        let guard_idx = maybe_guard(ops, cond);
        ops.push(IrOp::Load { dst: T0, addr: RegId::Guest(rn), width, signed: false });
        ops.push(IrOp::Store { addr: RegId::Guest(rn), src: Operand::Reg(RegId::Guest(rm)), width });
        ops.push(IrOp::MovReg { dst: RegId::Guest(rd), width: Width::W32, src: T0, set_flags: false });
        patch_guard(ops, guard_idx);
        let mnem = if byte { "swpb" } else { "swp" };
        return (format!("{mnem}{cond_sfx} r{rd}, r{rm}, [r{rn}]"), false, false);
    }

    // UMULL / UMLAL / SMULL / SMLAL
    if (insn & 0x0F80_00F0) == 0x0080_0090 {
        let signed = (insn & (1 << 22)) != 0;
        let acc = (insn & (1 << 21)) != 0;
        let s = (insn & (1 << 20)) != 0;
        let rd_hi = ((insn >> 16) & 0xF) as u8;
        let rd_lo = ((insn >> 12) & 0xF) as u8;
        let rs = ((insn >> 8) & 0xF) as u8;
        let rm = (insn & 0xF) as u8;
        let guard_idx = maybe_guard(ops, cond);
        let rm_reg = read_arm_reg(ops, rm, pc_val, T2);
        ops.push(IrOp::MovReg { dst: T0, width: Width::W32, src: rm_reg, set_flags: false });
        let rs_reg = read_arm_reg(ops, rs, pc_val, T3);
        ops.push(IrOp::MovReg { dst: T1, width: Width::W32, src: rs_reg, set_flags: false });
        if signed {
            ops.push(IrOp::Alu { op: AluOp::Shl, width: Width::W64, dst: T0, lhs: Operand::Reg(T0), rhs: Operand::Imm(32), set_flags: false });
            ops.push(IrOp::Alu { op: AluOp::Sar, width: Width::W64, dst: T0, lhs: Operand::Reg(T0), rhs: Operand::Imm(32), set_flags: false });
            ops.push(IrOp::Alu { op: AluOp::Shl, width: Width::W64, dst: T1, lhs: Operand::Reg(T1), rhs: Operand::Imm(32), set_flags: false });
            ops.push(IrOp::Alu { op: AluOp::Sar, width: Width::W64, dst: T1, lhs: Operand::Reg(T1), rhs: Operand::Imm(32), set_flags: false });
        }
        ops.push(IrOp::Alu { op: AluOp::Mul, width: Width::W64, dst: T0, lhs: Operand::Reg(T0), rhs: Operand::Reg(T1), set_flags: s && !acc });
        if acc {
            ops.push(IrOp::Alu { op: AluOp::Shl, width: Width::W64, dst: T2, lhs: Operand::Reg(RegId::Guest(rd_hi)), rhs: Operand::Imm(32), set_flags: false });
            ops.push(IrOp::Alu { op: AluOp::Orr, width: Width::W64, dst: T2, lhs: Operand::Reg(T2), rhs: Operand::Reg(RegId::Guest(rd_lo)), set_flags: false });
            ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W64, dst: T0, lhs: Operand::Reg(T0), rhs: Operand::Reg(T2), set_flags: s });
        }
        ops.push(IrOp::MovReg { dst: RegId::Guest(rd_lo), width: Width::W32, src: T0, set_flags: false });
        ops.push(IrOp::Alu { op: AluOp::Shr, width: Width::W64, dst: T1, lhs: Operand::Reg(T0), rhs: Operand::Imm(32), set_flags: false });
        ops.push(IrOp::MovReg { dst: RegId::Guest(rd_hi), width: Width::W32, src: T1, set_flags: false });
        patch_guard(ops, guard_idx);
        let mnem = match (signed, acc) {
            (false, false) => "umull",
            (false, true) => "umlal",
            (true, false) => "smull",
            (true, true) => "smlal",
        };
        let s_sfx = if s { "s" } else { "" };
        return (format!("{mnem}{cond_sfx}{s_sfx} r{rd_lo}, r{rd_hi}, r{rm}, r{rs}"), false, false);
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

        if (!p || w) && rn != PC_REG && !(l && rd == rn) {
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
        let s_bit = (insn & 0x0040_0000) != 0;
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
        ops.push(IrOp::Alu {
            op: AluOp::And,
            width: Width::W32,
            dst: T0,
            lhs: Operand::Reg(T0),
            rhs: Operand::Imm(0xFFFF_FFFC),
            set_flags: false,
        });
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
                } else if r == PC_REG {
                    let st_pc = pc_val.wrapping_add(4) & 0xFFFF_FFFF;
                    ops.push(IrOp::MovImm { dst: T2, width: Width::W32, val: st_pc });
                    ops.push(IrOp::Store {
                        addr: T1,
                        src: Operand::Reg(T2),
                        width: Width::W32,
                    });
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
        if w && rn != PC_REG && !(l && (reg_list & (1 << rn)) != 0) {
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
            if s_bit {
                ops.push(IrOp::ReadPsr { dst: T1, spsr: true });
                ops.push(IrOp::WritePsr { spsr: false, field_mask: 0x19, src: Operand::Reg(T1) });
                ops.push(IrOp::Alu {
                    op: AluOp::And,
                    width: Width::W32,
                    dst: T2,
                    lhs: Operand::Reg(T2),
                    rhs: Operand::Imm(0xFFFF_FFFE),
                    set_flags: false,
                });
            } else {
                ops.push(IrOp::Alu {
                    op: AluOp::And,
                    width: Width::W32,
                    dst: T2,
                    lhs: Operand::Reg(T2),
                    rhs: Operand::Imm(0xFFFF_FFFC),
                    set_flags: false,
                });
            }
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
        let s_sfx = if s_bit { "^" } else { "" };
        return (format!("{mnem}{cond_sfx} r{rn}, {{0x{reg_list:04x}}}{s_sfx}"), wrote_pc, false);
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
        } else if rd == PC_REG {
            let st_pc = pc_val.wrapping_add(4) & 0xFFFF_FFFF;
            ops.push(IrOp::MovImm { dst: T2, width: Width::W32, val: st_pc });
            ops.push(IrOp::Store { addr: eff_addr, src: Operand::Reg(T2), width });
        } else {
            ops.push(IrOp::Store { addr: eff_addr, src: Operand::Reg(RegId::Guest(rd)), width });
        }

        if (!p || w) && rn != PC_REG && !(l && rd == rn) {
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
                    op: AluOp::And,
                    width: Width::W32,
                    dst: T3,
                    lhs: Operand::Reg(RegId::Guest(rs)),
                    rhs: Operand::Imm(0xFF),
                    set_flags: false,
                });
                ops.push(IrOp::Alu {
                    op: alu,
                    width: Width::W32,
                    dst: T1,
                    lhs: Operand::Reg(rm_reg),
                    rhs: Operand::Reg(T3),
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
        let eff_s = s && !(rd == PC_REG && !matches!(opcode, 0x8..=0xB));

        if matches!(opcode, 0x8..=0xB) && !s {
            ops.push(IrOp::Unimplemented {
                addr,
                bytes: insn.to_le_bytes().to_vec(),
                reason: format!("ARM DP test opcode {opcode} with S=0 not valid"),
            });
            patch_guard(ops, guard_idx);
            return (format!("dp_{opcode} 0x{insn:08x}"), true, true);
        }

        let (mnem, writes_dst) = match opcode {
            0x0 => {
                ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("and", true)
            }
            0x1 => {
                ops.push(IrOp::Alu { op: AluOp::Xor, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("eor", true)
            }
            0x2 => {
                ops.push(IrOp::Alu { op: AluOp::Sub, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("sub", true)
            }
            0x3 => {
                ops.push(IrOp::Alu { op: AluOp::Rsb, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("rsb", true)
            }
            0x4 => {
                ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("add", true)
            }
            0x5 => {
                ops.push(IrOp::Alu { op: AluOp::Adc, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("adc", true)
            }
            0x6 => {
                ops.push(IrOp::Alu { op: AluOp::Sbc, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("sbc", true)
            }
            0x7 => {
                ops.push(IrOp::Alu { op: AluOp::Rsc, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("rsc", true)
            }
            0x8 => {
                ops.push(IrOp::Alu { op: AluOp::Tst, width: Width::W32, dst: T2, lhs: Operand::Reg(lhs_reg), rhs, set_flags: true });
                ("tst", false)
            }
            0x9 => {
                ops.push(IrOp::Alu { op: AluOp::Teq, width: Width::W32, dst: T2, lhs: Operand::Reg(lhs_reg), rhs, set_flags: true });
                ("teq", false)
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
                ops.push(IrOp::Alu { op: AluOp::Orr, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("orr", true)
            }
            0xD => {
                match rhs {
                    Operand::Imm(v) if !eff_s => ops.push(IrOp::MovImm { dst, width: Width::W32, val: v }),
                    Operand::Imm(v) => ops.push(IrOp::Alu { op: AluOp::Orr, width: Width::W32, dst, lhs: Operand::Imm(0), rhs: Operand::Imm(v), set_flags: true }),
                    Operand::Reg(src) => ops.push(IrOp::MovReg { dst, width: Width::W32, src, set_flags: eff_s }),
                }
                ("mov", true)
            }
            0xE => {
                ops.push(IrOp::Alu { op: AluOp::Bic, width: Width::W32, dst, lhs: Operand::Reg(lhs_reg), rhs, set_flags: eff_s });
                ("bic", true)
            }
            _ => {
                ops.push(IrOp::Alu { op: AluOp::Not, width: Width::W32, dst, lhs: rhs, rhs: Operand::Imm(0), set_flags: eff_s });
                ("mvn", true)
            }
        };

        let wrote_pc = writes_dst && rd == PC_REG;
        if wrote_pc {
            if s {
                ops.push(IrOp::ReadPsr { dst: T1, spsr: true });
                ops.push(IrOp::WritePsr { spsr: false, field_mask: 0x19, src: Operand::Reg(T1) });
                ops.push(IrOp::Alu {
                    op: AluOp::And,
                    width: Width::W32,
                    dst: T2,
                    lhs: Operand::Reg(T2),
                    rhs: Operand::Imm(0xFFFF_FFFE),
                    set_flags: false,
                });
            } else {
                ops.push(IrOp::Alu {
                    op: AluOp::And,
                    width: Width::W32,
                    dst: T2,
                    lhs: Operand::Reg(T2),
                    rhs: Operand::Imm(0xFFFF_FFFC),
                    set_flags: false,
                });
            }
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

    // Format 19 (orphan prefix/suffix when BL halfwords aren't adjacent)
    if (insn & 0xF800) == 0xF000 {
        let imm_hi = (((insn & 0x07FF) as i32) << 21) >> 9;
        let val = (pc_val as i64).wrapping_add(imm_hi as i64) as u32 as u64;
        ops.push(IrOp::MovImm { dst: LR, width: Width::W32, val });
        return (format!("bl.hi lr, 0x{val:x}"), false, false);
    }
    if (insn & 0xF800) == 0xF800 {
        let imm_lo = ((insn & 0x07FF) as u64) << 1;
        ops.push(IrOp::Alu {
            op: AluOp::Add,
            width: Width::W32,
            dst: T0,
            lhs: Operand::Reg(LR),
            rhs: Operand::Imm(imm_lo),
            set_flags: false,
        });
        ops.push(IrOp::MovImm { dst: LR, width: Width::W32, val: (addr.wrapping_add(2) & 0xFFFF_FFFF) | 1 });
        ops.push(IrOp::Branch {
            cond: Cond::Al,
            target: BranchTarget::Reg(T0),
            link: false,
            link_ret: addr.wrapping_add(2),
            exchange_thumb: false,
            push_ret_stack: false,
        });
        return (format!("bl.lo #0x{imm_lo:x}"), true, false);
    }

    // Format 18: Unconditional branch B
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

    // Format 17: SWI #imm8
    if (insn & 0xFF00) == 0xDF00 {
        let imm = (insn & 0xFF) as u32;
        ops.push(IrOp::Syscall {
            id_source: SyscallSource::Imm(imm),
            ret_addr: addr.wrapping_add(2),
        });
        return (format!("swi #0x{imm:x}"), true, false);
    }

    // Format 16: Conditional branch Bcc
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

    // Format 15: Multiple load/store (STMIA / LDMIA Rb!, {rlist})
    if (insn & 0xF000) == 0xC000 {
        let l = (insn & 0x0800) != 0;
        let rb = ((insn >> 8) & 0x7) as u8;
        let rlist = (insn & 0xFF) as u8;
        ops.push(IrOp::MovReg { dst: T0, width: Width::W32, src: RegId::Guest(rb), set_flags: false });
        ops.push(IrOp::Alu {
            op: AluOp::And,
            width: Width::W32,
            dst: T0,
            lhs: Operand::Reg(T0),
            rhs: Operand::Imm(0xFFFF_FFFC),
            set_flags: false,
        });
        let mut count = 0u64;
        for r in 0..8u8 {
            if (rlist & (1 << r)) != 0 {
                if l {
                    ops.push(IrOp::Load { dst: RegId::Guest(r), addr: T0, width: Width::W32, signed: false });
                } else {
                    ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(r)), width: Width::W32 });
                }
                ops.push(IrOp::Alu {
                    op: AluOp::Add,
                    width: Width::W32,
                    dst: T0,
                    lhs: Operand::Reg(T0),
                    rhs: Operand::Imm(4),
                    set_flags: false,
                });
                count += 1;
            }
        }
        if !(l && (rlist & (1 << rb)) != 0) {
            ops.push(IrOp::Alu {
                op: AluOp::Add,
                width: Width::W32,
                dst: RegId::Guest(rb),
                lhs: Operand::Reg(RegId::Guest(rb)),
                rhs: Operand::Imm(count * 4),
                set_flags: false,
            });
        }
        let mnem = if l { "ldmia" } else { "stmia" };
        return (format!("{mnem} r{rb}!, {{0x{rlist:02x}}}"), false, false);
    }

    // Format 14: PUSH / POP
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
            let count = (rlist.count_ones() + u32::from(rbit)) as u64;
            if count > 0 {
                ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: T1, lhs: Operand::Reg(SP), rhs: Operand::Imm(0xFFFF_FFFC), set_flags: false });
                for r in 0..8u8 {
                    if (rlist & (1 << r)) != 0 {
                        ops.push(IrOp::Load { dst: RegId::Guest(r), addr: T1, width: Width::W32, signed: false });
                        ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: T1, lhs: Operand::Reg(T1), rhs: Operand::Imm(4), set_flags: false });
                    }
                }
                if rbit {
                    ops.push(IrOp::Load { dst: T0, addr: T1, width: Width::W32, signed: false });
                }
                ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: SP, lhs: Operand::Reg(SP), rhs: Operand::Imm(count * 4), set_flags: false });
            }
            if rbit {
                ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: T0, lhs: Operand::Reg(T0), rhs: Operand::Imm(0xFFFF_FFFE), set_flags: false });
                ops.push(IrOp::Branch {
                    cond: Cond::Al,
                    target: BranchTarget::Reg(T0),
                    link: false,
                    link_ret: addr.wrapping_add(2),
                    exchange_thumb: false,
                    push_ret_stack: false,
                });
            }
            return (format!("pop {{0x{rlist:02x}}}"), rbit, false);
        }
    }

    // Format 13: Add offset to stack pointer (ADD / SUB SP, #imm7*4)
    if (insn & 0xFF00) == 0xB000 {
        let neg = (insn & 0x0080) != 0;
        let imm = ((insn & 0x7F) as u64) << 2;
        let alu = if neg { AluOp::Sub } else { AluOp::Add };
        ops.push(IrOp::Alu { op: alu, width: Width::W32, dst: SP, lhs: Operand::Reg(SP), rhs: Operand::Imm(imm), set_flags: false });
        return (format!("{} sp, #0x{imm:x}", if neg { "sub" } else { "add" }), false, false);
    }

    // Format 12: Load address (ADD Rd, PC/SP, #imm8*4)
    if (insn & 0xF000) == 0xA000 {
        let use_sp = (insn & 0x0800) != 0;
        let rd = ((insn >> 8) & 0x7) as u8;
        let imm = ((insn & 0xFF) as u64) << 2;
        if use_sp {
            ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: RegId::Guest(rd), lhs: Operand::Reg(SP), rhs: Operand::Imm(imm), set_flags: false });
            return (format!("add r{rd}, sp, #0x{imm:x}"), false, false);
        } else {
            let val = (pc_val & !3).wrapping_add(imm);
            ops.push(IrOp::MovImm { dst: RegId::Guest(rd), width: Width::W32, val });
            return (format!("add r{rd}, pc, #0x{imm:x} ; =0x{val:x}"), false, false);
        }
    }

    // Format 11: SP-relative load/store (STR / LDR Rd, [SP, #imm8*4])
    if (insn & 0xF000) == 0x9000 {
        let l = (insn & 0x0800) != 0;
        let rd = ((insn >> 8) & 0x7) as u8;
        let imm = ((insn & 0xFF) as u64) << 2;
        ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: T0, lhs: Operand::Reg(SP), rhs: Operand::Imm(imm), set_flags: false });
        if l {
            ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W32, signed: false });
            return (format!("ldr r{rd}, [sp, #0x{imm:x}]"), false, false);
        } else {
            ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(rd)), width: Width::W32 });
            return (format!("str r{rd}, [sp, #0x{imm:x}]"), false, false);
        }
    }

    // Format 10: Load/store halfword (STRH / LDRH Rd, [Rb, #imm5*2])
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

    // Format 9: Load/store with immediate offset (STR / LDR / STRB / LDRB)
    if (insn & 0xE000) == 0x6000 {
        let b = (insn & 0x1000) != 0;
        let l = (insn & 0x0800) != 0;
        let imm5 = ((insn >> 6) & 0x1F) as u64;
        let off = if b { imm5 } else { imm5 << 2 };
        let w = if b { Width::W8 } else { Width::W32 };
        let rb = ((insn >> 3) & 0x7) as u8;
        let rd = (insn & 0x7) as u8;
        ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: T0, lhs: Operand::Reg(RegId::Guest(rb)), rhs: Operand::Imm(off), set_flags: false });
        if l {
            ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: w, signed: false });
        } else {
            ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(rd)), width: w });
        }
        let mnem = match (l, b) {
            (false, false) => "str",
            (false, true) => "strb",
            (true, false) => "ldr",
            (true, true) => "ldrb",
        };
        return (format!("{mnem} r{rd}, [r{rb}, #0x{off:x}]"), false, false);
    }

    // Formats 7 & 8: Load/store with register offset & sign-extended byte/halfword
    if (insn & 0xF000) == 0x5000 {
        let h_fmt = (insn & 0x0200) != 0;
        let op = (insn >> 10) & 0x3;
        let ro = ((insn >> 6) & 0x7) as u8;
        let rb = ((insn >> 3) & 0x7) as u8;
        let rd = (insn & 0x7) as u8;
        ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: T0, lhs: Operand::Reg(RegId::Guest(rb)), rhs: Operand::Reg(RegId::Guest(ro)), set_flags: false });
        let mnem = if !h_fmt {
            match op {
                0 => { ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(rd)), width: Width::W32 }); "str" }
                1 => { ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(rd)), width: Width::W8 }); "strb" }
                2 => { ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W32, signed: false }); "ldr" }
                _ => { ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W8, signed: false }); "ldrb" }
            }
        } else {
            match op {
                0 => { ops.push(IrOp::Store { addr: T0, src: Operand::Reg(RegId::Guest(rd)), width: Width::W16 }); "strh" }
                1 => { ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W8, signed: true }); "ldsb" }
                2 => { ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W16, signed: false }); "ldrh" }
                _ => { ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W16, signed: true }); "ldsh" }
            }
        };
        return (format!("{mnem} r{rd}, [r{rb}, r{ro}]"), false, false);
    }

    // Format 6: PC-relative LDR Rd, [PC, #imm8*4]
    if (insn & 0xF800) == 0x4800 {
        let rd = ((insn >> 8) & 0x7) as u8;
        let imm = ((insn & 0xFF) as u64) << 2;
        let eff = (pc_val & !3).wrapping_add(imm);
        ops.push(IrOp::MovImm { dst: T0, width: Width::W32, val: eff });
        ops.push(IrOp::Load { dst: RegId::Guest(rd), addr: T0, width: Width::W32, signed: false });
        return (format!("ldr r{rd}, [pc, #0x{imm:x}] ; =0x{eff:x}"), false, false);
    }

    // Format 5: Hi-register operations / Branch exchange (ADD / CMP / MOV / BX)
    if (insn & 0xFC00) == 0x4400 {
        let op = (insn >> 8) & 0x3;
        let h1 = (insn >> 7) & 0x1;
        let h2 = (insn >> 6) & 0x1;
        let rd = ((h1 << 3) | (insn & 0x7)) as u8;
        let rs = ((h2 << 3) | ((insn >> 3) & 0x7)) as u8;
        if op == 3 {
            let src = read_arm_reg(ops, rs, pc_val, T0);
            ops.push(IrOp::Branch {
                cond: Cond::Al,
                target: BranchTarget::Reg(src),
                link: false,
                link_ret: addr.wrapping_add(2),
                exchange_thumb: true,
                push_ret_stack: false,
            });
            return (format!("bx r{rs}"), true, false);
        }
        let rs_reg = read_arm_reg(ops, rs, pc_val, T0);
        match op {
            0 => {
                let rd_reg = read_arm_reg(ops, rd, pc_val, T1);
                let dst = if rd == PC_REG { T2 } else { RegId::Guest(rd) };
                ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst, lhs: Operand::Reg(rd_reg), rhs: Operand::Reg(rs_reg), set_flags: false });
                if rd == PC_REG {
                    ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: T2, lhs: Operand::Reg(T2), rhs: Operand::Imm(0xFFFF_FFFE), set_flags: false });
                    ops.push(IrOp::Branch { cond: Cond::Al, target: BranchTarget::Reg(T2), link: false, link_ret: addr.wrapping_add(2), exchange_thumb: false, push_ret_stack: false });
                }
                return (format!("add r{rd}, r{rs}"), rd == PC_REG, false);
            }
            1 => {
                let rd_reg = read_arm_reg(ops, rd, pc_val, T1);
                ops.push(IrOp::Alu { op: AluOp::Cmp, width: Width::W32, dst: T2, lhs: Operand::Reg(rd_reg), rhs: Operand::Reg(rs_reg), set_flags: true });
                return (format!("cmp r{rd}, r{rs}"), false, false);
            }
            _ => {
                let dst = if rd == PC_REG { T2 } else { RegId::Guest(rd) };
                ops.push(IrOp::MovReg { dst, width: Width::W32, src: rs_reg, set_flags: false });
                if rd == PC_REG {
                    ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: T2, lhs: Operand::Reg(T2), rhs: Operand::Imm(0xFFFF_FFFE), set_flags: false });
                    ops.push(IrOp::Branch { cond: Cond::Al, target: BranchTarget::Reg(T2), link: false, link_ret: addr.wrapping_add(2), exchange_thumb: false, push_ret_stack: false });
                }
                return (format!("mov r{rd}, r{rs}"), rd == PC_REG, false);
            }
        }
    }

    // Format 4: Thumb ALU operations (all 16 opcodes)
    if (insn & 0xFC00) == 0x4000 {
        let op = (insn >> 6) & 0xF;
        let rs = ((insn >> 3) & 0x7) as u8;
        let rd = (insn & 0x7) as u8;
        let rd_r = RegId::Guest(rd);
        let rs_r = RegId::Guest(rs);
        let mnem = match op {
            0 => { ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "ands" }
            1 => { ops.push(IrOp::Alu { op: AluOp::Xor, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "eors" }
            2 => {
                ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: T0, lhs: Operand::Reg(rs_r), rhs: Operand::Imm(0xFF), set_flags: false });
                ops.push(IrOp::Alu { op: AluOp::Shl, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(T0), set_flags: true });
                "lsls"
            }
            3 => {
                ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: T0, lhs: Operand::Reg(rs_r), rhs: Operand::Imm(0xFF), set_flags: false });
                ops.push(IrOp::Alu { op: AluOp::Shr, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(T0), set_flags: true });
                "lsrs"
            }
            4 => {
                ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: T0, lhs: Operand::Reg(rs_r), rhs: Operand::Imm(0xFF), set_flags: false });
                ops.push(IrOp::Alu { op: AluOp::Sar, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(T0), set_flags: true });
                "asrs"
            }
            5 => { ops.push(IrOp::Alu { op: AluOp::Adc, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "adcs" }
            6 => { ops.push(IrOp::Alu { op: AluOp::Sbc, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "sbcs" }
            7 => {
                ops.push(IrOp::Alu { op: AluOp::And, width: Width::W32, dst: T0, lhs: Operand::Reg(rs_r), rhs: Operand::Imm(0xFF), set_flags: false });
                ops.push(IrOp::Alu { op: AluOp::Ror, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(T0), set_flags: true });
                "rors"
            }
            8 => { ops.push(IrOp::Alu { op: AluOp::Tst, width: Width::W32, dst: T0, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "tst" }
            9 => { ops.push(IrOp::Alu { op: AluOp::Rsb, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rs_r), rhs: Operand::Imm(0), set_flags: true }); "negs" }
            10 => { ops.push(IrOp::Alu { op: AluOp::Cmp, width: Width::W32, dst: T0, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "cmp" }
            11 => { ops.push(IrOp::Alu { op: AluOp::Add, width: Width::W32, dst: T0, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "cmn" }
            12 => { ops.push(IrOp::Alu { op: AluOp::Orr, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "orrs" }
            13 => { ops.push(IrOp::Alu { op: AluOp::Mul, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "muls" }
            14 => { ops.push(IrOp::Alu { op: AluOp::Bic, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rd_r), rhs: Operand::Reg(rs_r), set_flags: true }); "bics" }
            _ => { ops.push(IrOp::Alu { op: AluOp::Not, width: Width::W32, dst: rd_r, lhs: Operand::Reg(rs_r), rhs: Operand::Imm(0), set_flags: true }); "mvns" }
        };
        return (format!("{mnem} r{rd}, r{rs}"), false, false);
    }

    // Format 3: MOV / CMP / ADD / SUB immediate
    if (insn & 0xE000) == 0x2000 {
        let op = (insn >> 11) & 0x3;
        let rd = ((insn >> 8) & 0x7) as u8;
        let imm = (insn & 0xFF) as u64;
        match op {
            0 => {
                ops.push(IrOp::Alu {
                    op: AluOp::Orr,
                    width: Width::W32,
                    dst: RegId::Guest(rd),
                    lhs: Operand::Imm(0),
                    rhs: Operand::Imm(imm),
                    set_flags: true,
                });
                return (format!("movs r{rd}, #0x{imm:x}"), false, false);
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
                return (format!("adds r{rd}, #0x{imm:x}"), false, false);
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
                return (format!("subs r{rd}, #0x{imm:x}"), false, false);
            }
        }
    }

    // Format 2: Add/subtract register or 3-bit immediate
    if (insn & 0xF800) == 0x1800 {
        let imm_flag = (insn & 0x0400) != 0;
        let sub_flag = (insn & 0x0200) != 0;
        let rn_or_imm = ((insn >> 6) & 0x7) as u8;
        let rs = ((insn >> 3) & 0x7) as u8;
        let rd = (insn & 0x7) as u8;
        let rhs = if imm_flag {
            Operand::Imm(rn_or_imm as u64)
        } else {
            Operand::Reg(RegId::Guest(rn_or_imm))
        };
        let alu = if sub_flag { AluOp::Sub } else { AluOp::Add };
        ops.push(IrOp::Alu {
            op: alu,
            width: Width::W32,
            dst: RegId::Guest(rd),
            lhs: Operand::Reg(RegId::Guest(rs)),
            rhs,
            set_flags: true,
        });
        let mnem = if sub_flag { "subs" } else { "adds" };
        let desc = if imm_flag {
            format!("#{rn_or_imm}")
        } else {
            format!("r{rn_or_imm}")
        };
        return (format!("{mnem} r{rd}, r{rs}, {desc}"), false, false);
    }

    // Format 1: Move shifted register (LSL / LSR / ASR Rd, Rs, #imm5)
    if (insn & 0xE000) == 0x0000 {
        let op = (insn >> 11) & 0x3;
        let imm5 = ((insn >> 6) & 0x1F) as u64;
        let rs = ((insn >> 3) & 0x7) as u8;
        let rd = (insn & 0x7) as u8;
        let (alu, eff_imm, mnem) = match op {
            0 => (AluOp::Shl, imm5, "lsls"),
            1 => (AluOp::Shr, if imm5 == 0 { 32 } else { imm5 }, "lsrs"),
            _ => (AluOp::Sar, if imm5 == 0 { 32 } else { imm5 }, "asrs"),
        };
        ops.push(IrOp::Alu {
            op: alu,
            width: Width::W32,
            dst: RegId::Guest(rd),
            lhs: Operand::Reg(RegId::Guest(rs)),
            rhs: Operand::Imm(eff_imm),
            set_flags: true,
        });
        return (format!("{mnem} r{rd}, r{rs}, #{eff_imm}"), false, false);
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
