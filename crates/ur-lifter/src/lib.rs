pub mod arm7;
pub mod x86_64;

use std::collections::{BTreeMap, HashSet, VecDeque};
use ur_ir::{Arch, BranchTarget, IrBlock, IrOp, IrProgram};

pub fn lift_block(
    arch: Arch,
    read_byte: &dyn Fn(u64) -> Option<u8>,
    addr: u64,
    thumb: bool,
    max_insns_per_block: usize,
) -> IrBlock {
    match arch {
        Arch::Arm7Tdmi => arm7::lift_arm_block(read_byte, addr, thumb, max_insns_per_block),
        Arch::X86_64 => x86_64::lift_x86_64_block(read_byte, addr, max_insns_per_block),
    }
}

pub fn lift_static_cfg(
    arch: Arch,
    read_byte: &dyn Fn(u64) -> Option<u8>,
    entry_addr: u64,
    max_total_insns: usize,
) -> IrProgram {
    let mut blocks = BTreeMap::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back((entry_addr, false));
    let mut lifted_insns = 0usize;
    let mut limit_reached = false;

    let reg_idx = |r: ur_ir::RegId| -> usize {
        match r {
            ur_ir::RegId::Guest(i) => (i & 15) as usize,
            ur_ir::RegId::Temp(i) => 16 + (i & 3) as usize,
        }
    };

    while let Some((pc, thumb)) = queue.pop_front() {
        if !visited.insert((pc, thumb)) {
            continue;
        }
        if lifted_insns >= max_total_insns {
            limit_reached = true;
            break;
        }
        let budget = (max_total_insns - lifted_insns).min(64);
        let block = lift_block(arch, read_byte, pc, thumb, budget);
        lifted_insns += block.guest_insns.len();
        let end_addr = block.end_addr;
        let has_uncond_end = block.ops.iter().any(|op| {
            matches!(
                op,
                IrOp::Branch { cond: ur_ir::Cond::Al, link: false, push_ret_stack: false, .. }
                    | IrOp::Halt { .. }
                    | IrOp::Unimplemented { .. }
            )
        });

        let mut consts: [Option<u64>; 20] = [None; 20];
        let eval_op = |c: &[Option<u64>; 20], op: ur_ir::Operand| -> Option<u64> {
            match op {
                ur_ir::Operand::Imm(v) => Some(v),
                ur_ir::Operand::Reg(r) => c[reg_idx(r)],
            }
        };

        for op in &block.ops {
            match op {
                IrOp::MovImm { dst, width, val } => {
                    consts[reg_idx(*dst)] = Some(*val & width.mask());
                }
                IrOp::MovReg { dst, width, src, .. } => {
                    consts[reg_idx(*dst)] = consts[reg_idx(*src)].map(|v| v & width.mask());
                }
                IrOp::Alu { op: alu, width, dst, lhs, rhs, .. } => {
                    if !matches!(alu, ur_ir::AluOp::Cmp | ur_ir::AluOp::Tst | ur_ir::AluOp::Teq) {
                        let v = match (eval_op(&consts, *lhs), eval_op(&consts, *rhs)) {
                            (Some(a), Some(b)) => match alu {
                                ur_ir::AluOp::Add => Some(a.wrapping_add(b) & width.mask()),
                                ur_ir::AluOp::Sub => Some(a.wrapping_sub(b) & width.mask()),
                                ur_ir::AluOp::Orr => Some((a | b) & width.mask()),
                                ur_ir::AluOp::And => Some((a & b) & width.mask()),
                                _ => None,
                            },
                            _ => None,
                        };
                        consts[reg_idx(*dst)] = v;
                    }
                }
                IrOp::Load { dst, addr, width: ur_ir::Width::W32, signed: false } => {
                    let v = consts[reg_idx(*addr)].and_then(|a| {
                        let b0 = read_byte(a)?;
                        let b1 = read_byte(a + 1)?;
                        let b2 = read_byte(a + 2)?;
                        let b3 = read_byte(a + 3)?;
                        Some(u32::from_le_bytes([b0, b1, b2, b3]) as u64)
                    });
                    consts[reg_idx(*dst)] = v;
                }
                IrOp::Load { dst, .. } | IrOp::ReadPsr { dst, .. } => {
                    consts[reg_idx(*dst)] = None;
                }
                IrOp::Store { addr, src: ur_ir::Operand::Reg(val_reg), width: ur_ir::Width::W32 } => {
                    if arch == Arch::Arm7Tdmi {
                        if let (Some(a), Some(handler)) = (consts[reg_idx(*addr)], consts[reg_idx(*val_reg)]) {
                            let is_irq_vec = a == 0x0300_7FFC || a == 0x03FF_FFFC;
                            if is_irq_vec && handler >= 0x0800_0000 && handler < 0x0E00_0000 {
                                queue.push_back((handler & !3, false));
                            }
                        }
                    }
                }
                IrOp::Branch { cond, target: BranchTarget::Imm(tgt), link, exchange_thumb, push_ret_stack, .. } => {
                    let (t_addr, t_thumb) = if *exchange_thumb {
                        (*tgt & !1, (*tgt & 1) != 0)
                    } else {
                        (*tgt, thumb)
                    };
                    queue.push_back((t_addr, t_thumb));
                    if *cond != ur_ir::Cond::Al || *link || *push_ret_stack {
                        queue.push_back((end_addr, thumb));
                    }
                }
                IrOp::Branch { cond, target: BranchTarget::Reg(r), link, exchange_thumb, push_ret_stack, .. } => {
                    if let Some(val) = consts[reg_idx(*r)] {
                        let (t_addr, t_thumb) = if *exchange_thumb {
                            (val & !1, (val & 1) != 0)
                        } else {
                            (val, thumb)
                        };
                        if t_addr != 0 {
                            queue.push_back((t_addr, t_thumb));
                        }
                    }
                    if *cond != ur_ir::Cond::Al || *link || *push_ret_stack {
                        queue.push_back((end_addr, thumb));
                    }
                }
                IrOp::Syscall { ret_addr, .. } => {
                    queue.push_back((*ret_addr, thumb));
                }
                _ => {}
            }
        }
        if !has_uncond_end && block.ops.last().is_some() && !block.guest_insns.is_empty() {
            queue.push_back((end_addr, thumb));
        }
        blocks.insert(pc, block);
    }

    IrProgram {
        arch,
        entry_addr,
        blocks,
        insn_limit: Some(max_total_insns),
        limit_reached,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ur_ir::{AluOp, Cond, Operand, RegId, Width};

    #[test]
    fn arm_pc_relative_ldr_and_strh() {
        // ldr r0, [pc, #0x10]  -> 0xE59F0010
        // strh r0, [r1]        -> 0xE1C100B0
        // b 0x08000010         -> 0xEA000002 (from addr=0x08000008, pc+8=0x08000010)
        let code: [u8; 12] = [
            0x10, 0x00, 0x9F, 0xE5,
            0xB0, 0x00, 0xC1, 0xE1,
            0x02, 0x00, 0x00, 0xEA,
        ];
        let base = 0x0800_0000u64;
        let read = |a: u64| code.get(a.checked_sub(base)? as usize).copied();
        let blk = lift_block(Arch::Arm7Tdmi, &read, base, false, 16);
        assert_eq!(blk.guest_insns.len(), 3);
        assert_eq!(blk.unimplemented_count, 0);
        // First op materializes pc = base + 8
        assert!(matches!(
            blk.ops[0],
            IrOp::MovImm { val, .. } if val == base + 8
        ));
        assert!(blk.ops.iter().any(|op| matches!(op, IrOp::Store { width: Width::W16, .. })));
        assert!(blk.ops.iter().any(|op| matches!(op, IrOp::Branch { cond: Cond::Al, target: BranchTarget::Imm(0x0800_0018), .. })));
    }

    #[test]
    fn arm_barrel_shifter_mov_imm() {
        // mov r1, #0x40000000  (imm8=0x01, rot=1 -> 0x40000000 = 0xE3A01101)
        let code = 0xE3A0_1101u32.to_le_bytes();
        let read = |a: u64| code.get(a as usize).copied();
        let blk = lift_block(Arch::Arm7Tdmi, &read, 0, false, 4);
        assert!(matches!(
            blk.ops[0],
            IrOp::MovImm { dst: RegId::Guest(1), width: Width::W32, val: 0x4000_0000 }
        ));
    }

    #[test]
    fn arm_mrs_msr_umull_adc_sbc_teq_and_swp() {
        let insns: [u32; 7] = [
            0xE121_F000, // msr cpsr_c, r0
            0xE321_F01F, // msr cpsr_c, #0x1f
            0xE10F_1000, // mrs r1, cpsr
            0xE083_2190, // umull r2, r3, r0, r1
            0xE0A0_0001, // adc r0, r0, r1
            0xE0C0_0001, // sbc r0, r0, r1
            0xE130_0001, // teq r0, r1
        ];
        let mut bytes = Vec::new();
        for i in insns {
            bytes.extend_from_slice(&i.to_le_bytes());
        }
        bytes.extend_from_slice(&0xE104_2093u32.to_le_bytes()); // swp r2, r3, [r4]
        let read = |a: u64| bytes.get(a as usize).copied();
        let blk = lift_block(Arch::Arm7Tdmi, &read, 0, false, 8);
        assert_eq!(blk.unimplemented_count, 0, "unexpected unimpl: {:?}", blk.ops);
        assert!(blk.ops.iter().any(|op| matches!(op, IrOp::WritePsr { spsr: false, field_mask: 1, .. })));
        assert!(blk.ops.iter().any(|op| matches!(op, IrOp::ReadPsr { spsr: false, .. })));
        assert!(blk.ops.iter().any(|op| matches!(op, IrOp::Alu { op: AluOp::Mul, width: Width::W64, .. })));
        assert!(blk.ops.iter().any(|op| matches!(op, IrOp::Alu { op: AluOp::Adc, .. })));
        assert!(blk.ops.iter().any(|op| matches!(op, IrOp::Alu { op: AluOp::Sbc, .. })));
        assert!(blk.ops.iter().any(|op| matches!(op, IrOp::Alu { op: AluOp::Teq, set_flags: true, .. })));
    }

    #[test]
    fn thumb_fused_bl_and_cfg_arm_to_thumb_bx() {
        // ARM @ 0x08000000:
        //   0x08000000: ldr r0, [pc, #0x0]  (loads from 0x08000008 = 0x0800000D -> Thumb 0x0800000C)
        //   0x08000004: bx r0
        //   0x08000008: .word 0x0800000D
        // Thumb @ 0x0800000C:
        //   0x0800000C: movs r0, #5         (0x2005)
        //   0x0800000E: lsls r0, r0, #2     (0x0080)
        //   0x08000010: bl +0x04            (0xF000 0xF802 -> target 0x08000018)
        //   0x08000014: swi #0x05           (0xDF05)
        //   0x08000016: nop                 (0x46C0)
        //   0x08000018: bx lr               (0x4770)
        let mut rom = Vec::new();
        rom.extend_from_slice(&0xE59F_0000u32.to_le_bytes());
        rom.extend_from_slice(&0xE12F_FF10u32.to_le_bytes());
        rom.extend_from_slice(&0x0800_000Du32.to_le_bytes());
        for hw in [0x2005u16, 0x0080, 0xF000, 0xF802, 0xDF05, 0x46C0, 0x4770] {
            rom.extend_from_slice(&hw.to_le_bytes());
        }
        let base = 0x0800_0000u64;
        let read = |a: u64| rom.get(a.checked_sub(base)? as usize).copied();
        let prog = lift_static_cfg(Arch::Arm7Tdmi, &read, base, 64);
        assert!(prog.blocks.contains_key(&0x0800_000C), "CFG should follow BX into Thumb block");
        let thumb_blk = &prog.blocks[&0x0800_000C];
        assert!(thumb_blk.thumb);
        assert_eq!(thumb_blk.unimplemented_count, 0);
        assert!(thumb_blk.ops.iter().any(|op| matches!(
            op,
            IrOp::Branch { target: BranchTarget::Imm(0x0800_0018), link: true, link_ret: 0x0800_0015, .. }
        )), "fused BL expected in {:?}", thumb_blk.ops);
        assert!(prog.blocks.contains_key(&0x0800_0018), "CFG should follow fused Thumb BL target");
    }

    #[test]
    fn x86_64_lea_rip_and_syscall() {
        // lea rsi, [rip + 0x10]  -> 48 8D 35 10 00 00 00 (7 bytes)
        // syscall                -> 0F 05
        let code: [u8; 9] = [0x48, 0x8D, 0x35, 0x10, 0x00, 0x00, 0x00, 0x0F, 0x05];
        let base = 0x400000u64;
        let read = |a: u64| code.get(a.checked_sub(base)? as usize).copied();
        let blk = lift_block(Arch::X86_64, &read, base, false, 8);
        assert_eq!(blk.guest_insns.len(), 2);
        assert_eq!(blk.unimplemented_count, 0);
        // RIP-rel effective address = 0x400000 + 7 + 0x10 = 0x400017
        assert!(matches!(blk.ops[0], IrOp::MovImm { val: 0x400017, .. }));
        assert!(matches!(blk.ops.last(), Some(IrOp::Syscall { .. })));
    }

    #[test]
    fn x86_64_xor_eax_eax_sets_w32() {
        // xor eax, eax -> 31 C0
        let code = [0x31u8, 0xC0];
        let read = |a: u64| code.get(a as usize).copied();
        let blk = lift_block(Arch::X86_64, &read, 0, false, 4);
        assert!(matches!(
            blk.ops[0],
            IrOp::Alu {
                op: AluOp::Xor,
                width: Width::W32,
                dst: RegId::Guest(0),
                lhs: Operand::Reg(RegId::Guest(0)),
                rhs: Operand::Reg(RegId::Guest(0)),
                set_flags: true,
            }
        ));
    }
}
