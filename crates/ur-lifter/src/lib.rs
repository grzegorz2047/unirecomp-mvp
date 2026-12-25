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

    while let Some((pc, thumb)) = queue.pop_front() {
        if lifted_insns >= max_total_insns || !visited.insert((pc, thumb)) {
            continue;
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
        for op in &block.ops {
            match op {
                IrOp::Branch { cond, target: BranchTarget::Imm(tgt), link, push_ret_stack, .. } => {
                    queue.push_back((*tgt, thumb));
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

    IrProgram { arch, entry_addr, blocks }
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
        // mov r1, #0x40000000  (imm8=0x04, rot=1 -> rotate_right(2) = 0x01; imm8=0x01, rot=1 -> 0x40000000 = 0xE3A01101)
        let code = 0xE3A0_1101u32.to_le_bytes();
        let read = |a: u64| code.get(a as usize).copied();
        let blk = lift_block(Arch::Arm7Tdmi, &read, 0, false, 4);
        assert!(matches!(
            blk.ops[0],
            IrOp::MovImm { dst: RegId::Guest(1), width: Width::W32, val: 0x4000_0000 }
        ));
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
