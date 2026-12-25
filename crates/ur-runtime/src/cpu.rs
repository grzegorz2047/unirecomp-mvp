//! Unified guest CPU state, canonical condition flags, and width-accurate ALU semantics.

use ur_ir::{AluOp, Arch, Cond, RegId, Width};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    pub z: bool,
    pub n: bool,
    /// Signed overflow.
    pub v: bool,
    /// Carry out for addition; for subtraction `lhs - rhs`, `c = lhs >= rhs` (no borrow).
    pub c: bool,
}

#[derive(Debug, Clone)]
pub struct CpuState {
    pub arch: Arch,
    pub gpr: [u64; 16],
    pub temp: [u64; 4],
    pub pc: u64,
    pub thumb: bool,
    pub flags: Flags,
    pub halted: bool,
    pub exit_code: Option<i64>,
    pub halt_reason: Option<String>,
}

impl CpuState {
    pub fn new(arch: Arch, entry_pc: u64) -> Self {
        Self {
            arch,
            gpr: [0; 16],
            temp: [0; 4],
            pc: entry_pc,
            thumb: false,
            flags: Flags::default(),
            halted: false,
            exit_code: None,
            halt_reason: None,
        }
    }

    pub fn read_reg(&self, id: RegId) -> u64 {
        match id {
            RegId::Guest(i) => self.gpr[(i & 15) as usize],
            RegId::Temp(i) => self.temp[(i & 3) as usize],
        }
    }

    pub fn write_reg(&mut self, id: RegId, width: Width, val: u64) {
        let masked = val & width.mask();
        match id {
            RegId::Temp(i) => self.temp[(i & 3) as usize] = masked,
            RegId::Guest(i) => {
                let idx = (i & 15) as usize;
                match (self.arch, width) {
                    // x86-64 rule: 32-bit writes zero-extend to full 64-bit register.
                    (Arch::X86_64, Width::W32) | (Arch::X86_64, Width::W64) => {
                        self.gpr[idx] = masked;
                    }
                    // x86-64 8/16-bit writes preserve upper bits.
                    (Arch::X86_64, Width::W8) | (Arch::X86_64, Width::W16) => {
                        self.gpr[idx] = (self.gpr[idx] & !width.mask()) | masked;
                    }
                    // ARM7TDMI is 32-bit.
                    (Arch::Arm7Tdmi, _) => {
                        self.gpr[idx] = masked & 0xFFFF_FFFF;
                    }
                }
            }
        }
    }

    pub fn eval_cond(&self, cond: Cond) -> bool {
        let f = self.flags;
        match cond {
            Cond::Al => true,
            Cond::Eq => f.z,
            Cond::Ne => !f.z,
            Cond::Cs => f.c,
            Cond::Cc => !f.c,
            Cond::Mi => f.n,
            Cond::Pl => !f.n,
            Cond::Vs => f.v,
            Cond::Vc => !f.v,
            Cond::Hi => f.c && !f.z,
            Cond::Ls => !f.c || f.z,
            Cond::Ge => f.n == f.v,
            Cond::Lt => f.n != f.v,
            Cond::Gt => !f.z && (f.n == f.v),
            Cond::Le => f.z || (f.n != f.v),
        }
    }

    pub fn exec_alu(&mut self, op: AluOp, width: Width, lhs: u64, rhs: u64, set_flags: bool) -> u64 {
        let mask = width.mask();
        let sign = width.sign_bit();
        let a = lhs & mask;
        let b = rhs & mask;
        let bits = width.bits();

        let (res, c, v) = match op {
            AluOp::Add => {
                let sum = (a as u128) + (b as u128);
                let r = (sum as u64) & mask;
                let carry = (sum >> bits) != 0;
                let ovf = ((!(a ^ b)) & (a ^ r) & sign) != 0;
                (r, carry, ovf)
            }
            AluOp::Sub | AluOp::Cmp => {
                let r = a.wrapping_sub(b) & mask;
                // Canonical ARM/inverted-borrow carry: true iff a >= b unsigned.
                let carry = a >= b;
                let ovf = ((a ^ b) & (a ^ r) & sign) != 0;
                (r, carry, ovf)
            }
            AluOp::Rsb => {
                let r = b.wrapping_sub(a) & mask;
                let carry = b >= a;
                let ovf = ((b ^ a) & (b ^ r) & sign) != 0;
                (r, carry, ovf)
            }
            AluOp::Mul => {
                let r = a.wrapping_mul(b) & mask;
                (r, self.flags.c, self.flags.v)
            }
            AluOp::And | AluOp::Tst => (a & b, self.flags.c, self.flags.v),
            AluOp::Orr => (a | b, self.flags.c, self.flags.v),
            AluOp::Xor => (a ^ b, self.flags.c, self.flags.v),
            AluOp::Bic => (a & (!b & mask), self.flags.c, self.flags.v),
            AluOp::Not => ((!a) & mask, self.flags.c, self.flags.v),
            AluOp::Shl => {
                let sh = b as u32;
                if sh == 0 {
                    (a, self.flags.c, self.flags.v)
                } else if sh >= bits {
                    (0, sh == bits && (a & 1) != 0, self.flags.v)
                } else {
                    let r = (a << sh) & mask;
                    let carry = ((a >> (bits - sh)) & 1) != 0;
                    (r, carry, self.flags.v)
                }
            }
            AluOp::Shr => {
                let sh = b as u32;
                if sh == 0 {
                    (a, self.flags.c, self.flags.v)
                } else if sh >= bits {
                    (0, sh == bits && (a & sign) != 0, self.flags.v)
                } else {
                    let r = a >> sh;
                    let carry = ((a >> (sh - 1)) & 1) != 0;
                    (r, carry, self.flags.v)
                }
            }
            AluOp::Sar => {
                let sh = (b as u32).min(bits);
                let signed_a = sign_extend(a, width);
                let r = if sh >= bits {
                    if signed_a < 0 { mask } else { 0 }
                } else {
                    ((signed_a >> sh) as u64) & mask
                };
                (r, self.flags.c, self.flags.v)
            }
            AluOp::Ror => {
                let sh = (b as u32) % bits;
                let r = if sh == 0 {
                    a
                } else {
                    ((a >> sh) | (a << (bits - sh))) & mask
                };
                (r, self.flags.c, self.flags.v)
            }
        };

        if set_flags {
            self.flags.z = res == 0;
            self.flags.n = (res & sign) != 0;
            self.flags.c = c;
            self.flags.v = v;
        }
        res
    }

    pub fn snapshot_regs(&self) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(17);
        for i in 0..16u8 {
            let name = self.arch.reg_name(RegId::Guest(i));
            let val = if i == 15 && self.arch == Arch::Arm7Tdmi {
                self.pc
            } else {
                self.gpr[i as usize]
            };
            out.push((name, format!("0x{val:x}")));
        }
        if self.arch == Arch::X86_64 {
            out.push(("rip".into(), format!("0x{:x}", self.pc)));
        }
        out.push((
            "flags".into(),
            format!(
                "Z={} N={} C={} V={}",
                self.flags.z as u8, self.flags.n as u8, self.flags.c as u8, self.flags.v as u8
            ),
        ));
        out
    }
}

pub fn sign_extend(val: u64, width: Width) -> i64 {
    match width {
        Width::W8 => (val as u8) as i8 as i64,
        Width::W16 => (val as u16) as i16 as i64,
        Width::W32 => (val as u32) as i32 as i64,
        Width::W64 => val as i64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_flags_and_x86_zero_extension() {
        let mut cpu = CpuState::new(Arch::X86_64, 0x400000);
        cpu.gpr[0] = 0xFFFF_FFFF_1234_5678;
        cpu.write_reg(RegId::Guest(0), Width::W32, 0x89AB_CDEF);
        assert_eq!(cpu.gpr[0], 0x0000_0000_89AB_CDEF);

        // Unsigned comparison 5 - 10 => c=false (borrow), n=true, z=false
        cpu.exec_alu(AluOp::Cmp, Width::W32, 5, 10, true);
        assert!(!cpu.flags.c);
        assert!(cpu.eval_cond(Cond::Cc)); // JB / ARM CC
        assert!(cpu.eval_cond(Cond::Lt)); // JL / ARM LT

        // 10 - 5 => c=true (no borrow)
        cpu.exec_alu(AluOp::Cmp, Width::W32, 10, 5, true);
        assert!(cpu.flags.c);
        assert!(cpu.eval_cond(Cond::Hi)); // JA / ARM HI
    }
}
