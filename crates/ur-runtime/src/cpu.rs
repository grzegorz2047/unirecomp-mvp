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
    pub cpsr_mode: u8,
    pub cpsr_irq_disable: bool,
    pub cpsr_fiq_disable: bool,
    pub spsr_irq: u32,
    pub spsr_svc: u32,
    pub banked_sp_usr: u32,
    pub banked_lr_usr: u32,
    pub banked_sp_irq: u32,
    pub banked_lr_irq: u32,
    pub banked_sp_svc: u32,
    pub banked_lr_svc: u32,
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
            cpsr_mode: 0x1F,
            cpsr_irq_disable: false,
            cpsr_fiq_disable: false,
            spsr_irq: 0x1F,
            spsr_svc: 0x1F,
            banked_sp_usr: 0x0300_7F00,
            banked_lr_usr: 0,
            banked_sp_irq: 0x0300_7FA0,
            banked_lr_irq: 0,
            banked_sp_svc: 0x0300_7FE0,
            banked_lr_svc: 0,
            halted: false,
            exit_code: None,
            halt_reason: None,
        }
    }

    pub fn read_cpsr(&self) -> u32 {
        let mut v = (self.cpsr_mode & 0x1F) as u32;
        if self.thumb {
            v |= 1 << 5;
        }
        if self.cpsr_fiq_disable {
            v |= 1 << 6;
        }
        if self.cpsr_irq_disable {
            v |= 1 << 7;
        }
        if self.flags.v {
            v |= 1 << 28;
        }
        if self.flags.c {
            v |= 1 << 29;
        }
        if self.flags.z {
            v |= 1 << 30;
        }
        if self.flags.n {
            v |= 1 << 31;
        }
        v
    }

    pub fn read_psr(&self, spsr: bool) -> u32 {
        if !spsr {
            return self.read_cpsr();
        }
        match self.cpsr_mode & 0x1F {
            0x12 => self.spsr_irq,
            0x13 => self.spsr_svc,
            _ => self.read_cpsr(),
        }
    }

    pub fn switch_mode(&mut self, new_mode: u8) {
        let old = self.cpsr_mode & 0x1F;
        let dst = new_mode & 0x1F;
        if old == dst {
            return;
        }
        let sp = self.gpr[13] as u32;
        let lr = self.gpr[14] as u32;
        match old {
            0x12 => {
                self.banked_sp_irq = sp;
                self.banked_lr_irq = lr;
            }
            0x13 => {
                self.banked_sp_svc = sp;
                self.banked_lr_svc = lr;
            }
            _ => {
                self.banked_sp_usr = sp;
                self.banked_lr_usr = lr;
            }
        }
        let (new_sp, new_lr) = match dst {
            0x12 => (self.banked_sp_irq, self.banked_lr_irq),
            0x13 => (self.banked_sp_svc, self.banked_lr_svc),
            _ => (self.banked_sp_usr, self.banked_lr_usr),
        };
        self.gpr[13] = new_sp as u64;
        self.gpr[14] = new_lr as u64;
        self.cpsr_mode = dst;
    }

    pub fn write_psr(&mut self, spsr: bool, field_mask: u8, val: u32) {
        let mut mask = 0u32;
        if (field_mask & 0x01) != 0 {
            mask |= 0x0000_00FF;
        }
        if (field_mask & 0x02) != 0 {
            mask |= 0x0000_FF00;
        }
        if (field_mask & 0x04) != 0 {
            mask |= 0x00FF_0000;
        }
        if (field_mask & 0x08) != 0 {
            mask |= 0xFF00_0000;
        }
        if spsr {
            match self.cpsr_mode & 0x1F {
                0x12 => self.spsr_irq = (self.spsr_irq & !mask) | (val & mask),
                0x13 => self.spsr_svc = (self.spsr_svc & !mask) | (val & mask),
                _ => {}
            }
            return;
        }
        if (field_mask & 0x01) != 0 {
            self.switch_mode((val & 0x1F) as u8);
            self.cpsr_fiq_disable = (val & (1 << 6)) != 0;
            self.cpsr_irq_disable = (val & (1 << 7)) != 0;
            // Bit 4 (0x10) indicates exception-return restore of Thumb T bit from SPSR.
            if (field_mask & 0x10) != 0 {
                self.thumb = (val & (1 << 5)) != 0;
            }
        }
        if (field_mask & 0x08) != 0 {
            self.flags.v = (val & (1 << 28)) != 0;
            self.flags.c = (val & (1 << 29)) != 0;
            self.flags.z = (val & (1 << 30)) != 0;
            self.flags.n = (val & (1 << 31)) != 0;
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
            AluOp::Adc => {
                let cin = self.flags.c as u128;
                let sum = (a as u128) + (b as u128) + cin;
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
            AluOp::Sbc => {
                let borrow = (!self.flags.c) as u128;
                let sub = (b as u128) + borrow;
                let r = a.wrapping_sub(sub as u64) & mask;
                let carry = (a as u128) >= sub;
                let ovf = ((a ^ b) & (a ^ r) & sign) != 0;
                (r, carry, ovf)
            }
            AluOp::Rsb => {
                let r = b.wrapping_sub(a) & mask;
                let carry = b >= a;
                let ovf = ((b ^ a) & (b ^ r) & sign) != 0;
                (r, carry, ovf)
            }
            AluOp::Rsc => {
                let borrow = (!self.flags.c) as u128;
                let sub = (a as u128) + borrow;
                let r = b.wrapping_sub(sub as u64) & mask;
                let carry = (b as u128) >= sub;
                let ovf = ((b ^ a) & (b ^ r) & sign) != 0;
                (r, carry, ovf)
            }
            AluOp::Mul => {
                let r = a.wrapping_mul(b) & mask;
                (r, self.flags.c, self.flags.v)
            }
            AluOp::And | AluOp::Tst => (a & b, self.flags.c, self.flags.v),
            AluOp::Orr => (a | b, self.flags.c, self.flags.v),
            AluOp::Xor | AluOp::Teq => (a ^ b, self.flags.c, self.flags.v),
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
                let sh = b as u32;
                let signed_a = sign_extend(a, width);
                let (r, carry) = if sh == 0 {
                    (a, self.flags.c)
                } else if sh >= bits {
                    let c = (a & sign) != 0;
                    (if signed_a < 0 { mask } else { 0 }, c)
                } else {
                    let carry = ((a >> (sh - 1)) & 1) != 0;
                    (((signed_a >> sh) as u64) & mask, carry)
                };
                (r, carry, self.flags.v)
            }
            AluOp::Ror => {
                if b == 0 {
                    (a, self.flags.c, self.flags.v)
                } else {
                    let sh = (b as u32) % bits;
                    let r = if sh == 0 {
                        a
                    } else {
                        ((a >> sh) | (a << (bits - sh))) & mask
                    };
                    (r, (r & sign) != 0, self.flags.v)
                }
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

    #[test]
    fn arm_psr_banking_and_carry_alu() {
        let mut cpu = CpuState::new(Arch::Arm7Tdmi, 0x0800_0000);
        cpu.gpr[13] = 0x0300_7F00;
        cpu.gpr[14] = 0x0800_1111;

        // Switch SYS -> IRQ and update IRQ SP
        cpu.write_psr(false, 0x01, 0x12 | 0x80);
        assert_eq!(cpu.cpsr_mode, 0x12);
        assert!(cpu.cpsr_irq_disable);
        assert_eq!(cpu.gpr[13], 0x0300_7FA0);
        cpu.gpr[13] = 0x0300_7F80;

        // Restore SYS and check banked registers
        cpu.write_psr(false, 0x01, 0x1F);
        assert_eq!(cpu.gpr[13], 0x0300_7F00);
        assert_eq!(cpu.gpr[14], 0x0800_1111);
        assert_eq!(cpu.banked_sp_irq, 0x0300_7F80);

        // ADC / SBC / RSC / TEQ
        cpu.flags.c = true;
        assert_eq!(cpu.exec_alu(AluOp::Adc, Width::W32, 0xFFFF_FFFF, 0, true), 0);
        assert!(cpu.flags.c && cpu.flags.z);
        cpu.flags.c = false;
        assert_eq!(cpu.exec_alu(AluOp::Sbc, Width::W32, 10, 5, true), 4);
        assert!(cpu.flags.c);
        cpu.flags.c = false;
        assert_eq!(cpu.exec_alu(AluOp::Rsc, Width::W32, 5, 10, true), 4);
        cpu.exec_alu(AluOp::Teq, Width::W32, 0xAA, 0xAA, true);
        assert!(cpu.flags.z);

        // SAR carry-out: sh==0 preserves C; sh<32 takes bit (sh-1); sh>=32 takes sign bit
        cpu.flags.c = true;
        assert_eq!(cpu.exec_alu(AluOp::Sar, Width::W32, 0x0000_0002, 0, true), 2);
        assert!(cpu.flags.c);
        assert_eq!(cpu.exec_alu(AluOp::Sar, Width::W32, 0x0000_0002, 2, true), 0);
        assert!(cpu.flags.c);
        assert_eq!(cpu.exec_alu(AluOp::Sar, Width::W32, 0x8000_0000, 32, true), 0xFFFF_FFFF);
        assert!(cpu.flags.c);
        assert_eq!(cpu.exec_alu(AluOp::Sar, Width::W32, 0x7FFF_FFFF, 32, true), 0);
        assert!(!cpu.flags.c);

        // ROR carry-out: b==0 preserves C; otherwise bit 31 of result
        cpu.flags.c = false;
        assert_eq!(cpu.exec_alu(AluOp::Ror, Width::W32, 1, 0, true), 1);
        assert!(!cpu.flags.c);
        assert_eq!(cpu.exec_alu(AluOp::Ror, Width::W32, 1, 1, true), 0x8000_0000);
        assert!(cpu.flags.c);
        assert_eq!(cpu.exec_alu(AluOp::Ror, Width::W32, 1, 32, true), 1);
        assert!(!cpu.flags.c);
    }
}
