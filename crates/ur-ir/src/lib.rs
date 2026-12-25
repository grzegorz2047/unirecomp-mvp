//! Unified Intermediate Representation (`UniIR`) shared across guest ISAs.

use std::collections::BTreeMap;
use std::fmt;
use ur_core::json::JsonValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Arm7Tdmi,
    X86_64,
}

impl Arch {
    pub fn as_str(&self) -> &'static str {
        match self {
            Arch::Arm7Tdmi => "arm7tdmi",
            Arch::X86_64 => "x86_64",
        }
    }

    pub fn reg_name(&self, reg: RegId) -> String {
        match reg {
            RegId::Temp(i) => format!("t{i}"),
            RegId::Guest(i) => match self {
                Arch::Arm7Tdmi => match i {
                    13 => "sp".into(),
                    14 => "lr".into(),
                    15 => "pc".into(),
                    _ => format!("r{i}"),
                },
                Arch::X86_64 => match i {
                    0 => "rax".into(),
                    1 => "rcx".into(),
                    2 => "rdx".into(),
                    3 => "rbx".into(),
                    4 => "rsp".into(),
                    5 => "rbp".into(),
                    6 => "rsi".into(),
                    7 => "rdi".into(),
                    8..=15 => format!("r{i}"),
                    _ => format!("g{i}"),
                },
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    W8,
    W16,
    W32,
    W64,
}

impl Width {
    pub fn bytes(&self) -> usize {
        match self {
            Width::W8 => 1,
            Width::W16 => 2,
            Width::W32 => 4,
            Width::W64 => 8,
        }
    }

    pub fn bits(&self) -> u32 {
        (self.bytes() * 8) as u32
    }

    pub fn mask(&self) -> u64 {
        match self {
            Width::W8 => 0xFF,
            Width::W16 => 0xFFFF,
            Width::W32 => 0xFFFF_FFFF,
            Width::W64 => u64::MAX,
        }
    }

    pub fn sign_bit(&self) -> u64 {
        1u64 << (self.bits() - 1)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Width::W8 => "i8",
            Width::W16 => "i16",
            Width::W32 => "i32",
            Width::W64 => "i64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegId {
    Guest(u8),
    Temp(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cond {
    Al,
    Eq,
    Ne,
    Cs,
    Cc,
    Mi,
    Pl,
    Vs,
    Vc,
    Hi,
    Ls,
    Ge,
    Lt,
    Gt,
    Le,
}

impl Cond {
    pub fn as_str(&self) -> &'static str {
        match self {
            Cond::Al => "al",
            Cond::Eq => "eq",
            Cond::Ne => "ne",
            Cond::Cs => "cs",
            Cond::Cc => "cc",
            Cond::Mi => "mi",
            Cond::Pl => "pl",
            Cond::Vs => "vs",
            Cond::Vc => "vc",
            Cond::Hi => "hi",
            Cond::Ls => "ls",
            Cond::Ge => "ge",
            Cond::Lt => "lt",
            Cond::Gt => "gt",
            Cond::Le => "le",
        }
    }

    pub fn from_arm(code: u8) -> Self {
        match code & 0xF {
            0x0 => Cond::Eq,
            0x1 => Cond::Ne,
            0x2 => Cond::Cs,
            0x3 => Cond::Cc,
            0x4 => Cond::Mi,
            0x5 => Cond::Pl,
            0x6 => Cond::Vs,
            0x7 => Cond::Vc,
            0x8 => Cond::Hi,
            0x9 => Cond::Ls,
            0xA => Cond::Ge,
            0xB => Cond::Lt,
            0xC => Cond::Gt,
            0xD => Cond::Le,
            _ => Cond::Al,
        }
    }

    pub fn from_x86(cc: u8) -> Self {
        match cc & 0xF {
            0x0 => Cond::Vs,
            0x1 => Cond::Vc,
            0x2 => Cond::Cc, // B / NAE / C
            0x3 => Cond::Cs, // AE / NB / NC
            0x4 => Cond::Eq, // E / Z
            0x5 => Cond::Ne, // NE / NZ
            0x6 => Cond::Ls, // BE / NA
            0x7 => Cond::Hi, // A / NBE
            0x8 => Cond::Mi, // S
            0x9 => Cond::Pl, // NS
            0xC => Cond::Lt, // L / NGE
            0xD => Cond::Ge, // GE / NL
            0xE => Cond::Le, // LE / NG
            0xF => Cond::Gt, // G / NLE
            _ => Cond::Al,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AluOp {
    Add,
    Adc,
    Sub,
    Sbc,
    Rsb,
    Rsc,
    Mul,
    And,
    Orr,
    Xor,
    Bic,
    Shl,
    Shr,
    Sar,
    Ror,
    Cmp,
    Tst,
    Teq,
    Not,
}

impl AluOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            AluOp::Add => "add",
            AluOp::Adc => "adc",
            AluOp::Sub => "sub",
            AluOp::Sbc => "sbc",
            AluOp::Rsb => "rsb",
            AluOp::Rsc => "rsc",
            AluOp::Mul => "mul",
            AluOp::And => "and",
            AluOp::Orr => "orr",
            AluOp::Xor => "xor",
            AluOp::Bic => "bic",
            AluOp::Shl => "shl",
            AluOp::Shr => "shr",
            AluOp::Sar => "sar",
            AluOp::Ror => "ror",
            AluOp::Cmp => "cmp",
            AluOp::Tst => "tst",
            AluOp::Teq => "teq",
            AluOp::Not => "not",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Reg(RegId),
    Imm(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchTarget {
    Imm(u64),
    Reg(RegId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallSource {
    Imm(u32),
    Reg(RegId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrOp {
    MovImm {
        dst: RegId,
        width: Width,
        val: u64,
    },
    MovReg {
        dst: RegId,
        width: Width,
        src: RegId,
        set_flags: bool,
    },
    Alu {
        op: AluOp,
        width: Width,
        dst: RegId,
        lhs: Operand,
        rhs: Operand,
        set_flags: bool,
    },
    Load {
        dst: RegId,
        addr: RegId,
        width: Width,
        signed: bool,
    },
    Store {
        addr: RegId,
        src: Operand,
        width: Width,
    },
    /// When `cond` evaluates to false, skip the next `skip_ops` IR ops.
    CondGuard {
        cond: Cond,
        skip_ops: usize,
    },
    Branch {
        cond: Cond,
        target: BranchTarget,
        link: bool,
        link_ret: u64,
        exchange_thumb: bool,
        /// For x86-64 `call` (pushes return address onto stack) vs ARM `bl` (writes `lr`).
        push_ret_stack: bool,
    },
    Syscall {
        id_source: SyscallSource,
        ret_addr: u64,
    },
    ReadPsr {
        dst: RegId,
        spsr: bool,
    },
    WritePsr {
        spsr: bool,
        field_mask: u8,
        src: Operand,
    },
    Halt {
        reason: String,
    },
    Unimplemented {
        addr: u64,
        bytes: Vec<u8>,
        reason: String,
    },
}

impl IrOp {
    pub fn format(&self, arch: Arch) -> String {
        let r = |id| arch.reg_name(id);
        let o = |op: Operand| match op {
            Operand::Reg(id) => r(id),
            Operand::Imm(v) => format!("0x{v:x}"),
        };
        match self {
            IrOp::MovImm { dst, width, val } => {
                format!("mov.{} {}, 0x{val:x}", width.as_str(), r(*dst))
            }
            IrOp::MovReg { dst, width, src, set_flags } => {
                let s = if *set_flags { "s" } else { "" };
                format!("mov{s}.{} {}, {}", width.as_str(), r(*dst), r(*src))
            }
            IrOp::Alu { op, width, dst, lhs, rhs, set_flags } => {
                let s = if *set_flags { "s" } else { "" };
                format!(
                    "{}{s}.{} {}, {}, {}",
                    op.as_str(),
                    width.as_str(),
                    r(*dst),
                    o(*lhs),
                    o(*rhs)
                )
            }
            IrOp::Load { dst, addr, width, signed } => {
                let ext = if *signed { "s" } else { "z" };
                format!("load.{ext}{} {}, [{}]", width.as_str(), r(*dst), r(*addr))
            }
            IrOp::Store { addr, src, width } => {
                format!("store.{} [{}], {}", width.as_str(), r(*addr), o(*src))
            }
            IrOp::CondGuard { cond, skip_ops } => {
                format!("guard {} (skip {skip_ops} if false)", cond.as_str())
            }
            IrOp::Branch { cond, target, link, link_ret, exchange_thumb, push_ret_stack } => {
                let t = match target {
                    BranchTarget::Imm(a) => format!("0x{a:x}"),
                    BranchTarget::Reg(id) => r(*id),
                };
                let kw = if *push_ret_stack {
                    "call"
                } else if *link {
                    "bl"
                } else if *exchange_thumb {
                    "bx"
                } else {
                    "br"
                };
                if *link || *push_ret_stack {
                    format!("{kw}.{} {t} (ret=0x{link_ret:x})", cond.as_str())
                } else {
                    format!("{kw}.{} {t}", cond.as_str())
                }
            }
            IrOp::Syscall { id_source, ret_addr } => match id_source {
                SyscallSource::Imm(id) => format!("syscall 0x{id:x} (ret=0x{ret_addr:x})"),
                SyscallSource::Reg(id) => format!("syscall {} (ret=0x{ret_addr:x})", r(*id)),
            },
            IrOp::ReadPsr { dst, spsr } => {
                format!("mrs {}, {}", r(*dst), if *spsr { "spsr" } else { "cpsr" })
            }
            IrOp::WritePsr { spsr, field_mask, src } => {
                format!(
                    "msr {}_0x{field_mask:x}, {}",
                    if *spsr { "spsr" } else { "cpsr" },
                    o(*src)
                )
            }
            IrOp::Halt { reason } => format!("halt \"{reason}\""),
            IrOp::Unimplemented { addr, bytes, reason } => {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
                format!("unimpl @0x{addr:x} [{hex}]: {reason}")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct GuestInsn {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub disasm: String,
    pub ir_start: usize,
    pub ir_len: usize,
}

#[derive(Debug, Clone)]
pub struct IrBlock {
    pub start_addr: u64,
    pub end_addr: u64,
    pub thumb: bool,
    pub guest_insns: Vec<GuestInsn>,
    pub ops: Vec<IrOp>,
    pub unimplemented_count: usize,
}

#[derive(Debug, Clone)]
pub struct IrProgram {
    pub arch: Arch,
    pub entry_addr: u64,
    pub blocks: BTreeMap<u64, IrBlock>,
    pub insn_limit: Option<usize>,
    pub limit_reached: bool,
}

impl IrProgram {
    pub fn total_guest_insns(&self) -> usize {
        self.blocks.values().map(|b| b.guest_insns.len()).sum()
    }

    pub fn total_ir_ops(&self) -> usize {
        self.blocks.values().map(|b| b.ops.len()).sum()
    }

    pub fn total_unimplemented(&self) -> usize {
        self.blocks.values().map(|b| b.unimplemented_count).sum()
    }

    pub fn format_text(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "; UniIR Program arch={} entry=0x{:x} blocks={} guest_insns={} ir_ops={} unimplemented={}",
            self.arch.as_str(),
            self.entry_addr,
            self.blocks.len(),
            self.total_guest_insns(),
            self.total_ir_ops(),
            self.total_unimplemented()
        );
        for block in self.blocks.values() {
            let mode = if block.thumb { "thumb" } else { "default" };
            let _ = writeln!(
                out,
                "\nblock 0x{:08x}..0x{:08x} ({mode}):",
                block.start_addr, block.end_addr
            );
            for insn in &block.guest_insns {
                let hex: String = insn
                    .bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let _ = writeln!(out, "  0x{:08x}: {:<18} ; {}", insn.addr, hex, insn.disasm);
                for op in &block.ops[insn.ir_start..insn.ir_start + insn.ir_len] {
                    let _ = writeln!(out, "      {}", op.format(self.arch));
                }
            }
        }
        out
    }

    pub fn to_json(&self) -> JsonValue {
        let blocks = self
            .blocks
            .values()
            .map(|b| {
                let insns = b
                    .guest_insns
                    .iter()
                    .map(|gi| {
                        let ops = b.ops[gi.ir_start..gi.ir_start + gi.ir_len]
                            .iter()
                            .map(|op| JsonValue::String(op.format(self.arch)))
                            .collect();
                        let hex = gi
                            .bytes
                            .iter()
                            .map(|x| format!("{x:02x}"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        JsonValue::obj(vec![
                            ("addr", JsonValue::String(format!("0x{:x}", gi.addr))),
                            ("bytes", JsonValue::String(hex)),
                            ("disasm", JsonValue::String(gi.disasm.clone())),
                            ("ir_ops", JsonValue::Array(ops)),
                        ])
                    })
                    .collect();
                JsonValue::obj(vec![
                    ("start_addr", JsonValue::String(format!("0x{:x}", b.start_addr))),
                    ("end_addr", JsonValue::String(format!("0x{:x}", b.end_addr))),
                    ("thumb", JsonValue::Bool(b.thumb)),
                    ("unimplemented", JsonValue::Number(b.unimplemented_count as f64)),
                    ("insns", JsonValue::Array(insns)),
                ])
            })
            .collect();

        JsonValue::obj(vec![
            ("arch", JsonValue::String(self.arch.as_str().to_string())),
            ("entry_addr", JsonValue::String(format!("0x{:x}", self.entry_addr))),
            ("block_count", JsonValue::Number(self.blocks.len() as f64)),
            ("guest_insn_count", JsonValue::Number(self.total_guest_insns() as f64)),
            ("ir_op_count", JsonValue::Number(self.total_ir_ops() as f64)),
            ("unimplemented_count", JsonValue::Number(self.total_unimplemented() as f64)),
            (
                "insn_limit",
                self.insn_limit
                    .map(|n| JsonValue::Number(n as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("limit_reached", JsonValue::Bool(self.limit_reached)),
            ("blocks", JsonValue::Array(blocks)),
        ])
    }
}

impl fmt::Display for IrProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_text())
    }
}
