//! Emit portable ISO C11 source files (`recomp.c`, `ur_aot_rt.h`, `recomp_manifest.json`) from UniIR.

use crate::runtime_c::UR_AOT_RT_H;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};
use ur_core::formats::detect::LoadedTarget;
use ur_core::json::JsonValue;
use ur_ir::{AluOp, Arch, BranchTarget, Cond, IrBlock, IrOp, IrProgram, Operand, RegId, SyscallSource, Width};

const PT_LOAD: u32 = 1;
const DEFAULT_EMBED_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecompileBackend {
    Auto,
    C11,
    NativeJit,
}

impl RecompileBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            RecompileBackend::Auto => "auto",
            RecompileBackend::C11 => "c11",
            RecompileBackend::NativeJit => "jit",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecompileOptions {
    pub out_dir: PathBuf,
    pub max_insns: usize,
    pub build: bool,
    pub backend: RecompileBackend,
    pub cc: Option<String>,
    pub abi_override: Option<String>,
    pub embed_limit_bytes: usize,
    pub trace_guided: bool,
    pub trace_max_steps: Option<u64>,
    pub trace_max_frames: Option<u32>,
}

impl Default for RecompileOptions {
    fn default() -> Self {
        Self {
            out_dir: PathBuf::from("aot_out"),
            max_insns: 2000,
            build: false,
            backend: RecompileBackend::Auto,
            cc: None,
            abi_override: None,
            embed_limit_bytes: DEFAULT_EMBED_LIMIT,
            trace_guided: false,
            trace_max_steps: None,
            trace_max_frames: None,
        }
    }
}

pub struct EmittedProject {
    pub header_path: PathBuf,
    pub c_source_path: PathBuf,
    pub manifest_path: PathBuf,
    pub binary_stem: String,
    pub blocks_emitted: usize,
    pub insns_emitted: usize,
    pub unimplemented_emitted: usize,
}

pub fn emit_c_project(
    target: &LoadedTarget,
    program: &IrProgram,
    opts: &RecompileOptions,
) -> Result<EmittedProject, String> {
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("failed to create {}: {e}", opts.out_dir.display()))?;

    let ep_bytes = target
        .entrypoint_bytes()
        .ok_or_else(|| "target has no executable entrypoint bytes".to_string())?;
    let binary_stem = derive_binary_stem(target);

    let header_path = opts.out_dir.join("ur_aot_rt.h");
    let clock_consts_c = ur_runtime::platform::gba_clock::generate_c11_gba_clock_constants();
    let mmio_table_c = ur_runtime::platform::gba_mmio::generate_c11_gba_mmio_table();
    let header_src = UR_AOT_RT_H
        .replace("/* @@UR_GBA_CLOCK_CONSTANTS@@ */", &clock_consts_c)
        .replace("/* @@UR_GBA_MMIO_TABLE@@ */", &mmio_table_c);
    debug_assert!(!header_src.contains("@@UR_GBA_CLOCK_CONSTANTS@@"));
    debug_assert!(!header_src.contains("@@UR_GBA_MMIO_TABLE@@"));
    fs::write(&header_path, header_src)
        .map_err(|e| format!("failed to write {}: {e}", header_path.display()))?;

    let (c_src, blocks_emitted, insns_emitted, unimpl_emitted) =
        generate_c_source(target, ep_bytes, program, opts)?;

    let c_source_path = opts.out_dir.join("recomp.c");
    fs::write(&c_source_path, &c_src)
        .map_err(|e| format!("failed to write {}: {e}", c_source_path.display()))?;

    let manifest = JsonValue::obj(vec![
        ("schema", JsonValue::String("unirecomp.aot.c11.v1".into())),
        ("source_path", JsonValue::String(target.source_path.clone())),
        ("target_kind", JsonValue::String(target.kind.as_str().to_string())),
        ("arch", JsonValue::String(program.arch.as_str().to_string())),
        ("entry_addr", JsonValue::String(format!("0x{:x}", program.entry_addr))),
        ("binary_stem", JsonValue::String(binary_stem.clone())),
        ("blocks_emitted", JsonValue::Number(blocks_emitted as f64)),
        ("insns_emitted", JsonValue::Number(insns_emitted as f64)),
        ("unimplemented_emitted", JsonValue::Number(unimpl_emitted as f64)),
    ]);
    let manifest_path = opts.out_dir.join("recomp_manifest.json");
    fs::write(&manifest_path, manifest.to_json_pretty())
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;

    Ok(EmittedProject {
        header_path,
        c_source_path,
        manifest_path,
        binary_stem,
        blocks_emitted,
        insns_emitted,
        unimplemented_emitted: unimpl_emitted,
    })
}

fn derive_binary_stem(target: &LoadedTarget) -> String {
    let raw = Path::new(&target.source_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("target");
    let clean: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    let trimmed = clean.trim_matches('_');
    if trimmed.is_empty() {
        "target_aot".to_string()
    } else {
        format!("{trimmed}_aot")
    }
}

fn generate_c_source(
    target: &LoadedTarget,
    ep_bytes: &[u8],
    program: &IrProgram,
    opts: &RecompileOptions,
) -> Result<(String, usize, usize, usize), String> {
    let mut out = String::new();
    let _ = writeln!(out, "/* Auto-generated by UniRecomp v{} (ISO C11 AOT backend). */", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "#include \"ur_aot_rt.h\"\n");

    let is_gba = target.gba.is_some();
    let abi_is_orbis = resolve_abi_is_orbis(target, opts.abi_override.as_deref());
    let abi_str = if is_gba {
        "gba-arm7tdmi"
    } else if abi_is_orbis {
        "orbis-freebsd"
    } else {
        "linux-sysv"
    };

    // Embed payload bytes (or write external image.bin when exceeding embed_limit_bytes).
    let use_external_image = ep_bytes.len() > opts.embed_limit_bytes;
    if use_external_image {
        let img_path = opts.out_dir.join("image.bin");
        fs::write(&img_path, ep_bytes)
            .map_err(|e| format!("failed to write {}: {e}", img_path.display()))?;
    }

    if is_gba {
        if !use_external_image {
            emit_byte_array(&mut out, "UR_GBA_ROM", ep_bytes);
        } else {
            let _ = writeln!(out, "static uint8_t *ur_load_external_image(size_t *out_len) {{");
            let _ = writeln!(out, "    FILE *fp = fopen(\"image.bin\", \"rb\");");
            let _ = writeln!(out, "    if (!fp) return NULL;");
            let _ = writeln!(out, "    fseek(fp, 0, SEEK_END);");
            let _ = writeln!(out, "    long sz = ftell(fp);");
            let _ = writeln!(out, "    fseek(fp, 0, SEEK_SET);");
            let _ = writeln!(out, "    if (sz <= 0) {{ fclose(fp); return NULL; }}");
            let _ = writeln!(out, "    uint8_t *buf = (uint8_t *)malloc((size_t)sz);");
            let _ = writeln!(out, "    if (!buf) {{ fclose(fp); return NULL; }}");
            let _ = writeln!(out, "    size_t got = fread(buf, 1u, (size_t)sz, fp);");
            let _ = writeln!(out, "    fclose(fp);");
            let _ = writeln!(out, "    *out_len = got;");
            let _ = writeln!(out, "    return buf;");
            let _ = writeln!(out, "}}\n");
        }
    } else {
        let elf = target
            .elf
            .as_ref()
            .ok_or_else(|| "POSIX/Orbis C11 emission requires ELF64 target".to_string())?;
        let mut seg_defs = Vec::new();
        for (i, seg) in elf.segments.iter().enumerate() {
            if seg.p_type != PT_LOAD {
                continue;
            }
            let start = seg.p_offset as usize;
            let end = start.saturating_add(seg.p_filesz as usize).min(ep_bytes.len());
            let slice = if start < end { &ep_bytes[start..end] } else { &[] };
            let arr_name = format!("UR_SEG_{i}_DATA");
            if !slice.is_empty() {
                emit_byte_array(&mut out, &arr_name, slice);
                seg_defs.push((seg.p_vaddr, arr_name, slice.len(), seg.p_memsz));
            } else {
                seg_defs.push((seg.p_vaddr, "NULL".to_string(), 0, seg.p_memsz));
            }
        }
        let _ = writeln!(out, "typedef struct {{ uint64_t vaddr; const uint8_t *data; size_t filesz; uint64_t memsz; }} UrLoadSeg;");
        let _ = writeln!(out, "static const UrLoadSeg UR_SEGMENTS[] = {{");
        for (vaddr, arr, filesz, memsz) in &seg_defs {
            let _ = writeln!(out, "    {{ 0x{vaddr:x}ULL, {arr}, {filesz}u, 0x{memsz:x}ULL }},");
        }
        let _ = writeln!(out, "}};");
        let _ = writeln!(out, "static const size_t UR_SEGMENT_COUNT = {};\n", seg_defs.len());
    }

    let bus_ty = if is_gba { "UrGba" } else { "UrPosix" };
    let bus_var = if is_gba { "gba" } else { "posix" };
    let mut blocks_emitted = 0usize;
    let mut insns_emitted = 0usize;
    let mut unimpl_emitted = 0usize;

    for block in program.blocks.values() {
        let (emitted_count, unimpl_count) =
            emit_block_fn(&mut out, block, program.arch, is_gba, bus_ty, bus_var);
        blocks_emitted += 1;
        insns_emitted += emitted_count;
        unimpl_emitted += unimpl_count;
    }

    let _ = writeln!(
        out,
        "static uint64_t ur_run_aot({bus_ty} *{bus_var}, UrCpu *cpu, uint64_t max_steps, uint32_t max_frames, bool strict) {{"
    );
    if !is_gba {
        let _ = writeln!(out, "    (void)max_frames;");
    }
    let _ = writeln!(out, "    uint64_t steps = 0ULL;");
    let _ = writeln!(out, "    uint64_t block_steps = 0ULL;");
    let _ = writeln!(out, "    size_t traps_before = 0u;");
    let _ = writeln!(out, "    while (!cpu->halted && steps < max_steps) {{");
    if is_gba {
        let _ = writeln!(out, "        ur_gba_irq_hook(gba, cpu);");
        let _ = writeln!(out, "        if (cpu->halted) break;");
    }
    let _ = writeln!(out, "        block_steps = 0ULL;");
    let _ = writeln!(out, "        traps_before = {bus_var}->traps.len;");
    let _ = writeln!(out, "        switch (cpu->pc) {{");

    for block in program.blocks.values() {
        let _ = writeln!(out, "            case 0x{:x}ULL:", block.start_addr);
        let _ = writeln!(
            out,
            "                ur_blk_{:016x}({bus_var}, cpu, &steps, &block_steps, max_steps, max_frames);",
            block.start_addr
        );
        let _ = writeln!(out, "                break;");
    }

    let _ = writeln!(out, "            default:");
    let _ = writeln!(
        out,
        "                ur_traps_push(&{bus_var}->traps, \"unimplemented_opcode\", cpu->pc, cpu->pc, \"dispatch\", \"no lifted AOT block at target PC\");"
    );
    let _ = writeln!(out, "                cpu->halted = true;");
    let _ = writeln!(out, "                cpu->halt_reason = \"no lifted AOT block at target PC\";");
    let _ = writeln!(out, "                break;");
    let _ = writeln!(out, "        }}");
    if is_gba {
        let _ = writeln!(out, "        ur_gba_tick(gba, block_steps);");
    }
    let _ = writeln!(out, "        if (strict && {bus_var}->traps.len > traps_before) {{");
    let _ = writeln!(out, "            cpu->halted = true;");
    let _ = writeln!(out, "            cpu->halt_reason = \"strict mode aborted on shim trap\";");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    if (!cpu->halted && steps >= max_steps) {{");
    let _ = writeln!(out, "        ur_set_halt_reason_u64(cpu, \"reached max_steps (%llu)\", max_steps);");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    return steps;");
    let _ = writeln!(out, "}}\n");

    // Emit standalone main()
    let _ = writeln!(out, "int main(int argc, char **argv) {{");
    let _ = writeln!(out, "    UrCliArgs args = ur_parse_args(argc, argv);");
    if is_gba {
        if use_external_image {
            let _ = writeln!(out, "    size_t rom_len = 0u;");
            let _ = writeln!(out, "    uint8_t *rom_buf = ur_load_external_image(&rom_len);");
            let _ = writeln!(out, "    if (!rom_buf) {{ fprintf(stderr, \"failed to load image.bin\\n\"); return 1; }}");
            let _ = writeln!(out, "    static UrGba gba;");
            let _ = writeln!(out, "    ur_gba_init(&gba, rom_buf, rom_len);");
        } else {
            let _ = writeln!(out, "    static UrGba gba;");
            let _ = writeln!(out, "    ur_gba_init(&gba, UR_GBA_ROM, sizeof(UR_GBA_ROM));");
        }
        let _ = writeln!(out, "    gba.enable_test_trap_mmio = args.enable_test_traps;");
        let _ = writeln!(out, "    UrCpu cpu;");
        let _ = writeln!(out, "    ur_cpu_init(&cpu, UR_ARCH_ARM7TDMI, 0x{:x}ULL);", program.entry_addr);
        let _ = writeln!(out, "    cpu.gpr[13] = 0x03007F00ULL;");
        let _ = writeln!(out, "    uint64_t steps = ur_run_aot(&gba, &cpu, args.max_steps, args.max_frames, args.strict);");
        let _ = writeln!(out, "    UrFramebuffer fb;");
        let _ = writeln!(out, "    ur_gba_render_fb(&gba, &fb);");
        let _ = writeln!(out, "    char ram_sha[65];");
        let _ = writeln!(out, "    ur_gba_ram_sha256(&gba, ram_sha);");
        let _ = writeln!(out, "    if (args.out_fb) {{ ur_write_bmp(args.out_fb, &fb); }}");
        let _ = writeln!(out, "    if (args.json) {{");
        let _ = writeln!(out, "        UrGbaAudioSummary audio_sum;");
        let _ = writeln!(out, "        ur_gba_audio_summary(&gba.audio, &audio_sum);");
        let _ = writeln!(
            out,
            "        ur_print_report_json(\"{}\", \"{abi_str}\", steps, gba.frames_presented, gba.vblank_frames, &cpu, ram_sha, NULL, 0u, &fb, &audio_sum, &gba.traps);",
            program.arch.as_str()
        );
        let _ = writeln!(out, "    }} else {{");
        let _ = writeln!(
            out,
            "        printf(\"UniRecomp AOT ({}) steps=%llu vblank_frames=%u vblank_intr_wait=%u traps=%zu fb_sha=%s\\n\", (unsigned long long)steps, gba.vblank_frames, gba.frames_presented, gba.traps.len, fb.sha256);",
            program.arch.as_str()
        );
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    ur_fb_free(&fb);");
        let _ = writeln!(out, "    ur_traps_free(&gba.traps);");
        if use_external_image {
            let _ = writeln!(out, "    free(rom_buf);");
        }
        let _ = writeln!(out, "    return 0;");
    } else {
        let abi_enum = if abi_is_orbis { "UR_ABI_ORBIS_FREEBSD" } else { "UR_ABI_LINUX_SYSV" };
        let _ = writeln!(out, "    static UrPosix posix;");
        let _ = writeln!(out, "    ur_posix_init(&posix, {abi_enum});");
        let _ = writeln!(out, "    for (size_t i = 0; i < UR_SEGMENT_COUNT; i++) {{");
        let _ = writeln!(out, "        ur_posix_load_segment(&posix, UR_SEGMENTS[i].vaddr, UR_SEGMENTS[i].data, UR_SEGMENTS[i].filesz, UR_SEGMENTS[i].memsz);");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    ur_posix_premap_stack(&posix);");
        let _ = writeln!(out, "    UrCpu cpu;");
        let _ = writeln!(out, "    ur_cpu_init(&cpu, UR_ARCH_X86_64, 0x{:x}ULL);", program.entry_addr);
        let _ = writeln!(out, "    cpu.gpr[4] = UR_INITIAL_RSP;");
        let _ = writeln!(out, "    uint64_t steps = ur_run_aot(&posix, &cpu, args.max_steps, args.max_frames, args.strict);");
        let _ = writeln!(out, "    char ram_sha[65];");
        let _ = writeln!(out, "    ur_posix_ram_sha256(&posix, ram_sha);");
        let _ = writeln!(out, "    if (args.out_fb && posix.has_fb) {{ ur_write_bmp(args.out_fb, &posix.fb); }}");
        let _ = writeln!(out, "    uint32_t frames = posix.has_fb ? 1u : 0u;");
        let _ = writeln!(out, "    if (args.json) {{");
        let _ = writeln!(
            out,
            "        ur_print_report_json(\"{}\", \"{abi_str}\", steps, frames, 0u, &cpu, ram_sha, posix.stdout_buf, posix.stdout_len, posix.has_fb ? &posix.fb : NULL, NULL, &posix.traps);",
            program.arch.as_str()
        );
        let _ = writeln!(out, "    }} else {{");
        let _ = writeln!(out, "        if (posix.stdout_buf) fwrite(posix.stdout_buf, 1u, posix.stdout_len, stdout);");
        let _ = writeln!(
            out,
            "        printf(\"UniRecomp AOT ({abi_str}) steps=%llu exit=%lld traps=%zu\\n\", (unsigned long long)steps, (long long)(cpu.has_exit_code ? cpu.exit_code : -1), posix.traps.len);"
        );
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    ur_posix_free(&posix);");
        let _ = writeln!(out, "    return 0;");
    }
    let _ = writeln!(out, "}}");

    Ok((out, blocks_emitted, insns_emitted, unimpl_emitted))
}

fn resolve_abi_is_orbis(target: &LoadedTarget, override_abi: Option<&str>) -> bool {
    if let Some(ov) = override_abi {
        return ov.eq_ignore_ascii_case("orbis") || ov.eq_ignore_ascii_case("orbis-freebsd");
    }
    matches!(target.abi_hint.as_deref(), Some("orbis-freebsd"))
}

fn emit_byte_array(out: &mut String, name: &str, bytes: &[u8]) {
    let _ = writeln!(out, "static const uint8_t {name}[{}] = {{", bytes.len().max(1));
    if bytes.is_empty() {
        let _ = writeln!(out, "    0");
    } else {
        for chunk in bytes.chunks(16) {
            let _ = write!(out, "    ");
            for (i, b) in chunk.iter().enumerate() {
                if i > 0 {
                    let _ = write!(out, " ");
                }
                let _ = write!(out, "0x{b:02x}u,");
            }
            let _ = writeln!(out);
        }
    }
    let _ = writeln!(out, "}};\n");
}

fn emit_block_fn(
    out: &mut String,
    block: &IrBlock,
    arch: Arch,
    is_gba: bool,
    bus_ty: &str,
    bus_var: &str,
) -> (usize, usize) {
    let _ = writeln!(
        out,
        "static void ur_blk_{:016x}({bus_ty} *{bus_var}, UrCpu *cpu, uint64_t *p_steps, uint64_t *p_bsteps, uint64_t max_steps, uint32_t max_frames) {{",
        block.start_addr
    );
    let _ = writeln!(out, "    (void){bus_var}; (void)max_frames;");
    if block.guest_insns.is_empty() {
        let _ = writeln!(out, "    (void)p_steps; (void)p_bsteps; (void)max_steps;");
    }
    let mut emitted = 0usize;
    let mut unimpl = 0usize;
    let mut fell_through_to = Some(block.end_addr);

    for gi in &block.guest_insns {
        emitted += 1;
        let _ = writeln!(out, "    if (cpu->halted) goto ur_blk_done;");
        let _ = writeln!(
            out,
            "    if (*p_steps >= max_steps) {{ cpu->pc = 0x{:x}ULL; goto ur_blk_done; }}",
            gi.addr
        );
        let _ = writeln!(
            out,
            "    (*p_steps)++; (*p_bsteps)++; cpu->pc = 0x{:x}ULL; /* {} */",
            gi.addr,
            sanitize_comment(&gi.disasm)
        );

        let ops = &block.ops[gi.ir_start..gi.ir_start + gi.ir_len];
        let mut idx = 0usize;
        while idx < ops.len() {
            let op = &ops[idx];
            idx += 1;
            match op {
                IrOp::CondGuard { cond, skip_ops } => {
                    let _ = writeln!(out, "    if (ur_eval_cond(cpu, {})) {{", cond_c(*cond));
                    let end = (idx + *skip_ops).min(ops.len());
                    while idx < end {
                        let inner_unimpl = emit_op(out, &ops[idx], gi.addr, arch, is_gba, "        ");
                        if inner_unimpl { unimpl += 1; }
                        idx += 1;
                    }
                    let _ = writeln!(out, "    }}");
                }
                other => {
                    let is_u = emit_op(out, other, gi.addr, arch, is_gba, "    ");
                    if is_u { unimpl += 1; }
                    if matches!(other, IrOp::Branch { cond: Cond::Al, .. } | IrOp::Syscall { .. } | IrOp::Halt { .. } | IrOp::Unimplemented { .. }) {
                        fell_through_to = None;
                    }
                }
            }
        }
    }

    if let Some(next_pc) = fell_through_to {
        let _ = writeln!(out, "    cpu->pc = 0x{next_pc:x}ULL;");
    }
    let _ = writeln!(out, "    goto ur_blk_done;");
    let _ = writeln!(out, "ur_blk_done:");
    let _ = writeln!(out, "    return;");
    let _ = writeln!(out, "}}\n");
    (emitted, unimpl)
}

fn emit_op(out: &mut String, op: &IrOp, insn_addr: u64, _arch: Arch, is_gba: bool, indent: &str) -> bool {
    match op {
        IrOp::MovImm { dst, width, val } => {
            let _ = writeln!(out, "{indent}{};", write_reg_stmt(*dst, *width, &format!("0x{val:x}ULL")));
            false
        }
        IrOp::MovReg { dst, width, src, set_flags } => {
            let src_expr = read_reg_expr(*src);
            if *set_flags {
                let _ = writeln!(
                    out,
                    "{indent}{};",
                    write_reg_stmt(*dst, *width, &format!("ur_alu(cpu, UR_ALU_ORR, {}, 0ULL, {src_expr}, true)", width_c(*width)))
                );
            } else {
                let _ = writeln!(out, "{indent}{};", write_reg_stmt(*dst, *width, &src_expr));
            }
            false
        }
        IrOp::Alu { op: alu, width, dst, lhs, rhs, set_flags } => {
            let l = operand_expr(*lhs);
            let r = operand_expr(*rhs);
            let call = format!(
                "ur_alu(cpu, {}, {}, {l}, {r}, {})",
                alu_c(*alu),
                width_c(*width),
                if *set_flags { "true" } else { "false" }
            );
            if matches!(alu, AluOp::Cmp | AluOp::Tst | AluOp::Teq) {
                let _ = writeln!(out, "{indent}(void){call};");
            } else {
                let _ = writeln!(out, "{indent}{};", write_reg_stmt(*dst, *width, &call));
            }
            false
        }
        IrOp::Load { dst, addr, width, signed } => {
            let a = read_reg_expr(*addr);
            if is_gba && *signed && *width == Width::W16 {
                let _ = writeln!(out, "{indent}{{");
                let _ = writeln!(out, "{indent}    uint64_t ur_ld_a = {a};");
                let _ = writeln!(out, "{indent}    uint64_t ur_ld_v = ur_gba_read(gba, 0x{insn_addr:x}ULL, ur_ld_a, UR_W16);");
                let _ = writeln!(
                    out,
                    "{indent}    {};",
                    write_reg_stmt(
                        *dst,
                        Width::W64,
                        "(uint64_t)ur_sign_extend(ur_ld_v, ((ur_ld_a & 1ULL) != 0ULL) ? UR_W8 : UR_W16)"
                    )
                );
                let _ = writeln!(out, "{indent}}}");
            } else {
                let raw = if is_gba {
                    format!("ur_gba_read(gba, 0x{insn_addr:x}ULL, {a}, {})", width_c(*width))
                } else {
                    format!("ur_posix_read(posix, {a}, {})", width_c(*width))
                };
                if *signed {
                    let _ = writeln!(
                        out,
                        "{indent}{};",
                        write_reg_stmt(*dst, Width::W64, &format!("(uint64_t)ur_sign_extend({raw}, {})", width_c(*width)))
                    );
                } else {
                    let write_w = if is_gba { Width::W32 } else { *width };
                    let _ = writeln!(out, "{indent}{};", write_reg_stmt(*dst, write_w, &raw));
                }
            }
            false
        }
        IrOp::Store { addr, src, width } => {
            let a = read_reg_expr(*addr);
            let v = operand_expr(*src);
            if is_gba {
                let _ = writeln!(out, "{indent}ur_gba_write(gba, 0x{insn_addr:x}ULL, {a}, {}, {v});", width_c(*width));
            } else {
                let _ = writeln!(out, "{indent}ur_posix_write(posix, {a}, {}, {v});", width_c(*width));
            }
            false
        }
        IrOp::CondGuard { .. } => false,
        IrOp::Branch { cond, target, link, link_ret, exchange_thumb, push_ret_stack } => {
            let t_expr = match target {
                BranchTarget::Imm(a) => format!("0x{a:x}ULL"),
                BranchTarget::Reg(r) => read_reg_expr(*r),
            };
            let _ = writeln!(out, "{indent}if (ur_eval_cond(cpu, {})) {{", cond_c(*cond));
            if *link {
                let _ = writeln!(out, "{indent}    ur_write_gpr(cpu, 14u, UR_W32, 0x{link_ret:x}ULL);");
            }
            if *push_ret_stack {
                let _ = writeln!(out, "{indent}    cpu->gpr[4] -= 8ULL;");
                if is_gba {
                    let _ = writeln!(out, "{indent}    ur_gba_write(gba, 0x{insn_addr:x}ULL, cpu->gpr[4], UR_W64, 0x{link_ret:x}ULL);");
                } else {
                    let _ = writeln!(out, "{indent}    ur_posix_write(posix, cpu->gpr[4], UR_W64, 0x{link_ret:x}ULL);");
                }
            }
            let _ = writeln!(out, "{indent}    uint64_t next_pc = {t_expr};");
            if *exchange_thumb {
                let _ = writeln!(out, "{indent}    cpu->thumb = (next_pc & 1ULL) != 0ULL;");
                let _ = writeln!(out, "{indent}    next_pc &= ~1ULL;");
            }
            let _ = writeln!(out, "{indent}    cpu->pc = next_pc;");
            let _ = writeln!(out, "{indent}    goto ur_blk_done;");
            let _ = writeln!(out, "{indent}}}");
            false
        }
        IrOp::Syscall { id_source, ret_addr } => {
            let id_expr = match id_source {
                SyscallSource::Imm(v) => format!("0x{v:x}u"),
                SyscallSource::Reg(r) => read_reg_expr(*r),
            };
            if is_gba {
                let _ = writeln!(out, "{indent}ur_gba_swi(gba, 0x{insn_addr:x}ULL, (uint32_t)({id_expr}), cpu, max_frames);");
            } else {
                let _ = writeln!(out, "{indent}ur_posix_syscall(posix, 0x{insn_addr:x}ULL, {id_expr}, cpu);");
            }
            let _ = writeln!(out, "{indent}cpu->pc = 0x{ret_addr:x}ULL;");
            let _ = writeln!(out, "{indent}goto ur_blk_done;");
            false
        }
        IrOp::ReadPsr { dst, spsr } => {
            let _ = writeln!(
                out,
                "{indent}{};",
                write_reg_stmt(*dst, Width::W32, &format!("(uint64_t)ur_cpu_read_psr(cpu, {})", if *spsr { "true" } else { "false" }))
            );
            false
        }
        IrOp::WritePsr { spsr, field_mask, src } => {
            let v = operand_expr(*src);
            let _ = writeln!(
                out,
                "{indent}ur_cpu_write_psr(cpu, {}, 0x{field_mask:x}u, (uint32_t)({v}));",
                if *spsr { "true" } else { "false" }
            );
            false
        }
        IrOp::Halt { reason } => {
            let _ = writeln!(out, "{indent}cpu->halted = true;");
            let _ = writeln!(out, "{indent}cpu->halt_reason = \"{}\";", escape_c_str(reason));
            let _ = writeln!(out, "{indent}goto ur_blk_done;");
            false
        }
        IrOp::Unimplemented { addr, reason, .. } => {
            let bus = if is_gba { "gba" } else { "posix" };
            let _ = writeln!(
                out,
                "{indent}ur_record_unimpl_opcode(cpu, &{bus}->traps, 0x{addr:x}ULL, \"{}\");",
                escape_c_str(reason)
            );
            let _ = writeln!(out, "{indent}goto ur_blk_done;");
            true
        }
    }
}

fn read_reg_expr(reg: RegId) -> String {
    match reg {
        RegId::Guest(i) => format!("cpu->gpr[{}u]", i & 15),
        RegId::Temp(i) => format!("cpu->temp[{}u]", i & 3),
    }
}

fn write_reg_stmt(reg: RegId, width: Width, val_expr: &str) -> String {
    match reg {
        RegId::Guest(i) => format!("ur_write_gpr(cpu, {}u, {}, {val_expr})", i & 15, width_c(width)),
        RegId::Temp(i) => format!("ur_write_temp(cpu, {}u, {}, {val_expr})", i & 3, width_c(width)),
    }
}

fn operand_expr(op: Operand) -> String {
    match op {
        Operand::Reg(r) => read_reg_expr(r),
        Operand::Imm(v) => format!("0x{v:x}ULL"),
    }
}

fn width_c(w: Width) -> &'static str {
    match w {
        Width::W8 => "UR_W8",
        Width::W16 => "UR_W16",
        Width::W32 => "UR_W32",
        Width::W64 => "UR_W64",
    }
}

fn cond_c(c: Cond) -> &'static str {
    match c {
        Cond::Al => "UR_COND_AL",
        Cond::Eq => "UR_COND_EQ",
        Cond::Ne => "UR_COND_NE",
        Cond::Cs => "UR_COND_CS",
        Cond::Cc => "UR_COND_CC",
        Cond::Mi => "UR_COND_MI",
        Cond::Pl => "UR_COND_PL",
        Cond::Vs => "UR_COND_VS",
        Cond::Vc => "UR_COND_VC",
        Cond::Hi => "UR_COND_HI",
        Cond::Ls => "UR_COND_LS",
        Cond::Ge => "UR_COND_GE",
        Cond::Lt => "UR_COND_LT",
        Cond::Gt => "UR_COND_GT",
        Cond::Le => "UR_COND_LE",
    }
}

fn alu_c(a: AluOp) -> &'static str {
    match a {
        AluOp::Add => "UR_ALU_ADD",
        AluOp::Adc => "UR_ALU_ADC",
        AluOp::Sub => "UR_ALU_SUB",
        AluOp::Sbc => "UR_ALU_SBC",
        AluOp::Rsb => "UR_ALU_RSB",
        AluOp::Rsc => "UR_ALU_RSC",
        AluOp::Mul => "UR_ALU_MUL",
        AluOp::And => "UR_ALU_AND",
        AluOp::Orr => "UR_ALU_ORR",
        AluOp::Xor => "UR_ALU_XOR",
        AluOp::Bic => "UR_ALU_BIC",
        AluOp::Shl => "UR_ALU_SHL",
        AluOp::Shr => "UR_ALU_SHR",
        AluOp::Sar => "UR_ALU_SAR",
        AluOp::Ror => "UR_ALU_ROR",
        AluOp::Cmp => "UR_ALU_CMP",
        AluOp::Tst => "UR_ALU_TST",
        AluOp::Teq => "UR_ALU_TEQ",
        AluOp::Not => "UR_ALU_NOT",
    }
}

fn sanitize_comment(s: &str) -> String {
    s.replace("*/", "* /").replace('\n', " ")
}

fn escape_c_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}
