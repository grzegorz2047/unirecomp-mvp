pub mod cpu;
pub mod engine;
pub mod mgba;
pub mod oracle;
pub mod platform;
pub mod stop_analysis;
pub mod trap;

pub use engine::{
    lift_target_cfg, run_target, run_target_diagnostic, run_target_with_trace,
    DiagnosticRunOutput, FrameCheckpoint, FramebufferSummary, RunConfig, RunReport, TraceEntry,
};
pub use mgba::{
    ensure_mgba_bridge_binary, probe_mgba_support, GdbRspOracle, LibMgbaOracle,
    MgbaBridgeAvailability, RecordedJsonOracle,
};
pub use oracle::{
    compare_checkpoint_frame, compare_checkpoint_pc, compare_framebuffers, compare_step_by_step,
    fnv1a64_words, parse_hex_u32, parse_hex_u64, render_diff_framebuffer, CheckpointCompareReport,
    CheckpointSnapshot, CpuSnapshot, FramebufferDiff, GbaDebugSession, MemByteDiff,
    MemoryRegionFingerprints, MemoryRegionHashes, MemorySliceSnapshot, MemoryWatch, OracleBackend,
    OracleState, RecordedOracleData, RegDiff, StepCompareReport, StepMismatch, StepOneResult,
    StepSnapshot, RAM_REGION_SPECS,
};
pub use platform::gba_audio::AudioSummary;
pub use platform::gba_clock::{
    GBA_AUDIO_SAMPLE_RATE_HZ, GBA_CPU_HZ, GBA_CYCLES_PER_AUDIO_SAMPLE, GBA_CYCLES_PER_FRAME,
    GBA_CYCLES_PER_FRAME_SEQ, GBA_CYCLES_PER_HBLANK, GBA_CYCLES_PER_HVISIBLE,
    GBA_CYCLES_PER_SCANLINE, GBA_CYCLES_PER_STEP, GBA_MAX_BLOCK_CYCLES, GBA_TOTAL_SCANLINES,
    GBA_VBLANK_START_CYCLE, GBA_VISIBLE_SCANLINES,
};
pub use platform::gba_mmio::{MmioStatus, TEST_TRAP_MMIO_0, TEST_TRAP_MMIO_1, TEST_TRAP_SWI};
pub use stop_analysis::{LoopInsn, LoopReadObservation, StopAnalysis, StopCategory};
pub use trap::{GapImpact, HardwareGap, PlatformEvent, ShimTrap, TrapKind};

#[cfg(test)]
mod tests {
    use super::*;
    use ur_core::fixtures::*;

    #[test]
    fn executes_all_four_embedded_fixtures() {
        // 1. GBA Mode 3
        let gba = load_demo_mode3_gba().unwrap();
        let (rep, fb) = run_target(&gba, &RunConfig::default()).unwrap();
        assert_eq!(rep.traps.len(), 0, "unexpected traps: {:?}", rep.traps);
        let fb = fb.expect("GBA framebuffer");
        assert!(fb.non_black_pixel_count() > 30_000);
        assert!(fb.unique_color_count() > 50);

        // 2. GBA Trap demo (synthetic test-only registers & SWI)
        let trap_gba = load_demo_trap_gba().unwrap();
        let trap_cfg = RunConfig {
            enable_test_trap_mmio: true,
            ..RunConfig::default()
        };
        let (trap_rep, _) = run_target(&trap_gba, &trap_cfg).unwrap();
        assert_eq!(trap_rep.traps.len(), 3, "expected 3 traps without duplicate W32 high-halfword: {:?}", trap_rep.traps);
        assert!(trap_rep.traps.iter().any(|t| t.address_or_id == TEST_TRAP_MMIO_0));
        assert!(trap_rep.traps.iter().any(|t| t.address_or_id == TEST_TRAP_MMIO_1));
        assert!(trap_rep.traps.iter().any(|t| t.address_or_id == TEST_TRAP_SWI as u64));

        // 3. Unencrypted PKG (Orbis-ABI eboot.bin)
        let pkg = load_demo_homebrew_pkg().unwrap();
        let (pkg_rep, pkg_fb) = run_target(&pkg, &RunConfig::default()).unwrap();
        assert_eq!(pkg_rep.exit_code, Some(0));
        assert_eq!(pkg_rep.stdout, "UniRecomp Orbis-HLE eboot online\n");
        assert!(pkg_fb.is_some());
        assert!(pkg_rep.traps.iter().any(|t| t.address_or_id == 532));

        // 4. Folder bundle (Linux SysV ELF)
        let folder = load_demo_folder().unwrap();
        let (f_rep, _) = run_target(&folder, &RunConfig::default()).unwrap();
        assert_eq!(f_rep.exit_code, Some(0));
        assert_eq!(f_rep.stdout, "UniRecomp Linux-ELF folder payload OK\n");
        assert_eq!(f_rep.traps.len(), 0);

        // 5. GBA ARMv4T crt0 + Thumb + Mode 0 + OBJ + LZ77 + VBlank IRQ
        let crt0 = load_demo_crt0_thumb_gba().unwrap();
        let (c_rep, c_fb) = run_target(&crt0, &RunConfig::default()).unwrap();
        assert_eq!(c_rep.traps.len(), 0, "unexpected crt0 traps: {:?}", c_rep.traps);
        assert_eq!(c_rep.exit_code, Some(0));
        assert!(c_rep.events.iter().any(|e| e.kind == "irq"), "expected VBlank IRQ event: {:?}", c_rep.events);
        let c_fb = c_fb.expect("crt0 framebuffer");
        assert!(c_fb.non_black_pixel_count() > 30_000);
        assert!(c_fb.unique_color_count() >= 4);
    }

    #[test]
    fn gba_timers_cascade_irq_and_vcount_irq() {
        use crate::cpu::CpuState;
        use crate::platform::gba::{gba_step_irq_hook, GbaPlatform, BIOS_IRQ_RET};
        use ur_ir::{Arch, Width};

        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        // Install dummy IRQ vector
        gba.write_mem(0, 0x0300_7FFC, Width::W32, 0x0300_1000);
        // Enable VCount (bit 2) + Timer 1 (bit 4) + Timer 3 (bit 6) in IE and IME=1
        gba.write_mem(0, 0x0400_0200, Width::W16, 0x0054);
        gba.write_mem(0, 0x0400_0208, Width::W16, 1);

        // Atomic 32-bit write to TM0CNT_L: reload = 0xFFFF, ctrl = 0x0080 (enable, /1)
        gba.write_mem(0, 0x0400_0100, Width::W32, 0x0080_FFFF);
        // TM1CNT_L: reload = 0xFFFE, ctrl = 0x00C4 (enable, IRQ, cascade from TM0)
        gba.write_mem(0, 0x0400_0104, Width::W32, 0x00C4_FFFE);
        // TM3CNT_L: reload = 0x0000, ctrl = 0x0083 (enable, /1024)
        gba.write_mem(0, 0x0400_010C, Width::W32, 0x0083_0000);

        // 1 step = 16 cycles -> TM0 overflows 16 times -> TM1 overflows 8 times (sets IF bit 4 = 0x10)
        gba.tick(1);
        assert!((gba.io[0x202] & 0x10) != 0, "expected Timer 1 cascade IRQ flag");
        // Verify TM3 advanced after 128 steps (2048 cycles / 1024 = 2)
        gba.tick(127);
        let tm3 = gba.read_mem(0, 0x0400_010C, Width::W16);
        assert_eq!(tm3, 2, "expected TM3 counter == 2 after 2048 cycles");

        // Configure DISPSTAT LYC=3 and VCount IRQ enable (bit 5 = 0x20)
        gba.write_mem(0, 0x0400_0004, Width::W16, (3 << 8) | 0x20);
        // Hardware scanline is 1232 cycles (3 * 1232 = 3696 cycles; currently 128 steps = 2048 cycles -> +103 steps = 1648 cycles).
        gba.tick(103);
        assert_eq!(gba.vcount, 3);
        assert!((gba.io[0x04] & 0x04) != 0, "LYC match flag must be set");
        assert!((gba.io[0x202] & 0x04) != 0, "VCount IRQ flag must be set");
        assert!(gba.has_pending_irq());

        let mut cpu = CpuState::new(Arch::Arm7Tdmi, 0x0800_0010);
        gba_step_irq_hook(&mut gba, &mut cpu);
        assert_eq!(cpu.pc, 0x0300_1000);
        assert_eq!(cpu.gpr[14], BIOS_IRQ_RET);
        assert_eq!(cpu.cpsr_mode, 0x12);
    }

    #[test]
    fn gba_single_clock_derives_ppu_timers_dma_and_audio_consistently() {
        use crate::platform::gba::GbaPlatform;
        use ur_ir::Width;

        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        // Start cascaded 32-bit prescaler-1 timer (TM0 /1 + TM1 cascade).
        gba.write_mem(0, 0x0400_0100, Width::W32, 0x0080_0000);
        gba.write_mem(0, 0x0400_0104, Width::W32, 0x0084_0000);

        // Prepare source words for HBlank DMA (DMA2, timing 2, repeat, 16-bit, src inc, dst inc)
        // and VBlank DMA (DMA1, timing 1, non-repeat, 32-bit).
        for i in 0..160u32 {
            gba.write_mem(0, 0x0200_0000 + (i as u64) * 2, Width::W16, (i + 1) as u64);
        }
        gba.write_mem(0, 0x0200_1000, Width::W32, 0xDEAD_BEEF);

        // DMA2: HBlank (timing=2<<12=0x2000), repeat (0x0200), enable (0x8000), count=1 halfword per visible line.
        gba.write_mem(0, 0x0400_00C8, Width::W32, 0x0200_0000); // SAD
        gba.write_mem(0, 0x0400_00CC, Width::W32, 0x0300_1000); // DAD
        gba.write_mem(0, 0x0400_00D0, Width::W32, 0xA200_0001); // CNT_L=1, CNT_H=0xA200

        // DMA1: VBlank (timing=1<<12=0x1000), 32-bit (0x0400), enable (0x8000), count=1 word.
        gba.write_mem(0, 0x0400_00BC, Width::W32, 0x0200_1000); // SAD
        gba.write_mem(0, 0x0400_00C0, Width::W32, 0x0300_2000); // DAD
        gba.write_mem(0, 0x0400_00C4, Width::W32, 0x9400_0001); // CNT_L=1, CNT_H=0x9400

        gba.advance_cycles(GBA_CYCLES_PER_FRAME);

        assert_eq!(gba.cycles, 280_896);
        assert_eq!(gba.vcount, 0);
        assert_eq!(gba.vblank_frames, 1);
        let tm0 = gba.read_mem(0, 0x0400_0100, Width::W16) as u32;
        let tm1 = gba.read_mem(0, 0x0400_0104, Width::W16) as u32;
        assert_eq!(tm0 | (tm1 << 16), GBA_CYCLES_PER_FRAME as u32);
        // 160 visible lines -> HBlank DMA ran 160 times (last halfword == 160).
        assert_eq!(gba.read_mem(0, 0x0300_1000 + 159 * 2, Width::W16), 160);
        assert_eq!(gba.read_mem(0, 0x0300_1000 + 160 * 2, Width::W16), 0);
        // VBlank DMA ran once.
        assert_eq!(gba.read_mem(0, 0x0300_2000, Width::W32), 0xDEAD_BEEF);
        // Audio sample clock derived from the same master cycle counter.
        assert_eq!(gba.audio_samples_elapsed(), GBA_CYCLES_PER_FRAME / GBA_CYCLES_PER_AUDIO_SAMPLE);
        assert_eq!(gba.audio_samples_elapsed(), 548);
    }

    #[test]
    fn gba_sio_rcnt_audio_and_flash128k() {
        use crate::platform::gba::GbaPlatform;
        use ur_ir::Width;

        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        // SOUNDBIAS defaults to 0x0200
        assert_eq!(gba.read_mem(0, 0x0400_0088, Width::W16), 0x0200);
        // Audio MMIO writes produce zero traps
        gba.write_mem(0, 0x0400_0084, Width::W16, 0x008F);
        gba.write_mem(0, 0x0400_0082, Width::W16, 0xA90E);
        gba.write_mem(0, 0x0400_00A0, Width::W32, 0x1234_5678);
        gba.write_mem(0, 0x0400_00A4, Width::W32, 0x9ABC_DEF0);
        gba.write_mem(0, 0x0400_0134, Width::W16, 0x0100);
        // SIO disconnected transfer with IRQ enable (bit 14 = 0x4000, Start bit 7 = 0x0080)
        gba.write_mem(0, 0x0400_0128, Width::W16, 0x4080);
        assert_eq!(gba.io[0x128] & 0x80, 0, "SIO start bit must auto-clear");
        assert_eq!(gba.read_mem(0, 0x0400_0120, Width::W32), 0xFFFF_FFFF);
        assert!((gba.io[0x202] & 0x80) != 0, "Serial IRQ flag must be set");
        assert!(gba.traps.is_empty(), "unexpected traps: {:?}", gba.traps);

        // Flash 128 KB JEDEC ID (Sanyo 0x1362)
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xAA);
        gba.write_mem(0, 0x0E00_2AAA, Width::W8, 0x55);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0x90);
        assert_eq!(gba.read_mem(0, 0x0E00_0000, Width::W8), 0x62);
        assert_eq!(gba.read_mem(0, 0x0E00_0001, Width::W8), 0x13);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xAA);
        gba.write_mem(0, 0x0E00_2AAA, Width::W8, 0x55);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xF0);

        // Write byte in bank 0, switch to bank 1, write different byte, verify isolation
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xAA);
        gba.write_mem(0, 0x0E00_2AAA, Width::W8, 0x55);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xA0);
        gba.write_mem(0, 0x0E00_0010, Width::W8, 0x5A);
        assert_eq!(gba.read_mem(0, 0x0E00_0010, Width::W8), 0x5A);

        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xAA);
        gba.write_mem(0, 0x0E00_2AAA, Width::W8, 0x55);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xB0);
        gba.write_mem(0, 0x0E00_0000, Width::W8, 1);
        assert_eq!(gba.read_mem(0, 0x0E00_0010, Width::W8), 0xFF);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xAA);
        gba.write_mem(0, 0x0E00_2AAA, Width::W8, 0x55);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xA0);
        gba.write_mem(0, 0x0E00_0010, Width::W8, 0xC3);
        assert_eq!(gba.read_mem(0, 0x0E00_0010, Width::W8), 0xC3);

        // 4 KB sector erase on bank 1 resets byte to 0xFF
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xAA);
        gba.write_mem(0, 0x0E00_2AAA, Width::W8, 0x55);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0x80);
        gba.write_mem(0, 0x0E00_5555, Width::W8, 0xAA);
        gba.write_mem(0, 0x0E00_2AAA, Width::W8, 0x55);
        gba.write_mem(0, 0x0E00_0000, Width::W8, 0x30);
        assert_eq!(gba.read_mem(0, 0x0E00_0010, Width::W8), 0xFF);
    }

    #[test]
    fn gba_extra_swis_and_ppu_mode1_fade() {
        use crate::cpu::CpuState;
        use crate::platform::gba::GbaPlatform;
        use ur_ir::{Arch, Width};

        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        let mut cpu = CpuState::new(Arch::Arm7Tdmi, 0x0800_0000);

        // ARM high-byte SWI 0x050000 (VBlankIntrWait)
        gba.handle_swi(0x0800_0000, 0x05_0000, &mut cpu, 2);
        assert_eq!(gba.frames_presented, 1);

        // SoundBias(0) and SoundBias(1)
        cpu.gpr[0] = 0;
        gba.handle_swi(0x0800_0000, 0x19, &mut cpu, 2);
        assert_eq!(gba.read_mem(0, 0x0400_0088, Width::W16), 0x0000);
        cpu.gpr[0] = 1;
        gba.handle_swi(0x0800_0000, 0x19, &mut cpu, 2);
        assert_eq!(gba.read_mem(0, 0x0400_0088, Width::W16), 0x0200);

        // BgAffineSet (SWI 0x0E): identity scale 0x0100, angle 0
        let src = 0x0200_0000u64;
        let dst = 0x0200_0100u64;
        gba.write_mem(0, src, Width::W32, 0x1000);     // orig_x = 16.0
        gba.write_mem(0, src + 4, Width::W32, 0x0800); // orig_y = 8.0
        gba.write_mem(0, src + 8, Width::W16, 4);      // disp_x = 4
        gba.write_mem(0, src + 10, Width::W16, 2);     // disp_y = 2
        gba.write_mem(0, src + 12, Width::W16, 0x0100);
        gba.write_mem(0, src + 14, Width::W16, 0x0100);
        gba.write_mem(0, src + 16, Width::W16, 0);
        cpu.gpr[0] = src;
        cpu.gpr[1] = dst;
        cpu.gpr[2] = 1;
        gba.handle_swi(0x0800_0000, 0x0E, &mut cpu, 2);
        assert_eq!(gba.read_mem(0, dst, Width::W16), 0x0100);     // pa
        assert_eq!(gba.read_mem(0, dst + 6, Width::W16), 0x0100); // pd
        assert_eq!(gba.read_mem(0, dst + 8, Width::W32), 0x0C00); // 16.0 - 4.0
        assert_eq!(gba.read_mem(0, dst + 12, Width::W32), 0x0600); // 8.0 - 2.0

        // ObjAffineSet (SWI 0x0F): stride = 8
        let osrc = 0x0200_0200u64;
        let odst = 0x0200_0300u64;
        gba.write_mem(0, osrc, Width::W16, 0x0200);
        gba.write_mem(0, osrc + 2, Width::W16, 0x0200);
        gba.write_mem(0, osrc + 4, Width::W16, 0x4000); // 90 deg: cos=0, sin=1
        cpu.gpr[0] = osrc;
        cpu.gpr[1] = odst;
        cpu.gpr[2] = 1;
        cpu.gpr[3] = 8;
        gba.handle_swi(0x0800_0000, 0x0F, &mut cpu, 2);
        assert_eq!(gba.read_mem(0, odst, Width::W16), 0);
        assert_eq!(gba.read_mem(0, odst + 8, Width::W16) as u16 as i16, -0x0200);
        assert_eq!(gba.read_mem(0, odst + 16, Width::W16) as u16 as i16, 0x0200);
        assert_eq!(gba.read_mem(0, odst + 24, Width::W16), 0);

        // BitUnPack (SWI 0x10): 1bpp -> 4bpp with data offset 1 on non-zero bits
        let bsrc = 0x0200_0400u64;
        let bdst = 0x0200_0500u64;
        let binfo = 0x0200_0600u64;
        gba.write_mem(0, bsrc, Width::W8, 0b0000_0101);
        gba.write_mem(0, binfo, Width::W16, 1);
        gba.write_mem(0, binfo + 2, Width::W8, 1);
        gba.write_mem(0, binfo + 3, Width::W8, 4);
        gba.write_mem(0, binfo + 4, Width::W32, 1);
        cpu.gpr[0] = bsrc;
        cpu.gpr[1] = bdst;
        cpu.gpr[2] = binfo;
        gba.handle_swi(0x0800_0000, 0x10, &mut cpu, 2);
        assert_eq!(gba.read_mem(0, bdst, Width::W32), 0x0000_0202);

        // MidiKey2Freq (SWI 0x1F): mk=180 -> base, mk=168 -> base/2
        let wptr = 0x0200_0700u64;
        gba.write_mem(0, wptr + 4, Width::W32, 44_100);
        cpu.gpr[0] = wptr;
        cpu.gpr[1] = 180;
        cpu.gpr[2] = 0;
        gba.handle_swi(0x0800_0000, 0x1F, &mut cpu, 2);
        assert_eq!(cpu.gpr[0], 44_100);
        cpu.gpr[0] = wptr;
        cpu.gpr[1] = 168;
        cpu.gpr[2] = 0;
        gba.handle_swi(0x0800_0000, 0x1F, &mut cpu, 2);
        assert_eq!(cpu.gpr[0], 22_050);

        // Forced Blank renders pure white
        gba.write_mem(0, 0x0400_0000, Width::W16, 0x0080);
        let blank_fb = gba.render_framebuffer();
        assert_eq!(blank_fb.non_black_pixel_count(), 240 * 160);
        assert_eq!(blank_fb.unique_color_count(), 1);

        // Mode 1 affine BG2 + BLDY brighten fade
        gba.pal[2] = 0x1F; // color index 1 = red
        gba.pal[3] = 0x00;
        gba.vram[0x40] = 1; // tile 1 pixel (0,0) = color 1
        gba.vram[0x0800] = 1; // screen base 1 tile (0,0) = tile 1
        gba.write_mem(0, 0x0400_000C, Width::W16, 0x0100); // BG2CNT screen base 1
        gba.write_mem(0, 0x0400_0020, Width::W16, 0x0100); // PA = 1.0
        gba.write_mem(0, 0x0400_0026, Width::W16, 0x0100); // PD = 1.0
        gba.write_mem(0, 0x0400_0000, Width::W16, 0x0401); // Mode 1 + BG2
        let m1_fb = gba.render_framebuffer();
        assert_eq!(m1_fb.rgb[0], 255);
        assert_eq!(m1_fb.rgb[1], 0);
        // Darken fade (effect=3, target BG2 bit 2 = 0x00C4, EVY=16)
        gba.write_mem(0, 0x0400_0050, Width::W16, 0x00C4);
        gba.write_mem(0, 0x0400_0054, Width::W16, 16);
        let faded_fb = gba.render_framebuffer();
        assert_eq!(faded_fb.non_black_pixel_count(), 0);
        assert!(gba.traps.is_empty(), "unexpected traps: {:?}", gba.traps);
    }

    #[test]
    fn unmapped_read_mini_rom_is_reported() {
        use ur_core::formats::detect::load_bytes;

        let mut rom = vec![0u8; 4096];
        rom[0..4].copy_from_slice(&0xEA00_002Eu32.to_le_bytes()); // b 0x0800_00C0
        rom[0xA0..0xAA].copy_from_slice(b"URUNMAPPED");
        rom[0xAC..0xB0].copy_from_slice(b"URT2");
        rom[0xB0..0xB2].copy_from_slice(b"UR");
        rom[0xB2] = 0x96;
        let mut chk: u8 = 0;
        for &b in &rom[0xA0..0xBD] {
            chk = chk.wrapping_sub(b);
        }
        rom[0xBD] = chk.wrapping_sub(0x19);
        // mov r0, #0x10000000 (0x01 ROR 4); ldr r3, [r0]; swi 0x00
        for (i, w) in [0xE3A0_0201u32, 0xE590_3000, 0xEF00_0000]
            .iter()
            .enumerate()
        {
            let off = 0xC0 + i * 4;
            rom[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        let target = load_bytes("mem://unmapped.gba", "unmapped.gba", "gba", rom).unwrap();
        let (rep, _) = run_target(&target, &RunConfig { max_steps: 20, ..RunConfig::default() }).unwrap();
        assert!(
            rep.traps.iter().any(|t| t.kind == TrapKind::UnmappedMemory && t.address_or_id == 0x1000_0000 && t.access == "read.i32"),
            "expected unmapped_memory trap at 0x1000_0000: {:?}",
            rep.traps
        );
        assert!(
            rep.gaps.iter().any(|g| g.status == MmioStatus::Missing && g.category == "memory" && g.address_or_id == 0x1000_0000),
            "expected missing memory gap at 0x1000_0000: {:?}",
            rep.gaps
        );
    }

    #[test]
    fn game_like_gaps_report_audio_stub_dma3_missing_ppu_stubs_agbprint_ignored_and_test_trap_opt_in() {
        use crate::platform::gba::GbaPlatform;
        use ur_ir::Width;

        // Default runtime does NOT treat synthetic test-trap registers as named test traps.
        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        gba.write_mem(0x0800_0100, TEST_TRAP_MMIO_0, Width::W16, 1);
        assert!(
            !gba.traps.iter().any(|t| t.symbol_hint.contains("UR_TEST_TRAP_0")),
            "test-trap hint must stay off by default"
        );
        assert!(
            gba.traps.iter().any(|t| t.address_or_id == TEST_TRAP_MMIO_0 && t.symbol_hint.contains("Unknown")),
            "unlisted test-trap address should report Unknown when disabled"
        );

        let mut gba = GbaPlatform::new_with_test_traps(vec![0u8; 256], true);
        // Test-trap opt-in works
        gba.write_mem(0x0800_0104, TEST_TRAP_MMIO_0, Width::W16, 0x40);
        assert!(gba.traps.iter().any(|t| t.symbol_hint.contains("UR_TEST_TRAP_0")));

        // Audio writes are now Implemented (no trap, no Stub/Missing gap)
        gba.write_mem(0x0800_0110, 0x0400_0084, Width::W16, 0x008F);
        gba.write_mem(0x0800_0114, 0x0400_00A0, Width::W32, 0x1122_3344);
        // KEYCNT (0x0400_0132) remains Stub (no trap, recorded as Stub gap)
        gba.write_mem(0x0800_0116, 0x0400_0132, Width::W16, 0x4001);
        // PPU window / mosaic / alpha blend / DISPCNT WIN0 are Implemented (no Stub/Partial gap)
        gba.write_mem(0x0800_0118, 0x0400_0040, Width::W16, 0x1020);
        gba.write_mem(0x0800_011C, 0x0400_004C, Width::W16, 0x0022);
        gba.write_mem(0x0800_0120, 0x0400_0052, Width::W16, 0x0808);
        gba.write_mem(0x0800_0124, 0x0400_0000, Width::W16, 0x2403);
        // Mode 5 (0x0005) remains Partial on DISPCNT
        gba.write_mem(0x0800_0128, 0x0400_0000, Width::W16, 0x0005);
        // DMA1 timing 3 targeting FIFO_A (0x0400_00A0) is Implemented (no trap, no Missing gap)
        gba.write_mem(0x0800_012C, 0x0400_00C0, Width::W32, 0x0400_00A0);
        gba.write_mem(0x0800_0130, 0x0400_00C4, Width::W32, 0xB600_0001);
        // DMA3 timing 3 (Video Capture) remains Missing trap + gap
        gba.write_mem(0x0800_0134, 0x0400_00DC, Width::W32, 0xB600_0001);
        // AGBPrint debug writes are Ignored (no trap!)
        gba.write_mem(0x0800_0140, 0x09FE_2000, Width::W16, 0x0041);
        gba.write_mem(0x0800_0144, 0x09FF_F780, Width::W16, 0x0001);
        // Unmapped read is Missing trap + gap
        let _ = gba.read_mem(0x0800_0150, 0x0100_0000, Width::W32);

        let gaps = gba.finalize_gaps(&[]);
        assert!(!gaps.iter().any(|g| g.address_or_id == 0x0400_0084));
        assert!(!gaps.iter().any(|g| g.address_or_id == 0x0400_00A0));
        assert!(!gaps.iter().any(|g| g.address_or_id == 0x0400_00C6));
        assert!(gaps.iter().any(|g| g.status == MmioStatus::Stub && g.address_or_id == 0x0400_0132));
        assert!(!gaps.iter().any(|g| g.address_or_id == 0x0400_0040));
        assert!(!gaps.iter().any(|g| g.address_or_id == 0x0400_004C));
        assert!(!gaps.iter().any(|g| g.address_or_id == 0x0400_0052));
        assert!(gaps.iter().any(|g| g.status == MmioStatus::Partial && g.address_or_id == 0x0400_0000));
        assert!(gaps.iter().any(|g| g.status == MmioStatus::Missing && g.category == "dma" && g.address_or_id == 0x0400_00DE));
        assert!(gaps.iter().any(|g| g.status == MmioStatus::Ignored && g.category == "debug_io" && g.address_or_id == 0x09FE_2000));
        assert!(gaps.iter().any(|g| g.status == MmioStatus::Ignored && g.category == "debug_io" && g.address_or_id == 0x09FF_F780));
        assert!(gaps.iter().any(|g| g.status == MmioStatus::Missing && g.category == "memory" && g.address_or_id == 0x0100_0000));
        assert!(!gba.traps.iter().any(|t| t.address_or_id == 0x0400_00C6));
        assert!(gba.traps.iter().any(|t| t.access == "dma_timing_3" && t.address_or_id == 0x0400_00DE));
        assert!(gba.traps.iter().any(|t| t.kind == TrapKind::UnmappedMemory && t.address_or_id == 0x0100_0000));
        assert!(!gba.traps.iter().any(|t| t.address_or_id == 0x09FE_2000 || t.address_or_id == 0x09FF_F780));
    }

    #[test]
    fn gba_ppu_alpha_5bit_rounding_and_clamping() {
        use crate::platform::gba::GbaPlatform;
        use ur_ir::Width;

        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        // Backdrop = black, BG0 color 1 = (31, 0, 0), BG1 color 2 = (0, 31, 0)
        gba.pal[2..4].copy_from_slice(&0x001Fu16.to_le_bytes());
        gba.pal[4..6].copy_from_slice(&0x03E0u16.to_le_bytes());
        gba.vram[0x20..0x40].fill(0x11);
        gba.vram[0x40..0x60].fill(0x22);
        gba.vram[0xF000] = 1; // BG0 tile (0,0)
        gba.vram[0xF800] = 2; // BG1 tile (0,0)
        gba.write_mem(0, 0x0400_0008, Width::W16, 0x1E00); // BG0 prio 0
        gba.write_mem(0, 0x0400_000A, Width::W16, 0x1F01); // BG1 prio 1
        gba.write_mem(0, 0x0400_0050, Width::W16, 0x0241); // alpha, t1=BG0, t2=BG1
        gba.write_mem(0, 0x0400_0052, Width::W16, 0x0808); // EVA=8, EVB=8
        gba.write_mem(0, 0x0400_0000, Width::W16, 0x0300); // Mode 0 + BG0 + BG1

        // Odd 5-bit rounding: (31 * 8 + 0 * 8) / 16 = 15 -> (15 << 3) | (15 >> 2) = 123
        let fb = gba.render_framebuffer();
        assert_eq!(&fb.rgb[0..3], &[123, 123, 0]);

        // Clamp to 31 saturation: EVA=16, EVB=16 -> R=31, G=31 -> (255, 255, 0)
        gba.write_mem(0, 0x0400_0052, Width::W16, 0x1010);
        let fb_sat = gba.render_framebuffer();
        assert_eq!(&fb_sat.rgb[0..3], &[255, 255, 0]);
    }

    #[test]
    fn gba_direct_sound_fifo_dma1_and_dma2_pcm_synthesis_and_panning() {
        use crate::platform::gba::GbaPlatform;
        use ur_ir::Width;

        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        gba.audio.capture_pcm = true;
        // Source words: FIFO A = +64 (0x40), FIFO B = -32 (0xE0)
        for i in 0..8u64 {
            gba.write_mem(0, 0x0200_0000 + i * 4, Width::W32, 0x4040_4040);
            gba.write_mem(0, 0x0200_0100 + i * 4, Width::W32, 0xE0E0_E0E0);
        }
        gba.write_mem(0, 0x0400_0084, Width::W16, 0x0080); // master enable
        // SOUNDCNT_H: FIFO A 100% (bit 2), L only (bit 9), Timer 0 (bit 10=0), reset (bit 11);
        //             FIFO B 50% (bit 3=0), R only (bit 12), Timer 1 (bit 14=1), reset (bit 15).
        gba.write_mem(0, 0x0400_0082, Width::W16, 0xDA04);
        assert_eq!(gba.read_mem(0, 0x0400_0082, Width::W16), 0x5204);

        gba.write_mem(0, 0x0400_00BC, Width::W32, 0x0200_0000);
        gba.write_mem(0, 0x0400_00C0, Width::W32, 0x0400_00A0);
        gba.write_mem(0, 0x0400_00C4, Width::W32, 0xB600_0001); // DMA1 timing 3 repeat

        gba.write_mem(0, 0x0400_00C8, Width::W32, 0x0200_0100);
        gba.write_mem(0, 0x0400_00CC, Width::W32, 0x0400_00A4);
        gba.write_mem(0, 0x0400_00D0, Width::W32, 0xB600_0001); // DMA2 timing 3 repeat

        // TM0 and TM1 reload = 0xFE00 (512 cycles per sample)
        gba.write_mem(0, 0x0400_0100, Width::W32, 0x0080_FE00);
        gba.write_mem(0, 0x0400_0104, Width::W32, 0x0080_FE00);

        // Advance 2 samples (1024 cycles)
        gba.advance_cycles(1024);
        // Sample 0: FIFO empty (0<=16) -> refill #1 (len=16, latched=0).
        // Sample 1: pops +64/-32 (len=15<=16) -> refill #2 (len=31, latched=+64/-32).
        assert_eq!(gba.audio.fifo[0].dma_refills, 2);
        assert_eq!(gba.audio.fifo[1].dma_refills, 2);
        assert_eq!(gba.audio.captured_pcm[0..2], [0, 0]);
        assert_eq!(gba.audio.captured_pcm[2..4], [64 * 4 * 64, -32 * 2 * 64]); // L=+16384, R=-4096

        // Verify saturation clamping at [-32768, +32704]
        gba.write_mem(0, 0x0400_0082, Width::W16, 0x8B04); // reset FIFO A/B, A 100% L+R
        gba.write_mem(0, 0x0400_00A0, Width::W32, 0x7F7F_7F7F); // +127 * 4 = +508 -> +512 = 1020; + bias 0x03FF clamps
        gba.write_mem(0, 0x0400_00A4, Width::W32, 0x7F7F_7F7F);
        gba.write_mem(0, 0x0400_0082, Width::W16, 0x730C); // A & B 100% L+R -> +1016 > 511 -> clamp 0x3FF -> +32704
        gba.advance_cycles(512);
        let len = gba.audio.captured_pcm.len();
        assert_eq!(gba.audio.captured_pcm[len - 2], 32704);
        assert_eq!(gba.audio.captured_pcm[len - 1], 32704);

        gba.write_mem(0, 0x0400_00A0, Width::W32, 0x8080_8080); // -128 * 4 * 2 = -1024 -> clamp 0 -> -32768
        gba.write_mem(0, 0x0400_00A4, Width::W32, 0x8080_8080);
        gba.write_mem(0, 0x0400_0082, Width::W16, 0xFB0C); // reset A/B and refill below
        gba.write_mem(0, 0x0400_00A0, Width::W32, 0x8080_8080);
        gba.write_mem(0, 0x0400_00A4, Width::W32, 0x8080_8080);
        gba.advance_cycles(512);
        let len2 = gba.audio.captured_pcm.len();
        assert_eq!(gba.audio.captured_pcm[len2 - 2], -32768);
        assert_eq!(gba.audio.captured_pcm[len2 - 1], -32768);
    }

    #[test]
    fn gba_psg_ch1_ch2_ch3_ch4_synthesize_non_silent_waveforms_and_silence_when_disabled() {
        use crate::platform::gba::GbaPlatform;
        use ur_ir::Width;

        let check_channel = |setup: &dyn Fn(&mut GbaPlatform)| {
            let mut gba = GbaPlatform::new(vec![0u8; 256]);
            gba.audio.capture_pcm = true;
            gba.write_mem(0, 0x0400_0084, Width::W16, 0x0080);
            gba.write_mem(0, 0x0400_0080, Width::W16, 0xFF77);
            gba.write_mem(0, 0x0400_0082, Width::W16, 0x0002); // PSG 100%
            setup(&mut gba);
            gba.advance_cycles(64 * 512);
            let min = *gba.audio.captured_pcm.iter().min().unwrap();
            let max = *gba.audio.captured_pcm.iter().max().unwrap();
            assert!(min < 0 && max > 0, "expected oscillating PCM, got min={min} max={max}");
        };

        // Ch1 pulse
        check_channel(&|g| {
            g.write_mem(0, 0x0400_0060, Width::W16, 0x0000);
            g.write_mem(0, 0x0400_0062, Width::W16, 0xF080);
            g.write_mem(0, 0x0400_0064, Width::W16, 0x8700);
        });
        // Ch2 pulse
        check_channel(&|g| {
            g.write_mem(0, 0x0400_0068, Width::W16, 0xF080);
            g.write_mem(0, 0x0400_006C, Width::W16, 0x8700);
        });
        // Ch3 wave (dual-bank 64-sample mode, 75% forced volume)
        check_channel(&|g| {
            g.write_mem(0, 0x0400_0070, Width::W16, 0x0000);
            g.write_mem(0, 0x0400_0090, Width::W32, 0x0F0F_0F0F);
            g.write_mem(0, 0x0400_0070, Width::W16, 0x0040);
            g.write_mem(0, 0x0400_0090, Width::W32, 0xF0F0_F0F0);
            g.write_mem(0, 0x0400_0070, Width::W16, 0x00E0); // DAC on, bank 1, 64-sample
            g.write_mem(0, 0x0400_0072, Width::W16, 0x8000); // 75% vol
            g.write_mem(0, 0x0400_0074, Width::W16, 0x8700);
        });
        // Ch4 noise (7-bit LFSR)
        check_channel(&|g| {
            g.write_mem(0, 0x0400_0078, Width::W16, 0xF000);
            g.write_mem(0, 0x0400_007C, Width::W16, 0x8019); // 7-bit, ratio=1, shift=1
        });

        // Master disable produces exact zero samples
        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        gba.audio.capture_pcm = true;
        gba.advance_cycles(16 * 512);
        assert!(gba.audio.captured_pcm.iter().all(|&s| s == 0));
        assert_eq!(gba.audio_summary().non_silent_samples, 0);
    }

    #[test]
    fn gba_audio_swi_register_ram_reset_resets_audio_state() {
        use crate::cpu::CpuState;
        use crate::platform::gba::GbaPlatform;
        use ur_ir::{Arch, Width};

        let mut gba = GbaPlatform::new(vec![0u8; 256]);
        let mut cpu = CpuState::new(Arch::Arm7Tdmi, 0x0800_0000);
        gba.write_mem(0, 0x0400_0084, Width::W16, 0x0080);
        gba.write_mem(0, 0x0400_0080, Width::W16, 0xFF77);
        gba.write_mem(0, 0x0400_0088, Width::W16, 0x4200);
        gba.write_mem(0, 0x0400_0090, Width::W32, 0xDEAD_BEEF);
        gba.write_mem(0, 0x0400_00A0, Width::W32, 0x1122_3344);
        gba.write_mem(0, 0x0400_0068, Width::W16, 0xF080);
        gba.write_mem(0, 0x0400_006C, Width::W16, 0x8400);
        assert!(gba.audio.master_enable);
        assert_eq!(gba.audio.fifo[0].len(), 4);

        cpu.gpr[0] = 0x40; // Reset sound registers
        gba.handle_swi(0x0800_0000, 0x01, &mut cpu, 2);
        assert!(!gba.audio.master_enable);
        assert!(gba.audio.fifo[0].is_empty());
        assert_eq!(gba.read_mem(0, 0x0400_0080, Width::W16), 0x0000);
        assert_eq!(gba.read_mem(0, 0x0400_0084, Width::W16), 0x0000);
        assert_eq!(gba.read_mem(0, 0x0400_0088, Width::W16), 0x0200);
        assert_eq!(gba.read_mem(0, 0x0400_0090, Width::W32), 0x0000_0000);
    }
}
