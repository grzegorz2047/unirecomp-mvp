//! Single canonical GBA master clock & timing constants shared between Rust and generated ISO C11.

use std::fmt::Write as FmtWrite;

pub const GBA_CPU_HZ: u64 = 16_777_216;
pub const GBA_CYCLES_PER_STEP: u64 = 16;

pub const GBA_CYCLES_PER_HVISIBLE: u64 = 960;
pub const GBA_CYCLES_PER_HBLANK: u64 = 272;
pub const GBA_CYCLES_PER_SCANLINE: u64 = GBA_CYCLES_PER_HVISIBLE + GBA_CYCLES_PER_HBLANK; // 1232

pub const GBA_VISIBLE_SCANLINES: u64 = 160;
pub const GBA_VBLANK_SCANLINES: u64 = 68;
pub const GBA_TOTAL_SCANLINES: u64 = GBA_VISIBLE_SCANLINES + GBA_VBLANK_SCANLINES; // 228

pub const GBA_VBLANK_START_CYCLE: u64 = GBA_VISIBLE_SCANLINES * GBA_CYCLES_PER_SCANLINE; // 197120
pub const GBA_CYCLES_PER_FRAME: u64 = GBA_TOTAL_SCANLINES * GBA_CYCLES_PER_SCANLINE; // 280896
pub const GBA_VBLANK_OFFSET: u64 = GBA_CYCLES_PER_FRAME - GBA_VBLANK_START_CYCLE; // 83776

pub const GBA_AUDIO_SAMPLE_RATE_HZ: u64 = 32_768;
pub const GBA_CYCLES_PER_AUDIO_SAMPLE: u64 = GBA_CPU_HZ / GBA_AUDIO_SAMPLE_RATE_HZ; // 512
pub const GBA_CYCLES_PER_FRAME_SEQ: u64 = GBA_CPU_HZ / 512; // 32_768 (512 Hz PSG frame sequencer)

pub const GBA_TIMER_PRESCALERS: [u64; 4] = [1, 64, 256, 1024];

pub const GBA_MAX_BLOCK_INSNS: u64 = 64;
pub const GBA_MAX_BLOCK_CYCLES: u64 = GBA_MAX_BLOCK_INSNS * GBA_CYCLES_PER_STEP; // 1024

/// Generates portable ISO C11 clock constants from the single Rust source of truth.
pub fn generate_c11_gba_clock_constants() -> String {
    let mut out = String::new();
    let _ = writeln!(out, "#define UR_GBA_CPU_HZ                {GBA_CPU_HZ}ULL");
    let _ = writeln!(out, "#define UR_GBA_CYCLES_PER_STEP       {GBA_CYCLES_PER_STEP}ULL");
    let _ = writeln!(out, "#define UR_GBA_CYCLES_PER_HVISIBLE   {GBA_CYCLES_PER_HVISIBLE}ULL");
    let _ = writeln!(out, "#define UR_GBA_CYCLES_PER_HBLANK     {GBA_CYCLES_PER_HBLANK}ULL");
    let _ = writeln!(out, "#define UR_GBA_CYCLES_PER_SCANLINE   {GBA_CYCLES_PER_SCANLINE}ULL");
    let _ = writeln!(out, "#define UR_GBA_VISIBLE_SCANLINES     {GBA_VISIBLE_SCANLINES}ULL");
    let _ = writeln!(out, "#define UR_GBA_VBLANK_SCANLINES      {GBA_VBLANK_SCANLINES}ULL");
    let _ = writeln!(out, "#define UR_GBA_TOTAL_SCANLINES       {GBA_TOTAL_SCANLINES}ULL");
    let _ = writeln!(out, "#define UR_GBA_VBLANK_START_CYCLE    {GBA_VBLANK_START_CYCLE}ULL");
    let _ = writeln!(out, "#define UR_GBA_CYCLES_PER_FRAME      {GBA_CYCLES_PER_FRAME}ULL");
    let _ = writeln!(out, "#define UR_GBA_VBLANK_OFFSET         {GBA_VBLANK_OFFSET}ULL");
    let _ = writeln!(out, "#define UR_GBA_AUDIO_SAMPLE_RATE_HZ  {GBA_AUDIO_SAMPLE_RATE_HZ}ULL");
    let _ = writeln!(out, "#define UR_GBA_CYCLES_PER_AUDIO_SAMPLE {GBA_CYCLES_PER_AUDIO_SAMPLE}ULL");
    let _ = writeln!(out, "#define UR_GBA_CYCLES_PER_FRAME_SEQ  {GBA_CYCLES_PER_FRAME_SEQ}ULL");
    let _ = writeln!(out, "#define UR_GBA_MAX_BLOCK_INSNS       {GBA_MAX_BLOCK_INSNS}ULL");
    let _ = writeln!(out, "#define UR_GBA_MAX_BLOCK_CYCLES      {GBA_MAX_BLOCK_CYCLES}ULL");
    let _ = writeln!(
        out,
        "static const uint64_t UR_GBA_TIMER_PRESCALERS[4] = {{ {}ULL, {}ULL, {}ULL, {}ULL }};",
        GBA_TIMER_PRESCALERS[0],
        GBA_TIMER_PRESCALERS[1],
        GBA_TIMER_PRESCALERS[2],
        GBA_TIMER_PRESCALERS[3],
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gba_clock_constants_match_hardware_and_step_grid() {
        assert_eq!(GBA_CYCLES_PER_SCANLINE, 1232);
        assert_eq!(GBA_TOTAL_SCANLINES, 228);
        assert_eq!(GBA_VBLANK_START_CYCLE, 197_120);
        assert_eq!(GBA_CYCLES_PER_FRAME, 280_896);
        assert_eq!(GBA_VBLANK_OFFSET, 83_776);
        assert_eq!(GBA_CYCLES_PER_AUDIO_SAMPLE, 512);
        assert_eq!(GBA_CYCLES_PER_FRAME_SEQ, 32_768);
        assert_eq!(GBA_MAX_BLOCK_CYCLES, 1024);
        assert_eq!(GBA_CYCLES_PER_SCANLINE % GBA_CYCLES_PER_STEP, 0);
        assert_eq!(GBA_CYCLES_PER_FRAME % GBA_CYCLES_PER_STEP, 0);
    }

    #[test]
    fn generated_c11_clock_constants_match_rust() {
        let c = generate_c11_gba_clock_constants();
        assert!(c.contains("#define UR_GBA_CYCLES_PER_STEP       16ULL"));
        assert!(c.contains("#define UR_GBA_CYCLES_PER_SCANLINE   1232ULL"));
        assert!(c.contains("#define UR_GBA_CYCLES_PER_FRAME      280896ULL"));
        assert!(c.contains("#define UR_GBA_VBLANK_START_CYCLE    197120ULL"));
        assert!(c.contains("#define UR_GBA_VBLANK_OFFSET         83776ULL"));
        assert!(c.contains("#define UR_GBA_CYCLES_PER_AUDIO_SAMPLE 512ULL"));
        assert!(c.contains("#define UR_GBA_CYCLES_PER_FRAME_SEQ  32768ULL"));
        assert!(c.contains("UR_GBA_TIMER_PRESCALERS[4] = { 1ULL, 64ULL, 256ULL, 1024ULL };"));
    }
}
