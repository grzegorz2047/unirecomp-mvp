pub mod cpu;
pub mod engine;
pub mod platform;
pub mod trap;

pub use engine::{lift_target_cfg, run_target, FramebufferSummary, RunConfig, RunReport, TraceEntry};
pub use trap::{PlatformEvent, ShimTrap, TrapKind};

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

        // 2. GBA Trap demo
        let trap_gba = load_demo_trap_gba().unwrap();
        let (trap_rep, _) = run_target(&trap_gba, &RunConfig::default()).unwrap();
        assert!(trap_rep.traps.iter().any(|t| t.address_or_id == 0x0400_0082));
        assert!(trap_rep.traps.iter().any(|t| t.address_or_id == 0x0400_00A0));
        assert!(trap_rep.traps.iter().any(|t| t.address_or_id == 0x1F));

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
}
