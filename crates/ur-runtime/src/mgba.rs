//! mGBA oracle backends: headless `libmgba` C11 bridge, pure-Rust GDB RSP client, and JSON replay.

use crate::oracle::{
    hex_decode, parse_hex_u32, parse_hex_u64, CheckpointSnapshot, CpuSnapshot,
    MemoryRegionFingerprints, MemoryRegionHashes, MemorySliceSnapshot, MemoryWatch, OracleBackend,
    OracleState, RecordedOracleData, RAM_REGION_SPECS,
};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use ur_core::image::Framebuffer;
use ur_core::json::parse_json;
use ur_core::sha256::sha256_hex;

const MGBA_BRIDGE_SOURCE: &str = include_str!("../../../tools/mgba_bridge.c");
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    env::temp_dir().join(format!("{prefix}_{}_{nanos}_{n}{ext}", std::process::id()))
}

#[derive(Debug, Clone)]
pub struct MgbaBridgeAvailability {
    pub libmgba_bridge: Option<String>,
    pub mgba_sdl_bin: Option<String>,
    pub available: bool,
    pub detail: String,
}

fn find_exe_on_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn has_libmgba_headers_and_lib() -> bool {
    let has_hdr = Path::new("/usr/include/mgba/core/core.h").is_file()
        || Path::new("/usr/local/include/mgba/core/core.h").is_file()
        || Command::new("pkg-config")
            .args(["--exists", "libmgba"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    if !has_hdr {
        return false;
    }
    let has_lib = Path::new("/usr/lib/x86_64-linux-gnu/libmgba.so").exists()
        || Path::new("/usr/lib/aarch64-linux-gnu/libmgba.so").exists()
        || Path::new("/usr/lib/libmgba.so").exists()
        || Path::new("/usr/local/lib/libmgba.so").exists()
        || Command::new("pkg-config")
            .args(["--libs", "libmgba"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    has_lib
}

/// Probe whether mGBA oracle tooling (`libmgba` bridge or `mgba-sdl`) is available locally.
pub fn probe_mgba_support() -> MgbaBridgeAvailability {
    let prebuilt = env::var_os("UNIRECOMP_MGBA_BRIDGE")
        .map(PathBuf::from)
        .filter(|p| p.is_file());
    let cc = find_exe_on_path(&["cc", "gcc", "clang"]);
    let libmgba_bridge = if let Some(p) = prebuilt {
        Some(format!("prebuilt {}", p.display()))
    } else if let Some(compiler) = cc {
        if has_libmgba_headers_and_lib() {
            Some(format!("libmgba via {}", compiler.display()))
        } else {
            None
        }
    } else {
        None
    };

    let mgba_sdl_bin = find_exe_on_path(&["mgba-sdl", "mgba-sdl.exe", "mgba", "mGBA.exe"])
        .map(|p| p.display().to_string());

    let available = libmgba_bridge.is_some() || mgba_sdl_bin.is_some();
    let detail = match (&libmgba_bridge, &mgba_sdl_bin) {
        (Some(b), Some(s)) => format!("{b}; GDB frontend: {s}"),
        (Some(b), None) => b.clone(),
        (None, Some(s)) => format!("GDB frontend only: {s} (install libmgba-dev for RAM+framebuffer oracle)"),
        (None, None) => "not installed (install libmgba-dev on Linux or pass --gdb / --oracle-json)".into(),
    };

    MgbaBridgeAvailability {
        libmgba_bridge,
        mgba_sdl_bin,
        available,
        detail,
    }
}

/// Locate or atomically compile the cached `tools/mgba_bridge.c` helper binary.
pub fn ensure_mgba_bridge_binary(explicit_path: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit_path {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("specified --mgba-bridge does not exist: {}", p.display()));
    }
    if let Some(env_p) = env::var_os("UNIRECOMP_MGBA_BRIDGE").map(PathBuf::from) {
        if env_p.is_file() {
            return Ok(env_p);
        }
    }

    let hash_hex = sha256_hex(MGBA_BRIDGE_SOURCE.as_bytes());
    let sha16 = &hash_hex[..16];
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let cache_path = env::temp_dir().join(format!("unirecomp_mgba_bridge_{sha16}{exe_suffix}"));
    if cache_path.is_file() {
        return Ok(cache_path);
    }

    let cc = find_exe_on_path(&["cc", "gcc", "clang"]).ok_or_else(|| {
        "no C compiler (cc/gcc/clang) found to build libmgba bridge; install build-essential and libmgba-dev".to_string()
    })?;

    let tmp_c = unique_temp_path("unirecomp_mgba_src", ".c");
    let tmp_bin = unique_temp_path("unirecomp_mgba_bin", exe_suffix);
    fs::write(&tmp_c, MGBA_BRIDGE_SOURCE)
        .map_err(|e| format!("failed writing {}: {e}", tmp_c.display()))?;

    let mut cmd = Command::new(&cc);
    cmd.args(["-O2", "-std=c11", "-Wall", "-Wextra"]);
    cmd.arg(&tmp_c);
    cmd.arg("-o");
    cmd.arg(&tmp_bin);

    let mut added_pkg = false;
    if let Ok(out) = Command::new("pkg-config")
        .args(["--cflags", "--libs", "libmgba"])
        .output()
    {
        if out.status.success() {
            let flags = String::from_utf8_lossy(&out.stdout);
            for tok in flags.split_whitespace() {
                cmd.arg(tok);
            }
            added_pkg = true;
        }
    }
    if !added_pkg {
        cmd.arg("-lmgba");
    }

    let output = cmd.output().map_err(|e| {
        let _ = fs::remove_file(&tmp_c);
        format!("failed invoking {}: {e}", cc.display())
    })?;
    let _ = fs::remove_file(&tmp_c);

    if !output.status.success() {
        let _ = fs::remove_file(&tmp_bin);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "failed compiling libmgba bridge (is libmgba-dev installed?):\n{}",
            stderr.trim()
        ));
    }

    if let Err(e) = fs::rename(&tmp_bin, &cache_path) {
        let _ = fs::remove_file(&tmp_bin);
        if cache_path.is_file() {
            return Ok(cache_path);
        }
        return Err(format!(
            "failed caching libmgba bridge at {}: {e}",
            cache_path.display()
        ));
    }
    Ok(cache_path)
}

/// Live headless `libmgba` oracle backed by `tools/mgba_bridge.c`.
pub struct LibMgbaOracle {
    name: String,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    temp_rom_path: Option<PathBuf>,
}

impl LibMgbaOracle {
    pub fn spawn(rom_bytes: &[u8], bridge_override: Option<&Path>) -> Result<Self, String> {
        let bridge_bin = ensure_mgba_bridge_binary(bridge_override)?;
        let temp_rom = unique_temp_path("unirecomp_mgba_rom", ".gba");
        fs::write(&temp_rom, rom_bytes)
            .map_err(|e| format!("failed staging ROM for mGBA bridge: {e}"))?;

        let mut child = Command::new(&bridge_bin)
            .arg(&temp_rom)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_file(&temp_rom);
                format!("failed spawning mGBA bridge {}: {e}", bridge_bin.display())
            })?;

        let stdin = child.stdin.take().ok_or("mGBA bridge stdin unavailable")?;
        let stdout_raw = child.stdout.take().ok_or("mGBA bridge stdout unavailable")?;
        let mut stdout = BufReader::new(stdout_raw);

        let mut ready = String::new();
        stdout
            .read_line(&mut ready)
            .map_err(|e| format!("failed reading mGBA bridge READY banner: {e}"))?;
        let trimmed = ready.trim();
        let name = if let Some(rest) = trimmed.strip_prefix("READY ") {
            rest.to_string()
        } else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&temp_rom);
            return Err(format!("unexpected mGBA bridge startup line: '{trimmed}'"));
        };

        Ok(Self {
            name,
            child,
            stdin,
            stdout,
            temp_rom_path: Some(temp_rom),
        })
    }

    fn send_cmd(&mut self, cmd: &str) -> Result<String, String> {
        writeln!(self.stdin, "{cmd}")
            .map_err(|e| format!("failed sending '{cmd}' to mGBA bridge: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("failed flushing mGBA bridge stdin: {e}"))?;
        let mut line = String::new();
        let n = self
            .stdout
            .read_line(&mut line)
            .map_err(|e| format!("failed reading reply for '{cmd}' from mGBA bridge: {e}"))?;
        if n == 0 {
            return Err(format!("mGBA bridge closed stdout unexpectedly on '{cmd}'"));
        }
        let trimmed = line.trim();
        if let Some(err) = trimmed.strip_prefix("ERR ") {
            return Err(format!("mGBA bridge error on '{cmd}': {err}"));
        }
        Ok(trimmed.to_string())
    }

    fn parse_state_reply(line: &str) -> Result<(CpuSnapshot, u32, MemoryRegionFingerprints), String> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // STATE <pc> <cpsr> <r0..r15 (16)> <frames> <ewram> <iwram> <pal> <vram> <oam> = 25 tokens
        if parts.len() != 25 || parts[0] != "STATE" {
            return Err(format!("malformed STATE reply ({} tokens): '{line}'", parts.len()));
        }
        let pc = parse_hex_u32(parts[1])?;
        let cpsr = parse_hex_u32(parts[2])? & 0xF000_00FF;
        let mut regs = [0u32; 16];
        for i in 0..16 {
            regs[i] = parse_hex_u32(parts[3 + i])?;
        }
        let frame_counter = parts[19]
            .parse::<u32>()
            .map_err(|e| format!("invalid frame counter '{}': {e}", parts[19]))?;
        let fps = MemoryRegionFingerprints {
            ewram: parse_hex_u64(parts[20])?,
            iwram: parse_hex_u64(parts[21])?,
            pal: parse_hex_u64(parts[22])?,
            vram: parse_hex_u64(parts[23])?,
            oam: parse_hex_u64(parts[24])?,
        };
        Ok((CpuSnapshot { pc, cpsr, regs }, frame_counter, fps))
    }

    fn parse_checkpoint_reply(
        line: &str,
    ) -> Result<(bool, u32, u64, u32, CpuSnapshot, MemoryRegionFingerprints), String> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // CHECKPOINT <reached> <hits> <steps> <frames> <pc> <cpsr> <r0..r15> <5 fps> = 28 tokens
        if parts.len() != 28 || parts[0] != "CHECKPOINT" {
            return Err(format!("malformed CHECKPOINT reply ({} tokens): '{line}'", parts.len()));
        }
        let reached = parts[1] == "1";
        let hits = parts[2]
            .parse::<u32>()
            .map_err(|e| format!("invalid hits '{}': {e}", parts[2]))?;
        let steps = parts[3]
            .parse::<u64>()
            .map_err(|e| format!("invalid steps '{}': {e}", parts[3]))?;
        let frame_counter = parts[4]
            .parse::<u32>()
            .map_err(|e| format!("invalid frame_counter '{}': {e}", parts[4]))?;
        let pc = parse_hex_u32(parts[5])?;
        let cpsr = parse_hex_u32(parts[6])? & 0xF000_00FF;
        let mut regs = [0u32; 16];
        for i in 0..16 {
            regs[i] = parse_hex_u32(parts[7 + i])?;
        }
        let fps = MemoryRegionFingerprints {
            ewram: parse_hex_u64(parts[23])?,
            iwram: parse_hex_u64(parts[24])?,
            pal: parse_hex_u64(parts[25])?,
            vram: parse_hex_u64(parts[26])?,
            oam: parse_hex_u64(parts[27])?,
        };
        Ok((reached, hits, steps, frame_counter, CpuSnapshot { pc, cpsr, regs }, fps))
    }

    fn read_watches(&mut self, watches: &[MemoryWatch]) -> Result<Vec<MemorySliceSnapshot>, String> {
        let mut out = Vec::with_capacity(watches.len());
        for w in watches {
            let reply = self.send_cmd(&format!("READ {:x} {}", w.addr, w.len))?;
            let hex = reply
                .strip_prefix("DATA ")
                .ok_or_else(|| format!("malformed READ reply: '{reply}'"))?;
            let bytes = hex_decode(hex)?;
            out.push(MemorySliceSnapshot { addr: w.addr, bytes });
        }
        Ok(out)
    }

    fn dump_all_region_hashes(&mut self) -> Result<MemoryRegionHashes, String> {
        let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(RAM_REGION_SPECS.len());
        for &(region, _) in RAM_REGION_SPECS {
            bufs.push(self.read_region_bytes(region)?);
        }
        Ok(MemoryRegionHashes::from_bytes(&bufs[0], &bufs[1], &bufs[2], &bufs[3], &bufs[4]))
    }

    fn dump_framebuffer(&mut self) -> Result<Framebuffer, String> {
        let tmp = unique_temp_path("unirecomp_mgba_fb", ".rgb");
        let cmd = format!("DUMP_FB {}", tmp.display());
        let reply = self.send_cmd(&cmd);
        let bytes = fs::read(&tmp);
        let _ = fs::remove_file(&tmp);
        let ok = reply?;
        if !ok.starts_with("OK ") {
            return Err(format!("unexpected DUMP_FB reply: '{ok}'"));
        }
        let rgb = bytes.map_err(|e| format!("failed reading dumped mGBA framebuffer: {e}"))?;
        Framebuffer::from_rgb(240, 160, rgb)
            .ok_or_else(|| "dumped mGBA framebuffer had unexpected byte length".to_string())
    }
}

impl OracleBackend for LibMgbaOracle {
    fn oracle_name(&self) -> String {
        self.name.clone()
    }

    fn supports_full_ram_fingerprints(&self) -> bool {
        true
    }

    fn supports_framebuffer(&self) -> bool {
        true
    }

    fn initial_state(&mut self, watches: &[MemoryWatch]) -> Result<OracleState, String> {
        let line = self.send_cmd("STATE")?;
        let (cpu, frame_counter, fps) = Self::parse_state_reply(&line)?;
        let ws = self.read_watches(watches)?;
        Ok(OracleState {
            cpu,
            frame_counter,
            ram_fingerprints: Some(fps),
            watches: ws,
        })
    }

    fn step(&mut self, count: u32, watches: &[MemoryWatch]) -> Result<OracleState, String> {
        let line = self.send_cmd(&format!("STEP {count}"))?;
        let (cpu, frame_counter, fps) = Self::parse_state_reply(&line)?;
        let ws = self.read_watches(watches)?;
        Ok(OracleState {
            cpu,
            frame_counter,
            ram_fingerprints: Some(fps),
            watches: ws,
        })
    }

    fn read_region_bytes(&mut self, region: &str) -> Result<Vec<u8>, String> {
        let tmp = unique_temp_path("unirecomp_mgba_mem", ".bin");
        let cmd = format!("DUMP_REGION {region} {}", tmp.display());
        let reply = self.send_cmd(&cmd);
        let bytes = fs::read(&tmp);
        let _ = fs::remove_file(&tmp);
        let ok = reply?;
        if !ok.starts_with("OK ") {
            return Err(format!("unexpected DUMP_REGION reply: '{ok}'"));
        }
        bytes.map_err(|e| format!("failed reading dumped mGBA region '{region}': {e}"))
    }

    fn run_to_pc(
        &mut self,
        target_pc: u32,
        target_hit: u32,
        max_steps: u64,
        watches: &[MemoryWatch],
        capture_fb: bool,
    ) -> Result<CheckpointSnapshot, String> {
        let line = self.send_cmd(&format!("RUN_TO_PC {target_pc:x} {target_hit} {max_steps}"))?;
        let (reached, hits, steps, frame_counter, cpu, fps) = Self::parse_checkpoint_reply(&line)?;
        let ws = self.read_watches(watches)?;
        let ram_hashes = Some(self.dump_all_region_hashes()?);
        let framebuffer = if capture_fb {
            Some(self.dump_framebuffer()?)
        } else {
            None
        };
        Ok(CheckpointSnapshot {
            reached,
            hits,
            steps,
            frame_counter,
            cpu,
            ram_fingerprints: Some(fps),
            ram_hashes,
            watches: ws,
            framebuffer,
        })
    }

    fn run_to_frame(
        &mut self,
        target_frame: u32,
        _max_steps: u64,
        watches: &[MemoryWatch],
    ) -> Result<CheckpointSnapshot, String> {
        let line = self.send_cmd(&format!("RUN_FRAMES {target_frame}"))?;
        let (reached, hits, steps, frame_counter, cpu, fps) = Self::parse_checkpoint_reply(&line)?;
        let ws = self.read_watches(watches)?;
        let ram_hashes = Some(self.dump_all_region_hashes()?);
        let framebuffer = Some(self.dump_framebuffer()?);
        Ok(CheckpointSnapshot {
            reached,
            hits,
            steps,
            frame_counter,
            cpu,
            ram_fingerprints: Some(fps),
            ram_hashes,
            watches: ws,
            framebuffer,
        })
    }
}

impl Drop for LibMgbaOracle {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        for _ in 0..20 {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(p) = self.temp_rom_path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Pure-Rust GDB Remote Serial Protocol client compatible with `mgba-sdl -g`.
pub struct GdbRspOracle {
    name: String,
    stream: TcpStream,
    no_ack: bool,
    spawned_child: Option<Child>,
    temp_rom_path: Option<PathBuf>,
}

impl GdbRspOracle {
    pub fn connect(addr: &str) -> Result<Self, String> {
        let stream = TcpStream::connect(addr)
            .map_err(|e| format!("failed connecting to GDB RSP server at {addr}: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_nodelay(true);
        let mut client = Self {
            name: format!("mgba-gdb ({addr})"),
            stream,
            no_ack: false,
            spawned_child: None,
            temp_rom_path: None,
        };
        if let Ok(resp) = client.exchange("QStartNoAckMode") {
            if resp == "OK" {
                client.no_ack = true;
            }
        }
        Ok(client)
    }

    pub fn spawn_mgba_sdl(rom_bytes: &[u8], mgba_bin: Option<&Path>) -> Result<Self, String> {
        let bin = match mgba_bin {
            Some(p) => p.to_path_buf(),
            None => find_exe_on_path(&["mgba-sdl", "mgba-sdl.exe"])
                .ok_or_else(|| "mgba-sdl not found on PATH; pass --mgba-bin or --gdb <host:port>".to_string())?,
        };
        let temp_rom = unique_temp_path("unirecomp_mgba_sdl", ".gba");
        fs::write(&temp_rom, rom_bytes)
            .map_err(|e| format!("failed staging ROM for mgba-sdl: {e}"))?;

        let port = find_free_or_default_port();
        let mut child = Command::new(&bin)
            .env("SDL_VIDEODRIVER", "dummy")
            .env("SDL_AUDIODRIVER", "dummy")
            .args([
                "-g",
                "-C",
                "useBios=0",
                "-C",
                "skipBios=1",
                "-C",
                "idleOptimization=ignore",
            ])
            .arg("-C")
            .arg(format!("gdb.port={port}"))
            .arg(&temp_rom)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_file(&temp_rom);
                format!("failed spawning {}: {e}", bin.display())
            })?;

        let addr = format!("127.0.0.1:{port}");
        let mut last_err = String::new();
        for _ in 0..30 {
            match Self::connect(&addr) {
                Ok(mut c) => {
                    c.spawned_child = Some(child);
                    c.temp_rom_path = Some(temp_rom);
                    return Ok(c);
                }
                Err(e) => {
                    last_err = e;
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(&temp_rom);
        Err(format!("timed out connecting to mgba-sdl GDB stub at {addr}: {last_err}"))
    }

    fn checksum(data: &str) -> u8 {
        data.bytes().fold(0u8, |acc, b| acc.wrapping_add(b))
    }

    fn exchange(&mut self, payload: &str) -> Result<String, String> {
        let sum = Self::checksum(payload);
        let frame = format!("${payload}#{sum:02x}");
        for _ in 0..3 {
            self.stream
                .write_all(frame.as_bytes())
                .map_err(|e| format!("GDB RSP send failed: {e}"))?;
            self.stream.flush().map_err(|e| format!("GDB RSP flush failed: {e}"))?;
            if self.no_ack {
                return self.recv_packet();
            }
            let mut ack = [0u8; 1];
            loop {
                self.stream
                    .read_exact(&mut ack)
                    .map_err(|e| format!("GDB RSP ack read failed: {e}"))?;
                match ack[0] {
                    b'+' => return self.recv_packet(),
                    b'-' => break,
                    _ => continue,
                }
            }
        }
        Err(format!("GDB RSP command '{payload}' repeatedly NAKed"))
    }

    fn recv_packet(&mut self) -> Result<String, String> {
        let mut b = [0u8; 1];
        loop {
            self.stream
                .read_exact(&mut b)
                .map_err(|e| format!("GDB RSP read failed: {e}"))?;
            if b[0] == b'$' {
                break;
            }
        }
        let mut body = Vec::new();
        loop {
            self.stream
                .read_exact(&mut b)
                .map_err(|e| format!("GDB RSP body read failed: {e}"))?;
            if b[0] == b'#' {
                break;
            }
            body.push(b[0]);
        }
        let mut csum_buf = [0u8; 2];
        self.stream
            .read_exact(&mut csum_buf)
            .map_err(|e| format!("GDB RSP checksum read failed: {e}"))?;
        let text = String::from_utf8(body).map_err(|_| "non-UTF8 GDB RSP reply".to_string())?;
        let got_hex = std::str::from_utf8(&csum_buf).map_err(|_| "non-UTF8 GDB RSP checksum".to_string())?;
        let got = u8::from_str_radix(got_hex, 16).map_err(|_| format!("invalid GDB RSP checksum '{got_hex}'"))?;
        let expected = Self::checksum(&text);
        if got != expected {
            if !self.no_ack {
                let _ = self.stream.write_all(b"-");
            }
            return Err(format!("GDB RSP checksum mismatch (expected {expected:02x}, got {got:02x})"));
        }
        if !self.no_ack {
            let _ = self.stream.write_all(b"+");
            let _ = self.stream.flush();
        }
        Ok(text)
    }

    fn read_cpu(&mut self) -> Result<CpuSnapshot, String> {
        let resp = self.exchange("g")?;
        if resp.len() < 17 * 8 {
            return Err(format!("GDB RSP 'g' reply too short ({} chars): '{resp}'", resp.len()));
        }
        let raw = hex_decode(&resp[..17 * 8])?;
        let mut regs = [0u32; 16];
        for i in 0..16 {
            regs[i] = u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]);
        }
        let cpsr = u32::from_le_bytes([raw[64], raw[65], raw[66], raw[67]]) & 0xF000_00FF;
        let pc = regs[15];
        Ok(CpuSnapshot { pc, cpsr, regs })
    }

    fn read_mem_range(&mut self, addr: u32, len: u32) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(len as usize);
        let mut off = 0u32;
        while off < len {
            let chunk = (len - off).min(256);
            let resp = self.exchange(&format!("m{:x},{chunk:x}", addr.wrapping_add(off)))?;
            if resp.starts_with('E') {
                return Err(format!("GDB RSP memory read error at 0x{:x}: {resp}", addr.wrapping_add(off)));
            }
            out.extend_from_slice(&hex_decode(&resp)?);
            off += chunk;
        }
        Ok(out)
    }

    fn read_watches(&mut self, watches: &[MemoryWatch]) -> Result<Vec<MemorySliceSnapshot>, String> {
        let mut out = Vec::with_capacity(watches.len());
        for w in watches {
            out.push(MemorySliceSnapshot {
                addr: w.addr,
                bytes: self.read_mem_range(w.addr, w.len)?,
            });
        }
        Ok(out)
    }
}

fn find_free_or_default_port() -> u16 {
    if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
        if let Ok(addr) = listener.local_addr() {
            return addr.port();
        }
    }
    2345
}

impl OracleBackend for GdbRspOracle {
    fn oracle_name(&self) -> String {
        self.name.clone()
    }

    fn supports_full_ram_fingerprints(&self) -> bool {
        false
    }

    fn supports_framebuffer(&self) -> bool {
        false
    }

    fn initial_state(&mut self, watches: &[MemoryWatch]) -> Result<OracleState, String> {
        Ok(OracleState {
            cpu: self.read_cpu()?,
            frame_counter: 0,
            ram_fingerprints: None,
            watches: self.read_watches(watches)?,
        })
    }

    fn step(&mut self, count: u32, watches: &[MemoryWatch]) -> Result<OracleState, String> {
        for _ in 0..count {
            let _ = self.exchange("s")?;
        }
        Ok(OracleState {
            cpu: self.read_cpu()?,
            frame_counter: 0,
            ram_fingerprints: None,
            watches: self.read_watches(watches)?,
        })
    }

    fn read_region_bytes(&mut self, region: &str) -> Result<Vec<u8>, String> {
        let (base, len) = match region {
            "ewram" => (0x0200_0000u32, 256 * 1024u32),
            "iwram" => (0x0300_0000u32, 32 * 1024u32),
            "pal" => (0x0500_0000u32, 1024u32),
            "vram" => (0x0600_0000u32, 96 * 1024u32),
            "oam" => (0x0700_0000u32, 1024u32),
            other => return Err(format!("unknown GBA region '{other}'")),
        };
        self.read_mem_range(base, len)
    }

    fn run_to_pc(
        &mut self,
        target_pc: u32,
        target_hit: u32,
        _max_steps: u64,
        watches: &[MemoryWatch],
        _capture_fb: bool,
    ) -> Result<CheckpointSnapshot, String> {
        let needed = target_hit.max(1);
        let init_cpu = self.read_cpu()?;
        let mut hits = if init_cpu.pc == target_pc { 1 } else { 0 };
        if hits < needed {
            let bp = format!("Z0,{target_pc:x},4");
            let r = self.exchange(&bp)?;
            if r != "OK" && !r.is_empty() {
                return Err(format!("failed setting GDB breakpoint at 0x{target_pc:x}: {r}"));
            }
            while hits < needed {
                let stop = self.exchange("c")?;
                if stop.starts_with('S') || stop.starts_with('T') {
                    let cpu = self.read_cpu()?;
                    if cpu.pc == target_pc {
                        hits += 1;
                    }
                } else {
                    break;
                }
            }
            let _ = self.exchange(&format!("z0,{target_pc:x},4"));
        }
        let cpu = self.read_cpu()?;
        Ok(CheckpointSnapshot {
            reached: cpu.pc == target_pc && hits >= needed,
            hits,
            steps: 0,
            frame_counter: 0,
            cpu,
            ram_fingerprints: None,
            ram_hashes: None,
            watches: self.read_watches(watches)?,
            framebuffer: None,
        })
    }

    fn run_to_frame(
        &mut self,
        _target_frame: u32,
        _max_steps: u64,
        _watches: &[MemoryWatch],
    ) -> Result<CheckpointSnapshot, String> {
        Err("GDB RSP backend does not support frame checkpoints or framebuffer capture; use libmgba or --oracle-json + --oracle-fb".into())
    }
}

impl Drop for GdbRspOracle {
    fn drop(&mut self) {
        if let Some(mut child) = self.spawned_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(p) = self.temp_rom_path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Offline oracle backend replaying recorded JSON traces/checkpoints (plus optional BMP/PPM FB).
pub struct RecordedJsonOracle {
    data: RecordedOracleData,
    cursor: usize,
}

impl RecordedJsonOracle {
    pub fn from_data(data: RecordedOracleData) -> Self {
        Self { data, cursor: 0 }
    }

    pub fn from_files(json_path: &Path, fb_path: Option<&Path>) -> Result<Self, String> {
        let text = fs::read_to_string(json_path)
            .map_err(|e| format!("failed reading oracle JSON {}: {e}", json_path.display()))?;
        let val = parse_json(&text)
            .map_err(|e| format!("failed parsing oracle JSON {}: {e}", json_path.display()))?;
        let fb = match fb_path {
            Some(p) => Some(Framebuffer::read_image(p)?),
            None => None,
        };
        Ok(Self::from_data(RecordedOracleData::from_json(&val, fb)?))
    }
}

impl OracleBackend for RecordedJsonOracle {
    fn oracle_name(&self) -> String {
        match &self.data {
            RecordedOracleData::StepTrace { oracle_name, .. } => oracle_name.clone(),
            RecordedOracleData::Checkpoint { oracle_name, .. } => oracle_name.clone(),
        }
    }

    fn supports_full_ram_fingerprints(&self) -> bool {
        match &self.data {
            RecordedOracleData::StepTrace { initial, .. } => initial.ram_fingerprints.is_some(),
            RecordedOracleData::Checkpoint { checkpoint, .. } => checkpoint.ram_fingerprints.is_some(),
        }
    }

    fn supports_framebuffer(&self) -> bool {
        match &self.data {
            RecordedOracleData::Checkpoint { checkpoint, .. } => checkpoint.framebuffer.is_some(),
            RecordedOracleData::StepTrace { .. } => false,
        }
    }

    fn initial_state(&mut self, _watches: &[MemoryWatch]) -> Result<OracleState, String> {
        match &self.data {
            RecordedOracleData::StepTrace { initial, .. } => {
                self.cursor = 0;
                Ok(OracleState {
                    cpu: initial.cpu.clone(),
                    frame_counter: 0,
                    ram_fingerprints: initial.ram_fingerprints,
                    watches: initial.watches.clone(),
                })
            }
            RecordedOracleData::Checkpoint { .. } => {
                Err("recorded oracle JSON contains a checkpoint, not a step_trace".into())
            }
        }
    }

    fn step(&mut self, _count: u32, _watches: &[MemoryWatch]) -> Result<OracleState, String> {
        match &self.data {
            RecordedOracleData::StepTrace { steps, .. } => {
                let s = steps
                    .get(self.cursor)
                    .ok_or_else(|| format!("recorded oracle trace ended at step {}", self.cursor))?;
                self.cursor += 1;
                Ok(OracleState {
                    cpu: s.cpu.clone(),
                    frame_counter: 0,
                    ram_fingerprints: s.ram_fingerprints,
                    watches: s.watches.clone(),
                })
            }
            RecordedOracleData::Checkpoint { .. } => {
                Err("recorded oracle JSON contains a checkpoint, not a step_trace".into())
            }
        }
    }

    fn read_region_bytes(&mut self, region: &str) -> Result<Vec<u8>, String> {
        Err(format!("recorded JSON oracle does not embed full raw bytes for region '{region}'"))
    }

    fn run_to_pc(
        &mut self,
        _target_pc: u32,
        _target_hit: u32,
        _max_steps: u64,
        _watches: &[MemoryWatch],
        _capture_fb: bool,
    ) -> Result<CheckpointSnapshot, String> {
        match &self.data {
            RecordedOracleData::Checkpoint { checkpoint, .. } => Ok(checkpoint.clone()),
            RecordedOracleData::StepTrace { .. } => {
                Err("recorded oracle JSON contains a step_trace, not a checkpoint".into())
            }
        }
    }

    fn run_to_frame(
        &mut self,
        _target_frame: u32,
        _max_steps: u64,
        _watches: &[MemoryWatch],
    ) -> Result<CheckpointSnapshot, String> {
        match &self.data {
            RecordedOracleData::Checkpoint { checkpoint, .. } => Ok(checkpoint.clone()),
            RecordedOracleData::StepTrace { .. } => {
                Err("recorded oracle JSON contains a step_trace, not a checkpoint".into())
            }
        }
    }
}
