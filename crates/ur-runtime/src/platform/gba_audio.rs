//! Clean-room GBA Audio APU: Direct Sound FIFO A/B, PSG Ch1-4, dual-bank WAVE_RAM,
//! 512 Hz frame sequencer, 32,768 Hz stereo PCM mixer, and streaming PCM SHA-256.

use crate::platform::gba_clock::{GBA_AUDIO_SAMPLE_RATE_HZ, GBA_CYCLES_PER_FRAME_SEQ};
use ur_core::json::JsonValue;
use ur_core::sha256::Sha256;

const PULSE_DUTY: [[u8; 8]; 4] = [
    [0, 0, 0, 0, 0, 0, 0, 1], // 12.5%
    [1, 0, 0, 0, 0, 0, 0, 1], // 25%
    [1, 0, 0, 0, 0, 1, 1, 1], // 50%
    [0, 1, 1, 1, 1, 1, 1, 0], // 75%
];

const SILENT_BLOCK_64: [u8; 64] = [0u8; 64];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioSummary {
    pub sample_rate_hz: u32,
    pub samples_generated: u64,
    pub non_silent_samples: u64,
    pub peak_abs: u16,
    pub dma_fifo_a_refills: u64,
    pub dma_fifo_b_refills: u64,
    pub pcm_sha256: String,
}

impl AudioSummary {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("sample_rate_hz", JsonValue::Number(self.sample_rate_hz as f64)),
            ("samples_generated", JsonValue::Number(self.samples_generated as f64)),
            ("non_silent_samples", JsonValue::Number(self.non_silent_samples as f64)),
            ("peak_abs", JsonValue::Number(self.peak_abs as f64)),
            ("dma_fifo_a_refills", JsonValue::Number(self.dma_fifo_a_refills as f64)),
            ("dma_fifo_b_refills", JsonValue::Number(self.dma_fifo_b_refills as f64)),
            ("pcm_sha256", JsonValue::String(self.pcm_sha256.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct DirectSoundFifo {
    buf: [i8; 32],
    head: u8,
    len: u8,
    pub latched: i8,
    pub pops: u64,
    pub dma_refills: u64,
}

impl Default for DirectSoundFifo {
    fn default() -> Self {
        Self {
            buf: [0; 32],
            head: 0,
            len: 0,
            latched: 0,
            pops: 0,
            dma_refills: 0,
        }
    }
}

impl DirectSoundFifo {
    pub fn reset(&mut self) {
        self.head = 0;
        self.len = 0;
        self.latched = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> u8 {
        self.len
    }

    pub fn push_byte(&mut self, b: i8) {
        if self.len < 32 {
            let idx = ((self.head as usize) + (self.len as usize)) & 31;
            self.buf[idx] = b;
            self.len += 1;
        } else {
            self.buf[self.head as usize] = b;
            self.head = (self.head + 1) & 31;
        }
    }

    pub fn push_word(&mut self, word: u32) {
        for byte in word.to_le_bytes() {
            self.push_byte(byte as i8);
        }
    }

    /// Pops one sample into `latched` and returns true if a DMA refill is requested (`len <= 16`).
    pub fn pop_sample(&mut self) -> bool {
        if self.len > 0 {
            self.latched = self.buf[self.head as usize];
            self.head = (self.head + 1) & 31;
            self.len -= 1;
        } else {
            self.latched = 0;
        }
        self.pops = self.pops.saturating_add(1);
        self.len <= 16
    }
}

#[derive(Debug, Clone, Default)]
struct PulseChannel {
    active: bool,
    dac_enabled: bool,
    duty: u8,
    duty_pos: u8,
    freq: u16,
    period_sub: u64,
    len_counter: u8,
    len_enable: bool,
    env_init: u8,
    env_add: bool,
    env_period: u8,
    env_timer: u8,
    env_vol: u8,
    sweep_period: u8,
    sweep_negate: bool,
    sweep_shift: u8,
    sweep_timer: u8,
    sweep_shadow: u16,
    sweep_enabled: bool,
    sweep_negated: bool,
}

impl PulseChannel {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn calc_sweep_freq(&mut self) -> u16 {
        let delta = self.sweep_shadow >> self.sweep_shift;
        if self.sweep_negate {
            self.sweep_negated = true;
            self.sweep_shadow.saturating_sub(delta)
        } else {
            self.sweep_shadow.wrapping_add(delta)
        }
    }

    fn trigger(&mut self, has_sweep: bool) {
        self.active = self.dac_enabled;
        if self.len_counter == 0 {
            self.len_counter = 64;
        }
        self.period_sub = 0;
        self.duty_pos = 0;
        self.env_vol = self.env_init;
        self.env_timer = if self.env_period == 0 { 8 } else { self.env_period };
        if has_sweep {
            self.sweep_shadow = self.freq;
            self.sweep_timer = if self.sweep_period == 0 { 8 } else { self.sweep_period };
            self.sweep_enabled = self.sweep_period != 0 || self.sweep_shift != 0;
            self.sweep_negated = false;
            if self.sweep_shift != 0 {
                let nf = self.calc_sweep_freq();
                if nf > 2047 {
                    self.active = false;
                }
            }
        }
    }

    fn tick_osc(&mut self, cycles: u64) {
        if !self.active {
            return;
        }
        let period = ((2048u64).saturating_sub(self.freq as u64)).max(1) * 16;
        let total = self.period_sub.saturating_add(cycles);
        self.period_sub = total % period;
        let steps = total / period;
        if steps > 0 {
            self.duty_pos = ((self.duty_pos as u64 + steps) & 7) as u8;
        }
    }

    fn tick_length(&mut self) {
        if self.len_enable && self.len_counter > 0 {
            self.len_counter -= 1;
            if self.len_counter == 0 {
                self.active = false;
            }
        }
    }

    fn tick_envelope(&mut self) {
        if self.env_period == 0 {
            return;
        }
        if self.env_timer > 0 {
            self.env_timer -= 1;
        }
        if self.env_timer == 0 {
            self.env_timer = self.env_period;
            if self.env_add {
                if self.env_vol < 15 {
                    self.env_vol += 1;
                }
            } else if self.env_vol > 0 {
                self.env_vol -= 1;
            }
        }
    }

    fn tick_sweep(&mut self) {
        if self.sweep_timer > 0 {
            self.sweep_timer -= 1;
        }
        if self.sweep_timer == 0 {
            self.sweep_timer = if self.sweep_period == 0 { 8 } else { self.sweep_period };
            if self.sweep_enabled && self.sweep_period != 0 {
                let nf = self.calc_sweep_freq();
                if nf > 2047 {
                    self.active = false;
                } else if self.sweep_shift != 0 {
                    self.sweep_shadow = nf;
                    self.freq = nf;
                    let nf2 = self.calc_sweep_freq();
                    if nf2 > 2047 {
                        self.active = false;
                    }
                }
            }
        }
    }

    fn sample(&self) -> i32 {
        if !self.active || !self.dac_enabled {
            return 0;
        }
        let v = self.env_vol as i32;
        if PULSE_DUTY[self.duty as usize][self.duty_pos as usize] != 0 {
            v
        } else {
            -v
        }
    }
}

#[derive(Debug, Clone)]
struct WaveChannel {
    active: bool,
    dac_enabled: bool,
    dimension: bool,
    bank: u8,
    cur_bank: u8,
    pos: u8,
    vol_code: u8,
    rate: u16,
    period_sub: u64,
    len_counter: u16,
    len_enable: bool,
    wave_ram: [u8; 32],
}

impl Default for WaveChannel {
    fn default() -> Self {
        Self {
            active: false,
            dac_enabled: false,
            dimension: false,
            bank: 0,
            cur_bank: 0,
            pos: 0,
            vol_code: 0,
            rate: 0,
            period_sub: 0,
            len_counter: 0,
            len_enable: false,
            wave_ram: [0u8; 32],
        }
    }
}

impl WaveChannel {
    fn reset_keep_ram(&mut self) {
        let saved = self.wave_ram;
        *self = Self::default();
        self.wave_ram = saved;
    }

    fn reset_all(&mut self) {
        *self = Self::default();
    }

    fn trigger(&mut self) {
        self.active = self.dac_enabled;
        if self.len_counter == 0 {
            self.len_counter = 256;
        }
        self.period_sub = 0;
        self.pos = 0;
        self.cur_bank = if self.dimension { 0 } else { self.bank & 1 };
    }

    fn tick_osc(&mut self, cycles: u64) {
        if !self.active {
            return;
        }
        let period = ((2048u64).saturating_sub(self.rate as u64)).max(1) * 8;
        let total = self.period_sub.saturating_add(cycles);
        self.period_sub = total % period;
        let steps = total / period;
        if steps > 0 {
            if self.dimension {
                let next = ((self.cur_bank as u64) * 32 + self.pos as u64 + steps) & 63;
                self.cur_bank = (next >> 5) as u8;
                self.pos = (next & 31) as u8;
            } else {
                self.pos = ((self.pos as u64 + steps) & 31) as u8;
                self.cur_bank = self.bank & 1;
            }
        }
    }

    fn tick_length(&mut self) {
        if self.len_enable && self.len_counter > 0 {
            self.len_counter -= 1;
            if self.len_counter == 0 {
                self.active = false;
            }
        }
    }

    fn sample(&self) -> i32 {
        if !self.active || !self.dac_enabled {
            return 0;
        }
        let byte_idx = (self.cur_bank as usize) * 16 + ((self.pos as usize) / 2);
        let raw_byte = self.wave_ram[byte_idx & 31];
        let nibble = if (self.pos & 1) == 0 {
            (raw_byte >> 4) & 0x0F
        } else {
            raw_byte & 0x0F
        };
        let raw = (nibble as i32) * 2 - 15;
        if (self.vol_code & 4) != 0 {
            (raw * 3) / 4
        } else {
            match self.vol_code & 3 {
                1 => raw,
                2 => raw / 2,
                3 => raw / 4,
                _ => 0,
            }
        }
    }
}

#[derive(Debug, Clone)]
struct NoiseChannel {
    active: bool,
    dac_enabled: bool,
    len_counter: u8,
    len_enable: bool,
    env_init: u8,
    env_add: bool,
    env_period: u8,
    env_timer: u8,
    env_vol: u8,
    ratio: u8,
    width_7: bool,
    shift: u8,
    lfsr: u16,
    period_sub: u64,
}

impl Default for NoiseChannel {
    fn default() -> Self {
        Self {
            active: false,
            dac_enabled: false,
            len_counter: 0,
            len_enable: false,
            env_init: 0,
            env_add: false,
            env_period: 0,
            env_timer: 0,
            env_vol: 0,
            ratio: 0,
            width_7: false,
            shift: 0,
            lfsr: 0x7FFF,
            period_sub: 0,
        }
    }
}

impl NoiseChannel {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn trigger(&mut self) {
        self.active = self.dac_enabled;
        if self.len_counter == 0 {
            self.len_counter = 64;
        }
        self.period_sub = 0;
        self.env_vol = self.env_init;
        self.env_timer = if self.env_period == 0 { 8 } else { self.env_period };
        self.lfsr = if self.width_7 { 0x7F } else { 0x7FFF };
    }

    fn tick_osc(&mut self, cycles: u64) {
        if !self.active || self.shift >= 14 {
            return;
        }
        let base_period = if self.ratio == 0 {
            32u64
        } else {
            64u64 * (self.ratio as u64)
        };
        let period = base_period << (self.shift as u32);
        let total = self.period_sub.saturating_add(cycles);
        self.period_sub = total % period;
        let steps = (total / period).min(2048);
        for _ in 0..steps {
            let xor = (self.lfsr & 1) ^ ((self.lfsr >> 1) & 1);
            self.lfsr = (self.lfsr >> 1) | (xor << 14);
            if self.width_7 {
                self.lfsr = (self.lfsr & !(1 << 6)) | (xor << 6);
            }
        }
    }

    fn tick_length(&mut self) {
        if self.len_enable && self.len_counter > 0 {
            self.len_counter -= 1;
            if self.len_counter == 0 {
                self.active = false;
            }
        }
    }

    fn tick_envelope(&mut self) {
        if self.env_period == 0 {
            return;
        }
        if self.env_timer > 0 {
            self.env_timer -= 1;
        }
        if self.env_timer == 0 {
            self.env_timer = self.env_period;
            if self.env_add {
                if self.env_vol < 15 {
                    self.env_vol += 1;
                }
            } else if self.env_vol > 0 {
                self.env_vol -= 1;
            }
        }
    }

    fn sample(&self) -> i32 {
        if !self.active || !self.dac_enabled {
            return 0;
        }
        let v = self.env_vol as i32;
        if (self.lfsr & 1) == 0 {
            v
        } else {
            -v
        }
    }
}

pub struct GbaAudio {
    pub master_enable: bool,
    ch1: PulseChannel,
    ch2: PulseChannel,
    ch3: WaveChannel,
    ch4: NoiseChannel,
    pub fifo: [DirectSoundFifo; 2],
    fs_sub: u64,
    fs_step: u8,
    pub samples_generated: u64,
    pub non_silent_samples: u64,
    pub peak_abs: u16,
    pcm_sha: Sha256,
    pub capture_pcm: bool,
    pub captured_pcm: Vec<i16>,
}

impl Default for GbaAudio {
    fn default() -> Self {
        Self::new()
    }
}

impl GbaAudio {
    pub fn new() -> Self {
        Self {
            master_enable: false,
            ch1: PulseChannel::default(),
            ch2: PulseChannel::default(),
            ch3: WaveChannel::default(),
            ch4: NoiseChannel::default(),
            fifo: [DirectSoundFifo::default(), DirectSoundFifo::default()],
            fs_sub: 0,
            fs_step: 0,
            samples_generated: 0,
            non_silent_samples: 0,
            peak_abs: 0,
            pcm_sha: Sha256::new(),
            capture_pcm: false,
            captured_pcm: Vec::new(),
        }
    }

    pub fn summary(&self) -> AudioSummary {
        AudioSummary {
            sample_rate_hz: GBA_AUDIO_SAMPLE_RATE_HZ as u32,
            samples_generated: self.samples_generated,
            non_silent_samples: self.non_silent_samples,
            peak_abs: self.peak_abs,
            dma_fifo_a_refills: self.fifo[0].dma_refills,
            dma_fifo_b_refills: self.fifo[1].dma_refills,
            pcm_sha256: self.pcm_sha.clone().finalize_hex(),
        }
    }

    pub fn fifo_is_empty(&self, idx: usize) -> bool {
        self.fifo[idx].is_empty()
    }

    pub fn push_fifo_word(&mut self, idx: usize, word: u32) {
        self.fifo[idx].push_word(word);
    }

    pub fn record_fifo_dma_refill(&mut self, idx: usize) {
        self.fifo[idx].dma_refills = self.fifo[idx].dma_refills.saturating_add(1);
    }

    fn sync_wave_ram_io(&self, io: &mut [u8]) {
        let cpu_bank = ((self.ch3.bank & 1) ^ 1) as usize;
        let base = cpu_bank * 16;
        io[0x90..0xA0].copy_from_slice(&self.ch3.wave_ram[base..base + 16]);
    }

    pub fn sync_soundcnt_x(&self, io: &mut [u8]) {
        let mut val = 0u8;
        if self.master_enable {
            val |= 0x80;
            if self.ch1.active {
                val |= 0x01;
            }
            if self.ch2.active {
                val |= 0x02;
            }
            if self.ch3.active {
                val |= 0x04;
            }
            if self.ch4.active {
                val |= 0x08;
            }
        }
        io[0x84] = val;
        io[0x85] = 0;
    }

    pub fn reset_regs_and_synth(&mut self, io: &mut [u8]) {
        self.master_enable = false;
        self.ch1.reset();
        self.ch2.reset();
        self.ch3.reset_all();
        self.ch4.reset();
        self.fifo[0].reset();
        self.fifo[1].reset();
        self.fs_sub = 0;
        self.fs_step = 0;
        io[0x60..0xA8].fill(0);
        io[0x88] = 0x00;
        io[0x89] = 0x02;
    }

    pub fn write_io(&mut self, io: &mut [u8], off: usize, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let idx = off + i;
            if !(0x60..0xA8).contains(&idx) {
                continue;
            }
            match idx {
                0xA0..=0xA3 => {
                    self.fifo[0].push_byte(b as i8);
                    io[idx] = 0;
                }
                0xA4..=0xA7 => {
                    self.fifo[1].push_byte(b as i8);
                    io[idx] = 0;
                }
                0x90..=0x9F => {
                    let cpu_bank = ((self.ch3.bank & 1) ^ 1) as usize;
                    self.ch3.wave_ram[cpu_bank * 16 + (idx - 0x90)] = b;
                    io[idx] = b;
                }
                0x88 => io[0x88] = b & 0xFE,
                0x89 => io[0x89] = b & 0xC3,
                0x84 => {
                    let new_en = (b & 0x80) != 0;
                    if !new_en {
                        self.master_enable = false;
                        self.ch1.reset();
                        self.ch2.reset();
                        self.ch3.reset_keep_ram();
                        self.ch4.reset();
                        self.fs_sub = 0;
                        self.fs_step = 0;
                        io[0x60..0x83].fill(0);
                        self.sync_wave_ram_io(io);
                    } else if !self.master_enable {
                        self.master_enable = true;
                        self.fs_sub = 0;
                        self.fs_step = 0;
                    }
                }
                0x85 => io[0x85] = 0,
                0x82 => io[0x82] = b & 0x0F,
                0x83 => {
                    if (b & 0x08) != 0 {
                        self.fifo[0].reset();
                    }
                    if (b & 0x80) != 0 {
                        self.fifo[1].reset();
                    }
                    io[0x83] = b & 0x77;
                }
                0x60..=0x81 => {
                    if !self.master_enable {
                        continue;
                    }
                    match idx {
                        0x60 => {
                            let new_neg = (b & 0x08) != 0;
                            self.ch1.sweep_shift = b & 0x07;
                            self.ch1.sweep_negate = new_neg;
                            self.ch1.sweep_period = (b >> 4) & 0x07;
                            if !new_neg && self.ch1.sweep_negated {
                                self.ch1.active = false;
                            }
                            io[0x60] = b & 0x7F;
                        }
                        0x61 => io[0x61] = 0,
                        0x62 => {
                            self.ch1.len_counter = 64 - (b & 0x3F);
                            self.ch1.duty = (b >> 6) & 0x03;
                            io[0x62] = b;
                        }
                        0x63 => {
                            self.ch1.env_period = b & 0x07;
                            self.ch1.env_add = (b & 0x08) != 0;
                            self.ch1.env_init = (b >> 4) & 0x0F;
                            self.ch1.dac_enabled = (b & 0xF8) != 0;
                            if !self.ch1.dac_enabled {
                                self.ch1.active = false;
                            }
                            io[0x63] = b;
                        }
                        0x64 => {
                            self.ch1.freq = (self.ch1.freq & 0x0700) | (b as u16);
                            io[0x64] = b;
                        }
                        0x65 => {
                            self.ch1.freq = (self.ch1.freq & 0x00FF) | (((b & 0x07) as u16) << 8);
                            self.ch1.len_enable = (b & 0x40) != 0;
                            io[0x65] = b & 0x47;
                            if (b & 0x80) != 0 {
                                self.ch1.trigger(true);
                            }
                        }
                        0x68 => {
                            self.ch2.len_counter = 64 - (b & 0x3F);
                            self.ch2.duty = (b >> 6) & 0x03;
                            io[0x68] = b;
                        }
                        0x69 => {
                            self.ch2.env_period = b & 0x07;
                            self.ch2.env_add = (b & 0x08) != 0;
                            self.ch2.env_init = (b >> 4) & 0x0F;
                            self.ch2.dac_enabled = (b & 0xF8) != 0;
                            if !self.ch2.dac_enabled {
                                self.ch2.active = false;
                            }
                            io[0x69] = b;
                        }
                        0x6C => {
                            self.ch2.freq = (self.ch2.freq & 0x0700) | (b as u16);
                            io[0x6C] = b;
                        }
                        0x6D => {
                            self.ch2.freq = (self.ch2.freq & 0x00FF) | (((b & 0x07) as u16) << 8);
                            self.ch2.len_enable = (b & 0x40) != 0;
                            io[0x6D] = b & 0x47;
                            if (b & 0x80) != 0 {
                                self.ch2.trigger(false);
                            }
                        }
                        0x70 => {
                            let old_bank = self.ch3.bank;
                            self.ch3.dimension = (b & 0x20) != 0;
                            self.ch3.bank = (b >> 6) & 1;
                            self.ch3.dac_enabled = (b & 0x80) != 0;
                            if !self.ch3.dac_enabled {
                                self.ch3.active = false;
                            }
                            io[0x70] = b & 0xE0;
                            if self.ch3.bank != old_bank {
                                self.sync_wave_ram_io(io);
                            }
                        }
                        0x71 => io[0x71] = 0,
                        0x72 => {
                            self.ch3.len_counter = 256 - (b as u16);
                            io[0x72] = b;
                        }
                        0x73 => {
                            self.ch3.vol_code = (b >> 5) & 0x07;
                            io[0x73] = b & 0xE0;
                        }
                        0x74 => {
                            self.ch3.rate = (self.ch3.rate & 0x0700) | (b as u16);
                            io[0x74] = b;
                        }
                        0x75 => {
                            self.ch3.rate = (self.ch3.rate & 0x00FF) | (((b & 0x07) as u16) << 8);
                            self.ch3.len_enable = (b & 0x40) != 0;
                            io[0x75] = b & 0x47;
                            if (b & 0x80) != 0 {
                                self.ch3.trigger();
                            }
                        }
                        0x78 => {
                            self.ch4.len_counter = 64 - (b & 0x3F);
                            io[0x78] = b & 0x3F;
                        }
                        0x79 => {
                            self.ch4.env_period = b & 0x07;
                            self.ch4.env_add = (b & 0x08) != 0;
                            self.ch4.env_init = (b >> 4) & 0x0F;
                            self.ch4.dac_enabled = (b & 0xF8) != 0;
                            if !self.ch4.dac_enabled {
                                self.ch4.active = false;
                            }
                            io[0x79] = b;
                        }
                        0x7C => {
                            self.ch4.ratio = b & 0x07;
                            self.ch4.width_7 = (b & 0x08) != 0;
                            self.ch4.shift = (b >> 4) & 0x0F;
                            io[0x7C] = b;
                        }
                        0x7D => {
                            self.ch4.len_enable = (b & 0x40) != 0;
                            io[0x7D] = b & 0x40;
                            if (b & 0x80) != 0 {
                                self.ch4.trigger();
                            }
                        }
                        0x80 => io[0x80] = b & 0x77,
                        0x81 => io[0x81] = b,
                        _ => io[idx] = 0,
                    }
                }
                _ => {}
            }
        }
        self.sync_soundcnt_x(io);
    }

    pub fn tick_psg(&mut self, io: &mut [u8], cycles: u64) {
        if !self.master_enable || cycles == 0 {
            return;
        }
        self.ch1.tick_osc(cycles);
        self.ch2.tick_osc(cycles);
        self.ch3.tick_osc(cycles);
        self.ch4.tick_osc(cycles);

        let mut total = self.fs_sub.saturating_add(cycles);
        while total >= GBA_CYCLES_PER_FRAME_SEQ {
            total -= GBA_CYCLES_PER_FRAME_SEQ;
            let step = self.fs_step;
            self.fs_step = (self.fs_step + 1) & 7;
            if (step & 1) == 0 {
                self.ch1.tick_length();
                self.ch2.tick_length();
                self.ch3.tick_length();
                self.ch4.tick_length();
            }
            if step == 2 || step == 6 {
                self.ch1.tick_sweep();
            }
            if step == 7 {
                self.ch1.tick_envelope();
                self.ch2.tick_envelope();
                self.ch4.tick_envelope();
            }
        }
        self.fs_sub = total;
        self.sync_soundcnt_x(io);
    }

    pub fn mix_sample(&self, io: &[u8]) -> (i16, i16) {
        if !self.master_enable {
            return (0, 0);
        }
        let s1 = self.ch1.sample();
        let s2 = self.ch2.sample();
        let s3 = self.ch3.sample();
        let s4 = self.ch4.sample();

        let nr51 = io[0x81];
        let mut psg_r = 0i32;
        let mut psg_l = 0i32;
        if (nr51 & 0x01) != 0 { psg_r += s1; }
        if (nr51 & 0x02) != 0 { psg_r += s2; }
        if (nr51 & 0x04) != 0 { psg_r += s3; }
        if (nr51 & 0x08) != 0 { psg_r += s4; }
        if (nr51 & 0x10) != 0 { psg_l += s1; }
        if (nr51 & 0x20) != 0 { psg_l += s2; }
        if (nr51 & 0x40) != 0 { psg_l += s3; }
        if (nr51 & 0x80) != 0 { psg_l += s4; }

        let nr50 = io[0x80];
        let vol_r = ((nr50 & 7) as i32) + 1;
        let vol_l = (((nr50 >> 4) & 7) as i32) + 1;
        psg_l *= vol_l;
        psg_r *= vol_r;

        let psg_ratio = io[0x82] & 3;
        psg_l = match psg_ratio {
            2 => psg_l,
            1 => psg_l / 2,
            0 => psg_l / 4,
            _ => 0,
        };
        psg_r = match psg_ratio {
            2 => psg_r,
            1 => psg_r / 2,
            0 => psg_r / 4,
            _ => 0,
        };
        // Scale PSG to match GBA 10-bit DAC range alongside Direct Sound (ratio 2 => /2, 1 => /4, 0 => /8).
        psg_l /= 2;
        psg_r /= 2;

        let cnt_h_hi = io[0x83];
        let dma_a = (self.fifo[0].latched as i32) * if (io[0x82] & 0x04) != 0 { 4 } else { 2 };
        let dma_b = (self.fifo[1].latched as i32) * if (io[0x82] & 0x08) != 0 { 4 } else { 2 };

        let mut left = psg_l;
        let mut right = psg_r;
        if (cnt_h_hi & 0x01) != 0 { right += dma_a; }
        if (cnt_h_hi & 0x02) != 0 { left += dma_a; }
        if (cnt_h_hi & 0x10) != 0 { right += dma_b; }
        if (cnt_h_hi & 0x20) != 0 { left += dma_b; }

        let bias = (u16::from_le_bytes([io[0x88], io[0x89]]) & 0x03FF) as i32;
        left = (left + bias).clamp(0, 0x03FF);
        right = (right + bias).clamp(0, 0x03FF);

        (((left - 512) * 64) as i16, ((right - 512) * 64) as i16)
    }

    pub fn emit_sample(&mut self, io: &[u8]) {
        let (l, r) = self.mix_sample(io);
        let lb = l.to_le_bytes();
        let rb = r.to_le_bytes();
        self.pcm_sha.update(&[lb[0], lb[1], rb[0], rb[1]]);
        self.samples_generated = self.samples_generated.saturating_add(1);
        if l != 0 || r != 0 {
            self.non_silent_samples = self.non_silent_samples.saturating_add(1);
            let abs_l = l.unsigned_abs();
            let abs_r = r.unsigned_abs();
            let peak = abs_l.max(abs_r);
            if peak > self.peak_abs {
                self.peak_abs = peak;
            }
        }
        if self.capture_pcm {
            self.captured_pcm.push(l);
            self.captured_pcm.push(r);
        }
    }

    pub fn emit_silent_samples(&mut self, count: u64) {
        if count == 0 {
            return;
        }
        let mut rem_bytes = count.saturating_mul(4);
        while rem_bytes >= 64 {
            self.pcm_sha.update(&SILENT_BLOCK_64);
            rem_bytes -= 64;
        }
        if rem_bytes > 0 {
            self.pcm_sha.update(&SILENT_BLOCK_64[..rem_bytes as usize]);
        }
        self.samples_generated = self.samples_generated.saturating_add(count);
        if self.capture_pcm {
            let add = (count as usize).saturating_mul(2);
            self.captured_pcm.resize(self.captured_pcm.len() + add, 0);
        }
    }
}
