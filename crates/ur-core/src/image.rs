//! Pure-Rust RGB24 framebuffer with BMP/PPM writers and deterministic metrics.

use crate::sha256::sha256_hex;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framebuffer {
    pub width: u32,
    pub height: u32,
    /// Tightly packed RGB24 pixels (length == width * height * 3).
    pub rgb: Vec<u8>,
}

impl Framebuffer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            rgb: vec![0u8; (width as usize) * (height as usize) * 3],
        }
    }

    pub fn from_rgb(width: u32, height: u32, rgb: Vec<u8>) -> Option<Self> {
        if rgb.len() != (width as usize) * (height as usize) * 3 {
            return None;
        }
        Some(Self { width, height, rgb })
    }

    pub fn set_pixel(&mut self, x: u32, y: u32, r: u8, g: u8, b: u8) {
        if x < self.width && y < self.height {
            let idx = ((y * self.width + x) as usize) * 3;
            self.rgb[idx] = r;
            self.rgb[idx + 1] = g;
            self.rgb[idx + 2] = b;
        }
    }

    pub fn sha256_hex(&self) -> String {
        sha256_hex(&self.rgb)
    }

    pub fn non_black_pixel_count(&self) -> usize {
        self.rgb
            .chunks_exact(3)
            .filter(|px| px[0] != 0 || px[1] != 0 || px[2] != 0)
            .count()
    }

    pub fn unique_color_count(&self) -> usize {
        let mut set = HashSet::new();
        for px in self.rgb.chunks_exact(3) {
            set.insert(((px[0] as u32) << 16) | ((px[1] as u32) << 8) | (px[2] as u32));
        }
        set.len()
    }

    /// Encode as a standard uncompressed 24-bit bottom-up BMP image.
    pub fn encode_bmp(&self) -> Vec<u8> {
        let row_bytes = (self.width as usize) * 3;
        let row_stride = (row_bytes + 3) & !3;
        let pixel_data_size = row_stride * (self.height as usize);
        let file_size = 14 + 40 + pixel_data_size;

        let mut out = Vec::with_capacity(file_size);
        // BITMAPFILEHEADER (14 bytes)
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&(file_size as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&54u32.to_le_bytes());

        // BITMAPINFOHEADER (40 bytes)
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&(self.width as i32).to_le_bytes());
        out.extend_from_slice(&(self.height as i32).to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&24u16.to_le_bytes()); // bpp
        out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        out.extend_from_slice(&(pixel_data_size as u32).to_le_bytes());
        out.extend_from_slice(&2835u32.to_le_bytes());
        out.extend_from_slice(&2835u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());

        let pad = row_stride - row_bytes;
        for y in (0..self.height).rev() {
            let row_start = (y as usize) * row_bytes;
            for x in 0..self.width as usize {
                let idx = row_start + x * 3;
                // BMP expects BGR order
                out.push(self.rgb[idx + 2]);
                out.push(self.rgb[idx + 1]);
                out.push(self.rgb[idx]);
            }
            out.extend(std::iter::repeat(0u8).take(pad));
        }
        out
    }

    pub fn write_bmp(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path, self.encode_bmp())
    }

    pub fn write_ppm(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let header = format!("P6\n{} {}\n255\n", self.width, self.height);
        let mut out = Vec::with_capacity(header.len() + self.rgb.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.rgb);
        fs::write(path, out)
    }

    /// Decode an uncompressed 24-bit `BI_RGB` BMP file (bottom-up or top-down).
    pub fn read_bmp(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("failed reading BMP {}: {e}", path.display()))?;
        Self::decode_bmp(&bytes)
    }

    pub fn decode_bmp(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 54 || &bytes[0..2] != b"BM" {
            return Err("invalid BMP header (expected 'BM' and >= 54 bytes)".into());
        }
        let data_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
        let dib_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
        if dib_size < 40 {
            return Err(format!("unsupported BMP DIB header size {dib_size} (expected >= 40)"));
        }
        let width_i = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
        let height_i = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
        let planes = u16::from_le_bytes([bytes[26], bytes[27]]);
        let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
        let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
        if width_i <= 0 || height_i == 0 {
            return Err(format!("invalid BMP dimensions {width_i}x{height_i}"));
        }
        if planes != 1 || bpp != 24 || compression != 0 {
            return Err(format!(
                "unsupported BMP format (planes={planes}, bpp={bpp}, compression={compression}; expected 1/24/0)"
            ));
        }
        let width = width_i as usize;
        let top_down = height_i < 0;
        let height = height_i.unsigned_abs() as usize;
        let row_bytes = width.checked_mul(3).ok_or("BMP width overflow")?;
        let row_stride = (row_bytes + 3) & !3;
        let total_src = row_stride.checked_mul(height).ok_or("BMP size overflow")?;
        let end = data_offset.checked_add(total_src).ok_or("BMP offset overflow")?;
        if bytes.len() < end {
            return Err(format!("truncated BMP pixel data (have {} bytes, need {end})", bytes.len()));
        }
        let total_dst = row_bytes.checked_mul(height).ok_or("BMP RGB size overflow")?;
        let mut rgb = vec![0u8; total_dst];
        for row in 0..height {
            let src_row = if top_down { row } else { height - 1 - row };
            let src_off = data_offset + src_row * row_stride;
            let dst_off = row * row_bytes;
            for x in 0..width {
                let s = src_off + x * 3;
                let d = dst_off + x * 3;
                rgb[d] = bytes[s + 2];
                rgb[d + 1] = bytes[s + 1];
                rgb[d + 2] = bytes[s];
            }
        }
        Ok(Self {
            width: width as u32,
            height: height as u32,
            rgb,
        })
    }

    /// Decode a binary RGB24 (`P6`) PPM file with maxval 255.
    pub fn read_ppm(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("failed reading PPM {}: {e}", path.display()))?;
        Self::decode_ppm(&bytes)
    }

    pub fn decode_ppm(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 3 || &bytes[0..2] != b"P6" {
            return Err("invalid PPM header (expected 'P6')".into());
        }
        let mut pos = 2usize;
        let width: usize = parse_ppm_token(bytes, &mut pos)?
            .parse()
            .map_err(|_| "invalid PPM width".to_string())?;
        let height: usize = parse_ppm_token(bytes, &mut pos)?
            .parse()
            .map_err(|_| "invalid PPM height".to_string())?;
        let maxval: u32 = parse_ppm_token(bytes, &mut pos)?
            .parse()
            .map_err(|_| "invalid PPM maxval".to_string())?;
        if maxval != 255 {
            return Err(format!("unsupported PPM maxval {maxval} (expected 255)"));
        }
        if pos >= bytes.len() || !bytes[pos].is_ascii_whitespace() {
            return Err("missing whitespace separator before PPM pixel data".into());
        }
        pos += 1;
        let expected = width
            .checked_mul(height)
            .and_then(|px| px.checked_mul(3))
            .ok_or("PPM size overflow")?;
        let remaining = &bytes[pos..];
        if remaining.len() != expected {
            return Err(format!(
                "invalid PPM pixel data length (have {}, expected {expected})",
                remaining.len()
            ));
        }
        Ok(Self {
            width: width as u32,
            height: height as u32,
            rgb: remaining.to_vec(),
        })
    }

    /// Read a BMP (`BM`) or binary PPM (`P6`) image by inspecting magic bytes.
    pub fn read_image(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("failed reading image {}: {e}", path.display()))?;
        if bytes.starts_with(b"BM") {
            Self::decode_bmp(&bytes)
        } else if bytes.starts_with(b"P6") {
            Self::decode_ppm(&bytes)
        } else {
            Err(format!(
                "unsupported image format for {} (expected 24-bit BMP or P6 PPM)",
                path.display()
            ))
        }
    }

    pub fn grid_summary(&self, cols: usize, rows: usize) -> Vec<RegionStat> {
        if self.width == 0 || self.height == 0 || cols == 0 || rows == 0 {
            return Vec::new();
        }
        let w = self.width as usize;
        let h = self.height as usize;
        let mut stats = Vec::with_capacity(cols * rows);
        for r in 0..rows {
            let y0 = (r * h) / rows;
            let y1 = (((r + 1) * h) / rows).max(y0 + 1).min(h);
            for c in 0..cols {
                let x0 = (c * w) / cols;
                let x1 = (((c + 1) * w) / cols).max(x0 + 1).min(w);
                let mut sr = 0u64;
                let mut sg = 0u64;
                let mut sb = 0u64;
                let mut non_black = 0u64;
                let mut count = 0u64;
                for y in y0..y1 {
                    for x in x0..x1 {
                        let i = (y * w + x) * 3;
                        let pr = self.rgb[i] as u64;
                        let pg = self.rgb[i + 1] as u64;
                        let pb = self.rgb[i + 2] as u64;
                        sr += pr;
                        sg += pg;
                        sb += pb;
                        if pr != 0 || pg != 0 || pb != 0 {
                            non_black += 1;
                        }
                        count += 1;
                    }
                }
                let denom = count.max(1);
                stats.push(RegionStat {
                    row: r,
                    col: c,
                    avg_r: (sr / denom) as u8,
                    avg_g: (sg / denom) as u8,
                    avg_b: (sb / denom) as u8,
                    fill_pct: ((non_black * 100) / denom) as u8,
                });
            }
        }
        stats
    }

    pub fn ascii_preview(&self, cols: usize, rows: usize) -> String {
        const RAMP: &[u8] = b" .:-=+*#%@";
        if self.width == 0 || self.height == 0 || cols == 0 || rows == 0 {
            return String::new();
        }
        let regions = self.grid_summary(cols, rows);
        let mut out = String::with_capacity((cols + 1) * rows);
        for r in 0..rows {
            if r > 0 {
                out.push('\n');
            }
            for c in 0..cols {
                let st = &regions[r * cols + c];
                let lum = ((st.avg_r as u32) * 30 + (st.avg_g as u32) * 59 + (st.avg_b as u32) * 11) / 100;
                let idx = ((lum * (RAMP.len() as u32 - 1)) / 255) as usize;
                out.push(RAMP[idx.min(RAMP.len() - 1)] as char);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionStat {
    pub row: usize,
    pub col: usize,
    pub avg_r: u8,
    pub avg_g: u8,
    pub avg_b: u8,
    pub fill_pct: u8,
}

fn parse_ppm_token<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a str, String> {
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b.is_ascii_whitespace() {
            *pos += 1;
        } else if b == b'#' {
            while *pos < bytes.len() && bytes[*pos] != b'\n' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
    let start = *pos;
    while *pos < bytes.len() && !bytes[*pos].is_ascii_whitespace() && bytes[*pos] != b'#' {
        *pos += 1;
    }
    if *pos == start {
        return Err("unexpected end of PPM header".into());
    }
    std::str::from_utf8(&bytes[start..*pos]).map_err(|_| "non-UTF8 PPM header token".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bmp_header_and_metrics() {
        let mut fb = Framebuffer::new(3, 2);
        fb.set_pixel(0, 0, 255, 0, 0);
        fb.set_pixel(2, 1, 0, 255, 128);
        assert_eq!(fb.non_black_pixel_count(), 2);
        assert_eq!(fb.unique_color_count(), 3);
        let bmp = fb.encode_bmp();
        assert_eq!(&bmp[0..2], b"BM");
        // row_bytes=9 -> padded stride=12 -> 2 rows = 24 -> total = 78
        assert_eq!(bmp.len(), 78);
    }

    #[test]
    fn bmp_and_ppm_round_trip_exact() {
        let mut fb = Framebuffer::new(3, 2);
        fb.set_pixel(0, 0, 255, 0, 0);
        fb.set_pixel(1, 0, 12, 34, 56);
        fb.set_pixel(2, 1, 0, 255, 128);

        let bmp = fb.encode_bmp();
        let decoded_bmp = Framebuffer::decode_bmp(&bmp).expect("decode bottom-up BMP");
        assert_eq!(decoded_bmp, fb);

        // Also test top-down BMP (negative height)
        let mut td_bmp = bmp.clone();
        let row_bytes = 9usize;
        let row_stride = 12usize;
        let mut row0 = vec![0u8; row_stride];
        let mut row1 = vec![0u8; row_stride];
        row0.copy_from_slice(&bmp[54..54 + row_stride]);
        row1.copy_from_slice(&bmp[54 + row_stride..54 + row_stride * 2]);
        td_bmp[22..26].copy_from_slice(&(-2i32).to_le_bytes());
        td_bmp[54..54 + row_stride].copy_from_slice(&row1);
        td_bmp[54 + row_stride..54 + row_stride * 2].copy_from_slice(&row0);
        let _ = row_bytes;
        assert_eq!(Framebuffer::decode_bmp(&td_bmp).expect("decode top-down BMP"), fb);

        // P6 PPM round-trip with comment
        let mut ppm = b"P6\n# test comment\n3 2\n255\n".to_vec();
        ppm.extend_from_slice(&fb.rgb);
        let decoded_ppm = Framebuffer::decode_ppm(&ppm).expect("decode P6 PPM");
        assert_eq!(decoded_ppm, fb);
    }

    #[test]
    fn grid_summary_and_ascii_preview_half_lit() {
        let mut fb = Framebuffer::new(8, 4);
        for y in 0..2 {
            for x in 0..8 {
                fb.set_pixel(x, y, 255, 255, 255);
            }
        }
        let grid = fb.grid_summary(2, 2);
        assert_eq!(grid.len(), 4);
        assert_eq!(grid[0].fill_pct, 100);
        assert_eq!(grid[0].avg_r, 255);
        assert_eq!(grid[2].fill_pct, 0);
        assert_eq!(grid[2].avg_r, 0);
        let ascii = fb.ascii_preview(4, 2);
        assert_eq!(ascii, "@@@@\n    ");
    }
}
