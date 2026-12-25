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
}
