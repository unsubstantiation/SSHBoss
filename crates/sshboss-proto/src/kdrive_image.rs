//! KDrive cursor pixel decoding (32-bit BGRA and X11 1-bit source/mask planes)
//! and multi-chunk selection reassembly.

use crate::kdrive_wire::{Cursor, Selection};

pub const MAX_CURSOR_DIMENSION: u16 = 256;
pub const MAX_SELECTION_ACCUM: usize = 2 * 1024 * 1024;

/// Decodes a KDrive cursor payload (32-bit BGRA little-endian or X11 1-bit
/// source + mask planes) into tightly packed RGBA pixels.
pub fn decode_kdrive_cursor_rgba(cursor: &Cursor) -> Option<Vec<u8>> {
    if cursor.width == 0
        || cursor.height == 0
        || cursor.width > MAX_CURSOR_DIMENSION
        || cursor.height > MAX_CURSOR_DIMENSION
    {
        return None;
    }
    let width = usize::from(cursor.width);
    let height = usize::from(cursor.height);
    let rgba_count = width * height * 4;
    if cursor.data.len() == rgba_count {
        let mut out = vec![0u8; rgba_count];
        for i in (0..rgba_count).step_by(4) {
            out[i] = cursor.data[i + 2];
            out[i + 1] = cursor.data[i + 1];
            out[i + 2] = cursor.data[i];
            out[i + 3] = cursor.data[i + 3];
        }
        return Some(out);
    }
    let stride = width.div_ceil(8);
    let plane_bytes = stride * height;
    if cursor.data.len() == plane_bytes * 2 {
        let mut out = vec![0u8; rgba_count];
        for y in 0..height {
            for x in 0..width {
                let byte_idx = y * stride + (x >> 3);
                let bit = 1u8 << (x & 7);
                let src_bit = (cursor.data[byte_idx] & bit) != 0;
                let mask_bit = (cursor.data[plane_bytes + byte_idx] & bit) != 0;
                if mask_bit {
                    let rgb = if src_bit {
                        cursor.foreground
                    } else {
                        cursor.background
                    };
                    let dst = (y * width + x) * 4;
                    out[dst..dst + 4].copy_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
                }
            }
        }
        return Some(out);
    }
    None
}

/// Reassembles multi-chunk KDrive `Selection` messages in Rust, enforcing
/// `first` / `last` framing, matching `selection` IDs, uncompressed UTF-8
/// format (`format == 0 && compressed_size == 0`), and `MAX_SELECTION_ACCUM`.
#[derive(Debug, Default)]
pub struct KDriveSelectionAssembler {
    active_selection: Option<u32>,
    buffer: Vec<u8>,
}

impl KDriveSelectionAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.active_selection = None;
        self.buffer.clear();
    }

    pub fn push(&mut self, sel: &Selection) -> Option<(u32, String)> {
        if sel.format != 0 || sel.compressed_size != 0 {
            self.reset();
            return None;
        }
        if sel.first {
            self.reset();
            self.active_selection = Some(sel.selection);
        }
        if self.active_selection != Some(sel.selection)
            || self.buffer.len().saturating_add(sel.data.len()) > MAX_SELECTION_ACCUM
        {
            self.reset();
            return None;
        }
        self.buffer.extend_from_slice(&sel.data);
        if sel.last {
            let bytes = std::mem::take(&mut self.buffer);
            self.active_selection = None;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            return Some((sel.selection, text));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_decoder_handles_32bit_bgra_and_x11_1bit_planes() {
        let bgra_cursor = Cursor {
            serial: 11,
            width: 1,
            height: 1,
            hot_x: 0,
            hot_y: 0,
            foreground: [255, 255, 255],
            background: [0, 0, 0],
            data: vec![0x10, 0x20, 0x30, 0xff],
        };
        assert_eq!(
            decode_kdrive_cursor_rgba(&bgra_cursor).unwrap(),
            vec![0x30, 0x20, 0x10, 0xff]
        );

        let mono_cursor = Cursor {
            serial: 12,
            width: 2,
            height: 1,
            hot_x: 0,
            hot_y: 0,
            foreground: [200, 100, 50],
            background: [1, 2, 3],
            // src bit 0 = 1 (foreground), bit 1 = 0 (background); mask bits 0 & 1 = 1
            data: vec![0b01, 0b11],
        };
        assert_eq!(
            decode_kdrive_cursor_rgba(&mono_cursor).unwrap(),
            vec![200, 100, 50, 255, 1, 2, 3, 255]
        );
    }

    #[test]
    fn selection_assembler_enforces_first_chunk_and_matching_selection_id() {
        let mut asm = KDriveSelectionAssembler::new();
        let chunk = |sel: u32, first: bool, last: bool, text: &str| Selection {
            selection: sel,
            format: 0,
            chunk_size: text.len() as u32,
            first,
            last,
            compressed_size: 0,
            total: text.len() as u32,
            data: text.as_bytes().to_vec(),
        };
        assert_eq!(asm.push(&chunk(0, false, true, "orphan")), None);
        assert_eq!(asm.push(&chunk(0, true, false, "left")), None);
        assert_eq!(asm.push(&chunk(1, false, true, "wrong")), None);
        assert_eq!(asm.push(&chunk(0, false, true, "tail")), None);

        assert_eq!(asm.push(&chunk(0, true, false, "hello")), None);
        assert_eq!(
            asm.push(&chunk(0, false, true, " world")),
            Some((0, "hello world".to_string()))
        );
    }

}
