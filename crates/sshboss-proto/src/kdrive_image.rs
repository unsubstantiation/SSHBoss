//! KDrive compressed image header inspection, pure-Rust PNG RGBA decoding,
//! cursor pixel decoding (32-bit BGRA and X11 1-bit source/mask planes),
//! multi-chunk selection reassembly, and viewer IPC contract validation.

use std::io::Read;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use flate2::read::ZlibDecoder;
use serde_json::Value;

use crate::kdrive_wire::{Cursor, Selection};

pub const MAX_IMAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DIMENSION: u32 = 8192;
pub const MAX_PIXELS: u64 = 16_777_216;
pub const MAX_CURSOR_DIMENSION: u16 = 256;
pub const MAX_SELECTION_ACCUM: usize = 2 * 1024 * 1024;

const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KDriveImageFormat {
    Png,
    Jpeg,
}

impl KDriveImageFormat {
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KDriveImageHeader {
    pub format: KDriveImageFormat,
    pub width: u32,
    pub height: u32,
}

fn check_dimensions(width: u32, height: u32) -> Result<(), &'static str> {
    let pixels = u64::from(width) * u64::from(height);
    if width == 0
        || height == 0
        || width > MAX_DIMENSION
        || height > MAX_DIMENSION
        || pixels > MAX_PIXELS
    {
        return Err("Image dimensions exceed KDrive limits.");
    }
    Ok(())
}

/// Inspects a PNG (`IHDR`) or JPEG (`SOI`..`SOF`..`SOS`) byte slice and
/// verifies bounded KDrive dimensions before any decoder allocates pixel memory.
pub fn inspect_kdrive_image(data: &[u8]) -> Result<KDriveImageHeader, &'static str> {
    if data.is_empty() || data.len() > MAX_IMAGE_BYTES {
        return Err("Compressed KDrive image exceeds size limits.");
    }
    if data.len() >= 24 && data[..8] == PNG_SIGNATURE {
        let ihdr_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        if ihdr_len < 13 || &data[12..16] != b"IHDR" {
            return Err("Invalid PNG IHDR chunk.");
        }
        if data.len() < 29 {
            return Err("Truncated PNG IHDR chunk.");
        }
        let width = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
        let height = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
        check_dimensions(width, height)?;
        let bit_depth = data[24];
        let color_type = data[25];
        let compression = data[26];
        let filter = data[27];
        let interlace = data[28];
        let valid_depth = match color_type {
            0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
            2 | 4 | 6 => matches!(bit_depth, 8 | 16),
            3 => matches!(bit_depth, 1 | 2 | 4 | 8),
            _ => false,
        };
        if !valid_depth || compression != 0 || filter != 0 || interlace > 1 {
            return Err("Unsupported PNG header parameters.");
        }
        return Ok(KDriveImageHeader {
            format: KDriveImageFormat::Png,
            width,
            height,
        });
    }
    if data.len() >= 4 && data[0] == 0xff && data[1] == 0xd8 {
        let mut i = 2usize;
        let mut found: Option<(u32, u32)> = None;
        while i < data.len() {
            if data[i] != 0xff {
                return Err("Malformed JPEG marker alignment.");
            }
            while i < data.len() && data[i] == 0xff {
                i += 1;
            }
            if i >= data.len() {
                return Err("Truncated JPEG marker.");
            }
            let marker = data[i];
            i += 1;
            if marker == 0xd9 {
                break;
            }
            if marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
                continue;
            }
            if i + 2 > data.len() {
                return Err("Truncated JPEG segment length.");
            }
            let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
            if seg_len < 2 || i + seg_len > data.len() {
                return Err("JPEG segment exceeds buffer.");
            }
            if (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
                if seg_len < 8 {
                    return Err("Truncated JPEG SOF segment.");
                }
                let height = u16::from_be_bytes([data[i + 3], data[i + 4]]) as u32;
                let width = u16::from_be_bytes([data[i + 5], data[i + 6]]) as u32;
                check_dimensions(width, height)?;
                found = Some((width, height));
            }
            if marker == 0xda {
                let Some((width, height)) = found else {
                    return Err("JPEG SOS precedes SOF.");
                };
                return Ok(KDriveImageHeader {
                    format: KDriveImageFormat::Jpeg,
                    width,
                    height,
                });
            }
            i += seg_len;
        }
        return Err("JPEG stream missing SOF/SOS frame data.");
    }
    Err("Unsupported KDrive image format.")
}

/// Inspects `data` and enforces exact `(expected_width, expected_height)` match.
pub fn verify_kdrive_region_image(
    data: &[u8],
    expected_width: u32,
    expected_height: u32,
) -> Result<KDriveImageHeader, &'static str> {
    check_dimensions(expected_width, expected_height)?;
    let header = inspect_kdrive_image(data)?;
    if header.width != expected_width || header.height != expected_height {
        return Err("Decoded KDrive image header dimensions do not match region geometry.");
    }
    Ok(header)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a_i = i32::from(a);
    let b_i = i32::from(b);
    let c_i = i32::from(c);
    let p = a_i + b_i - c_i;
    let pa = (p - a_i).abs();
    let pb = (p - b_i).abs();
    let pc = (p - c_i).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Decodes an non-interlaced 8-bit PNG (`Grayscale`, `RGB`, `Indexed`,
/// `Grayscale+Alpha`, or `RGBA`) into tightly packed row-major RGBA pixels.
pub fn decode_png_rgba(data: &[u8]) -> Result<(u32, u32, Vec<u8>), &'static str> {
    let header = inspect_kdrive_image(data)?;
    if header.format != KDriveImageFormat::Png {
        return Err("Expected PNG stream.");
    }
    let bit_depth = data[24];
    let color_type = data[25];
    let interlace = data[28];
    if bit_depth != 8 || interlace != 0 {
        return Err("Only 8-bit non-interlaced PNG streams are supported by decode_png_rgba.");
    }
    let bpp: usize = match color_type {
        0 | 3 => 1,
        4 => 2,
        2 => 3,
        6 => 4,
        _ => return Err("Unsupported PNG color type."),
    };

    let mut pos = 8usize;
    let mut palette: Option<Vec<[u8; 3]>> = None;
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();
    let mut saw_iend = false;

    while pos + 12 <= data.len() {
        let len = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
            as usize;
        let kind = &data[pos + 4..pos + 8];
        let body_start = pos + 8;
        let Some(body_end) = body_start.checked_add(len) else {
            return Err("PNG chunk length overflow.");
        };
        let Some(next_pos) = body_end.checked_add(4) else {
            return Err("PNG chunk CRC overflow.");
        };
        if next_pos > data.len() {
            return Err("Truncated PNG chunk.");
        }
        let body = &data[body_start..body_end];
        match kind {
            b"IHDR" => {}
            b"PLTE" => {
                if body.is_empty() || body.len() % 3 != 0 || body.len() > 256 * 3 {
                    return Err("Invalid PNG PLTE chunk.");
                }
                palette = Some(body.chunks_exact(3).map(|c| [c[0], c[1], c[2]]).collect());
            }
            b"tRNS" => {
                trns = body.to_vec();
            }
            b"IDAT" => {
                idat.extend_from_slice(body);
                if idat.len() > MAX_IMAGE_BYTES {
                    return Err("PNG IDAT exceeds size limit.");
                }
            }
            b"IEND" => {
                saw_iend = true;
                break;
            }
            _ => {}
        }
        pos = next_pos;
    }
    if !saw_iend || idat.is_empty() {
        return Err("Incomplete PNG stream (missing IDAT or IEND).");
    }

    let width = header.width as usize;
    let height = header.height as usize;
    let stride = width
        .checked_mul(bpp)
        .ok_or("PNG scanline stride overflow.")?;
    let expected_raw = height
        .checked_mul(stride + 1)
        .ok_or("PNG raw size overflow.")?;

    let mut raw = Vec::with_capacity(expected_raw);
    let mut decoder = ZlibDecoder::new(idat.as_slice()).take((expected_raw + 1) as u64);
    decoder
        .read_to_end(&mut raw)
        .map_err(|_| "Corrupt PNG zlib stream.")?;
    if raw.len() != expected_raw {
        return Err("PNG decompressed byte count does not match IHDR geometry.");
    }

    let mut prev_row = vec![0u8; stride];
    let mut cur_row = vec![0u8; stride];
    let mut rgba = vec![0u8; width * height * 4];

    for y in 0..height {
        let row_in = &raw[y * (stride + 1)..(y + 1) * (stride + 1)];
        let filter_type = row_in[0];
        let src = &row_in[1..];
        for i in 0..stride {
            let left = if i >= bpp { cur_row[i - bpp] } else { 0 };
            let up = prev_row[i];
            let up_left = if i >= bpp { prev_row[i - bpp] } else { 0 };
            cur_row[i] = match filter_type {
                0 => src[i],
                1 => src[i].wrapping_add(left),
                2 => src[i].wrapping_add(up),
                3 => src[i].wrapping_add(((u16::from(left) + u16::from(up)) / 2) as u8),
                4 => src[i].wrapping_add(paeth_predictor(left, up, up_left)),
                _ => return Err("Invalid PNG scanline filter type."),
            };
        }

        let dst_row = &mut rgba[y * width * 4..(y + 1) * width * 4];
        match color_type {
            6 => dst_row.copy_from_slice(&cur_row),
            2 => {
                let key = if trns.len() == 6 {
                    Some([trns[1], trns[3], trns[5]])
                } else {
                    None
                };
                for x in 0..width {
                    let r = cur_row[x * 3];
                    let g = cur_row[x * 3 + 1];
                    let b = cur_row[x * 3 + 2];
                    let a = if key == Some([r, g, b]) { 0 } else { 255 };
                    dst_row[x * 4..x * 4 + 4].copy_from_slice(&[r, g, b, a]);
                }
            }
            0 => {
                let key = if trns.len() == 2 { Some(trns[1]) } else { None };
                for x in 0..width {
                    let v = cur_row[x];
                    let a = if key == Some(v) { 0 } else { 255 };
                    dst_row[x * 4..x * 4 + 4].copy_from_slice(&[v, v, v, a]);
                }
            }
            4 => {
                for x in 0..width {
                    let v = cur_row[x * 2];
                    let a = cur_row[x * 2 + 1];
                    dst_row[x * 4..x * 4 + 4].copy_from_slice(&[v, v, v, a]);
                }
            }
            3 => {
                let Some(pal) = palette.as_ref() else {
                    return Err("Indexed PNG is missing PLTE chunk.");
                };
                for x in 0..width {
                    let idx = cur_row[x] as usize;
                    let &[r, g, b] = pal.get(idx).ok_or("PNG palette index out of range.")?;
                    let a = trns.get(idx).copied().unwrap_or(255);
                    dst_row[x * 4..x * 4 + 4].copy_from_slice(&[r, g, b, a]);
                }
            }
            _ => unreachable!(),
        }
        std::mem::swap(&mut prev_row, &mut cur_row);
    }

    Ok((header.width, header.height, rgba))
}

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

fn json_u32(v: Option<&Value>, min: u64, max: u64) -> Result<u32, &'static str> {
    let n = v.and_then(Value::as_u64).ok_or("Expected unsigned integer.")?;
    if n < min || n > max {
        return Err("Unsigned integer out of KDrive bounds.");
    }
    Ok(n as u32)
}

fn json_i32(v: Option<&Value>, min: i64, max: i64) -> Result<i32, &'static str> {
    let n = v.and_then(Value::as_i64).ok_or("Expected signed integer.")?;
    if n < min || n > max {
        return Err("Signed integer out of KDrive bounds.");
    }
    Ok(n as i32)
}

fn decode_strict_base64(v: Option<&Value>, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let s = v.and_then(Value::as_str).ok_or("Expected base64 string.")?;
    if s.len() % 4 != 0 || s.len() > ((max_bytes + 2) / 3) * 4 {
        return Err("Base64 payload exceeds limit or alignment.");
    }
    let decoded = BASE64
        .decode(s)
        .map_err(|_| "Invalid base64 encoding.")?;
    if decoded.len() > max_bytes || BASE64.encode(&decoded) != s {
        return Err("Non-canonical base64 encoding.");
    }
    Ok(decoded)
}

/// Validates a serialized viewer JSON message against the strict KDrive IPC
/// schema (matching every bound enforced on the viewer wire contract).
pub fn validate_viewer_message(value: &Value) -> Result<(), &'static str> {
    let obj = value.as_object().ok_or("Viewer message must be an object.")?;
    let kind = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or("Viewer message missing string type.")?;
    match kind {
        "keepalive" | "disconnect" | "reinitialize" => Ok(()),
        "deleted-frames" | "deleted-cursors" => {
            let ids = obj
                .get("ids")
                .and_then(Value::as_array)
                .ok_or("Deletion message missing ids array.")?;
            if ids.len() > 65_536 {
                return Err("Deletion list exceeds limit.");
            }
            for id in ids {
                json_u32(Some(id), 0, u64::from(u32::MAX))?;
            }
            Ok(())
        }
        "demand-selection" => {
            json_u32(obj.get("selection"), 0, 65_535)?;
            Ok(())
        }
        "cursor" => {
            let cur = obj
                .get("cursor")
                .and_then(Value::as_object)
                .ok_or("Cursor message missing cursor object.")?;
            json_u32(cur.get("serial"), 0, u64::from(u32::MAX))?;
            let width = json_u32(cur.get("width"), 1, u64::from(MAX_CURSOR_DIMENSION))?;
            let height = json_u32(cur.get("height"), 1, u64::from(MAX_CURSOR_DIMENSION))?;
            json_u32(cur.get("hotX"), 0, u64::from(width))?;
            json_u32(cur.get("hotY"), 0, u64::from(height))?;
            for key in ["foreground", "background"] {
                let rgb = cur
                    .get(key)
                    .and_then(Value::as_array)
                    .ok_or("Cursor color must be 3-element array.")?;
                if rgb.len() != 3 {
                    return Err("Cursor color must have 3 channels.");
                }
                for ch in rgb {
                    json_u32(Some(ch), 0, 255)?;
                }
            }
            decode_strict_base64(cur.get("data"), 256 * 256 * 4)?;
            if let Some(rgba_val) = cur.get("rgba") {
                let rgba = decode_strict_base64(Some(rgba_val), 256 * 256 * 4)?;
                if rgba.len() != (width as usize) * (height as usize) * 4 {
                    return Err("Cursor RGBA length mismatch.");
                }
            }
            Ok(())
        }
        "selection" => {
            let sel = obj
                .get("selection")
                .and_then(Value::as_object)
                .ok_or("Selection message missing selection object.")?;
            json_u32(sel.get("selection"), 0, 65_535)?;
            json_u32(sel.get("format"), 0, 65_535)?;
            json_u32(sel.get("chunkSize"), 0, MAX_IMAGE_BYTES as u64)?;
            if !sel.get("first").is_some_and(Value::is_boolean)
                || !sel.get("last").is_some_and(Value::is_boolean)
            {
                return Err("Selection first/last flags must be booleans.");
            }
            json_u32(sel.get("compressedSize"), 0, MAX_IMAGE_BYTES as u64)?;
            json_u32(sel.get("total"), 0, (64 * 1024 * 1024) as u64)?;
            decode_strict_base64(sel.get("data"), MAX_IMAGE_BYTES)?;
            if let Some(t) = sel.get("text") {
                if !t.is_string() {
                    return Err("Selection text must be a string.");
                }
            }
            Ok(())
        }
        "frame" => {
            let frame = obj
                .get("frame")
                .and_then(Value::as_object)
                .ok_or("Frame message missing frame object.")?;
            let width = json_u32(frame.get("width"), 1, u64::from(MAX_DIMENSION))?;
            let height = json_u32(frame.get("height"), 1, u64::from(MAX_DIMENSION))?;
            check_dimensions(width, height)?;
            json_i32(frame.get("x"), -1, i64::from(MAX_DIMENSION))?;
            json_i32(frame.get("y"), -1, i64::from(MAX_DIMENSION))?;
            json_u32(frame.get("cacheId"), 0, u64::from(u32::MAX))?;
            json_u32(frame.get("windowId"), 0, u64::from(u32::MAX))?;
            let regions = frame
                .get("regions")
                .and_then(Value::as_array)
                .ok_or("Frame regions must be an array.")?;
            if regions.len() > 64 {
                return Err("Frame region count exceeds limit.");
            }
            let mut total_bytes = 0usize;
            for r in regions {
                let robj = r.as_object().ok_or("Frame region must be an object.")?;
                json_u32(robj.get("sourceId"), 0, u64::from(u32::MAX))?;
                json_u32(robj.get("sourceX"), 0, u64::from(MAX_DIMENSION))?;
                json_u32(robj.get("sourceY"), 0, u64::from(MAX_DIMENSION))?;
                json_u32(robj.get("x"), 0, u64::from(MAX_DIMENSION))?;
                json_u32(robj.get("y"), 0, u64::from(MAX_DIMENSION))?;
                let rw = json_u32(robj.get("width"), 1, u64::from(MAX_DIMENSION))?;
                let rh = json_u32(robj.get("height"), 1, u64::from(MAX_DIMENSION))?;
                check_dimensions(rw, rh)?;
                let data = decode_strict_base64(robj.get("data"), MAX_IMAGE_BYTES)?;
                total_bytes = total_bytes.saturating_add(data.len());
                if total_bytes > MAX_IMAGE_BYTES {
                    return Err("Frame compressed payload exceeds 16 MiB limit.");
                }
            }
            Ok(())
        }
        _ => Err("Unsupported KDrive viewer message type."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use serde_json::json;
    use std::io::Write;

    fn png_header_only(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::from(PNG_SIGNATURE);
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        out
    }

    fn encode_rgba_png_with_filters(width: u32, height: u32, rgba: &[u8], filters: &[u8]) -> Vec<u8> {
        let w = width as usize;
        let h = height as usize;
        let stride = w * 4;
        let mut raw = Vec::with_capacity(h * (stride + 1));
        for y in 0..h {
            let f = filters[y % filters.len()];
            raw.push(f);
            for i in 0..stride {
                let cur = rgba[y * stride + i];
                let left = if i >= 4 { rgba[y * stride + i - 4] } else { 0 };
                let up = if y > 0 { rgba[(y - 1) * stride + i] } else { 0 };
                let up_left = if y > 0 && i >= 4 {
                    rgba[(y - 1) * stride + i - 4]
                } else {
                    0
                };
                let filtered = match f {
                    0 => cur,
                    1 => cur.wrapping_sub(left),
                    2 => cur.wrapping_sub(up),
                    3 => cur.wrapping_sub(((u16::from(left) + u16::from(up)) / 2) as u8),
                    4 => cur.wrapping_sub(paeth_predictor(left, up, up_left)),
                    _ => unreachable!(),
                };
                raw.push(filtered);
            }
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        let idat = enc.finish().unwrap();

        let mut png = Vec::from(PNG_SIGNATURE);
        let push_chunk = |buf: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]| {
            buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
            buf.extend_from_slice(kind);
            buf.extend_from_slice(body);
            buf.extend_from_slice(&0u32.to_be_bytes());
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(&mut png, b"IDAT", &idat);
        push_chunk(&mut png, b"IEND", &[]);
        png
    }

    fn jpeg_header(width: u16, height: u16) -> Vec<u8> {
        vec![
            0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xc0, 0x00, 0x0b, 0x08,
            (height >> 8) as u8,
            (height & 0xff) as u8,
            (width >> 8) as u8,
            (width & 0xff) as u8,
            0x01, 0x01, 0x11, 0x00, 0xff, 0xda, 0x00, 0x04, 0x00, 0x00, 0xff, 0xd9,
        ]
    }

    #[test]
    fn png_and_jpeg_headers_verify_format_and_reject_mismatched_or_oversized_geometry() {
        let png = verify_kdrive_region_image(&png_header_only(2, 1), 2, 1).unwrap();
        assert_eq!(png.format, KDriveImageFormat::Png);
        assert_eq!(png.format.mime_type(), "image/png");

        let jpg = verify_kdrive_region_image(&jpeg_header(2, 1), 2, 1).unwrap();
        assert_eq!(jpg.format, KDriveImageFormat::Jpeg);
        assert_eq!(jpg.format.mime_type(), "image/jpeg");

        let mut progressive_padded = jpeg_header(2, 1);
        progressive_padded[9] = 0xc2;
        progressive_padded.splice(8..8, [0xff, 0xff]);
        assert_eq!(
            verify_kdrive_region_image(&progressive_padded, 2, 1)
                .unwrap()
                .format,
            KDriveImageFormat::Jpeg
        );

        assert!(verify_kdrive_region_image(&[], 2, 1).is_err());
        assert!(verify_kdrive_region_image(b"GIF89a", 2, 1).is_err());
        assert!(verify_kdrive_region_image(&png_header_only(3, 1), 2, 1).is_err());
        assert!(verify_kdrive_region_image(&jpeg_header(2, 3), 2, 1).is_err());
        assert!(inspect_kdrive_image(&[0xff, 0xd8, 0xff, 0xd9]).is_err());
        assert!(inspect_kdrive_image(&png_header_only(8192, 8192)).is_err());
    }

    #[test]
    fn pure_rust_png_decoder_unfilters_all_five_scanline_modes_into_rgba() {
        let expected: Vec<u8> = (0..(4 * 5 * 4)).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let encoded = encode_rgba_png_with_filters(4, 5, &expected, &[0, 1, 2, 3, 4]);
        let (w, h, actual) = decode_png_rgba(&encoded).unwrap();
        assert_eq!((w, h), (4, 5));
        assert_eq!(actual, expected);
    }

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

    #[test]
    fn viewer_message_validator_checks_frame_cursor_selection_and_rejects_malformed_envelopes() {
        let valid_frame = json!({
            "type": "frame",
            "frame": {
                "width": 2, "height": 1, "x": -1, "y": -1, "cacheId": 0, "windowId": 0,
                "regions": [{
                    "sourceId": 0, "sourceX": 0, "sourceY": 0,
                    "x": 0, "y": 0, "width": 2, "height": 1, "data": "AQID"
                }]
            }
        });
        assert!(validate_viewer_message(&valid_frame).is_ok());
        assert!(validate_viewer_message(&json!({"type": "deleted-frames", "ids": [0, 4294967295u64]})).is_ok());
        for kind in ["keepalive", "disconnect", "reinitialize"] {
            assert!(validate_viewer_message(&json!({"type": kind})).is_ok());
        }
        assert!(validate_viewer_message(&json!({"type": "demand-selection", "selection": 0})).is_ok());

        // Malformed shapes, out-of-range coordinates, and non-canonical base64 must fail closed.
        assert!(validate_viewer_message(&json!(null)).is_err());
        assert!(validate_viewer_message(&json!({"type": "unknown"})).is_err());
        assert!(validate_viewer_message(&json!({"type": "deleted-frames", "ids": [-1]})).is_err());
        let mut bad_b64 = valid_frame.clone();
        bad_b64["frame"]["regions"][0]["data"] = json!("not base64!");
        assert!(validate_viewer_message(&bad_b64).is_err());
        let mut bad_dim = valid_frame;
        bad_dim["frame"]["width"] = json!(8192);
        bad_dim["frame"]["height"] = json!(8192);
        assert!(validate_viewer_message(&bad_dim).is_err());
    }
}
