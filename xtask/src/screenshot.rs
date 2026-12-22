//! Zero-dependency QEMU QMP framebuffer capture and serial-terminal PNG
//! renderer (Rule 22, `docs/TESTING.md`).
//!
//! Produces two kinds of machine-verifiable PNG artifacts per QEMU boot:
//! 1. `<case>-qemu-display.png`: captured live from QEMU over QMP (`screendump`
//!    PPM P6 -> pure-Rust PNG).
//! 2. `<case>-terminal.png`: crisp dark-theme terminal rendering of the actual
//!    raw captured COM1 serial output with case metadata and verdict banner.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

// ---------------------------------------------------------------------------
// QMP screendump -> PNG
// ---------------------------------------------------------------------------

/// Capture the live QEMU graphical framebuffer via QMP `screendump` and save it
/// as a valid RGB PNG at `png_out`. Returns `(width, height)` on success.
pub fn capture_qmp_display_png(sock_path: &Path, png_out: &Path) -> Result<(u32, u32), String> {
    let stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("qmp connect {}: {e}", sock_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(2500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(2500)));

    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("qmp clone socket: {e}"))?;
    let mut reader = BufReader::new(stream);

    // 1. Read QMP greeting banner (`{"QMP": ...}`).
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("qmp greeting read: {e}"))?;
    if n == 0 || !line.contains("\"QMP\"") {
        return Err(format!("unexpected qmp greeting: {line:?}"));
    }

    // 2. Negotiate capabilities (`qmp_capabilities`).
    writer
        .write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n")
        .map_err(|e| format!("qmp_capabilities write: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("qmp_capabilities flush: {e}"))?;
    wait_qmp_return(&mut reader, "qmp_capabilities")?;

    // 3. Request `screendump` into a sibling temporary `.ppm` file.
    let ppm_path = png_out.with_extension("ppm.tmp");
    let _ = std::fs::remove_file(&ppm_path);
    let escaped_ppm = escape_json_str(&ppm_path.display().to_string());
    let cmd = format!(
        "{{\"execute\":\"screendump\",\"arguments\":{{\"filename\":\"{escaped_ppm}\"}}}}\r\n"
    );
    writer
        .write_all(cmd.as_bytes())
        .map_err(|e| format!("qmp screendump write: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("qmp screendump flush: {e}"))?;
    wait_qmp_return(&mut reader, "screendump")?;

    // 4. Decode PPM P6 and encode to PNG, removing the temporary PPM.
    let ppm_bytes = std::fs::read(&ppm_path)
        .map_err(|e| format!("read screendump {}: {e}", ppm_path.display()))?;
    let _ = std::fs::remove_file(&ppm_path);

    let (w, h, rgb) = decode_ppm_p6(&ppm_bytes)?;
    if let Some(parent) = png_out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir screenshot dir: {e}"))?;
    }
    let png = encode_rgb_png(w, h, &rgb)?;
    std::fs::write(png_out, &png)
        .map_err(|e| format!("write display png {}: {e}", png_out.display()))?;
    Ok((w, h))
}

fn wait_qmp_return(reader: &mut BufReader<UnixStream>, op: &str) -> Result<(), String> {
    // Skip any asynchronous QMP `{"event": ...}` lines until we receive
    // `"return"` or `"error"`.
    for _ in 0..32 {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("qmp {op} read: {e}"))?;
        if n == 0 {
            return Err(format!("qmp {op}: eof"));
        }
        if line.contains("\"return\"") {
            return Ok(());
        }
        if line.contains("\"error\"") {
            return Err(format!("qmp {op} error: {}", line.trim()));
        }
    }
    Err(format!("qmp {op}: no return message after 32 lines"))
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

/// Parse a binary Netpbm PPM (`P6`) image into `(width, height, rgb24)`.
pub fn decode_ppm_p6(data: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    let mut i = 0usize;
    let next_token = |idx: &mut usize| -> Result<String, String> {
        loop {
            while *idx < data.len() && data[*idx].is_ascii_whitespace() {
                *idx += 1;
            }
            if *idx < data.len() && data[*idx] == b'#' {
                while *idx < data.len() && data[*idx] != b'\n' {
                    *idx += 1;
                }
                continue;
            }
            break;
        }
        let start = *idx;
        while *idx < data.len() && !data[*idx].is_ascii_whitespace() && data[*idx] != b'#' {
            *idx += 1;
        }
        if start == *idx {
            return Err("unexpected EOF in PPM header".into());
        }
        String::from_utf8(data[start..*idx].to_vec())
            .map_err(|_| "non-UTF8 token in PPM header".into())
    };

    let magic = next_token(&mut i)?;
    if magic != "P6" {
        return Err(format!("unsupported PPM magic {magic:?} (expected P6)"));
    }
    let width: u32 = next_token(&mut i)?
        .parse()
        .map_err(|_| "invalid PPM width".to_string())?;
    let height: u32 = next_token(&mut i)?
        .parse()
        .map_err(|_| "invalid PPM height".to_string())?;
    let maxval: u32 = next_token(&mut i)?
        .parse()
        .map_err(|_| "invalid PPM maxval".to_string())?;
    if width == 0 || height == 0 || maxval != 255 {
        return Err(format!(
            "invalid PPM dimensions/maxval {width}x{height} max={maxval}"
        ));
    }
    // Single whitespace byte separates maxval from raw RGB pixels.
    if i >= data.len() || !data[i].is_ascii_whitespace() {
        return Err("missing whitespace separator after PPM maxval".into());
    }
    i += 1;
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(3))
        .ok_or_else(|| "PPM pixel count overflow".to_string())?;
    if data.len().saturating_sub(i) < expected {
        return Err(format!(
            "truncated PPM pixel data: got {}, need {expected}",
            data.len().saturating_sub(i)
        ));
    }
    Ok((width, height, data[i..i + expected].to_vec()))
}

// ---------------------------------------------------------------------------
// Terminal screenshot renderer (raw serial log -> dark-mode PNG)
// ---------------------------------------------------------------------------

/// Render a crisp dark-theme terminal screenshot PNG of `serial` at `png_out`.
pub fn render_terminal_png(
    title: &str,
    subtitle: &str,
    verdict_badge: &str,
    serial: &str,
    png_out: &Path,
) -> Result<(u32, u32), String> {
    const SCALE: usize = 2;
    const GLYPH_W: usize = 5 * SCALE; // 10 px
    const GLYPH_H: usize = 7 * SCALE; // 14 px
    const CELL_W: usize = GLYPH_W + 2; // 12 px
    const CELL_H: usize = GLYPH_H + 5; // 19 px
    const PAD_X: usize = 20;
    const HEADER_H: usize = 66;
    const PAD_BOTTOM: usize = 20;
    const MAX_COLS: usize = 108;
    const MAX_LINES: usize = 46;

    // Wrap long serial lines cleanly and keep the most informative head + tail
    // if a boot emitted more than MAX_LINES lines.
    let mut wrapped: Vec<(String, [u8; 3])> = Vec::new();
    for raw in serial.lines() {
        let clean = sanitize_ascii_line(raw);
        let color = classify_line_color(&clean);
        if clean.is_empty() {
            wrapped.push((String::new(), color));
            continue;
        }
        let chars: Vec<char> = clean.chars().collect();
        let mut off = 0;
        while off < chars.len() {
            let end = (off + MAX_COLS).min(chars.len());
            let chunk: String = chars[off..end].iter().collect();
            wrapped.push((chunk, color));
            off = end;
        }
    }
    if wrapped.is_empty() {
        wrapped.push(("(no serial output captured)".into(), [148, 163, 184]));
    }
    if wrapped.len() > MAX_LINES {
        let head_keep = 10usize;
        let tail_keep = MAX_LINES - head_keep - 1;
        let omitted = wrapped.len() - head_keep - tail_keep;
        let mut compact = Vec::with_capacity(MAX_LINES);
        compact.extend_from_slice(&wrapped[..head_keep]);
        compact.push((
            format!(
                "... ({omitted} intermediate serial line(s) omitted; full log in serial/*.log) ..."
            ),
            [148, 163, 184],
        ));
        compact.extend_from_slice(&wrapped[wrapped.len() - tail_keep..]);
        wrapped = compact;
    }

    let visible_lines = wrapped.len().max(18);
    let width = PAD_X * 2 + MAX_COLS * CELL_W;
    let height = HEADER_H + 14 + visible_lines * CELL_H + PAD_BOTTOM;
    let mut canvas = Canvas::new(width, height, [13, 17, 23]);

    // Header bar
    canvas.fill_rect(0, 0, width, HEADER_H, [22, 27, 34]);
    canvas.fill_rect(0, HEADER_H - 1, width, 1, [48, 54, 61]);

    // Decorative window control dots (mac/linux terminal style)
    canvas.fill_rect(20, 20, 10, 10, [248, 81, 73]);
    canvas.fill_rect(38, 20, 10, 10, [210, 153, 34]);
    canvas.fill_rect(56, 20, 10, 10, [63, 185, 80]);

    // Title & subtitle
    canvas.draw_text(82, 14, title, [230, 237, 243], SCALE, CELL_W);
    canvas.draw_text(82, 38, subtitle, [139, 148, 158], SCALE, CELL_W);

    // Verdict badge pill on right of header
    let (badge_bg, badge_fg) = match verdict_badge {
        "PASS" => ([26, 77, 46], [86, 211, 100]),
        "EXPECTED" => ([31, 61, 92], [121, 192, 255]),
        _ => ([92, 28, 32], [255, 123, 114]),
    };
    let badge_w = (verdict_badge.len() * CELL_W) + 28;
    let badge_x = width.saturating_sub(PAD_X + badge_w);
    canvas.fill_rect(badge_x, 16, badge_w, 34, badge_bg);
    canvas.draw_text(badge_x + 14, 26, verdict_badge, badge_fg, SCALE, CELL_W);

    // Serial lines
    let mut y = HEADER_H + 12;
    for (line, color) in &wrapped {
        canvas.draw_text(PAD_X, y, line, *color, SCALE, CELL_W);
        y += CELL_H;
    }

    if let Some(parent) = png_out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir screenshot dir: {e}"))?;
    }
    let png = encode_rgb_png(width as u32, height as u32, &canvas.rgb)?;
    std::fs::write(png_out, &png)
        .map_err(|e| format!("write terminal png {}: {e}", png_out.display()))?;
    Ok((width as u32, height as u32))
}

fn sanitize_ascii_line(line: &str) -> String {
    let bytes = line.trim_end_matches(['\r', '\n']).as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            // Strip ANSI CSI escape sequence (`ESC [ ... final_byte`).
            i += 2;
            while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if b == b'\t' {
            out.push_str("    ");
        } else if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
        } else {
            out.push('.');
        }
        i += 1;
    }
    out
}

fn classify_line_color(line: &str) -> [u8; 3] {
    if line.starts_with("ARENAOS-TEST-PASS")
        || line.starts_with("ARENAOS-KERNEL-TESTPASS")
        || line.starts_with("ARENAOS-BOOT-EXITOK")
    {
        [86, 211, 100] // green
    } else if line.starts_with("ARENAOS-TEST-FAIL")
        || line.starts_with("ARENAOS-KERNEL-TESTFAIL")
        || line.starts_with("ARENAOS-KERNEL-PANIC")
        || line.starts_with("ARENAOS-KERNEL-EXCEPTION")
        || line.starts_with("ARENAOS-KERNEL-REJECT")
        || line.starts_with("ARENAOS-BOOT-FAIL")
    {
        [255, 123, 114] // red
    } else if line.starts_with("ARENAOS-KERNEL-ENTRY")
        || line.starts_with("ARENAOS-KERNEL-HANDOFF")
        || line.starts_with("ARENAOS-KERNEL-IDLE")
        || line.starts_with("ARENAOS-KERNEL-HEARTBEAT")
        || line.starts_with("ARENAOS-USER-LOG")
    {
        [121, 192, 255] // cyan/blue
    } else if line.starts_with("ARENAOS-BOOT") {
        [210, 153, 34] // amber
    } else if line.starts_with("ARENAOS-TEST-BEGIN") {
        [165, 214, 255] // soft blue
    } else if line.starts_with('#') {
        [163, 179, 196] // muted slate
    } else {
        [230, 237, 243] // off-white
    }
}

struct Canvas {
    w: usize,
    h: usize,
    rgb: Vec<u8>,
}

impl Canvas {
    fn new(w: usize, h: usize, bg: [u8; 3]) -> Self {
        let mut rgb = vec![0u8; w * h * 3];
        for px in rgb.as_chunks_mut::<3>().0 {
            *px = bg;
        }
        Self { w, h, rgb }
    }

    fn set_px(&mut self, x: usize, y: usize, color: [u8; 3]) {
        if x < self.w && y < self.h {
            let idx = (y * self.w + x) * 3;
            self.rgb[idx] = color[0];
            self.rgb[idx + 1] = color[1];
            self.rgb[idx + 2] = color[2];
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: [u8; 3]) {
        let x_end = (x + w).min(self.w);
        let y_end = (y + h).min(self.h);
        for py in y..y_end {
            for px in x..x_end {
                self.set_px(px, py, color);
            }
        }
    }

    fn draw_text(
        &mut self,
        x: usize,
        y: usize,
        text: &str,
        color: [u8; 3],
        scale: usize,
        cell_w: usize,
    ) {
        let mut cx = x;
        for ch in text.chars() {
            let glyph = glyph_5x7(ch);
            for (row, &bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits & (1 << (4 - col))) != 0 {
                        self.fill_rect(cx + col * scale, y + row * scale, scale, scale, color);
                    }
                }
            }
            cx += cell_w;
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency RGB PNG encoder (uncompressed zlib stored blocks)
// ---------------------------------------------------------------------------

/// Encode an 8-bit RGB pixel buffer (`rgb.len() == width * height * 3`) into a
/// spec-compliant PNG file using uncompressed zlib stored blocks.
pub fn encode_rgb_png(width: u32, height: u32, rgb: &[u8]) -> Result<Vec<u8>, String> {
    let row_bytes = (width as usize)
        .checked_mul(3)
        .ok_or_else(|| "PNG row overflow".to_string())?;
    let expected = row_bytes
        .checked_mul(height as usize)
        .ok_or_else(|| "PNG buffer overflow".to_string())?;
    if width == 0 || height == 0 || rgb.len() != expected {
        return Err(format!(
            "invalid PNG buffer: {}x{}, len={}, expected={expected}",
            width,
            height,
            rgb.len()
        ));
    }

    // Build raw scanlines: filter byte 0 (None) + row RGB bytes.
    let stride = 1 + row_bytes;
    let mut raw = Vec::with_capacity(stride * (height as usize));
    for y in 0..(height as usize) {
        raw.push(0u8);
        raw.extend_from_slice(&rgb[y * row_bytes..(y + 1) * row_bytes]);
    }

    // Wrap raw scanlines in a valid zlib stream with stored DEFLATE blocks
    // (CMF=0x78, FLG=0x01; 65535-byte max blocks; trailing Adler-32).
    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut off = 0usize;
    while off < raw.len() {
        let len = (raw.len() - off).min(65535);
        let is_final = off + len >= raw.len();
        zlib.push(if is_final { 0x01 } else { 0x00 });
        let len_u16 = len as u16;
        let nlen_u16 = !len_u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&nlen_u16.to_le_bytes());
        zlib.extend_from_slice(&raw[off..off + len]);
        off += len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(zlib.len() + 64);
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // color type: Truecolor RGB
    ihdr[10] = 0; // compression: deflate
    ihdr[11] = 0; // filter: adaptive
    ihdr[12] = 0; // interlace: none
    push_png_chunk(&mut out, *b"IHDR", &ihdr);
    push_png_chunk(&mut out, *b"IDAT", &zlib);
    push_png_chunk(&mut out, *b"IEND", &[]);
    Ok(out)
}

fn push_png_chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(data);
    let crc = crc32_png(&kind, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_png(kind: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in kind.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

// ---------------------------------------------------------------------------
// Compact 5x7 printable ASCII bitmap font (0x20..=0x7E)
// ---------------------------------------------------------------------------

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '"' => [0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        '%' => [0x19, 0x1A, 0x02, 0x04, 0x0B, 0x13, 0x00],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '\'' => [0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '*' => [0x00, 0x0A, 0x04, 0x1F, 0x04, 0x0A, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        ':' => [0x00, 0x06, 0x06, 0x00, 0x06, 0x06, 0x00],
        ';' => [0x00, 0x06, 0x06, 0x00, 0x06, 0x04, 0x08],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '>' => [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
        '?' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        '\\' => [0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '^' => [0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '`' => [0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
        'a' => [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F],
        'b' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E],
        'c' => [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E],
        'd' => [0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F],
        'e' => [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
        'f' => [0x06, 0x08, 0x1C, 0x08, 0x08, 0x08, 0x08],
        'g' => [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'h' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'i' => [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
        'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C],
        'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        'l' => [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'm' => [0x00, 0x00, 0x1A, 0x15, 0x15, 0x15, 0x11],
        'n' => [0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'o' => [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
        'p' => [0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10],
        'q' => [0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x01],
        'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        's' => [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E],
        't' => [0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06],
        'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D],
        'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A],
        'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        'y' => [0x00, 0x11, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'z' => [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F],
        '{' => [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '}' => [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08],
        '~' => [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
        _ => [0x0E, 0x11, 0x02, 0x04, 0x04, 0x00, 0x04],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppm_p6_decodes_valid_header_with_comments_and_rejects_truncation() {
        let mut ppm = b"P6\n# QEMU screendump\n2 1\n255\n".to_vec();
        ppm.extend_from_slice(&[255, 0, 0, 0, 255, 0]);
        let (w, h, rgb) = decode_ppm_p6(&ppm).expect("valid PPM");
        assert_eq!((w, h), (2, 1));
        assert_eq!(rgb, vec![255, 0, 0, 0, 255, 0]);

        assert!(decode_ppm_p6(&ppm[..ppm.len() - 1]).is_err());
        assert!(decode_ppm_p6(b"P3\n1 1\n255\n0 0 0").is_err());
    }

    #[test]
    fn png_encoder_emits_valid_signature_ihdr_idat_iend() {
        let rgb = vec![10, 20, 30, 40, 50, 60];
        let png = encode_rgb_png(2, 1, &rgb).expect("encode png");
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes([png[16], png[17], png[18], png[19]]), 2);
        assert_eq!(u32::from_be_bytes([png[20], png[21], png[22], png[23]]), 1);
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        // Verify Adler-32 known test vector ("Wikipedia" -> 0x11E60398)
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        // Verify IEEE CRC-32 known test vector (IEND empty -> 0xAE426082)
        assert_eq!(crc32_png(b"IEND", &[]), 0xAE42_6082);
    }

    #[test]
    fn terminal_renderer_writes_valid_png_file() {
        let path =
            std::env::temp_dir().join(format!("arenaos-term-test-{}.png", std::process::id()));
        let (w, h) = render_terminal_png(
            "ArenaOS [q] qualify",
            "exit=33 | 3200 ms | TCG",
            "PASS",
            "ARENAOS-BOOT stage=start\nARENAOS-KERNEL-TESTPASS passed=42 failed=0\n",
            &path,
        )
        .expect("render terminal png");
        assert!(w >= 1200 && h >= 400);
        let bytes = std::fs::read(&path).expect("read png");
        assert_eq!(&bytes[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        let _ = std::fs::remove_file(&path);
    }
}
