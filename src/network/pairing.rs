//! Pairing out-of-band (`ferrash://pair?v=1&...`) dan generator QR Code ISO/IEC 18004 murni (tanpa dependency eksternal).
//!
//! Format URI pairing:
//! `ferrash://pair?v=1&id=<device_id>&name=<url_encoded_name>&type=<windows|android|other>&fp=<64-hex-sha256>&ip=<ip>&port=<port>`
//!
//! Keamanan:
//! - QR / kode pairing membawa fingerprint SHA-256 sertifikat TLS secara out-of-band.
//! - Klien tetap wajib melakukan TLS 1.3 handshake langsung dengan `expected_fingerprint = Some(fp)`
//!   agar kepemilikan private key dibuktikan secara kriptografis sebelum perangkat dipercaya.

use crate::config::AppConfig;
use crate::models::device::DeviceType;
use crate::network::protocol::{sanitize_device_name, validate_device_id};
use std::net::IpAddr;

pub const PAIRING_URI_SCHEME: &str = "ferrash://pair?";
pub const PAIRING_PAYLOAD_VERSION: &str = "1";
/// Maximum total length of a pairing URI accepted by the parser (F13).
pub const MAX_PAIRING_URI_BYTES: usize = 1024;

/// Payload pairing out-of-band lintas platform Windows <-> Android.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingPayload {
    pub device_id: String,
    pub device_name: String,
    pub device_type: DeviceType,
    pub cert_fingerprint: String,
    pub ip: Option<String>,
    pub port: u16,
}

impl PairingPayload {
    /// Menghasilkan URI pairing terstandarisasi untuk ditampilkan sebagai QR code atau disalin.
    pub fn to_uri(&self) -> String {
        let mut uri = format!(
            "{PAIRING_URI_SCHEME}v={PAIRING_PAYLOAD_VERSION}&id={}&name={}&type={}&fp={}&port={}",
            percent_encode(&self.device_id),
            percent_encode(&self.device_name),
            self.device_type.as_protocol_str(),
            self.cert_fingerprint.to_ascii_uppercase(),
            self.port
        );
        if let Some(ip) = self.ip.as_deref().filter(|s| !s.trim().is_empty()) {
            uri.push_str("&ip=");
            uri.push_str(&percent_encode(ip.trim()));
        }
        uri
    }

    /// Mem-parsing dan memvalidasi secara ketat URI `ferrash://pair?v=1&...` (F13).
    pub fn parse_uri(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.len() > MAX_PAIRING_URI_BYTES {
            return Err(format!(
                "Pairing URI exceeds maximum allowed length ({MAX_PAIRING_URI_BYTES} bytes)."
            ));
        }
        let query = trimmed
            .strip_prefix(PAIRING_URI_SCHEME)
            .ok_or_else(|| "Invalid pairing code format (expected ferrash://pair?...)".to_string())?;

        let mut seen_keys = std::collections::HashSet::new();
        let mut version: Option<String> = None;
        let mut id: Option<String> = None;
        let mut name: Option<String> = None;
        let mut dtype: Option<String> = None;
        let mut fp: Option<String> = None;
        let mut ip: Option<String> = None;
        let mut port: Option<u16> = None;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| "Malformed pairing parameter.".to_string())?;
            if !seen_keys.insert(k) {
                return Err(format!("Duplicate parameter '{k}' in pairing code."));
            }
            let decoded = percent_decode(v)?;
            match k {
                "v" => version = Some(decoded),
                "id" => id = Some(decoded),
                "name" => name = Some(decoded),
                "type" => dtype = Some(decoded),
                "fp" => fp = Some(decoded),
                "ip" => ip = Some(decoded),
                "port" => {
                    let parsed = decoded
                        .parse::<u16>()
                        .map_err(|_| "Invalid port in pairing code.".to_string())?;
                    port = Some(parsed);
                }
                _ => {}
            }
        }

        if version.as_deref() != Some(PAIRING_PAYLOAD_VERSION) {
            return Err("Unsupported pairing code version.".to_string());
        }

        let raw_id = id.ok_or_else(|| "Missing device ID in pairing code.".to_string())?;
        let device_id = validate_device_id(&raw_id)
            .map_err(|e| format!("Invalid device ID in pairing code: {e}"))?;

        let raw_fp = fp.ok_or_else(|| "Missing certificate fingerprint in pairing code.".to_string())?;
        let clean_fp = raw_fp.trim().to_ascii_uppercase();
        if clean_fp.len() != 64 || !clean_fp.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Invalid SHA-256 fingerprint in pairing code.".to_string());
        }

        let parsed_port = port.ok_or_else(|| "Missing port in pairing code.".to_string())?;
        if !AppConfig::is_valid_port(parsed_port) {
            return Err("Port in pairing code must be between 1024 and 65535.".to_string());
        }

        let validated_ip = match ip.filter(|s| !s.trim().is_empty()) {
            Some(ip_str) => {
                ip_str
                    .trim()
                    .parse::<IpAddr>()
                    .map_err(|_| "Invalid IP address in pairing code.".to_string())?;
                Some(ip_str.trim().to_string())
            }
            None => None,
        };

        let device_name = sanitize_device_name(name.as_deref().unwrap_or(&device_id))
            .map_err(|e| format!("Invalid device name in pairing code: {e}"))?;
        let device_type = DeviceType::from_protocol_str(dtype.as_deref().unwrap_or("other"));

        Ok(Self {
            device_id,
            device_name,
            device_type,
            cert_fingerprint: clean_fp,
            ip: validated_ip,
            port: parsed_port,
        })
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let ch = *byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("Invalid percent-encoding in pairing code.".to_string());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "Invalid percent-encoding in pairing code.".to_string())?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| "Invalid hex escape in pairing code.".to_string())?;
            out.push(val);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "Invalid UTF-8 in pairing code.".to_string())
}

// ============================================================================
// Pure-Rust ISO/IEC 18004 QR Code Generator (Byte Mode, ECC Level L, Versions 1..10)
// Zero external dependencies; renders scannable vector modules natively in egui.
// ============================================================================

/// Matriks QR Code hasil encoding (`size x size`, `true` = modul gelap).
#[derive(Debug, Clone)]
pub struct QrMatrix {
    pub size: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }
}

/// Versi 1..=10 (ECC Level L): `(data_codewords, ec_codewords_per_block, num_blocks, alignment_centers)`
struct QrVersionSpec {
    version: usize,
    data_codewords: usize,
    ec_per_block: usize,
    blocks_g1: usize,
    data_per_g1: usize,
    blocks_g2: usize,
    data_per_g2: usize,
    align: &'static [usize],
}

const QR_SPECS_L: &[QrVersionSpec] = &[
    QrVersionSpec { version: 1, data_codewords: 19, ec_per_block: 7, blocks_g1: 1, data_per_g1: 19, blocks_g2: 0, data_per_g2: 0, align: &[] },
    QrVersionSpec { version: 2, data_codewords: 34, ec_per_block: 10, blocks_g1: 1, data_per_g1: 34, blocks_g2: 0, data_per_g2: 0, align: &[6, 18] },
    QrVersionSpec { version: 3, data_codewords: 55, ec_per_block: 15, blocks_g1: 1, data_per_g1: 55, blocks_g2: 0, data_per_g2: 0, align: &[6, 22] },
    QrVersionSpec { version: 4, data_codewords: 80, ec_per_block: 20, blocks_g1: 1, data_per_g1: 80, blocks_g2: 0, data_per_g2: 0, align: &[6, 26] },
    QrVersionSpec { version: 5, data_codewords: 108, ec_per_block: 26, blocks_g1: 1, data_per_g1: 108, blocks_g2: 0, data_per_g2: 0, align: &[6, 30] },
    QrVersionSpec { version: 6, data_codewords: 136, ec_per_block: 18, blocks_g1: 2, data_per_g1: 68, blocks_g2: 0, data_per_g2: 0, align: &[6, 34] },
    QrVersionSpec { version: 7, data_codewords: 156, ec_per_block: 20, blocks_g1: 2, data_per_g1: 78, blocks_g2: 0, data_per_g2: 0, align: &[6, 22, 38] },
    QrVersionSpec { version: 8, data_codewords: 194, ec_per_block: 24, blocks_g1: 2, data_per_g1: 97, blocks_g2: 0, data_per_g2: 0, align: &[6, 24, 42] },
    QrVersionSpec { version: 9, data_codewords: 232, ec_per_block: 30, blocks_g1: 2, data_per_g1: 116, blocks_g2: 0, data_per_g2: 0, align: &[6, 26, 46] },
    QrVersionSpec { version: 10, data_codewords: 274, ec_per_block: 18, blocks_g1: 2, data_per_g1: 68, blocks_g2: 2, data_per_g2: 69, align: &[6, 28, 50] },
];

/// Meng-encode byte UTF-8 menjadi QR Code ISO/IEC 18004 (Byte Mode, ECC Level L, Mask 0..7 terbaik).
pub fn encode_qr(data: &str) -> Result<QrMatrix, String> {
    let payload = data.as_bytes();
    let spec = QR_SPECS_L
        .iter()
        .find(|s| {
            let count_bits = if s.version <= 9 { 8 } else { 16 };
            let needed_bits = 4 + count_bits + payload.len() * 8;
            needed_bits <= s.data_codewords * 8
        })
        .ok_or_else(|| "QR payload exceeds supported version 10 capacity.".to_string())?;

    // 1. Build bit stream: Byte mode (0100) + length + payload + terminator + pad
    let mut bits: Vec<bool> = Vec::with_capacity(spec.data_codewords * 8);
    push_bits(&mut bits, 0b0100, 4);
    let count_bits = if spec.version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, payload.len() as u32, count_bits);
    for &b in payload {
        push_bits(&mut bits, b as u32, 8);
    }

    let capacity_bits = spec.data_codewords * 8;
    let term_len = (capacity_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, term_len);
    while bits.len() % 8 != 0 {
        bits.push(false);
    }

    let mut data_codewords = Vec::with_capacity(spec.data_codewords);
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        data_codewords.push(byte);
    }
    let pad_bytes = [0xECu8, 0x11u8];
    let mut pad_idx = 0;
    while data_codewords.len() < spec.data_codewords {
        data_codewords.push(pad_bytes[pad_idx % 2]);
        pad_idx += 1;
    }

    // 2. Split into Reed-Solomon blocks & compute ECC
    let mut blocks_data: Vec<Vec<u8>> = Vec::new();
    let mut blocks_ec: Vec<Vec<u8>> = Vec::new();
    let gen = rs_generator(spec.ec_per_block);
    let mut offset = 0usize;
    for _ in 0..spec.blocks_g1 {
        let slice = data_codewords[offset..offset + spec.data_per_g1].to_vec();
        blocks_ec.push(rs_remainder(&slice, &gen));
        blocks_data.push(slice);
        offset += spec.data_per_g1;
    }
    for _ in 0..spec.blocks_g2 {
        let slice = data_codewords[offset..offset + spec.data_per_g2].to_vec();
        blocks_ec.push(rs_remainder(&slice, &gen));
        blocks_data.push(slice);
        offset += spec.data_per_g2;
    }

    // 3. Interleave data & ECC codewords
    let mut final_bytes = Vec::new();
    let max_data = blocks_data.iter().map(Vec::len).max().unwrap_or(0);
    for i in 0..max_data {
        for blk in &blocks_data {
            if i < blk.len() {
                final_bytes.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &blocks_ec {
            final_bytes.push(ec[i]);
        }
    }

    // 4. Construct base matrix with function patterns
    let size = spec.version * 4 + 17;
    let mut base_modules = vec![false; size * size];
    let mut is_func = vec![false; size * size];

    draw_finder(&mut base_modules, &mut is_func, size, 0, 0);
    draw_finder(&mut base_modules, &mut is_func, size, size - 7, 0);
    draw_finder(&mut base_modules, &mut is_func, size, 0, size - 7);

    // Timing patterns
    for i in 8..(size - 8) {
        let dark = i % 2 == 0;
        set_func(&mut base_modules, &mut is_func, size, i, 6, dark);
        set_func(&mut base_modules, &mut is_func, size, 6, i, dark);
    }

    // Alignment patterns
    for &ay in spec.align {
        for &ax in spec.align {
            let overlaps_finder = (ax <= 8 && ay <= 8)
                || (ax >= size - 9 && ay <= 8)
                || (ax <= 8 && ay >= size - 9);
            if !overlaps_finder {
                draw_alignment(&mut base_modules, &mut is_func, size, ax, ay);
            }
        }
    }

    // Reserve format info & dark module
    for i in 0..=8 {
        if i != 6 {
            reserve_func(&mut is_func, size, 8, i);
            reserve_func(&mut is_func, size, i, 8);
        }
    }
    for i in (size - 8)..size {
        reserve_func(&mut is_func, size, i, 8);
        reserve_func(&mut is_func, size, 8, i);
    }
    set_func(&mut base_modules, &mut is_func, size, 8, size - 8, true);

    // Version info for Version >= 7
    if spec.version >= 7 {
        draw_version_bits(&mut base_modules, &mut is_func, size, spec.version);
    }

    // 5. Place data bits in zigzag order
    let mut bit_idx = 0usize;
    let total_bits = final_bytes.len() * 8;
    let mut upward = true;
    let mut right = size as isize - 1;
    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let x = (right - dx) as usize;
                if !is_func[y * size + x] {
                    let dark = if bit_idx < total_bits {
                        let byte = final_bytes[bit_idx / 8];
                        ((byte >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    base_modules[y * size + x] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }

    // 6. Pick mask 0..7 with lowest penalty score
    let mut best_modules = base_modules.clone();
    let mut best_penalty = u32::MAX;
    for mask in 0u8..8 {
        let mut candidate = base_modules.clone();
        for y in 0..size {
            for x in 0..size {
                if !is_func[y * size + x] && mask_condition(mask, x, y) {
                    candidate[y * size + x] = !candidate[y * size + x];
                }
            }
        }
        draw_format_bits(&mut candidate, size, mask);
        let penalty = evaluate_penalty(&candidate, size);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_modules = candidate;
        }
    }

    Ok(QrMatrix {
        size,
        modules: best_modules,
    })
}

fn push_bits(bits: &mut Vec<bool>, val: u32, len: usize) {
    for i in (0..len).rev() {
        bits.push(((val >> i) & 1) != 0);
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    res
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut gen = vec![0u8; degree];
    gen[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            gen[j] = gf_mul(gen[j], root);
            if j + 1 < degree {
                gen[j] ^= gen[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    gen
}

fn rs_remainder(data: &[u8], gen: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; gen.len()];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        *rem.last_mut().unwrap() = 0;
        for (r, &g) in rem.iter_mut().zip(gen.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn set_func(modules: &mut [bool], is_func: &mut [bool], size: usize, x: usize, y: usize, dark: bool) {
    modules[y * size + x] = dark;
    is_func[y * size + x] = true;
}

fn reserve_func(is_func: &mut [bool], size: usize, x: usize, y: usize) {
    is_func[y * size + x] = true;
}

fn draw_finder(modules: &mut [bool], is_func: &mut [bool], size: usize, ox: usize, oy: usize) {
    for dy in -1isize..=7 {
        for dx in -1isize..=7 {
            let x = ox as isize + dx;
            let y = oy as isize + dy;
            if x < 0 || y < 0 || x >= size as isize || y >= size as isize {
                continue;
            }
            let dark = (0..=6).contains(&dx)
                && (0..=6).contains(&dy)
                && (dx == 0
                    || dx == 6
                    || dy == 0
                    || dy == 6
                    || ((2..=4).contains(&dx) && (2..=4).contains(&dy)));
            set_func(modules, is_func, size, x as usize, y as usize, dark);
        }
    }
}

fn draw_alignment(modules: &mut [bool], is_func: &mut [bool], size: usize, cx: usize, cy: usize) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let dist = dx.abs().max(dy.abs());
            let dark = dist != 1;
            set_func(
                modules,
                is_func,
                size,
                (cx as isize + dx) as usize,
                (cy as isize + dy) as usize,
                dark,
            );
        }
    }
}

fn draw_format_bits(modules: &mut [bool], size: usize, mask: u8) {
    // ECC Level L = 01
    let data = ((0b01u32) << 3) | (mask as u32);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    let bits = ((data << 10) | rem) ^ 0x5412;

    for i in 0..=5 {
        modules[i * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[7 * size + 8] = ((bits >> 6) & 1) != 0;
    modules[8 * size + 8] = ((bits >> 7) & 1) != 0;
    modules[8 * size + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        modules[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;
    }

    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        modules[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
    }
}

fn draw_version_bits(modules: &mut [bool], is_func: &mut [bool], size: usize, version: usize) {
    let mut rem = version as u32;
    for _ in 0..12 {
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
    }
    let bits = ((version as u32) << 12) | rem;
    for i in 0..18 {
        let dark = ((bits >> i) & 1) != 0;
        let a = size - 11 + (i % 3);
        let b = i / 3;
        set_func(modules, is_func, size, a, b, dark);
        set_func(modules, is_func, size, b, a, dark);
    }
}

fn mask_condition(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => ((y / 2) + (x / 3)) % 2 == 0,
        5 => ((x * y) % 2) + ((x * y) % 3) == 0,
        6 => (((x * y) % 2) + ((x * y) % 3)) % 2 == 0,
        _ => (((x + y) % 2) + ((x * y) % 3)) % 2 == 0,
    }
}

fn evaluate_penalty(modules: &[bool], size: usize) -> u32 {
    let mut score = 0u32;
    // Rule 1: adjacent runs in rows & cols
    for y in 0..size {
        let mut run = 1u32;
        for x in 1..size {
            if modules[y * size + x] == modules[y * size + x - 1] {
                run += 1;
            } else {
                if run >= 5 {
                    score += run - 2;
                }
                run = 1;
            }
        }
        if run >= 5 {
            score += run - 2;
        }
    }
    for x in 0..size {
        let mut run = 1u32;
        for y in 1..size {
            if modules[y * size + x] == modules[(y - 1) * size + x] {
                run += 1;
            } else {
                if run >= 5 {
                    score += run - 2;
                }
                run = 1;
            }
        }
        if run >= 5 {
            score += run - 2;
        }
    }
    // Rule 2: 2x2 blocks
    for y in 0..(size - 1) {
        for x in 0..(size - 1) {
            let c = modules[y * size + x];
            if c == modules[y * size + x + 1]
                && c == modules[(y + 1) * size + x]
                && c == modules[(y + 1) * size + x + 1]
            {
                score += 3;
            }
        }
    }
    // Rule 4: dark ratio balance
    let dark_count = modules.iter().filter(|&&b| b).count() as i32;
    let total = (size * size) as i32;
    let k = ((dark_count * 20 - total * 10).abs() + total - 1) / total - 1;
    score += (k.max(0) as u32) * 10;
    score
}
