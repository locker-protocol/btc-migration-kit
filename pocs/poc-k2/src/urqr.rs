//! The PSBT as an animated UR QR (BCR-2020-005 fountain codes, `ur` crate):
//!
//! * `k2 ur-encode`: CBOR byte string of the PSBT, cut into fragments
//!   (120 bytes by default, a length cameras read reliably), the first
//!   `fragment_count` pure parts then `--extra` mixed fountain parts; written
//!   as UR text parts (one per line) and as QR frames (PNG, grayscale).
//! * `k2 ur-frames`: QR frames for a file of UR parts (a signer's answer).
//! * `k2 ur-scan`: each PNG frame read back by a QR reader (`rqrr`), as a
//!   camera would, into a file of UR parts.
//! * `k2 ur-decode`: the parts fed to the fountain decoder, frames skipped on
//!   purpose with `--drop` to show the fountain recover them. Every part is
//!   bounded before the decoder sees it: the announced fragment count must be
//!   at most `MAX_PARTS`, because the decoder sizes vectors by that count.
//! * `k2 ur-bound-probe`: measures that cost on the crate's decoder.
//!
//! UR types: `crypto-psbt` is written by default (registry tag 310, deprecated
//! by Blockchain Commons but still what most signers read); `psbt` (40310) on
//! request. Both are read.

use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::time::Instant;

use crate::psbtx::parse_psbt;
use crate::util::{read_bytes, read_text, write_bytes, Args};

/// The most fragments a part may announce (120-byte fragments: 1.2 MB).
pub const MAX_PARTS: usize = 10_000;
/// UR types read as a PSBT.
const PSBT_TYPES: [&str; 2] = ["crypto-psbt", "psbt"];

/// A CBOR byte string (major type 2) holding `payload`.
pub fn cbor_bytes(payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut out = Vec::with_capacity(n + 5);
    match n {
        0..=23 => out.push(0x40 | n as u8),
        24..=0xff => out.extend_from_slice(&[0x58, n as u8]),
        0x100..=0xffff => {
            out.push(0x59);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            out.push(0x5a);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// The bytes of one CBOR byte string of definite length, optionally behind the
/// tag 310 or 40310, with nothing after it.
pub fn cbor_unwrap_bytes(cbor: &[u8]) -> Result<Vec<u8>, String> {
    let mut b = cbor;
    if b.starts_with(&[0xd9, 0x01, 0x36]) || b.starts_with(&[0xd9, 0x9d, 0x76]) {
        b = &b[3..];
    }
    let (&first, rest) = b.split_first().ok_or("empty UR payload")?;
    if first >> 5 != 2 {
        return Err("the UR payload is not a CBOR byte string".to_string());
    }
    let (len, body) = match first & 0x1f {
        n @ 0..=23 => (n as usize, rest),
        24 => (*rest.first().ok_or("truncated CBOR")? as usize, &rest[1..]),
        25 => (u16::from_be_bytes(rest.get(..2).ok_or("truncated CBOR")?.try_into().unwrap()) as usize, &rest[2..]),
        26 => (u32::from_be_bytes(rest.get(..4).ok_or("truncated CBOR")?.try_into().unwrap()) as usize, &rest[4..]),
        _ => return Err("CBOR byte string of indefinite or 64-bit length refused".to_string()),
    };
    if body.len() != len {
        return Err(format!("CBOR byte string announces {len} bytes, {} present", body.len()));
    }
    Ok(body.to_vec())
}

/// `(type, sequence, announced count)` of a multipart UR, lowercased.
pub fn part_header(part: &str) -> Result<(String, usize, usize), String> {
    let p = part.trim().to_ascii_lowercase();
    let rest = p.strip_prefix("ur:").ok_or("not a UR")?;
    let mut it = rest.splitn(3, '/');
    let ty = it.next().unwrap_or_default().to_string();
    let idx = it.next().ok_or("a single-part UR, not a frame of an animated one")?;
    it.next().ok_or("a single-part UR, not a frame of an animated one")?;
    let (s, c) = idx.split_once('-').ok_or("bad sequence")?;
    let seq: usize = s.parse().map_err(|_| "bad sequence")?;
    let count: usize = c.parse().map_err(|_| "bad sequence")?;
    Ok((ty, seq, count))
}

fn write_frame(path: &str, text: &str) -> Result<(usize, usize), String> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L)
        .map_err(|e| format!("QR: {e}"))?;
    let modules = code.width();
    let colors = code.to_colors();
    let (scale, quiet) = (4usize, 4usize);
    let side = (modules + 2 * quiet) * scale;
    let mut img = vec![255u8; side * side];
    for y in 0..modules {
        for x in 0..modules {
            if colors[y * modules + x] == qrcode::Color::Dark {
                for dy in 0..scale {
                    let row = ((y + quiet) * scale + dy) * side;
                    for dx in 0..scale {
                        img[row + (x + quiet) * scale + dx] = 0;
                    }
                }
            }
        }
    }
    let file = File::create(path).map_err(|e| format!("{path}: {e}"))?;
    let mut enc = png::Encoder::new(BufWriter::new(file), side as u32, side as u32);
    enc.set_color(png::ColorType::Grayscale);
    enc.set_depth(png::BitDepth::Eight);
    let mut w = enc.write_header().map_err(|e| format!("{path}: {e}"))?;
    w.write_image_data(&img).map_err(|e| format!("{path}: {e}"))?;
    Ok((modules, side))
}

fn write_frames(parts: &[String], dir: &str) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    let mut sizes = (usize::MAX, 0usize);
    for (i, p) in parts.iter().enumerate() {
        let (modules, _) = write_frame(&format!("{dir}/frame-{:03}.png", i + 1), p)?;
        sizes = (sizes.0.min(modules), sizes.1.max(modules));
    }
    eprintln!(
        "k2: {} QR frames in {dir} ({} to {} modules a side, error correction L, 4 px a module)",
        parts.len(),
        sizes.0,
        sizes.1
    );
    Ok(())
}

pub fn encode(a: &Args) -> Result<(), String> {
    let psbt = read_bytes(a.get("psbt")?)?;
    let ur_type = a.opt("ur-type").unwrap_or("crypto-psbt");
    if !PSBT_TYPES.contains(&ur_type) {
        return Err("--ur-type must be crypto-psbt or psbt".to_string());
    }
    let fragment: usize = a.num("fragment", 120)?;
    let extra: usize = a.num("extra", 24)?;
    let payload = cbor_bytes(&psbt);
    let mut enc = ur::Encoder::new(&payload, fragment, ur_type).map_err(|e| format!("UR: {e}"))?;
    let k = enc.fragment_count();
    let mut parts = Vec::new();
    for _ in 0..k + extra {
        // Upper case: the QR alphanumeric mode carries it in fewer modules.
        parts.push(enc.next_part().map_err(|e| format!("UR: {e}"))?.to_ascii_uppercase());
    }
    write_bytes(a.get("out-parts")?, (parts.join("\n") + "\n").as_bytes())?;
    eprintln!(
        "k2 ur-encode: {} bytes of PSBT as ur:{ur_type}, {k} fragments of at most {fragment} bytes, {} parts \
         ({extra} mixed fountain parts after the {k} pure ones)",
        psbt.len(),
        parts.len()
    );
    if let Some(dir) = a.opt("frames-dir") {
        write_frames(&parts, dir)?;
    }
    Ok(())
}

pub fn frames(a: &Args) -> Result<(), String> {
    let parts = read_parts(a.get("parts")?)?;
    write_frames(&parts, a.get("frames-dir")?)
}

fn read_parts(path: &str) -> Result<Vec<String>, String> {
    Ok(read_text(path)?.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect())
}

pub fn scan(a: &Args) -> Result<(), String> {
    let dir = a.get("frames-dir")?;
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map_err(|e| format!("{dir}: {e}"))?
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().to_string()))
        .filter(|n| n.ends_with(".png"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for n in &names {
        let path = format!("{dir}/{n}");
        let file = File::open(&path).map_err(|e| format!("{path}: {e}"))?;
        let mut reader = png::Decoder::new(BufReader::new(file)).read_info().map_err(|e| format!("{path}: {e}"))?;
        let mut buf = vec![0u8; reader.output_buffer_size().ok_or("PNG too large")?];
        let info = reader.next_frame(&mut buf).map_err(|e| format!("{path}: {e}"))?;
        if info.color_type != png::ColorType::Grayscale || info.bit_depth != png::BitDepth::Eight {
            return Err(format!("{path}: 8-bit grayscale expected"));
        }
        let (w, h) = (info.width as usize, info.height as usize);
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| buf[y * info.line_size + x]);
        let grids = img.detect_grids();
        if grids.len() != 1 {
            return Err(format!("{path}: {} QR codes found, 1 expected", grids.len()));
        }
        let (_, text) = grids[0].decode().map_err(|e| format!("{path}: QR not decoded: {e}"))?;
        out.push(text);
    }
    write_bytes(a.get("out")?, (out.join("\n") + "\n").as_bytes())?;
    eprintln!("k2 ur-scan: {} frames read back by the QR reader", out.len());
    Ok(())
}

/// Feeds parts to the fountain decoder, bounded; returns the payload, the UR
/// type and how many parts were used.
pub fn decode_parts(parts: &[String], drop: &[usize]) -> Result<(Vec<u8>, String, usize, usize), String> {
    let mut dec = ur::Decoder::default();
    let mut used = 0;
    for (i, p) in parts.iter().enumerate() {
        if drop.contains(&(i + 1)) {
            continue;
        }
        let (ty, _, count) = part_header(p).map_err(|e| format!("frame {}: {e}", i + 1))?;
        if !PSBT_TYPES.contains(&ty.as_str()) {
            return Err(format!("frame {}: UR type {ty} is not a PSBT", i + 1));
        }
        if count == 0 || count > MAX_PARTS {
            return Err(format!("frame {}: announces {count} fragments, more than the {MAX_PARTS} accepted", i + 1));
        }
        dec.receive(p).map_err(|e| format!("frame {}: {e}", i + 1))?;
        used += 1;
        if dec.complete() {
            let msg = dec.message().map_err(|e| e.to_string())?.ok_or("decoder complete without a message")?;
            let ty = dec.ur_type().unwrap_or_default().to_string();
            return Ok((msg, ty, used, dec.fragment_count()));
        }
    }
    Err(format!("{used} parts read, the fountain decoder is not complete: more frames needed"))
}

pub fn decode(a: &Args) -> Result<(), String> {
    let parts = read_parts(a.get("parts")?)?;
    let drop: Vec<usize> = match a.opt("drop") {
        None => Vec::new(),
        Some(s) => {
            s.split(',').map(|x| x.trim().parse().map_err(|_| "--drop: frame numbers")).collect::<Result<_, _>>()?
        }
    };
    let (payload, ty, used, k) = decode_parts(&parts, &drop)?;
    let psbt = cbor_unwrap_bytes(&payload)?;
    let parsed = parse_psbt(&psbt, "decoded PSBT")?;
    write_bytes(a.get("out")?, &psbt)?;
    eprintln!(
        "k2 ur-decode: ur:{ty}, {k} fragments, complete after {used} of {} parts (frames {} skipped); PSBT v0 of \
         {} bytes, {} inputs, {} outputs",
        parts.len(),
        if drop.is_empty() {
            "none".to_string()
        } else {
            drop.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ")
        },
        psbt.len(),
        parsed.inputs.len(),
        parsed.outputs.len()
    );
    Ok(())
}

fn cbor_uint(out: &mut Vec<u8>, v: u32) {
    match v {
        0..=23 => out.push(v as u8),
        24..=0xff => out.extend_from_slice(&[0x18, v as u8]),
        0x100..=0xffff => {
            out.push(0x19);
            out.extend_from_slice(&(v as u16).to_be_bytes());
        }
        _ => {
            out.push(0x1a);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
}

/// One mixed fountain part (sequence `count + 1`) announcing `count` fragments.
pub fn hostile_part(count: u32) -> String {
    let mut cbor = vec![0x85];
    cbor_uint(&mut cbor, count + 1);
    cbor_uint(&mut cbor, count);
    cbor_uint(&mut cbor, 120);
    cbor_uint(&mut cbor, 0x1234_5678);
    cbor.extend_from_slice(&cbor_bytes(&[0u8; 12]));
    let body = ur::bytewords::encode(&cbor, ur::bytewords::Style::Minimal);
    format!("ur:crypto-psbt/{}-{count}/{body}", count + 1)
}

/// `k2 ur-bound-probe --count N`: one hostile frame to the crate's decoder,
/// unbounded, then through `decode_parts`. Run it under `/usr/bin/time -l`
/// for the peak memory.
pub fn bound_probe(a: &Args) -> Result<(), String> {
    let count: u32 = a.num("count", 1_000_000)?;
    let part = hostile_part(count);
    let t = Instant::now();
    let refused = decode_parts(std::slice::from_ref(&part), &[]).err().unwrap_or_default();
    let bounded = t.elapsed();
    if a.flag("bounded-only") {
        eprintln!("k2 ur-bound-probe: bounded path, {count} announced: refused in {bounded:?} ({refused})");
        return Ok(());
    }
    let t = Instant::now();
    let mut dec = ur::Decoder::default();
    let r = dec.receive(&part);
    eprintln!(
        "k2 ur-bound-probe: one {}-character frame announcing {count} fragments: crate decoder {:?} in {:?}; \
         bounded path refused in {bounded:?} ({refused})",
        part.len(),
        r.map(|_| "accepted").map_err(|e| e.to_string()),
        t.elapsed()
    );
    Ok(())
}
