//! Zero-C-dependency pure-Rust `.tar.gz` extraction and PKZIP `.zip` reading/writing
//! built strictly on already-locked `flate2` (`miniz_oxide`) and `crc32fast`.
//!
//! Used by the cross-platform self-updater (extracting `openboxsync-headless-*.tar.gz` and
//! `OpenBoxSync-windows-*.zip`) and the one-click privacy-scrubbed diagnostic `.zip` bundle.

use flate2::read::{DeflateDecoder, GzDecoder};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use std::io::{self, Read, Write};
use std::path::Path;

const ZIP_LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const ZIP_CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;

const ZIP_METHOD_STORED: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;

/// Rejects absolute paths, NUL bytes, drive prefixes, and `..` path traversal segments.
pub fn is_safe_archive_entry_name(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') || name.starts_with('/') || name.starts_with('\\') {
        return false;
    }
    if name.as_bytes().get(1) == Some(&b':') {
        return false;
    }
    for seg in name.split(['/', '\\']) {
        if seg == ".." {
            return false;
        }
    }
    true
}

/// Writes a standard PKZIP `.zip` archive (Deflate method 8 + CRC-32 + Central Directory + EOCD)
/// into memory.
pub fn build_zip_bytes(entries: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    struct CentralEntry {
        name: Vec<u8>,
        crc32: u32,
        compressed_len: u32,
        uncompressed_len: u32,
        method: u16,
        local_header_offset: u32,
    }

    let mut out = Vec::with_capacity(4096);
    let mut central = Vec::with_capacity(entries.len());

    for &(raw_name, data) in entries {
        let name = raw_name.trim_start_matches('/').replace('\\', "/");
        if !is_safe_archive_entry_name(&name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsafe ZIP entry path `{raw_name}`"),
            ));
        }
        let name_bytes = name.into_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ZIP entry name too long"))?;
        let uncompressed_len = u32::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ZIP entry exceeds 4 GiB"))?;
        let crc = crc32fast::hash(data);

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        let deflated = encoder.finish()?;
        let (method, payload): (u16, &[u8]) = if deflated.len() < data.len() {
            (ZIP_METHOD_DEFLATE, &deflated)
        } else {
            (ZIP_METHOD_STORED, data)
        };
        let compressed_len = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ZIP entry exceeds 4 GiB"))?;
        let local_offset = u32::try_from(out.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "ZIP archive exceeds 4 GiB")
        })?;

        // Local File Header (30 bytes + filename + payload)
        out.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date (2022-01-01)
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&compressed_len.to_le_bytes());
        out.extend_from_slice(&uncompressed_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&name_bytes);
        out.extend_from_slice(payload);

        central.push(CentralEntry {
            name: name_bytes,
            crc32: crc,
            compressed_len,
            uncompressed_len,
            method,
            local_header_offset: local_offset,
        });
    }

    let central_start = u32::try_from(out.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ZIP archive exceeds 4 GiB"))?;

    for c in &central {
        let name_len = c.name.len() as u16;
        out.extend_from_slice(&ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&0x0314u16.to_le_bytes()); // version made by (Unix, 2.0)
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        out.extend_from_slice(&c.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x5421u16.to_le_bytes());
        out.extend_from_slice(&c.crc32.to_le_bytes());
        out.extend_from_slice(&c.compressed_len.to_le_bytes());
        out.extend_from_slice(&c.uncompressed_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0x81A4_0000u32.to_le_bytes()); // external attrs (0644 regular file)
        out.extend_from_slice(&c.local_header_offset.to_le_bytes());
        out.extend_from_slice(&c.name);
    }

    let central_size = u32::try_from(out.len() - central_start as usize).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "ZIP central dir exceeds 4 GiB")
    })?;
    let entry_count = u16::try_from(central.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many ZIP entries"))?;

    // End of Central Directory (22 bytes)
    out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

/// Atomically writes a PKZIP `.zip` archive to `dest_path`.
pub fn write_zip_file_atomic(dest_path: &Path, entries: &[(&str, &[u8])]) -> io::Result<u64> {
    let bytes = build_zip_bytes(entries)?;
    crate::paths::write_file_atomic_preserve_dir(dest_path, &bytes, 0o600)?;
    Ok(bytes.len() as u64)
}

/// Parses a PKZIP archive from `zip_bytes` (supporting Stored method 0 and Deflate method 8),
/// verifying CRC-32, rejecting unsafe paths, and enforcing `max_entry_bytes` per entry.
pub fn read_zip_entries(
    zip_bytes: &[u8],
    max_entry_bytes: usize,
) -> io::Result<Vec<(String, Vec<u8>)>> {
    if zip_bytes.len() < 22 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP archive is truncated (smaller than EOCD)",
        ));
    }

    // Locate EOCD signature scanning backward up to 65557 bytes (22 + max 65535 comment).
    let scan_start = zip_bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut i = zip_bytes.len() - 22;
    loop {
        if read_u32_le(zip_bytes, i) == Some(ZIP_EOCD_SIG) {
            let comment_len = read_u16_le(zip_bytes, i + 20).unwrap_or(0) as usize;
            if i + 22 + comment_len == zip_bytes.len() {
                eocd_pos = Some(i);
                break;
            }
        }
        if i == scan_start {
            break;
        }
        i -= 1;
    }

    let eocd = eocd_pos.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "could not locate ZIP End of Central Directory record",
        )
    })?;

    let entry_count = read_u16_le(zip_bytes, eocd + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(zip_bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(zip_bytes, eocd + 16).unwrap_or(0) as usize;
    let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "ZIP central directory overflow")
    })?;
    if cd_end > zip_bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP central directory out of bounds",
        ));
    }

    let mut pos = cd_offset;
    let mut out = Vec::with_capacity(entry_count.min(1024));
    for _ in 0..entry_count {
        if pos + 46 > cd_end || read_u32_le(zip_bytes, pos) != Some(ZIP_CENTRAL_DIR_HEADER_SIG) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupted ZIP central directory entry",
            ));
        }
        let method = read_u16_le(zip_bytes, pos + 10).unwrap_or(u16::MAX);
        let expected_crc = read_u32_le(zip_bytes, pos + 16).unwrap_or(0);
        let comp_size = read_u32_le(zip_bytes, pos + 20).unwrap_or(0) as usize;
        let uncomp_size = read_u32_le(zip_bytes, pos + 24).unwrap_or(0) as usize;
        let name_len = read_u16_le(zip_bytes, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(zip_bytes, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(zip_bytes, pos + 32).unwrap_or(0) as usize;
        let local_offset = read_u32_le(zip_bytes, pos + 42).unwrap_or(0) as usize;

        let name_end = pos + 46 + name_len;
        if name_end + extra_len + comment_len > cd_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP central directory name out of bounds",
            ));
        }
        let name = String::from_utf8_lossy(&zip_bytes[pos + 46..name_end]).into_owned();
        pos = name_end + extra_len + comment_len;

        if name.ends_with('/') {
            continue;
        }
        if !is_safe_archive_entry_name(&name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsafe path in ZIP archive: `{name}`"),
            ));
        }
        if uncomp_size > max_entry_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP entry `{name}` exceeds max size ({max_entry_bytes} bytes)"),
            ));
        }
        if method == ZIP_METHOD_STORED && (comp_size != uncomp_size || comp_size > max_entry_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "stored ZIP entry `{name}` has mismatched or oversized length (compressed={comp_size}, uncompressed={uncomp_size}, max={max_entry_bytes})"
                ),
            ));
        }

        // Parse corresponding local header.
        let lf_header_end = local_offset.checked_add(30).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ZIP local header overflow")
        })?;
        if lf_header_end > zip_bytes.len()
            || read_u32_le(zip_bytes, local_offset) != Some(ZIP_LOCAL_FILE_HEADER_SIG)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid local file header for ZIP entry `{name}`"),
            ));
        }
        let lf_name_len = read_u16_le(zip_bytes, local_offset + 26).unwrap_or(0) as usize;
        let lf_extra_len = read_u16_le(zip_bytes, local_offset + 28).unwrap_or(0) as usize;
        let data_start = lf_header_end
            .checked_add(lf_name_len)
            .and_then(|v| v.checked_add(lf_extra_len))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "ZIP payload offset overflow")
            })?;
        let data_end = data_start.checked_add(comp_size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ZIP compressed data overflow")
        })?;
        if data_end > zip_bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP payload out of bounds for `{name}`"),
            ));
        }
        let comp_slice = &zip_bytes[data_start..data_end];
        let mut raw = Vec::with_capacity(uncomp_size.min(4 * 1024 * 1024));
        match method {
            ZIP_METHOD_STORED => {
                raw.extend_from_slice(comp_slice);
            }
            ZIP_METHOD_DEFLATE => {
                let mut dec = DeflateDecoder::new(comp_slice)
                    .take((max_entry_bytes.saturating_add(1)) as u64);
                dec.read_to_end(&mut raw)?;
                if raw.len() > max_entry_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("ZIP entry `{name}` expanded past max size"),
                    ));
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported ZIP compression method {other} for `{name}`"),
                ));
            }
        }
        let actual_crc = crc32fast::hash(&raw);
        if actual_crc != expected_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("CRC-32 mismatch for ZIP entry `{name}`"),
            ));
        }
        out.push((name, raw));
    }

    Ok(out)
}

/// Extracts a regular file whose basename matches `target_basename` (case-insensitively on Windows
/// style names or exact match) from a `.tar.gz` archive byte stream (pure Rust POSIX ustar/PAX).
pub fn extract_file_from_tar_gz(
    tar_gz_bytes: &[u8],
    target_basename: &str,
    max_entry_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut gz = GzDecoder::new(tar_gz_bytes);
    let mut header = [0u8; 512];
    let mut pax_next_path: Option<String> = None;

    loop {
        if !read_exact_or_eof(&mut gz, &mut header)? {
            break;
        }
        if header.iter().all(|&b| b == 0) {
            break;
        }

        let name_field = parse_tar_cstr(&header[0..100]);
        let prefix_field = parse_tar_cstr(&header[345..500]);
        let typeflag = header[156];
        let size = parse_tar_octal(&header[124..136])?;
        let padded_size = size.div_ceil(512).saturating_mul(512);

        let full_path = if let Some(pax_p) = pax_next_path.take() {
            pax_p
        } else if !prefix_field.is_empty() {
            format!("{prefix_field}/{name_field}")
        } else {
            name_field
        };

        // PAX extended header (`x`) or GNU LongName (`L`)
        if typeflag == b'x' || typeflag == b'L' {
            if size > 64 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized tar extended header",
                ));
            }
            let mut ext = vec![0u8; size as usize];
            gz.read_exact(&mut ext)?;
            skip_bytes(&mut gz, padded_size - size)?;
            if typeflag == b'L' {
                pax_next_path = Some(parse_tar_cstr(&ext));
            } else if let Some(p) = parse_pax_path(&ext) {
                pax_next_path = Some(p);
            }
            continue;
        }

        let is_regular = typeflag == 0 || typeflag == b'0';
        let normalized = full_path
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        let basename = normalized.rsplit('/').next().unwrap_or(normalized.as_str());

        if is_regular && basename == target_basename {
            if !is_safe_archive_entry_name(&normalized) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe path in tar archive: `{normalized}`"),
                ));
            }
            if size > max_entry_bytes as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tar entry `{normalized}` exceeds max size ({max_entry_bytes} bytes)"),
                ));
            }
            let len = usize::try_from(size).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tar entry `{normalized}` exceeds addressable size ({size} bytes)"),
                )
            })?;
            let mut content = vec![0u8; len];
            gz.read_exact(&mut content)?;
            return Ok(content);
        }

        skip_bytes(&mut gz, padded_size)?;
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("file `{target_basename}` not found inside .tar.gz archive"),
    ))
}

/// Builds a minimal POSIX ustar `.tar.gz` archive in memory (used in tests and self-update fixtures).
pub fn build_tar_gz_bytes(entries: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
    for &(name, data) in entries {
        if !is_safe_archive_entry_name(name) || name.len() > 100 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported tar entry name `{name}`"),
            ));
        }
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000755\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let ck_oct = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(ck_oct.as_bytes());

        encoder.write_all(&hdr)?;
        encoder.write_all(data)?;
        let rem = data.len() % 512;
        if rem != 0 {
            let pad = [0u8; 512];
            encoder.write_all(&pad[..512 - rem])?;
        }
    }
    encoder.write_all(&[0u8; 1024])?;
    encoder.finish()
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated tar header block",
            ));
        }
        filled += n;
    }
    Ok(true)
}

fn skip_bytes<R: Read>(r: &mut R, mut remaining: u64) -> io::Result<()> {
    let mut sink = [0u8; 8192];
    while remaining > 0 {
        let to_read = (remaining as usize).min(sink.len());
        let n = r.read(&mut sink[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated tar payload",
            ));
        }
        remaining -= n as u64;
    }
    Ok(())
}

fn parse_tar_cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn parse_tar_octal(slice: &[u8]) -> io::Result<u64> {
    let s = parse_tar_cstr(slice);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid tar octal size `{trimmed}`"),
        )
    })
}

fn parse_pax_path(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    for line in text.lines() {
        if let Some((_, kv)) = line.split_once(' ') {
            if let Some(val) = kv.strip_prefix("path=") {
                return Some(val.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zip_roundtrip_deflate_and_stored_and_traversal_reject() {
        let big = "OpenBoxSync diagnostic log line\n".repeat(200);
        let bytes = build_zip_bytes(&[
            ("manifest.json", br#"{"ok":true}"#),
            ("logs/openboxsync.log", big.as_bytes()),
        ])
        .unwrap();
        let entries = read_zip_entries(&bytes, 1024 * 1024).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "manifest.json");
        assert_eq!(entries[0].1, br#"{"ok":true}"#);
        assert_eq!(entries[1].0, "logs/openboxsync.log");
        assert_eq!(entries[1].1, big.as_bytes());

        assert!(build_zip_bytes(&[("../evil.txt", b"no")]).is_err());
    }

    #[test]
    fn test_tar_gz_extract_roundtrip() {
        let bin = b"\x7fELFsynthetic-binary-bytes";
        let tgz = build_tar_gz_bytes(&[
            ("openboxsync-headless-x86_64/README.txt", b"hello"),
            ("openboxsync-headless-x86_64/openboxsync", bin),
        ])
        .unwrap();
        let extracted = extract_file_from_tar_gz(&tgz, "openboxsync", 1024 * 1024).unwrap();
        assert_eq!(extracted, bin);
        assert!(extract_file_from_tar_gz(&tgz, "missing", 1024).is_err());
    }

    #[test]
    fn test_stored_zip_entry_rejects_mismatched_and_oversized_comp_size() {
        // Short incompressible payload so `build_zip_bytes` stores it with method 0 (STORED).
        let payload = b"0123456789abcdef";
        let valid_zip = build_zip_bytes(&[("small.bin", payload)]).unwrap();
        let eocd_pos = valid_zip.len() - 22;
        let cd_offset = read_u32_le(&valid_zip, eocd_pos + 16).unwrap() as usize;
        assert_eq!(
            read_u16_le(&valid_zip, cd_offset + 10),
            Some(ZIP_METHOD_STORED)
        );
        assert_eq!(
            read_u32_le(&valid_zip, cd_offset + 20),
            Some(payload.len() as u32)
        );
        assert_eq!(
            read_u32_le(&valid_zip, cd_offset + 24),
            Some(payload.len() as u32)
        );

        // Tamper central directory `uncomp_size` to claim 4 bytes while `comp_size` stays 16 bytes
        // (and CRC-32 still matches the 16-byte stored payload).
        let mut forged = valid_zip.clone();
        forged[cd_offset + 24..cd_offset + 28].copy_from_slice(&4u32.to_le_bytes());

        // 1. Must reject when `comp_size` (16) > `max_entry_bytes` (8) even though `uncomp_size` (4) <= 8.
        let err_oversized = read_zip_entries(&forged, 8).unwrap_err();
        assert_eq!(err_oversized.kind(), io::ErrorKind::InvalidData);

        // 2. Must also reject `comp_size != uncomp_size` on STORED even when `max_entry_bytes` is large.
        let err_mismatch = read_zip_entries(&forged, 1024).unwrap_err();
        assert_eq!(err_mismatch.kind(), io::ErrorKind::InvalidData);

        // 3. Valid STORED entry still round-trips cleanly.
        let ok = read_zip_entries(&valid_zip, payload.len()).unwrap();
        assert_eq!(ok, vec![("small.bin".to_string(), payload.to_vec())]);
    }

    #[test]
    fn test_tar_gz_rejects_oversized_and_u32_wrapping_entry_sizes() {
        // Build a synthetic POSIX ustar header claiming an entry size of `(1 << 32) + 16`
        // (`4_294_967_312` bytes, octal `40000000020`), which would truncate to `16` under a
        // 32-bit `size as usize` cast and bypass `max_entry_bytes` checks.
        let mut hdr = [0u8; 512];
        let name = b"openboxsync-headless/openboxsync";
        hdr[..name.len()].copy_from_slice(name);
        hdr[100..108].copy_from_slice(b"0000755\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let giant_size: u64 = (1u64 << 32) + 16;
        let size_octal = format!("{giant_size:011o}\0");
        hdr[124..136].copy_from_slice(size_octal.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let chksum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let chksum_str = format!("{chksum:06o}\0 ");
        hdr[148..156].copy_from_slice(chksum_str.as_bytes());

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&hdr).unwrap();
        encoder.write_all(&[0u8; 1024]).unwrap();
        let forged_tgz = encoder.finish().unwrap();

        let err = extract_file_from_tar_gz(&forged_tgz, "openboxsync", 64).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("exceeds max size"),
            "unexpected error: {err}"
        );

        // Also confirm a normal entry just over `max_entry_bytes` is rejected cleanly.
        let small_tgz = build_tar_gz_bytes(&[("bin/openboxsync", &[b'X'; 32])]).unwrap();
        let err_small = extract_file_from_tar_gz(&small_tgz, "openboxsync", 16).unwrap_err();
        assert_eq!(err_small.kind(), io::ErrorKind::InvalidData);
        assert!(err_small.to_string().contains("exceeds max size"));
    }
}
