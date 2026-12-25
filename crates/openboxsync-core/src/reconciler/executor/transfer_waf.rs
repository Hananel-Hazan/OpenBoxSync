use super::context::{tracked_from_box_entry, TransferActionContext, TransferOutcomeKind};
use super::error_policy::{log_skipped_transient_upload_error, record_upload_rejection};
use super::namemap_ops::collect_parent_sibling_box_names_lower;
use super::transfer_ops::snapshot_from_upload_outcome;
use crate::box_api::{
    is_waf_upload_rejection_message, BOX_EDGE_WAF_BLOCKED_AFTER_WRAP_MESSAGE,
    BOX_EDGE_WAF_BLOCKED_CODE,
};
use crate::db::{ActivityLevel, NewActivityEntry, UploadOutcomeCommit, UpsertWrappedBackup};
use crate::reconciler::planner::parent_rel_of;
use crate::reconciler::*;
use crate::safe_namemap::{
    encode_safe_box_name, encode_safe_waf_gzip_box_name, BackupContentEncoding,
};
use crate::transfers::{
    advise_std_file_dontneed, advise_std_file_sequential, check_std_file_unchanged,
    open_regular_std_file_nofollow, upload_file_smart_with_box_name_and_activity_mode, FastSha1,
    ACTIVITY_CATEGORY_FILE_UPLOADED,
};
use flate2::{Compression, GzBuilder};
use ring::digest as ring_digest;
use std::io::{Read as StdRead, Seek as StdSeek, SeekFrom, Write as StdWrite};

/// Returns `true` when a Box `403 Forbidden` error originated from Box's edge/WAF security filter
/// (HTML block page) rather than a genuine read-only folder permission denial.
#[inline]
pub(super) fn is_box_waf_forbidden_error(code: Option<&str>, message: &str) -> bool {
    code == Some(BOX_EDGE_WAF_BLOCKED_CODE) || is_waf_upload_rejection_message(message)
}

pub(super) enum WafReplaceTarget<'a> {
    New,
    OldNormal {
        old_box_id: &'a str,
        old_etag: Option<&'a str>,
    },
    ExistingWrapped {
        box_id: &'a str,
        etag: Option<&'a str>,
        remote_name: &'a str,
    },
}

pub(super) struct WafUploadParams<'a> {
    pub(super) parent_id: &'a str,
    pub(super) local: &'a LocalSnapshotEntry,
    pub(super) local_path: &'a Path,
    pub(super) mtime_rfc: Option<&'a str>,
    pub(super) replace_target: WafReplaceTarget<'a>,
}

struct WafTempFileGuard(PathBuf);

impl WafTempFileGuard {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WafTempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(to_os_fs_path(&self.0));
    }
}

struct PreparedGzipBackup {
    temp_file: WafTempFileGuard,
    original_size: u64,
    original_sha256: String,
    original_sha1: String,
    compressed_size: u64,
    source_mtime_ns: i64,
    source_dev: Option<i64>,
    source_ino: Option<i64>,
}

struct BitWriter<W: StdWrite> {
    out: W,
    buf: u64,
    bits: u32,
    chunk: [u8; 4096],
    pos: usize,
}

impl<W: StdWrite> BitWriter<W> {
    fn new(out: W) -> Self {
        Self {
            out,
            buf: 0,
            bits: 0,
            chunk: [0u8; 4096],
            pos: 0,
        }
    }

    #[inline]
    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.pos > 0 {
            self.out.write_all(&self.chunk[..self.pos])?;
            self.pos = 0;
        }
        Ok(())
    }

    #[inline]
    fn push_byte(&mut self, b: u8) -> io::Result<()> {
        if self.pos == self.chunk.len() {
            self.flush_chunk()?;
        }
        self.chunk[self.pos] = b;
        self.pos += 1;
        Ok(())
    }

    #[inline]
    fn write_bits_lsb(&mut self, val: u32, count: u32) -> io::Result<()> {
        self.buf |= u64::from(val) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.push_byte((self.buf & 0xFF) as u8)?;
            self.buf >>= 8;
            self.bits -= 8;
        }
        Ok(())
    }

    #[inline]
    fn write_huffman_msb(&mut self, code: u16, len: u32) -> io::Result<()> {
        let rev = (code.reverse_bits() >> (16 - len)) as u32;
        self.write_bits_lsb(rev, len)
    }

    fn finish(mut self) -> io::Result<W> {
        if self.bits > 0 {
            self.push_byte((self.buf & 0xFF) as u8)?;
            self.buf = 0;
            self.bits = 0;
        }
        self.flush_chunk()?;
        Ok(self.out)
    }
}

/// Writes a 100% RFC 1952 + RFC 1951 standard gzip stream using strictly Fixed-Huffman
/// (`BTYPE=01`) DEFLATE encoding — never falling back to uncompressed stored blocks (`BTYPE=00`)
/// so tiny or incompressible files never leak raw plaintext WAF triggers (`<?php`, etc.) on wire.
fn write_fixed_huffman_gzip(
    src: &mut std::fs::File,
    dst: std::fs::File,
    cancel: Option<&CancelSignal>,
) -> Result<(), TransferError> {
    src.seek(SeekFrom::Start(0)).map_err(TransferError::Io)?;
    let mut bw = BitWriter::new(std::io::BufWriter::with_capacity(64 * 1024, dst));
    // Standard 10-byte RFC 1952 gzip header (ID1=0x1f, ID2=0x8b, CM=8 deflate, FLG=0, MTIME=0, XFL=0, OS=255).
    bw.out
        .write_all(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff])
        .map_err(TransferError::Io)?;
    // DEFLATE single final block with Fixed Huffman codes: BFINAL=1 (1 bit), BTYPE=01 (2 bits LSB-first -> 0b01).
    bw.write_bits_lsb(0b011, 3).map_err(TransferError::Io)?;

    let mut crc = crc32fast::Hasher::new();
    let mut total_in: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let mut read_offset: u64 = 0;
    loop {
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(TransferError::Api(BoxApiError::Cancelled));
        }
        let n = src.read(&mut buf).map_err(TransferError::Io)?;
        if n == 0 {
            break;
        }
        crc.update(&buf[..n]);
        total_in = total_in.saturating_add(n as u64);
        for &b in &buf[..n] {
            if b <= 143 {
                bw.write_huffman_msb(0x30 + u16::from(b), 8)
                    .map_err(TransferError::Io)?;
            } else {
                bw.write_huffman_msb(0x190 + u16::from(b - 144), 9)
                    .map_err(TransferError::Io)?;
            }
        }
        advise_std_file_dontneed(src, read_offset, n as u64);
        read_offset = read_offset.saturating_add(n as u64);
    }
    // End-of-block symbol 256: 7-bit code 0b0000000.
    bw.write_huffman_msb(0, 7).map_err(TransferError::Io)?;
    let mut inner = bw.finish().map_err(TransferError::Io)?;
    inner
        .write_all(&crc.finalize().to_le_bytes())
        .map_err(TransferError::Io)?;
    inner
        .write_all(&(total_in as u32).to_le_bytes())
        .map_err(TransferError::Io)?;
    inner.flush().map_err(TransferError::Io)?;
    Ok(())
}

struct BitReader<R: StdRead> {
    inner: R,
    chunk: [u8; 4096],
    pos: usize,
    len: usize,
    buf: u64,
    bits: u32,
}

impl<R: StdRead> BitReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            chunk: [0u8; 4096],
            pos: 0,
            len: 0,
            buf: 0,
            bits: 0,
        }
    }

    #[inline]
    fn next_byte(&mut self) -> io::Result<u8> {
        if self.pos == self.len {
            let n = self.inner.read(&mut self.chunk)?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            self.pos = 0;
            self.len = n;
        }
        let b = self.chunk[self.pos];
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn read_bits(&mut self, count: u32) -> io::Result<u32> {
        if count == 0 {
            return Ok(0);
        }
        while self.bits < count {
            let b = self.next_byte()?;
            self.buf |= u64::from(b) << self.bits;
            self.bits += 8;
        }
        let mask = (1u64 << count) - 1;
        let out = (self.buf & mask) as u32;
        self.buf >>= count;
        self.bits -= count;
        Ok(out)
    }
}

struct CanonicalHuffman {
    max_bits: usize,
    first_code: [u32; 16],
    count: [u32; 16],
    offset: [u32; 16],
    symbols: Vec<u16>,
}

impl CanonicalHuffman {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut count = [0u32; 16];
        let mut max_bits = 0usize;
        let mut total = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            if l > 15 {
                return None;
            }
            if l > 0 {
                count[l] += 1;
                max_bits = max_bits.max(l);
                total += 1;
            }
        }
        if total == 0 {
            return Some(Self {
                max_bits: 0,
                first_code: [0; 16],
                count,
                offset: [0; 16],
                symbols: Vec::new(),
            });
        }
        let mut first_code = [0u32; 16];
        let mut offset = [0u32; 16];
        let mut code = 0u32;
        let mut running_off = 0u32;
        for bits in 1..=15 {
            code = (code + count[bits - 1]) << 1;
            first_code[bits] = code;
            offset[bits] = running_off;
            running_off += count[bits];
        }
        let mut next_pos = offset;
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                symbols[next_pos[l] as usize] = sym as u16;
                next_pos[l] += 1;
            }
        }
        Some(Self {
            max_bits,
            first_code,
            count,
            offset,
            symbols,
        })
    }

    #[inline]
    fn decode<R: StdRead>(&self, br: &mut BitReader<R>) -> io::Result<u16> {
        let mut code = 0u32;
        for len in 1..=self.max_bits {
            code = (code << 1) | br.read_bits(1)?;
            let cnt = self.count[len];
            if cnt > 0 {
                let fc = self.first_code[len];
                if code >= fc && code - fc < cnt {
                    return Ok(self.symbols[(self.offset[len] + (code - fc)) as usize]);
                }
            }
        }
        Err(io::Error::from(io::ErrorKind::InvalidData))
    }
}

fn fixed_deflate_tables() -> (CanonicalHuffman, CanonicalHuffman) {
    let mut lit = [0u8; 288];
    for b in &mut lit[0..=143] {
        *b = 8;
    }
    for b in &mut lit[144..=255] {
        *b = 9;
    }
    for b in &mut lit[256..=279] {
        *b = 7;
    }
    for b in &mut lit[280..=287] {
        *b = 8;
    }
    let dist = [5u8; 32];
    (
        CanonicalHuffman::from_lengths(&lit).expect("fixed lit table"),
        CanonicalHuffman::from_lengths(&dist).expect("fixed dist table"),
    )
}

fn skip_gzip_header<R: StdRead>(br: &mut BitReader<R>) -> io::Result<()> {
    let mut hdr = [0u8; 10];
    for b in &mut hdr {
        *b = br.next_byte()?;
    }
    if hdr[0] != 0x1f || hdr[1] != 0x8b || hdr[2] != 0x08 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let flg = hdr[3];
    if (flg & 0x04) != 0 {
        let lo = u16::from(br.next_byte()?);
        let hi = u16::from(br.next_byte()?);
        let xlen = lo | (hi << 8);
        for _ in 0..xlen {
            let _ = br.next_byte()?;
        }
    }
    if (flg & 0x08) != 0 {
        while br.next_byte()? != 0 {}
    }
    if (flg & 0x10) != 0 {
        while br.next_byte()? != 0 {}
    }
    if (flg & 0x02) != 0 {
        let _ = br.next_byte()?;
        let _ = br.next_byte()?;
    }
    Ok(())
}

/// Scans EVERY DEFLATE block in the gzip stream at `path` (not just block 0) and returns `true`
/// if ANY block uses uncompressed stored encoding (`BTYPE=00`) or if the stream cannot be parsed.
fn gzip_uses_stored_block(path: &Path) -> bool {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let Ok(f) = std::fs::File::open(to_os_fs_path(path)) else {
        return false;
    };
    let mut br = BitReader::new(f);
    if skip_gzip_header(&mut br).is_err() {
        return true;
    }

    let mut fixed_tables: Option<(CanonicalHuffman, CanonicalHuffman)> = None;
    loop {
        let Ok(bfinal) = br.read_bits(1) else {
            return true;
        };
        let Ok(btype) = br.read_bits(2) else {
            return true;
        };
        match btype {
            0 => return true, // Stored uncompressed block (`BTYPE=00`)!
            1 => {
                let (lit, dist) = fixed_tables.get_or_insert_with(fixed_deflate_tables);
                loop {
                    let Ok(sym) = lit.decode(&mut br) else {
                        return true;
                    };
                    if sym < 256 {
                        continue;
                    }
                    if sym == 256 {
                        break;
                    }
                    let idx = usize::from(sym - 257);
                    if idx >= LEN_EXTRA.len() {
                        return true;
                    }
                    if br.read_bits(LEN_EXTRA[idx]).is_err() {
                        return true;
                    }
                    let Ok(dsym) = dist.decode(&mut br) else {
                        return true;
                    };
                    if usize::from(dsym) >= DIST_EXTRA.len()
                        || br.read_bits(DIST_EXTRA[usize::from(dsym)]).is_err()
                    {
                        return true;
                    }
                }
            }
            2 => {
                let (Ok(hlit_raw), Ok(hdist_raw), Ok(hclen_raw)) =
                    (br.read_bits(5), br.read_bits(5), br.read_bits(4))
                else {
                    return true;
                };
                let hlit = (hlit_raw as usize) + 257;
                let hdist = (hdist_raw as usize) + 1;
                let hclen = (hclen_raw as usize) + 4;
                if hlit > 286 || hdist > 30 || hclen > 19 {
                    return true;
                }
                let mut cl_lens = [0u8; 19];
                for &idx in &CL_ORDER[..hclen] {
                    let Ok(v) = br.read_bits(3) else {
                        return true;
                    };
                    cl_lens[idx] = v as u8;
                }
                let Some(cl_table) = CanonicalHuffman::from_lengths(&cl_lens) else {
                    return true;
                };
                let total_lens = hlit + hdist;
                let mut all_lens = Vec::with_capacity(total_lens);
                while all_lens.len() < total_lens {
                    let Ok(sym) = cl_table.decode(&mut br) else {
                        return true;
                    };
                    match sym {
                        0..=15 => all_lens.push(sym as u8),
                        16 => {
                            let Some(&prev) = all_lens.last() else {
                                return true;
                            };
                            let Ok(extra) = br.read_bits(2) else {
                                return true;
                            };
                            let rep = (extra as usize) + 3;
                            if all_lens.len() + rep > total_lens {
                                return true;
                            }
                            all_lens.resize(all_lens.len() + rep, prev);
                        }
                        17 => {
                            let Ok(extra) = br.read_bits(3) else {
                                return true;
                            };
                            let rep = (extra as usize) + 3;
                            if all_lens.len() + rep > total_lens {
                                return true;
                            }
                            all_lens.resize(all_lens.len() + rep, 0);
                        }
                        18 => {
                            let Ok(extra) = br.read_bits(7) else {
                                return true;
                            };
                            let rep = (extra as usize) + 11;
                            if all_lens.len() + rep > total_lens {
                                return true;
                            }
                            all_lens.resize(all_lens.len() + rep, 0);
                        }
                        _ => return true,
                    }
                }
                let (Some(lit), Some(dist)) = (
                    CanonicalHuffman::from_lengths(&all_lens[..hlit]),
                    CanonicalHuffman::from_lengths(&all_lens[hlit..]),
                ) else {
                    return true;
                };
                loop {
                    let Ok(sym) = lit.decode(&mut br) else {
                        return true;
                    };
                    if sym < 256 {
                        continue;
                    }
                    if sym == 256 {
                        break;
                    }
                    let idx = usize::from(sym - 257);
                    if idx >= LEN_EXTRA.len() {
                        return true;
                    }
                    if br.read_bits(LEN_EXTRA[idx]).is_err() {
                        return true;
                    }
                    let Ok(dsym) = dist.decode(&mut br) else {
                        return true;
                    };
                    if usize::from(dsym) >= DIST_EXTRA.len()
                        || br.read_bits(DIST_EXTRA[usize::from(dsym)]).is_err()
                    {
                        return true;
                    }
                }
            }
            _ => return true,
        }
        if bfinal != 0 {
            return false;
        }
    }
}

fn create_private_temp_file(dir: &Path) -> io::Result<(WafTempFileGuard, std::fs::File)> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let path = dir.join(format!("openboxsync-waf-{nonce}.gz.tmp"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(to_os_fs_path(&path))?;
    Ok((WafTempFileGuard(path), file))
}

async fn prepare_gzip_wrapped_temp_file(
    store: &StateStore,
    rel_path: &str,
    local_path: &Path,
    trust_inodes: bool,
    cancel: Option<CancelSignal>,
) -> Result<PreparedGzipBackup, TransferError> {
    let local_owned = local_path.to_path_buf();
    let rel_owned = rel_path.to_string();
    let Some(db_dir) = store.db_dir() else {
        return Err(TransferError::Io(io::Error::other(
            "state store has no backing directory for private temporary files",
        )));
    };
    let tmp_dir = db_dir.join("tmp");

    tokio::task::spawn_blocking(move || -> Result<PreparedGzipBackup, TransferError> {
        let (mut src, before_snap) =
            open_regular_std_file_nofollow(&local_owned).map_err(TransferError::Io)?;
        let before_meta = src.metadata().map_err(TransferError::Io)?;
        let source_mtime_ns = metadata_mtime_ns(&before_meta).unwrap_or(0);
        let (source_dev, source_ino) = if trust_inodes {
            file_identity_for_path(&local_owned, Some(&before_meta))
                .map(|id| (Some(id.dev), Some(id.ino)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };
        advise_std_file_sequential(&src);

        let (temp_guard, writer) = create_private_temp_file(&tmp_dir).map_err(TransferError::Io)?;

        let mut sha256_ctx = ring_digest::Context::new(&ring_digest::SHA256);
        let mut sha1_ctx = FastSha1::new();
        let mut original_size: u64 = 0;

        {
            let mut gz = GzBuilder::new()
                .mtime(0)
                .write(writer, Compression::default());
            let mut buf = vec![0u8; 64 * 1024];
            let mut read_offset: u64 = 0;
            loop {
                if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
                    return Err(TransferError::Api(BoxApiError::Cancelled));
                }
                let n = src.read(&mut buf).map_err(TransferError::Io)?;
                if n == 0 {
                    break;
                }
                sha256_ctx.update(&buf[..n]);
                sha1_ctx.update(&buf[..n]);
                gz.write_all(&buf[..n]).map_err(TransferError::Io)?;
                original_size = original_size.saturating_add(n as u64);
                advise_std_file_dontneed(&src, read_offset, n as u64);
                read_offset = read_offset.saturating_add(n as u64);
            }
            let mut inner = gz.finish().map_err(TransferError::Io)?;
            inner.flush().map_err(TransferError::Io)?;
            // Close the write handle cleanly before upload opens the temp file (Windows hygiene).
        }

        check_std_file_unchanged(&src, &rel_owned, before_snap)?;
        let mut compressed_size = std::fs::metadata(to_os_fs_path(temp_guard.path()))
            .map_err(TransferError::Io)?
            .len();
        // On tiny or incompressible files, `miniz_oxide` falls back to an uncompressed DEFLATE
        // stored block (`BTYPE=00`), which leaves raw bytes (`<?php`, etc.) in plaintext inside
        // the `.gz` file. Re-encode those rare inputs using RFC 1951 Fixed-Huffman (`BTYPE=01`)
        // so the `.gz` file stays 100% standard `gunzip`-compatible while eliminating raw stored blocks.
        if original_size > 0
            && (gzip_uses_stored_block(temp_guard.path()) || compressed_size >= original_size)
        {
            let mut rewrite_opts = std::fs::OpenOptions::new();
            rewrite_opts.write(true).truncate(true);
            let rewrite_dst = rewrite_opts
                .open(to_os_fs_path(temp_guard.path()))
                .map_err(TransferError::Io)?;
            write_fixed_huffman_gzip(&mut src, rewrite_dst, cancel.as_ref())?;
            check_std_file_unchanged(&src, &rel_owned, before_snap)?;
            compressed_size = std::fs::metadata(to_os_fs_path(temp_guard.path()))
                .map_err(TransferError::Io)?
                .len();
        }

        Ok(PreparedGzipBackup {
            temp_file: temp_guard,
            original_size,
            original_sha256: hex::encode(sha256_ctx.finish().as_ref()),
            original_sha1: hex::encode(sha1_ctx.finalize().as_ref()),
            compressed_size,
            source_mtime_ns,
            source_dev,
            source_ino,
        })
    })
    .await
    .map_err(|e| {
        TransferError::Io(io::Error::other(format!(
            "gzip backup wrap task failed: {e}"
        )))
    })?
}

/// Streams a `BackupUploadOnly` file through deterministic `gzip` compression into a RAII-guarded
/// temporary file and uploads it as `<name>.obs-waf-<8hex>.gz` (with integrity metadata recorded
/// in SQLite `wrapped_backup_items` and parent `.openboxsync-namemap.json`) so Box's edge WAF
/// content filter never blocks legitimate source/text files while `openboxsync restore`
/// reconstructs the exact original bytes SQLite-free.
pub(super) async fn run_waf_gzip_backup_upload_action(
    ctx: &TransferActionContext<'_>,
    params: WafUploadParams<'_>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let WafUploadParams {
        parent_id,
        local,
        local_path,
        mtime_rfc,
        replace_target,
    } = params;
    let rel_path = &local.rel_path;
    let parent_rel = parent_rel_of(rel_path);

    let prepared = match prepare_gzip_wrapped_temp_file(
        ctx.store,
        rel_path,
        local_path,
        ctx.trust_inodes,
        ctx.cancel.cloned(),
    )
    .await
    {
        Ok(p) => p,
        Err(TransferError::Api(BoxApiError::Cancelled)) => return Err(ReconcileError::Cancelled),
        Err(ref err) if err.is_skippable_local_source_error() => {
            log_skipped_transient_upload_error(ctx.store, ctx.root_id, rel_path, err);
            return Ok(TransferOutcomeKind::SkippedTransientLocal);
        }
        Err(err) => return Err(ReconcileError::Transfer(err)),
    };

    let (wrapped_box_name, existing_file_id, if_match_etag, old_normal_to_trash) =
        match replace_target {
            WafReplaceTarget::ExistingWrapped {
                box_id,
                etag,
                remote_name,
            } => (remote_name.to_string(), Some(box_id), etag, None),
            WafReplaceTarget::OldNormal {
                old_box_id,
                old_etag,
            } => {
                let siblings = collect_parent_sibling_box_names_lower(
                    ctx.store,
                    ctx.root_id,
                    ctx.root_dir,
                    parent_id,
                    parent_rel,
                    Some(&local.name),
                    Some(old_box_id),
                );
                let name = encode_safe_waf_gzip_box_name(&local.name, &siblings);
                (name, None, None, Some((old_box_id, old_etag)))
            }
            WafReplaceTarget::New => {
                let siblings = collect_parent_sibling_box_names_lower(
                    ctx.store,
                    ctx.root_id,
                    ctx.root_dir,
                    parent_id,
                    parent_rel,
                    Some(&local.name),
                    None,
                );
                let name = encode_safe_waf_gzip_box_name(&local.name, &siblings);
                (name, None, None, None)
            }
        };

    let session_rel = format!("{rel_path}#waf-gz");
    let gz_path = prepared.temp_file.path().to_path_buf();
    let req = UploadRequest {
        sync_root_id: ctx.root_id,
        parent_folder_id: parent_id,
        existing_file_id,
        if_match_etag,
        rel_path: &session_rel,
        local_path: &gz_path,
        content_modified_at: mtime_rfc,
    };

    let upload_res = match upload_file_smart_with_box_name_and_activity_mode(
        ctx.client,
        ctx.store,
        Some(ctx.store),
        &req,
        Some(&wrapped_box_name),
        ctx.transfer_config,
        false,
        DurabilityMode::None,
    )
    .await
    {
        Err(TransferError::Api(BoxApiError::NotFound(_))) if existing_file_id.is_some() => {
            // Previously wrapped Box file vanished remotely; upload fresh wrapped copy.
            let fresh_req = UploadRequest {
                existing_file_id: None,
                if_match_etag: None,
                ..req
            };
            upload_file_smart_with_box_name_and_activity_mode(
                ctx.client,
                ctx.store,
                Some(ctx.store),
                &fresh_req,
                Some(&wrapped_box_name),
                ctx.transfer_config,
                false,
                DurabilityMode::None,
            )
            .await
        }
        Err(TransferError::Api(BoxApiError::PreconditionFailed { .. }))
            if existing_file_id.is_some() =>
        {
            // BackupUploadOnly is local-authoritative: retry version upload without stale ETag.
            let retry_req = UploadRequest {
                if_match_etag: None,
                ..req
            };
            upload_file_smart_with_box_name_and_activity_mode(
                ctx.client,
                ctx.store,
                Some(ctx.store),
                &retry_req,
                Some(&wrapped_box_name),
                ctx.transfer_config,
                false,
                DurabilityMode::None,
            )
            .await
        }
        Err(TransferError::Api(BoxApiError::Conflict { conflicts, .. }))
            if existing_file_id.is_none()
                && conflicts
                    .iter()
                    .any(|c| c.item_type == "file" && !c.id.is_empty()) =>
        {
            // Crash-recovery on local-authoritative BackupUploadOnly: if a prior run uploaded
            // `<name>.obs-waf-<8hex>.gz` right before dying prior to SQLite persistence, adopt
            // and overwrite that existing wrapped file ID instead of creating an orphan.
            let conflict_id = conflicts
                .iter()
                .find(|c| c.item_type == "file" && !c.id.is_empty())
                .map(|c| c.id.as_str())
                .unwrap();
            let adopt_req = UploadRequest {
                existing_file_id: Some(conflict_id),
                if_match_etag: None,
                ..req
            };
            upload_file_smart_with_box_name_and_activity_mode(
                ctx.client,
                ctx.store,
                Some(ctx.store),
                &adopt_req,
                Some(&wrapped_box_name),
                ctx.transfer_config,
                false,
                DurabilityMode::None,
            )
            .await
        }
        other => other,
    };

    match upload_res {
        Ok((up, _)) => {
            let mut local_snap = local.clone();
            local_snap.size = prepared.original_size;
            local_snap.mtime_ns = prepared.source_mtime_ns;
            local_snap.dev = prepared.source_dev;
            local_snap.ino = prepared.source_ino;
            local_snap.remote_name = Some(wrapped_box_name.clone());

            let mut tracked = tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                rel_path,
                Some(&local_snap),
                Some(prepared.original_sha1.clone()),
                Some(parent_id),
            );
            tracked.size = prepared.original_size as i64;
            tracked.sha1 = Some(prepared.original_sha1.clone());
            tracked.remote_name = Some(wrapped_box_name.clone());

            let delete_old_box_id = old_normal_to_trash
                .map(|(old_id, _)| old_id)
                .or(existing_file_id)
                .filter(|&old_id| old_id != tracked.box_id);
            let wrapped_record = UpsertWrappedBackup {
                box_id: &tracked.box_id,
                sync_root_id: ctx.root_id,
                content_encoding: BackupContentEncoding::Gzip.as_str(),
                original_size: prepared.original_size,
                original_sha256: &prepared.original_sha256,
                original_sha1: Some(&prepared.original_sha1),
            };
            let activity = NewActivityEntry {
                level: ActivityLevel::Info,
                category: ACTIVITY_CATEGORY_FILE_UPLOADED.to_string(),
                sync_root_id: Some(ctx.root_id),
                box_id: Some(tracked.box_id.clone()),
                rel_path: Some(rel_path.clone()),
                message: format!(
                    "Uploaded '{rel_path}' as gzip-wrapped backup '{wrapped_box_name}' ({} -> {} bytes; Box security filter workaround)",
                    prepared.original_size, prepared.compressed_size
                ),
                details_json: None,
            };

            // Commit the new wrapped item, wrapped metadata, old-item replacement, rejected-upload
            // cleanup, and pending namemap parent atomically BEFORE attempting best-effort remote
            // cleanup of any superseded normal Box file so a transient trash failure can never
            // leave an orphaned wrapped file on Box without local tracking state.
            ctx.store.commit_upload_outcome(&UploadOutcomeCommit {
                tracked: &tracked,
                wrapped_backup: Some(&wrapped_record),
                delete_old_box_id,
                clear_rejected_rel_path: Some(rel_path),
                pending_namemap_parent: Some((parent_id, parent_rel)),
                activity: Some(&activity),
            })?;

            if let Some((old_box_id, old_etag)) = old_normal_to_trash {
                let del_res = match ctx.client.delete_file(old_box_id, old_etag).await {
                    Err(BoxApiError::PreconditionFailed { .. }) => {
                        ctx.client.delete_file(old_box_id, None).await
                    }
                    other => other,
                };
                match del_res {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        tracing::warn!(
                            root_id = ctx.root_id,
                            rel_path,
                            old_box_id,
                            message = %message,
                            "uploaded gzip-wrapped backup replacement, but Box refused to trash previous normal file (HTTP 403)"
                        );
                    }
                    Err(BoxApiError::Cancelled) => return Err(ReconcileError::Cancelled),
                    Err(err) => {
                        tracing::warn!(
                            root_id = ctx.root_id,
                            rel_path,
                            old_box_id,
                            error = %err,
                            "persisted gzip-wrapped backup replacement, but trashing previous normal file failed transiently"
                        );
                    }
                }
            }

            Ok(TransferOutcomeKind::Uploaded {
                namemap_dirty_parent: Some((parent_id.to_string(), parent_rel.to_string())),
            })
        }
        Err(TransferError::Api(BoxApiError::Forbidden { code, message, .. })) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let detail = if is_box_waf_forbidden_error(code.as_deref(), &message) {
                BOX_EDGE_WAF_BLOCKED_AFTER_WRAP_MESSAGE.to_string()
            } else {
                format!("Box folder is read-only ({message})")
            };
            let warn_msg =
                format!("Cannot upload '{rel_path}': {detail}. Local file kept untouched.");
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::Forbidden,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot upload gzip-wrapped '{rel_path}' ({} bytes compressed): exceeds Box file size limit (HTTP {status}: {message}). Local file kept untouched.",
                prepared.compressed_size
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::FileSizeLimitExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot upload '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::StorageQuotaExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(ref api_err @ BoxApiError::Conflict { ref message, .. }))
            if api_err.is_item_name_in_use() =>
        {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot upload gzip-wrapped '{rel_path}' as '{wrapped_box_name}': name conflicts with an existing Box item (HTTP 409: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::Cancelled)) => Err(ReconcileError::Cancelled),
        Err(ref err) if err.is_skippable_local_source_error() => {
            log_skipped_transient_upload_error(ctx.store, ctx.root_id, rel_path, err);
            Ok(TransferOutcomeKind::SkippedTransientLocal)
        }
        Err(err) => Err(ReconcileError::Transfer(err)),
    }
}

/// Reactive `SafeMap` fallback when Box rejects an unmapped `BackupUploadOnly` file upload with
/// `HTTP 400 item_name_invalid` / `item_name_too_long` (covering any server-side Box naming rule
/// not rejected proactively by `validate_box_item_name`). If the mapped upload succeeds, returns
/// `UploadedBatched` with `namemap_dirty_parent`; if it still fails with `400` or WAF `403`,
/// handles those cleanly without recursing infinitely.
pub(super) async fn retry_reactive_invalid_name_new_file(
    ctx: &TransferActionContext<'_>,
    parent_id: &str,
    local: &LocalSnapshotEntry,
    local_path: &Path,
    mtime_rfc: Option<&str>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let rel_path = &local.rel_path;
    let parent_rel = parent_rel_of(rel_path);
    let siblings = collect_parent_sibling_box_names_lower(
        ctx.store,
        ctx.root_id,
        ctx.root_dir,
        parent_id,
        parent_rel,
        Some(&local.name),
        None,
    );
    let safe_box_name = encode_safe_box_name(&local.name, ItemType::File, &siblings);
    let req = UploadRequest {
        sync_root_id: ctx.root_id,
        parent_folder_id: parent_id,
        existing_file_id: None,
        if_match_etag: None,
        rel_path,
        local_path,
        content_modified_at: mtime_rfc,
    };
    match upload_file_smart_with_box_name_and_activity_mode(
        ctx.client,
        ctx.store,
        Some(ctx.store),
        &req,
        Some(&safe_box_name),
        ctx.transfer_config,
        false,
        DurabilityMode::None,
    )
    .await
    {
        Ok((up, activity)) => {
            let mut uploaded_snap = snapshot_from_upload_outcome(&up, local, ctx.trust_inodes);
            uploaded_snap.remote_name = Some(safe_box_name);
            let tracked = tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                rel_path,
                Some(&uploaded_snap),
                Some(up.file_sha1_hex),
                Some(parent_id),
            );
            let clear_rejected_rel = ctx
                .existing_rejected_file_rels
                .contains(rel_path)
                .then(|| rel_path.clone());
            Ok(TransferOutcomeKind::UploadedBatched {
                tracked: Box::new(tracked),
                activity: Box::new(activity),
                clear_rejected_rel,
                namemap_dirty_parent: Some((parent_id.to_string(), parent_rel.to_string())),
            })
        }
        Err(TransferError::Api(BoxApiError::Forbidden { code, message, .. }))
            if is_box_waf_forbidden_error(code.as_deref(), &message) =>
        {
            Box::pin(run_waf_gzip_backup_upload_action(
                ctx,
                WafUploadParams {
                    parent_id,
                    local,
                    local_path,
                    mtime_rfc,
                    replace_target: WafReplaceTarget::New,
                },
            ))
            .await
        }
        Err(TransferError::Api(BoxApiError::Api {
            status: 400,
            code: Some(ref code),
            ref message,
            ..
        })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot upload '{rel_path}': Box rejected even the safe-mapped file name (HTTP 400 {code}: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::InvalidName,
                "invalid_name",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::Cancelled)) => Err(ReconcileError::Cancelled),
        Err(ref err) if err.is_skippable_local_source_error() => {
            log_skipped_transient_upload_error(ctx.store, ctx.root_id, rel_path, err);
            Ok(TransferOutcomeKind::SkippedTransientLocal)
        }
        Err(err) => Err(ReconcileError::Transfer(err)),
    }
}

#[cfg(test)]
mod waf_deflate_tests {
    use super::*;
    use flate2::read::GzDecoder;

    #[test]
    fn test_gzip_uses_stored_block_detects_later_stored_block_and_accepts_fixed_huffman() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("payload.php");
        let payload = b"<?php echo 'hello world'; // repeated repeated repeated ?>";
        std::fs::write(&src_path, payload).unwrap();

        // 1) write_fixed_huffman_gzip produces valid gzip with zero stored blocks.
        let fixed_path = dir.path().join("fixed.gz");
        let mut src = std::fs::File::open(&src_path).unwrap();
        let dst = std::fs::File::create(&fixed_path).unwrap();
        write_fixed_huffman_gzip(&mut src, dst, None).unwrap();
        assert!(
            !gzip_uses_stored_block(&fixed_path),
            "fixed-huffman gzip must have zero stored blocks"
        );
        let mut decoded = Vec::new();
        GzDecoder::new(std::fs::File::open(&fixed_path).unwrap())
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, payload);

        // 2) Multi-block gzip: block 0 is Fixed Huffman (BFINAL=0, BTYPE=01), block 1 is Stored (BFINAL=1, BTYPE=00).
        let multi_path = dir.path().join("multi_stored.gz");
        {
            let f = std::fs::File::create(&multi_path).unwrap();
            let mut bw = BitWriter::new(f);
            bw.out
                .write_all(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff])
                .unwrap();
            // Block 0: BFINAL=0, BTYPE=01 -> bits LSB-first = 0b010
            bw.write_bits_lsb(0b010, 3).unwrap();
            // Literal 'A' (65 <= 143 -> 0x30 + 65 = 0x71, 8 bits MSB)
            bw.write_huffman_msb(0x30 + u16::from(b'A'), 8).unwrap();
            // End-of-block 256 (0, 7 bits)
            bw.write_huffman_msb(0, 7).unwrap();
            // Block 1: BFINAL=1, BTYPE=00 -> bits LSB-first = 0b001
            bw.write_bits_lsb(0b001, 3).unwrap();
            // Finish pads remaining bits to byte boundary for stored block header.
            let mut f = bw.finish().unwrap();
            let stored = b"<?php";
            let len = stored.len() as u16;
            f.write_all(&len.to_le_bytes()).unwrap();
            f.write_all(&(!len).to_le_bytes()).unwrap();
            f.write_all(stored).unwrap();
            let mut crc = crc32fast::Hasher::new();
            crc.update(b"A");
            crc.update(stored);
            f.write_all(&crc.finalize().to_le_bytes()).unwrap();
            f.write_all(&(1u32 + u32::from(len)).to_le_bytes()).unwrap();
            f.flush().unwrap();
        }
        // Verify our crafted multi-block stream is genuinely valid RFC 1952 gzip first.
        let mut multi_decoded = Vec::new();
        GzDecoder::new(std::fs::File::open(&multi_path).unwrap())
            .read_to_end(&mut multi_decoded)
            .unwrap();
        assert_eq!(multi_decoded, b"A<?php");
        // Now verify gzip_uses_stored_block catches block 1 (stored)!
        assert!(
            gzip_uses_stored_block(&multi_path),
            "must detect stored BTYPE=00 block even after a compressed block 0"
        );
    }
}
