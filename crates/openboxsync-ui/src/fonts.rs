use ab_glyph::{Font as _, FontRef, GlyphId};
use egui::{FontData, FontDefinitions, FontFamily};
#[cfg(not(windows))]
use openboxsync_core::paths::RealUserHome;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Embedded Google Noto Sans Hebrew (`OFL-1.1`, 27 KB) so Hebrew renders crisply inside portable
/// AppImage builds even on minimal Linux hosts without `fonts-noto-core` installed.
const EMBEDDED_NOTO_SANS_HEBREW: &[u8] =
    include_bytes!("../../../assets/fonts/NotoSansHebrew-Regular.ttf");

const MAX_HOST_FONT_SCAN_DEPTH: usize = 4;
const MAX_HOST_FONT_BYTES: u64 = 32 * 1024 * 1024;

struct HostFallbackSpec {
    slot_name: &'static str,
    candidates: &'static [&'static str],
    required_char: char,
    proportional: bool,
    monospace: bool,
}

const HOST_BASE_FALLBACK_SPECS: &[HostFallbackSpec] = &[
    HostFallbackSpec {
        slot_name: "host_pan_sans",
        candidates: &[
            "notosans-regular.ttf",
            "dejavusans.ttf",
            "freesans.ttf",
            "liberationsans-regular.ttf",
            "segoeui.ttf",
            "arial.ttf",
        ],
        required_char: 'Ж',
        proportional: true,
        monospace: true,
    },
    HostFallbackSpec {
        slot_name: "host_pan_mono",
        candidates: &[
            "dejavusansmono.ttf",
            "notosansmono-regular.ttf",
            "notomono-regular.ttf",
            "ibmplexmono-regular.ttf",
            "freemono.ttf",
        ],
        required_char: 'Ж',
        proportional: false,
        monospace: true,
    },
    HostFallbackSpec {
        slot_name: "host_arabic",
        candidates: &[
            "notosansarabic-regular.ttf",
            "ibmplexsansarabic-regular.ttf",
            "notonaskharabic-regular.ttf",
            "dejavusans.ttf",
        ],
        required_char: 'ع',
        proportional: true,
        monospace: true,
    },
    HostFallbackSpec {
        slot_name: "host_devanagari",
        candidates: &[
            "notosansdevanagari-regular.ttf",
            "ibmplexsansdevanagari-regular.ttf",
            "freesans.ttf",
        ],
        required_char: 'अ',
        proportional: true,
        monospace: true,
    },
    HostFallbackSpec {
        slot_name: "host_thai",
        candidates: &[
            "notoloopedthai-regular.ttf",
            "notosansthai-regular.ttf",
            "freesans.ttf",
        ],
        required_char: 'ก',
        proportional: true,
        monospace: true,
    },
];

/// Multi-megabyte CJK fallback fonts (`NotoSansCJK-Regular.ttc` can exceed 18–25 MB) loaded lazily
/// on a background thread only after a UI label actually displays a CJK/Hangul/Kana character.
const HOST_CJK_FALLBACK_SPEC: HostFallbackSpec = HostFallbackSpec {
    slot_name: "host_cjk",
    candidates: &[
        "droidsansfallbackfull.ttf",
        "notosanscjk-regular.ttc",
        "notosansjp-regular.otf",
        "notosanssc-regular.otf",
        "notosanskr-regular.otf",
        "notosansjp-regular.ttf",
        "notosanssc-regular.ttf",
        "notosanskr-regular.ttf",
    ],
    required_char: '中',
    proportional: true,
    monospace: true,
};

static CJK_FONT_NEEDED: AtomicBool = AtomicBool::new(false);
static CJK_FONT_LOAD_DISPATCHED: AtomicBool = AtomicBool::new(false);

/// Returns `true` when `text` contains any CJK Unified Ideograph, Hiragana, Katakana, or Hangul
/// glyph requiring the lazy-loaded host CJK fallback font.
#[inline]
pub fn contains_cjk(text: &str) -> bool {
    if text.is_ascii() {
        return false;
    }
    text.chars().any(is_cjk_char)
}

#[inline]
fn is_cjk_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{2E80}'..='\u{2FDF}'
            | '\u{3000}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7AF}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{FE30}'..='\u{FE4F}'
            | '\u{20000}'..='\u{2FA1F}'
    )
}

/// Marks the lazy CJK fallback font as needed if `text` contains a CJK glyph (zero cost on ASCII).
#[inline]
pub fn observe_text_for_lazy_cjk(text: &str) {
    if !CJK_FONT_NEEDED.load(Ordering::Relaxed) && contains_cjk(text) {
        CJK_FONT_NEEDED.store(true, Ordering::Release);
    }
}

/// Returns `true` exactly once when CJK text has been observed and the background font load has
/// not yet been dispatched.
pub fn take_pending_cjk_load_request() -> bool {
    CJK_FONT_NEEDED.load(Ordering::Acquire)
        && !CJK_FONT_LOAD_DISPATCHED.swap(true, Ordering::AcqRel)
}

/// Installs embedded Hebrew (`NotoSansHebrew-Regular.ttf`) plus lightweight host Unicode fallbacks
/// into `egui::Context`, deferring multi-megabyte CJK fonts until a CJK string is actually shown.
pub fn configure_base_unicode_fonts(ctx: &egui::Context) -> FontDefinitions {
    let defs = build_base_unicode_font_definitions(&default_host_font_dirs());
    ctx.set_fonts(defs.clone());
    defs
}

/// Installs embedded Hebrew plus all validated host Unicode fallback fonts (including CJK).
#[allow(dead_code)]
pub fn configure_unicode_fonts(ctx: &egui::Context) {
    let defs = build_unicode_font_definitions(&default_host_font_dirs());
    ctx.set_fonts(defs);
}

/// Builds lightweight Unicode font definitions excluding multi-megabyte CJK fonts (`host_cjk`).
pub fn build_base_unicode_font_definitions(search_dirs: &[PathBuf]) -> FontDefinitions {
    build_unicode_font_definitions_with_options(search_dirs, false)
}

pub fn build_unicode_font_definitions(search_dirs: &[PathBuf]) -> FontDefinitions {
    build_unicode_font_definitions_with_options(search_dirs, true)
}

fn build_unicode_font_definitions_with_options(
    search_dirs: &[PathBuf],
    include_cjk: bool,
) -> FontDefinitions {
    let mut defs = FontDefinitions::default();

    // 1. Always install embedded Noto Sans Hebrew right after primary Latin fonts (index 1),
    //    ahead of `NotoEmoji-Regular` / `emoji-icon-font` so Hebrew glyphs and punctuation render cleanly.
    if validate_outline_font(EMBEDDED_NOTO_SANS_HEBREW, 'א') {
        let key = "openboxsync_noto_sans_hebrew".to_string();
        defs.font_data.insert(
            key.clone(),
            Arc::new(FontData::from_static(EMBEDDED_NOTO_SANS_HEBREW)),
        );
        insert_after_primary(&mut defs, FontFamily::Proportional, &key);
        insert_after_primary(&mut defs, FontFamily::Monospace, &key);
    }

    // 2. Discover host `.ttf`/`.otf`/`.ttc` files and attach validated Unicode script fallbacks.
    let index = index_host_font_files(search_dirs);
    let mut loaded_paths: HashMap<PathBuf, String> = HashMap::new();

    for spec in HOST_BASE_FALLBACK_SPECS {
        attach_host_fallback_spec(&mut defs, &index, &mut loaded_paths, spec);
    }
    if include_cjk {
        attach_host_fallback_spec(
            &mut defs,
            &index,
            &mut loaded_paths,
            &HOST_CJK_FALLBACK_SPEC,
        );
    }

    defs
}

fn attach_host_fallback_spec(
    defs: &mut FontDefinitions,
    index: &HashMap<String, PathBuf>,
    loaded_paths: &mut HashMap<PathBuf, String>,
    spec: &HostFallbackSpec,
) {
    let mut chosen: Option<(PathBuf, Option<Vec<u8>>)> = None;
    for &cand in spec.candidates {
        let Some(path) = index.get(cand) else {
            continue;
        };
        if loaded_paths.contains_key(path) {
            chosen = Some((path.clone(), None));
            break;
        }
        if let Some(bytes) = read_validated_font(path, spec.required_char) {
            chosen = Some((path.clone(), Some(bytes)));
            break;
        }
    }

    let Some((path, maybe_bytes)) = chosen else {
        return;
    };

    let font_key = if let Some(existing_key) = loaded_paths.get(&path) {
        existing_key.clone()
    } else if let Some(bytes) = maybe_bytes {
        let key = spec.slot_name.to_string();
        defs.font_data
            .insert(key.clone(), Arc::new(FontData::from_owned(bytes)));
        loaded_paths.insert(path, key.clone());
        key
    } else {
        return;
    };

    if spec.proportional {
        push_unique_before_emoji(defs, FontFamily::Proportional, &font_key);
    }
    if spec.monospace {
        push_unique_before_emoji(defs, FontFamily::Monospace, &font_key);
    }
}

/// Discovers and validates the host CJK fallback font on demand (intended to run on a background
/// thread once CJK text is actually displayed).
pub fn load_cjk_fallback_font() -> Option<Vec<u8>> {
    load_cjk_fallback_font_from_dirs(&default_host_font_dirs())
}

pub fn load_cjk_fallback_font_from_dirs(search_dirs: &[PathBuf]) -> Option<Vec<u8>> {
    let index = index_host_font_files(search_dirs);
    for &cand in HOST_CJK_FALLBACK_SPEC.candidates {
        let Some(path) = index.get(cand) else {
            continue;
        };
        if let Some(bytes) = read_validated_font(path, HOST_CJK_FALLBACK_SPEC.required_char) {
            return Some(bytes);
        }
    }
    None
}

/// Merges a lazily loaded CJK fallback font into `defs` and updates `ctx` once.
pub fn install_cjk_fallback_font(
    ctx: &egui::Context,
    defs: &mut FontDefinitions,
    cjk_bytes: Vec<u8>,
) {
    let key = HOST_CJK_FALLBACK_SPEC.slot_name.to_string();
    defs.font_data
        .insert(key.clone(), Arc::new(FontData::from_owned(cjk_bytes)));
    if HOST_CJK_FALLBACK_SPEC.proportional {
        push_unique_before_emoji(defs, FontFamily::Proportional, &key);
    }
    if HOST_CJK_FALLBACK_SPEC.monospace {
        push_unique_before_emoji(defs, FontFamily::Monospace, &key);
    }
    ctx.set_fonts(defs.clone());
}

fn default_host_font_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        if let Some(windir) = std::env::var_os("WINDIR").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(windir).join("Fonts"));
        } else {
            dirs.push(PathBuf::from(r"C:\Windows\Fonts"));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            dirs.push(
                PathBuf::from(local)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Fonts"),
            );
        }
        dirs
    }
    #[cfg(not(windows))]
    {
        // Resolve real OS user home via `/etc/passwd` (`getpwuid_r`) rather than `$HOME` so portable
        // `.AppImage.home` mode still discovers `~/.local/share/fonts` and `~/.fonts` cleanly.
        if let Ok(real_home) = RealUserHome::resolve() {
            dirs.push(real_home.path().join(".local/share/fonts"));
            dirs.push(real_home.path().join(".fonts"));
        }
        dirs.push(PathBuf::from("/usr/local/share/fonts"));
        dirs.push(PathBuf::from("/usr/share/fonts"));
        dirs.push(PathBuf::from("/run/current-system/sw/share/X11/fonts"));
        dirs
    }
}

fn index_host_font_files(roots: &[PathBuf]) -> HashMap<String, PathBuf> {
    let mut map = HashMap::new();
    for root in roots {
        walk_font_dir(root, 0, &mut map);
    }
    map
}

fn walk_font_dir(dir: &Path, depth: usize, out: &mut HashMap<String, PathBuf>) {
    if depth > MAX_HOST_FONT_SCAN_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            walk_font_dir(&path, depth + 1, out);
        } else if ft.is_file() || ft.is_symlink() {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if (lower.ends_with(".ttf") || lower.ends_with(".otf") || lower.ends_with(".ttc"))
                && !out.contains_key(&lower)
            {
                out.insert(lower, path);
            }
        }
    }
}

fn read_validated_font(path: &Path, required_char: char) -> Option<Vec<u8>> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_HOST_FONT_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if validate_outline_font(&bytes, required_char) {
        Some(bytes)
    } else {
        None
    }
}

/// Returns `true` if at least one font in `FontFamily::Proportional` provides a rasterizable
/// vector outline for `ch` (preventing missing-glyph `☐` tofu boxes in portable AppImages).
#[cfg(test)]
pub fn proportional_stack_has_outline(defs: &FontDefinitions, ch: char) -> bool {
    let Some(family) = defs.families.get(&FontFamily::Proportional) else {
        return false;
    };
    for key in family {
        if let Some(data) = defs.font_data.get(key) {
            if validate_outline_font(&data.font, ch) {
                return true;
            }
        }
    }
    false
}

/// Validates with `ab_glyph` (the exact parser used by `epaint` at `index: 0`) that `bytes` parses
/// without panicking AND contains a rasterizable vector outline for `required_char`.
pub fn validate_outline_font(bytes: &[u8], required_char: char) -> bool {
    let Ok(font) = FontRef::try_from_slice_and_index(bytes, 0) else {
        return false;
    };
    let gid = font.glyph_id(required_char);
    gid != GlyphId(0) && font.outline(gid).is_some()
}

fn insert_after_primary(defs: &mut FontDefinitions, family: FontFamily, font_key: &str) {
    let list = defs.families.entry(family).or_default();
    if list.iter().any(|k| k == font_key) {
        return;
    }
    let pos = list.len().min(1);
    list.insert(pos, font_key.to_string());
}

fn push_unique_before_emoji(defs: &mut FontDefinitions, family: FontFamily, font_key: &str) {
    let list = defs.families.entry(family).or_default();
    if list.iter().any(|k| k == font_key) {
        return;
    }
    let emoji_pos = list
        .iter()
        .position(|k| k.contains("Emoji") || k.contains("emoji"))
        .unwrap_or(list.len());
    list.insert(emoji_pos, font_key.to_string());
}

// ---------------------------------------------------------------------------
// Pure-Rust UAX #9 Visual BiDi Display Helper for `egui`
// ---------------------------------------------------------------------------
//
// `epaint 0.31` lays out glyphs strictly left-to-right (`// TODO(emilk): heed bidi characters`).
// Passing logical Hebrew strings directly to `ui.label(...)` renders words and letters reversed.
// `bidi_display` converts read-only display strings containing RTL characters into visual LTR
// glyph order (preserving combining marks/Niqqud, forward numbers inside Hebrew phrases, paired
// bracket mirroring, and `/` path hierarchy) while returning pure-LTR strings as `Cow::Borrowed`
// with zero allocations.

const MAX_BIDI_CACHE_ENTRIES: usize = 4_096;

thread_local! {
    static BIDI_DISPLAY_CACHE: RefCell<HashMap<String, Arc<str>>> = RefCell::new(HashMap::new());
}

/// Zero-allocation handle returned by [`bidi_cached`]: pure-LTR/ASCII inputs borrow `text`
/// directly, while RTL strings reuse a bounded thread-local UAX #9 visual-order cache.
#[derive(Clone, Debug)]
pub enum CachedBidi<'a> {
    Borrowed(&'a str),
    Cached(Arc<str>),
}

impl Deref for CachedBidi<'_> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Cached(s) => s,
        }
    }
}

impl AsRef<str> for CachedBidi<'_> {
    #[inline]
    fn as_ref(&self) -> &str {
        self
    }
}

impl fmt::Display for CachedBidi<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self)
    }
}

impl From<CachedBidi<'_>> for egui::WidgetText {
    fn from(val: CachedBidi<'_>) -> Self {
        egui::WidgetText::from(val.as_ref())
    }
}

pub fn contains_rtl(text: &str) -> bool {
    if text.is_ascii() {
        return false;
    }
    text.chars().any(is_rtl_char)
}

/// Cached variant of [`bidi_display`] that avoids re-running UAX #9 clustering/reordering for
/// repeated RTL labels across UI repaints and lazily triggers CJK fallback font loading when
/// non-ASCII CJK characters appear.
pub fn bidi_cached(text: &str) -> CachedBidi<'_> {
    if text.is_ascii() {
        return CachedBidi::Borrowed(text);
    }
    observe_text_for_lazy_cjk(text);
    if !contains_rtl(text) {
        return CachedBidi::Borrowed(text);
    }
    BIDI_DISPLAY_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(hit) = cache.get(text) {
            return CachedBidi::Cached(Arc::clone(hit));
        }
        let computed = if !text.contains('\n') {
            reorder_line_visual(text)
        } else {
            text.split('\n')
                .map(reorder_line_visual)
                .collect::<Vec<String>>()
                .join("\n")
        };
        let arc: Arc<str> = Arc::from(computed);
        if cache.len() >= MAX_BIDI_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(text.to_string(), Arc::clone(&arc));
        CachedBidi::Cached(arc)
    })
}

/// Converts a logical UTF-8 string into visual left-to-right order for `egui` read-only labels.
/// Never pass mutable `TextEdit` buffers or filesystem/API paths through this function.
pub fn bidi_display(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return Cow::Borrowed(text);
    }
    observe_text_for_lazy_cjk(text);
    if !contains_rtl(text) {
        return Cow::Borrowed(text);
    }
    match bidi_cached(text) {
        CachedBidi::Borrowed(s) => Cow::Borrowed(s),
        CachedBidi::Cached(arc) => Cow::Owned(arc.to_string()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BidiClass {
    L,
    R,
    EN,
    ES,
    CS,
    ET,
    WS,
    ON,
}

#[derive(Clone, Debug)]
struct Cluster {
    text: String,
    base: char,
    class: BidiClass,
    level: u8,
}

fn reorder_line_visual(line: &str) -> String {
    if !contains_rtl(line) {
        return line.to_string();
    }

    // 1. Group each base character with any trailing non-spacing combining marks (e.g. Hebrew Niqqud)
    //    so reversing an RTL run never detaches vowels/dots from their consonant.
    let mut clusters: Vec<Cluster> = Vec::new();
    for ch in line.chars() {
        if is_combining_mark(ch) {
            if let Some(last) = clusters.last_mut() {
                last.text.push(ch);
                continue;
            }
        }
        clusters.push(Cluster {
            text: ch.to_string(),
            base: ch,
            class: classify_bidi_char(ch),
            level: 0,
        });
    }

    let n = clusters.len();
    if n <= 1 {
        return line.to_string();
    }

    // 2. Weak types resolution (UAX #9 W4-W7, `sos = L`).
    for i in 1..(n - 1) {
        if matches!(clusters[i].class, BidiClass::ES | BidiClass::CS)
            && clusters[i - 1].class == BidiClass::EN
            && clusters[i + 1].class == BidiClass::EN
        {
            clusters[i].class = BidiClass::EN;
        }
    }

    // W5: ET adjacent to EN -> EN (both before and after EN runs).
    let mut i = 0;
    while i < n {
        if clusters[i].class == BidiClass::ET {
            let start = i;
            while i < n && clusters[i].class == BidiClass::ET {
                i += 1;
            }
            let touches_en = (start > 0 && clusters[start - 1].class == BidiClass::EN)
                || (i < n && clusters[i].class == BidiClass::EN);
            if touches_en {
                for c in &mut clusters[start..i] {
                    c.class = BidiClass::EN;
                }
            }
        } else {
            i += 1;
        }
    }

    // W6: Remaining ES, CS, ET -> ON.
    for c in &mut clusters {
        if matches!(c.class, BidiClass::ES | BidiClass::CS | BidiClass::ET) {
            c.class = BidiClass::ON;
        }
    }

    // W7: EN preceded by strong L (or `sos = L`) -> L.
    let mut prev_strong = BidiClass::L;
    for c in &mut clusters {
        match c.class {
            BidiClass::L => prev_strong = BidiClass::L,
            BidiClass::R => prev_strong = BidiClass::R,
            BidiClass::EN if prev_strong == BidiClass::L => c.class = BidiClass::L,
            _ => {}
        }
    }

    // 3. Paired bracket resolution (UAX #9 BD16 + N0, base embedding `e = L`, opposite `o = R`).
    let mut bracket_stack: Vec<(usize, char)> = Vec::new();
    let mut bracket_pairs: Vec<(usize, usize)> = Vec::new();
    for (idx, c) in clusters.iter().enumerate() {
        if c.class != BidiClass::ON {
            continue;
        }
        if let Some(expected_close) = matching_close_bracket(c.base) {
            if bracket_stack.len() < 63 {
                bracket_stack.push((idx, expected_close));
            }
        } else if is_close_bracket(c.base) {
            if let Some(pos) = bracket_stack.iter().rposition(|&(_, exp)| exp == c.base) {
                let (open_idx, _) = bracket_stack[pos];
                bracket_stack.truncate(pos);
                bracket_pairs.push((open_idx, idx));
            }
        }
    }
    bracket_pairs.sort_by_key(|&(open_idx, _)| open_idx);

    for (open_idx, close_idx) in bracket_pairs {
        let mut has_l = false;
        let mut has_r_or_en = false;
        for inner in &clusters[(open_idx + 1)..close_idx] {
            match inner.class {
                BidiClass::L => has_l = true,
                BidiClass::R | BidiClass::EN => has_r_or_en = true,
                _ => {}
            }
        }
        if has_l {
            clusters[open_idx].class = BidiClass::L;
            clusters[close_idx].class = BidiClass::L;
        } else if has_r_or_en {
            let preceding = clusters[..open_idx]
                .iter()
                .rev()
                .find_map(|c| match c.class {
                    BidiClass::L => Some(BidiClass::L),
                    BidiClass::R | BidiClass::EN => Some(BidiClass::R),
                    _ => None,
                })
                .unwrap_or(BidiClass::L);
            clusters[open_idx].class = preceding;
            clusters[close_idx].class = preceding;
        }
    }

    // 4. Neutral types resolution (UAX #9 N1-N2, treating EN as R for adjacent neutrals).
    let effective_dir = |cls: BidiClass| -> Option<BidiClass> {
        match cls {
            BidiClass::L => Some(BidiClass::L),
            BidiClass::R | BidiClass::EN => Some(BidiClass::R),
            _ => None,
        }
    };

    let mut idx = 0;
    while idx < n {
        if matches!(clusters[idx].class, BidiClass::WS | BidiClass::ON) {
            let start = idx;
            while idx < n && matches!(clusters[idx].class, BidiClass::WS | BidiClass::ON) {
                idx += 1;
            }
            let leading = clusters[..start]
                .iter()
                .rev()
                .find_map(|c| effective_dir(c.class))
                .unwrap_or(BidiClass::L);
            let trailing = clusters[idx..]
                .iter()
                .find_map(|c| effective_dir(c.class))
                .unwrap_or(BidiClass::L);
            let resolved = if leading == trailing {
                leading
            } else {
                BidiClass::L
            };
            for c in &mut clusters[start..idx] {
                c.class = resolved;
            }
        } else {
            idx += 1;
        }
    }

    // 5. Implicit levels (UAX #9 I1-I2) & symmetric bracket mirroring at odd levels (L4).
    let mut max_level = 0u8;
    for c in &mut clusters {
        c.level = match c.class {
            BidiClass::L => 0,
            BidiClass::R => 1,
            BidiClass::EN => 2,
            _ => 0,
        };
        if c.level > max_level {
            max_level = c.level;
        }
        if c.level % 2 == 1 && c.text.chars().count() == 1 {
            if let Some(mirrored) = mirror_bracket_char(c.base) {
                c.base = mirrored;
                c.text.clear();
                c.text.push(mirrored);
            }
        }
    }

    // 6. Reorder contiguous runs from `max_level` down to `1` (UAX #9 L2).
    for lvl in (1..=max_level).rev() {
        let mut run_start = 0;
        while run_start < n {
            if clusters[run_start].level >= lvl {
                let mut run_end = run_start + 1;
                while run_end < n && clusters[run_end].level >= lvl {
                    run_end += 1;
                }
                clusters[run_start..run_end].reverse();
                run_start = run_end;
            } else {
                run_start += 1;
            }
        }
    }

    let mut out = String::with_capacity(line.len());
    for c in clusters {
        out.push_str(&c.text);
    }
    out
}

fn is_rtl_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0590}'..='\u{08FF}'
            | '\u{200F}'
            | '\u{202B}'
            | '\u{202E}'
            | '\u{2067}'
            | '\u{FB1D}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFF}'
    )
}

fn is_combining_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036F}'
            | '\u{0591}'..='\u{05BD}'
            | '\u{05BF}'
            | '\u{05C1}'..='\u{05C2}'
            | '\u{05C4}'..='\u{05C5}'
            | '\u{05C7}'
            | '\u{0610}'..='\u{061A}'
            | '\u{064B}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06ED}'
    )
}

fn classify_bidi_char(ch: char) -> BidiClass {
    // Keep `/` and `\` as strong LTR path boundaries so Linux paths (`/home/.../משפחה/טיול`)
    // preserve parent-to-child directory hierarchy while each Hebrew segment reads naturally.
    if ch == '/' || ch == '\\' || ch == '\u{200E}' {
        return BidiClass::L;
    }
    if matches!(
        ch,
        '0'..='9' | '\u{0660}'..='\u{0669}' | '\u{06F0}'..='\u{06F9}'
    ) {
        return BidiClass::EN;
    }
    if is_rtl_char(ch) {
        return BidiClass::R;
    }
    if matches!(ch, '+' | '-') {
        return BidiClass::ES;
    }
    if matches!(ch, ',' | '.' | ':') {
        return BidiClass::CS;
    }
    if matches!(ch, '%' | '$' | '\u{20AA}' | '€' | '£' | '#') {
        return BidiClass::ET;
    }
    if ch.is_whitespace() {
        return BidiClass::WS;
    }
    if ch.is_ascii_punctuation()
        || matches!(
            ch,
            '•' | '–' | '—' | '«' | '»' | '“' | '”' | '‘' | '’' | '…'
        )
    {
        return BidiClass::ON;
    }
    BidiClass::L
}

fn matching_close_bracket(ch: char) -> Option<char> {
    match ch {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        _ => None,
    }
}

fn is_close_bracket(ch: char) -> bool {
    matches!(ch, ')' | ']' | '}')
}

fn mirror_bracket_char(ch: char) -> Option<char> {
    match ch {
        '(' => Some(')'),
        ')' => Some('('),
        '[' => Some(']'),
        ']' => Some('['),
        '{' => Some('}'),
        '}' => Some('{'),
        '<' => Some('>'),
        '>' => Some('<'),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_embedded_hebrew_font_has_vector_outlines_even_without_host_fonts() {
        let empty = TempDir::new().unwrap();
        let defs = build_unicode_font_definitions(&[empty.path().to_path_buf()]);
        let heb_data = defs
            .font_data
            .get("openboxsync_noto_sans_hebrew")
            .expect("embedded NotoSansHebrew must be registered");
        for sample in ['א', 'ב', 'ג', 'ם', 'ש', 'ת', '₪'] {
            assert!(
                validate_outline_font(&heb_data.font, sample),
                "missing vector outline for {sample:?}"
            );
        }
        assert!(defs.families[&FontFamily::Proportional]
            .contains(&"openboxsync_noto_sans_hebrew".to_string()));
        assert!(defs.families[&FontFamily::Monospace]
            .contains(&"openboxsync_noto_sans_hebrew".to_string()));
    }

    #[test]
    fn test_corrupted_host_font_is_rejected_without_panic() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("DejaVuSans.ttf"), b"not-a-valid-ttf-file").unwrap();
        let defs = build_unicode_font_definitions(&[tmp.path().to_path_buf()]);
        assert!(!defs.font_data.contains_key("host_pan_sans"));
        assert!(defs.font_data.contains_key("openboxsync_noto_sans_hebrew"));
    }

    #[test]
    fn test_bidi_display_fast_path_and_hebrew_phrases_numbers_brackets_and_paths() {
        // 1. Pure ASCII / LTR returns borrowed slice with zero changes:
        let ascii = "[dir] Family";
        assert!(matches!(
            bidi_display(ascii),
            Cow::Borrowed(" [dir] Family") | Cow::Borrowed("[dir] Family")
        ));
        assert_eq!(bidi_display(ascii), "[dir] Family");

        // 2. Date prefix + multi-word Hebrew folder (`10.11.22 טיול עם המשפחה`):
        assert_eq!(
            bidi_display("10.11.22 טיול עם המשפחה"),
            "10.11.22 החפשמה םע לויט"
        );

        // 3. Numbers embedded inside Hebrew phrase (`טיול 10.11.22 צפון`) keep forward digits:
        assert_eq!(bidi_display("טיול 10.11.22 צפון"), "ןופצ 10.11.22 לויט");

        // 4. Trailing parenthesized year after Hebrew (`טיול (2022)`) mirrors brackets cleanly:
        assert_eq!(bidi_display("טיול (2022)"), "(2022) לויט");

        // 5. Hebrew acronym quotes (`דו"ח תשפ"ו`):
        assert_eq!(bidi_display("דו\"ח תשפ\"ו"), "ו\"פשת ח\"וד");

        // 6. Hebrew with Niqqud combining marks (`שָׁלוֹם`) keeps vowel/shin-dot attached to base letter:
        assert_eq!(
            bidi_display("ש\u{05B8}\u{05C1}לו\u{05B9}ם"),
            "םו\u{05B9}לש\u{05B8}\u{05C1}"
        );

        // 7. Linux path hierarchy (`/home/user/Box/משפחה/טיול`) preserves `/` segment order:
        assert_eq!(
            bidi_display("/home/user/Box/משפחה/טיול"),
            "/home/user/Box/החפשמ/לויט"
        );
    }

    #[test]
    fn test_all_ui_icon_glyphs_have_bundled_outlines_without_host_fonts() {
        let empty = TempDir::new().unwrap();
        let defs = build_unicode_font_definitions(&[empty.path().to_path_buf()]);
        // Every non-ASCII icon rendered in the UI must have a vector outline in the bundled
        // egui/Noto font stack so minimal Linux hosts never render missing-glyph tofu boxes.
        let ui_icons = [
            '🏠', '📁', '📂', '📄', '☁', '⚙', '🛡', '✨', '🔍', '🌙', '☀', '⚖', '✏', '⬆', '⬇', '↻',
            '✔', '⚠', '⏸', '▶', '★', '⛅', '•', 'ℹ', '💻',
        ];
        for ch in ui_icons {
            assert!(
                proportional_stack_has_outline(&defs, ch),
                "UI icon {ch:?} (U+{:04X}) has no bundled vector outline!",
                ch as u32
            );
        }
    }

    #[test]
    fn test_lazy_cjk_omitted_from_startup_and_bidi_cached_matches_bidi_display() {
        let empty = TempDir::new().unwrap();
        let base_defs = build_base_unicode_font_definitions(&[empty.path().to_path_buf()]);
        assert!(
            !base_defs.font_data.contains_key("host_cjk"),
            "startup base font stack must NOT eagerly load multi-megabyte CJK fonts"
        );
        assert!(base_defs
            .font_data
            .contains_key("openboxsync_noto_sans_hebrew"));

        assert!(!contains_cjk("plain ascii folder"));
        assert!(!contains_cjk("טיול עם המשפחה 2026"));
        assert!(contains_cjk("日本語ドキュメント"));
        assert!(contains_cjk("项目资料.pdf"));
        assert!(contains_cjk("한국어 폴더"));

        // Verify `bidi_cached` matches `bidi_display` and serves cached RTL Arc hits.
        let sample = "10.11.22 טיול עם המשפחה";
        let first = bidi_cached(sample);
        let second = bidi_cached(sample);
        assert_eq!(first.as_ref(), bidi_display(sample).as_ref());
        assert_eq!(first.as_ref(), second.as_ref());
        assert!(matches!(
            bidi_cached("pure-ascii-path/file.txt"),
            CachedBidi::Borrowed(_)
        ));
    }
}
