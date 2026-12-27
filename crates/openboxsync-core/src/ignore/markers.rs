use std::ffi::OsString;
use std::fs;
use std::path::Path;

/// Names that can make a folder an environment or a cache, together with their content.
const FOLDER_MARKER_NAMES: [&str; 17] = [
    "pyvenv.cfg",
    "conda-meta",
    "CACHEDIR.TAG",
    "engine-id",
    "containers",
    "image",
    "buildkit",
    "containerd",
    "overlay2",
    "volumes",
    "oci-tmp",
    "shub",
    "oras",
    "library",
    "blob",
    "net",
    "cache",
];

/// Which of these names a folder contains, from one look at its list of names. Asking for each
/// name separately takes far longer on drives where every question goes through a helper program
/// (NTFS, exFAT, network drives).
pub(super) struct FolderMarkers<'a> {
    dir: &'a Path,
    present: u32,
    /// Installed Python packages among the first names.
    packages: Vec<OsString>,
    /// The folder has more names than were read: the others have to be asked for.
    pub(super) has_more: bool,
}

impl<'a> FolderMarkers<'a> {
    pub(super) const NAMES_TO_READ: usize = 1024;
    const NAMES_TO_SEARCH_FOR_PACKAGES: usize = 256;

    pub(super) fn of(dir: &'a Path) -> Self {
        let mut markers = Self {
            dir,
            present: 0,
            packages: Vec::new(),
            has_more: false,
        };
        let Ok(entries) = fs::read_dir(crate::platform::to_os_fs_path(dir)) else {
            return markers;
        };
        for (at, entry) in entries.enumerate() {
            if at >= Self::NAMES_TO_READ {
                markers.has_more = true;
                break;
            }
            let Ok(entry) = entry else {
                break;
            };
            markers.observe_name(at, entry.file_name());
        }
        markers
    }

    pub(super) fn from_dir_entries(dir: &'a Path, entries: &[fs::DirEntry]) -> Self {
        let mut markers = Self {
            dir,
            present: 0,
            packages: Vec::new(),
            has_more: false,
        };
        for (at, entry) in entries.iter().enumerate() {
            markers.observe_name(at, entry.file_name());
        }
        markers
    }

    #[inline]
    fn observe_name(&mut self, at: usize, name: OsString) {
        let Some(text) = name.to_str() else {
            return;
        };
        if let Some(marker) = Self::position(text) {
            self.present |= 1 << marker;
        }
        if at < Self::NAMES_TO_SEARCH_FOR_PACKAGES && text.ends_with(".dist-info") {
            self.packages.push(name);
        }
    }

    #[inline]
    fn position(name: &str) -> Option<usize> {
        let candidates: &[usize] = match name.len() {
            3 => &[15],          // net
            4 => &[11, 12, 14],  // shub, oras, blob
            5 => &[5, 16],       // image, cache
            7 => &[9, 10, 13],   // volumes, oci-tmp, library
            8 => &[6, 8],        // buildkit, overlay2
            9 => &[3],           // engine-id
            10 => &[0, 1, 4, 7], // pyvenv.cfg, conda-meta, containers, containerd
            12 => &[2],          // CACHEDIR.TAG
            _ => return None,
        };
        candidates
            .iter()
            .find(|&&idx| FOLDER_MARKER_NAMES[idx].eq_ignore_ascii_case(name))
            .copied()
    }

    fn metadata(&self, name: &str) -> Option<fs::Metadata> {
        let listed = Self::position(name).is_none_or(|at| self.present & (1 << at) != 0);
        if !listed && !self.has_more {
            return None;
        }
        let path = crate::platform::to_os_fs_path(&self.dir.join(name));
        fs::symlink_metadata(path).ok()
    }

    fn has_file(&self, name: &str) -> bool {
        self.metadata(name).is_some_and(|m| m.is_file())
    }

    fn has_dir(&self, name: &str) -> bool {
        self.metadata(name).is_some_and(|m| m.is_dir())
    }

    fn has_at_least_n_dirs(&self, names: &[&str], min_count: usize) -> bool {
        if min_count == 0 {
            return true;
        }
        if names.len() < min_count {
            return false;
        }
        let mut found = 0usize;
        for (idx, &name) in names.iter().enumerate() {
            if self.has_dir(name) {
                found += 1;
                if found >= min_count {
                    return true;
                }
            }
            if found + (names.len() - idx - 1) < min_count {
                return false;
            }
        }
        false
    }

    /// A Python virtual environment (`python -m venv`, `uv venv`, `virtualenv`, Poetry/Hatch/PDM
    /// via `pyvenv.cfg`) or a Conda/Mamba/Micromamba/Pixi environment (`conda create -p <dir>` via
    /// `conda-meta/` + environment layout markers).
    pub(super) fn is_python_or_conda_env(&self) -> bool {
        self.has_file("pyvenv.cfg")
            || self.has_dir("conda-meta")
                && ["conda-meta/history", "lib", "Library", "bin", "Scripts"]
                    .iter()
                    .any(|name| self.metadata(name).is_some())
    }

    /// A relocated rootless or rootful Docker Engine `data-root` directory, by its internal
    /// engine layout markers (regular non-symlink `engine-id` file alongside `>= 2` Docker runtime
    /// subdirectories, or classic `overlay2/` + `image/` + `containers/` triple), so custom-path
    /// container image stores on shared lab disks are skipped without matching regular projects.
    pub(super) fn is_docker_data_root(&self) -> bool {
        let engine_dirs = [
            "containers",
            "image",
            "buildkit",
            "containerd",
            "overlay2",
            "volumes",
        ];
        (self.has_file("engine-id") && self.has_at_least_n_dirs(&engine_dirs, 2))
            || self.has_at_least_n_dirs(&["overlay2", "image", "containers"], 3)
    }

    /// A directory marked as a regenerable cache via a regular non-symlink `CACHEDIR.TAG` file
    /// whose first 43 bytes match the standard Cache Directory Tagging signature.
    pub(super) fn is_tagged_cache(&self) -> bool {
        use std::io::Read;
        if !self
            .metadata("CACHEDIR.TAG")
            .is_some_and(|m| m.is_file() && m.len() >= 43)
        {
            return false;
        }
        let tag_path = crate::platform::to_os_fs_path(&self.dir.join("CACHEDIR.TAG"));
        let mut header = [0u8; 43];
        fs::File::open(tag_path).is_ok_and(|mut file| file.read_exact(&mut header).is_ok())
            && &header == CACHEDIR_TAG_SIGNATURE
    }

    /// The layout of an Apptainer / Singularity image cache: at least one Singularity/OCI-specific
    /// subdir (`oci-tmp`/`shub`/`oras`) alongside at least one other cache subdir, so generic
    /// project folders never false-positive.
    fn has_singularity_layout(&self) -> bool {
        let mut specific = 0usize;
        for &name in &["oci-tmp", "shub", "oras"] {
            if self.has_dir(name) {
                specific += 1;
                if specific >= 2 {
                    return true;
                }
            }
        }
        specific > 0 && self.has_at_least_n_dirs(&["library", "blob", "net"], 1)
    }

    /// Such a cache, either the cache root directly or a wrapper folder with the layout in
    /// `cache/`.
    pub(super) fn is_singularity_cache(&self) -> bool {
        self.has_singularity_layout()
            || (self.has_dir("cache")
                && FolderMarkers::of(&self.dir.join("cache")).has_singularity_layout())
    }

    /// A standalone `pip install --target <dir>` / `uv pip install --target <dir>` package
    /// directory (for example `.cluster_pylibs/`) containing `>= 2` installed `*.dist-info`
    /// metadata subdirectories (`METADATA` or `INSTALLER`) while explicitly excluding any source
    /// repository or project root (`.git`, `pyproject.toml`, `setup.py`, `setup.cfg`,
    /// `Cargo.toml`).
    pub(super) fn is_pip_target(&self) -> bool {
        let is_package = |name: &&OsString| {
            let dir = crate::platform::to_os_fs_path(&self.dir.join(name));
            let is = |path: &Path, wanted: fn(&fs::Metadata) -> bool| {
                fs::symlink_metadata(path).is_ok_and(|m| wanted(&m))
            };
            is(&dir, fs::Metadata::is_dir)
                && (is(&dir.join("METADATA"), fs::Metadata::is_file)
                    || is(&dir.join("INSTALLER"), fs::Metadata::is_file))
        };
        self.packages.len() >= 2
            && ![
                ".git",
                "pyproject.toml",
                "setup.py",
                "setup.cfg",
                "Cargo.toml",
            ]
            .iter()
            .any(|name| self.metadata(name).is_some())
            && self.packages.iter().filter(is_package).nth(1).is_some()
    }

    pub(super) fn detected_reason(&self) -> Option<&'static str> {
        if self.present == 0 && !self.has_more && self.packages.is_empty() {
            return None;
        }
        if self.is_tagged_cache() {
            Some("CACHEDIR.TAG")
        } else if self.is_python_or_conda_env() {
            Some("Python/Conda environment")
        } else if self.is_docker_data_root() {
            Some("Docker data-root")
        } else if self.is_singularity_cache() {
            Some("Singularity/Apptainer cache")
        } else if self.is_pip_target() {
            Some("pip --target package directory")
        } else {
            None
        }
    }
}

/// Official 43-byte ASCII header from the Cache Directory Tagging Specification
/// (<https://bford.info/cachedir/spec.html>) honored by `tar --exclude-caches`, `borg`, `restic`,
/// `pytest`, `uv`, `fontconfig`, and other standard developer/scientific tools.
pub const CACHEDIR_TAG_SIGNATURE: &[u8; 43] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Returns a short human-readable marker label when `dir_disk_path` is an auto-detected
/// regenerable environment or cache directory covered by `EnvAndSystemCaches`.
pub fn detected_env_or_cache_reason(dir_disk_path: &Path) -> Option<&'static str> {
    FolderMarkers::of(dir_disk_path).detected_reason()
}

/// Returns `true` when `dir_disk_path` matches any auto-detected environment or cache marker
/// honored by `EnvAndSystemCaches`.
pub fn is_detected_env_or_cache_dir(dir_disk_path: &Path) -> bool {
    detected_env_or_cache_reason(dir_disk_path).is_some()
}

