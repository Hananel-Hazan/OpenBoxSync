//! Fast, subprocess-free Linux file manager and binding detection used for targeted opt-in
//! installation, accurate status reporting, and automatic daemon startup healing.

use crate::paths::RealUserHome;
#[cfg(not(windows))]
use std::env;
#[cfg(not(windows))]
use std::path::{Path, PathBuf};

/// Detected file managers and extension runtime prerequisites on the local Linux host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFileManagerCapabilities {
    pub dolphin_installed: bool,
    pub nautilus_installed: bool,
    pub nautilus_python_available: bool,
    pub nemo_installed: bool,
    pub nemo_python_available: bool,
    pub caja_installed: bool,
    pub caja_python_available: bool,
    pub thunar_installed: bool,
    pub gio_available: bool,
    pub python3_available: bool,
}

impl HostFileManagerCapabilities {
    /// Returns a capability set where all five Linux file managers and their bindings are present
    /// (useful for tests and `--all` overrides).
    pub fn all_detected_and_ready() -> Self {
        Self {
            dolphin_installed: true,
            nautilus_installed: true,
            nautilus_python_available: true,
            nemo_installed: true,
            nemo_python_available: true,
            caja_installed: true,
            caja_python_available: true,
            thunar_installed: true,
            gio_available: true,
            python3_available: true,
        }
    }

    /// Compact deterministic signature stored in `badges.json` so daemon startup healing detects
    /// newly installed file managers or newly installed Python bindings (`python3-nautilus`,
    /// `nemo-python`, `python3-caja`) in O(1) without rewriting unchanged files.
    pub fn signature(&self) -> String {
        format!(
            "d:{}|n:{}:{}|m:{}:{}|c:{}:{}|t:{}:{}",
            u8::from(self.dolphin_installed),
            u8::from(self.nautilus_installed),
            u8::from(self.nautilus_python_available),
            u8::from(self.nemo_installed),
            u8::from(self.nemo_python_available),
            u8::from(self.caja_installed),
            u8::from(self.caja_python_available),
            u8::from(self.thunar_installed),
            u8::from(self.gio_available && self.python3_available),
        )
    }

    /// Returns the ordered list of target IDs detected on this host.
    pub fn detected_target_ids(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.dolphin_installed {
            out.push("dolphin");
        }
        if self.nautilus_installed {
            out.push("nautilus");
        }
        if self.nemo_installed {
            out.push("nemo");
        }
        if self.caja_installed {
            out.push("caja");
        }
        if self.thunar_installed {
            out.push("thunar");
        }
        out
    }

    pub fn is_detected(&self, target_id: &str) -> bool {
        match target_id {
            "dolphin" => self.dolphin_installed,
            "nautilus" => self.nautilus_installed,
            "nemo" => self.nemo_installed,
            "caja" => self.caja_installed,
            "thunar" => self.thunar_installed,
            _ => false,
        }
    }
}

#[cfg(not(windows))]
fn has_executable_in_paths(name: &str, search_dirs: &[PathBuf]) -> bool {
    search_dirs.iter().any(|dir| dir.join(name).is_file())
}

#[cfg(not(windows))]
fn standard_binary_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(path_var) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_var));
    }
    for fallback in [
        "/usr/bin",
        "/usr/local/bin",
        "/bin",
        "/run/current-system/sw/bin",
    ] {
        let p = PathBuf::from(fallback);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

#[cfg(not(windows))]
fn standard_lib_roots() -> &'static [&'static str] {
    &[
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib64",
        "/usr/lib",
        "/usr/local/lib/x86_64-linux-gnu",
        "/usr/local/lib64",
        "/usr/local/lib",
    ]
}

#[cfg(not(windows))]
fn has_any_lib_artifact(relative_candidates: &[&str]) -> bool {
    for root in standard_lib_roots() {
        let base = Path::new(root);
        for rel in relative_candidates {
            if base.join(rel).is_file() {
                return true;
            }
        }
    }
    false
}

/// Probes local Linux file managers and extension bindings using fast `stat()` checks only
/// (zero subprocesses, `< 1 ms`).
#[cfg(not(windows))]
pub fn detect_host_file_managers(real_home: &RealUserHome) -> HostFileManagerCapabilities {
    let bin_dirs = standard_binary_search_dirs();

    let dolphin_installed = has_executable_in_paths("dolphin", &bin_dirs);
    let nautilus_installed = has_executable_in_paths("nautilus", &bin_dirs);
    let nemo_installed = has_executable_in_paths("nemo", &bin_dirs);
    let caja_installed = has_executable_in_paths("caja", &bin_dirs);
    let thunar_installed = has_executable_in_paths("thunar", &bin_dirs)
        || has_executable_in_paths("Thunar", &bin_dirs)
        || real_home.path().join(".config/Thunar/uca.xml").is_file();

    // Probe the actual C extension loader `.so` libraries (not bare GI `.typelib` files, which
    // may be installed without the file manager's Python extension loader).
    let nautilus_python_available = has_any_lib_artifact(&[
        "nautilus/extensions-4/libnautilus-python.so",
        "nautilus/extensions-3.0/libnautilus-python.so",
    ]);
    let nemo_python_available = has_any_lib_artifact(&["nemo/extensions-3.0/libnemo-python.so"]);
    let caja_python_available = has_any_lib_artifact(&["caja/extensions-2.0/libcaja-python.so"]);

    let gio_available = has_executable_in_paths("gio", &bin_dirs)
        || has_any_lib_artifact(&["girepository-1.0/Gio-2.0.typelib"]);
    let python3_available = has_executable_in_paths("python3", &bin_dirs);

    HostFileManagerCapabilities {
        dolphin_installed,
        nautilus_installed,
        nautilus_python_available,
        nemo_installed,
        nemo_python_available,
        caja_installed,
        caja_python_available,
        thunar_installed,
        gio_available,
        python3_available,
    }
}

#[cfg(windows)]
pub fn detect_host_file_managers(_real_home: &RealUserHome) -> HostFileManagerCapabilities {
    HostFileManagerCapabilities::default()
}
