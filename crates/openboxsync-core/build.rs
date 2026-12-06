fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    let pkg_ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let app_ver = match pkg_ver.split_once('+') {
        Some((base, tweak)) if !tweak.is_empty() && tweak.chars().all(|c| c.is_ascii_digit()) => {
            format!("{base}.{tweak}")
        }
        _ => pkg_ver,
    };
    println!("cargo:rustc-env=OPENBOXSYNC_APP_VERSION={app_ver}");
}
