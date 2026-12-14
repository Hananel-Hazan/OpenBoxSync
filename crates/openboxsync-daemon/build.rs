fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Match Linux's 8 MiB main-thread stack on Windows MSVC so debug & release CLI runs
        // never hit Windows' 1 MiB default main-thread stack ceiling.
        println!("cargo:rustc-link-arg-bin=openboxsync=/STACK:8388608");
    }
}
