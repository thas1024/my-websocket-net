fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu")
    {
        return;
    }
    let source = "native/winpthreads";
    println!("cargo:rerun-if-changed={source}");
    // BoringSSL uses winpthreads on MinGW. Its stock lazy rwlock initialization
    // can expose an uninitialized lock to concurrent first users and abort TLS.
    // Link the corrected rwlock object before the toolchain's pthread archive;
    // the remaining pthread implementation stays supplied by the toolchain.
    cc::Build::new()
        .file(format!("{source}/rwlock.c"))
        .include(source)
        .warnings(false)
        .cargo_metadata(false)
        .compile("wsnet_pthread_rwlock");
    println!(
        "cargo:rustc-link-search=native={}",
        std::env::var("OUT_DIR").unwrap()
    );
    println!("cargo:rustc-link-lib=static:+whole-archive=wsnet_pthread_rwlock");
}
