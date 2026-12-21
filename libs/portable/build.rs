use std::fs;

/// The product version lives in one place, the root `Cargo.toml`: every platform reads it from there.
fn product_version() -> String {
    let manifest = fs::read_to_string("../../Cargo.toml").expect("the root Cargo.toml");
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package {
            if let Some(rest) = line.strip_prefix("version") {
                let value = rest.trim_start().trim_start_matches('=').trim();
                return value.trim_matches('"').to_owned();
            }
        }
    }
    panic!("no version in the root Cargo.toml");
}

fn main() {
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    println!("cargo:rustc-env=PEMMA_VERSION={}", product_version());
    // Pemma Support: the libraries the file imports load from the system folder only (not from
    // its own folder, which a user may be able to write). The linker records it in the file, so
    // it holds before any of this program's code runs. (MSVC's linker only.)
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    #[cfg(windows)]
    {
        use std::io::Write;
        let mut res = winres::WindowsResource::new();
        let version = product_version();
        res.set_icon("../../res/icon.ico")
            .set("ProductVersion", &version)
            .set("FileVersion", &version)
            .set_language(winapi::um::winnt::MAKELANGID(
                winapi::um::winnt::LANG_ENGLISH,
                winapi::um::winnt::SUBLANG_ENGLISH_US,
            ))
            .set_manifest_file("../../res/manifest.xml");
        match res.compile() {
            Err(e) => {
                write!(std::io::stderr(), "{}", e).unwrap();
                std::process::exit(1);
            }
            Ok(_) => {}
        }
    }
}
