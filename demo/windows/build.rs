use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=mercury.rc");
    println!("cargo:rerun-if-changed=src/mercury.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let rc = env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .and_then(|folder| {
            let mut entries: Vec<_> = std::fs::read_dir(folder.join("Windows Kits/10/bin"))
                .ok()?
                .filter_map(Result::ok)
                .collect();
            entries.sort_by_key(|entry| entry.file_name());
            entries.into_iter().rev().find_map(|entry| {
                let path = entry.path().join("x64/rc.exe");
                path.is_file().then_some(path)
            })
        })
        .unwrap_or_else(|| PathBuf::from("rc.exe"));
    let output =
        PathBuf::from(env::var_os("OUT_DIR").expect("resource output")).join("mercury.res");
    let status = Command::new(rc)
        .arg("/nologo")
        .arg("/fo")
        .arg(&output)
        .arg("mercury.rc")
        .status()
        .expect("Windows SDK resource compiler is required");
    assert!(status.success(), "Mercury icon could not be compiled");
    println!("cargo:rustc-link-arg={}", output.display());
}
