#[cfg(target_os = "linux")]
mod app;
#[cfg(target_os = "linux")]
mod documents;
#[cfg(target_os = "linux")]
mod ipc;
#[cfg(target_os = "linux")]
mod uplink;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match app::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Kindle transfer agent exited: {}", error.kind());
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("peer-demo-kindle requires Linux");
    std::process::ExitCode::FAILURE
}
