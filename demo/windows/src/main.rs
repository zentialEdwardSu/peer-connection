#[cfg(windows)]
mod app;
#[cfg(any(windows, test))]
mod args;
#[cfg(windows)]
mod console;
#[cfg(windows)]
mod discovery;
#[cfg(windows)]
mod network;
#[cfg(any(windows, test))]
mod presentation;
#[cfg(windows)]
mod shell;
#[cfg(windows)]
mod state;

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    {
        app::run()
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "peer-demo is a Windows CLI. Build the Kindle agent or Android app for those devices."
        );
        std::process::ExitCode::from(3)
    }
}
