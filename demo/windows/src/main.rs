#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#[cfg(windows)]
mod app;
#[cfg(any(windows, test))]
mod args;
#[cfg(windows)]
mod automatic;
#[cfg(windows)]
mod console;
#[cfg(windows)]
mod discovery;
#[cfg(windows)]
mod gui;
#[cfg(windows)]
mod network;
#[cfg(any(windows, test))]
mod presentation;
#[cfg(windows)]
mod settings;
#[cfg(windows)]
mod shell;
#[cfg(windows)]
mod state;

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    {
        if std::env::args_os().len() == 1 {
            gui::run()
        } else {
            console::attach_parent();
            app::run()
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "peer-demo is a Windows CLI. Build the Kindle agent or Android app for those devices."
        );
        std::process::ExitCode::from(3)
    }
}
