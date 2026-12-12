use std::{io, path::Path};

use peer_platform::{BleDriver, BleGeneration};
use peer_runtime::bootstrap::diagnostic::{Mode, Mtu, Secrets, central_round};

pub(crate) struct Session {
    pub(crate) first_generation: BleGeneration,
    pub(crate) mode: Mode,
    pub(crate) mtu: Mtu,
    pub(crate) rounds: u8,
}

impl Session {
    pub(crate) fn run(
        &self,
        driver: &dyn BleDriver,
        files_directory: &Path,
        cancelled: &dyn Fn() -> bool,
        mut progress: impl FnMut(String) -> io::Result<()>,
    ) -> io::Result<()> {
        let mode_name = match self.mode {
            Mode::Pair => "pair",
            Mode::Resume => "resume",
        };
        let rounds = self.rounds;
        let secret_file = files_directory.join("b4_secret.txt");
        let mut completed = 0;
        let mut passed = 0;
        let outcome = (|| {
            let Ok(mut secrets) = Secrets::read(&secret_file, self.mode, rounds) else {
                let reason = "missing or invalid filesDir/b4_secret.txt";
                if !cancelled() {
                    progress(format!("setup=fail mode={mode_name} reason={reason}"))?;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            };
            for round in 1..=rounds {
                let generation = BleGeneration(self.first_generation.0 + u64::from(round - 1));
                let result =
                    central_round(driver, generation, &mut secrets, round, self.mtu, cancelled);
                if cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "BLE bootstrap cancelled",
                    ));
                }
                completed += 1;
                match result {
                    Ok(line) => {
                        passed += 1;
                        progress(line)?;
                    }
                    Err(error) => {
                        // The shared diagnostic formats stage-specific, redacted telemetry.
                        progress(error.to_string())?;
                        return Err(io::Error::other("BLE bootstrap round failed"));
                    }
                }
            }
            Ok(())
        })();
        if !cancelled() {
            progress(format!(
                "summary completed={completed} passed={passed} requested={rounds} mode={mode_name}"
            ))?;
        }
        outcome
    }
}
