use std::{cell::Cell, io, path::Path};

use peer_platform::{BleDriver, BleGeneration, BleRole};
use peer_runtime::bootstrap::diagnostic::{Mode, Mtu, Secrets, central_round, peripheral};

#[cfg(test)]
mod tests;

pub(crate) struct Session {
    pub(crate) first_generation: BleGeneration,
    pub(crate) role: BleRole,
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
        let secret_file = files_directory.join("b4_secret.txt");
        let Ok(mut secrets) = Secrets::read(&secret_file, self.mode, self.rounds) else {
            let mode = self.mode_name();
            let reason = "missing or invalid filesDir/b4_secret.txt";
            if !cancelled() {
                progress(format!("setup=fail mode={mode} reason={reason}"))?;
                progress(format!(
                    "summary completed=0 passed=0 requested={} mode={mode}",
                    self.rounds,
                ))?;
            }
            return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
        };

        match self.role {
            BleRole::Central => self.run_central(driver, &mut secrets, cancelled, progress),
            BleRole::Peripheral => self.run_peripheral(driver, &mut secrets, cancelled, progress),
        }
    }

    fn mode_name(&self) -> &'static str {
        match self.mode {
            Mode::Pair => "pair",
            Mode::Resume => "resume",
        }
    }

    fn run_central(
        &self,
        driver: &dyn BleDriver,
        secrets: &mut Secrets,
        cancelled: &dyn Fn() -> bool,
        mut progress: impl FnMut(String) -> io::Result<()>,
    ) -> io::Result<()> {
        let mode_name = self.mode_name();
        let rounds = self.rounds;
        let mut completed = 0;
        let mut passed = 0;
        let outcome = (|| {
            for round in 1..=rounds {
                let generation = BleGeneration(self.first_generation.0 + u64::from(round - 1));
                let result = central_round(driver, generation, secrets, round, self.mtu, cancelled);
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

    fn run_peripheral(
        &self,
        driver: &dyn BleDriver,
        secrets: &mut Secrets,
        cancelled: &dyn Fn() -> bool,
        mut progress: impl FnMut(String) -> io::Result<()>,
    ) -> io::Result<()> {
        let progress_failed = Cell::new(false);
        let cancelled = || progress_failed.get() || cancelled();
        let mut progress_error = None;
        let result = peripheral(
            driver,
            self.first_generation,
            secrets,
            self.mtu,
            &cancelled,
            &mut |line| {
                if !cancelled()
                    && let Err(error) = progress(line.to_owned())
                {
                    progress_error = Some(error);
                    progress_failed.set(true);
                }
            },
        );
        // The shared responder owns link cleanup and stops advertising before it returns.
        progress_error.map_or(result, Err)
    }
}
