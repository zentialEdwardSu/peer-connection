use std::{
    fmt::Write as _,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use peer_core::{StreamCheckpoint, TransferId, TransferVerifier};
use tempfile::NamedTempFile;

/// A single-writer receive spool for a resumable application transfer.
///
/// Use a trusted private directory, scoped to the authenticated peer or service.
/// A checkpoint becomes resumable only after the file bytes are synchronized.
/// These methods perform blocking filesystem I/O; call them on an I/O worker.
pub struct ResumableFile {
    _lock: File,
    data: File,
    data_path: PathBuf,
    state_path: PathBuf,
    verifier: TransferVerifier,
    cursor_at_offset: bool,
    length: u64,
    digest: [u8; 32],
}

const STATE_SIZE: usize = 8 + 32 + StreamCheckpoint::ENCODED_LEN;

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl ResumableFile {
    /// Opens a transfer with the expected full length and SHA-256, validating the
    /// actual disk prefix before exposing its offset. Uncommitted tails are discarded.
    ///
    /// # Errors
    ///
    /// Fails on concurrent writers, manifest changes, missing/corrupt committed
    /// data, invalid checkpoints, or filesystem errors.
    pub fn open(
        directory: &Path,
        id: TransferId,
        length: u64,
        digest: [u8; 32],
    ) -> io::Result<Self> {
        let mut stem = String::with_capacity(32);
        for byte in id.0 {
            write!(&mut stem, "{byte:02x}").expect("writing a String");
        }
        let base = directory.join(stem);
        let options = || {
            let mut options = OpenOptions::new();
            options.create(true).truncate(false).read(true).write(true);
            options
        };
        let lock = options().open(base.with_extension("lock"))?;
        lock.try_lock()?;
        let data_path = base.with_extension("data");
        let state_path = base.with_extension("checkpoint");
        let mut verifier = TransferVerifier::new(id);
        let mut state_exists = false;
        let checkpoint = match File::open(&state_path) {
            Ok(mut state) => {
                state_exists = true;
                let mut bytes = [0; STATE_SIZE];
                state.read_exact(&mut bytes)?;
                if state.read(&mut [0])? != 0
                    || bytes[..8] != length.to_be_bytes()
                    || bytes[8..40] != digest
                {
                    return Err(invalid("transfer manifest differs from checkpoint"));
                }
                StreamCheckpoint::decode(&bytes[40..]).map_err(invalid)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => verifier.checkpoint(),
            Err(e) => return Err(e),
        };
        if checkpoint.transfer_id() != id || checkpoint.offset() > length {
            return Err(invalid(
                "checkpoint identity or offset differs from manifest",
            ));
        }
        let mut data = options()
            .create(checkpoint.offset() == 0)
            .open(&data_path)?;
        if data.metadata()?.len() < checkpoint.offset() {
            return Err(invalid("committed prefix missing"));
        }
        let mut reader = (&mut data).take(checkpoint.offset());
        let mut buffer = [0; 8192];
        let mut offset = 0;
        loop {
            let n = reader.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            verifier.append(offset, &buffer[..n]).map_err(invalid)?;
            offset += n as u64;
        }
        verifier.verify_checkpoint(checkpoint).map_err(invalid)?;
        data.set_len(offset)?;
        let mut transfer = Self {
            _lock: lock,
            data,
            data_path,
            state_path,
            verifier,
            cursor_at_offset: true,
            length,
            digest,
        };
        if !state_exists {
            transfer.checkpoint()?;
        }
        Ok(transfer)
    }

    /// Returns the verified offset for the next data chunk.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.verifier.offset()
    }

    /// Writes a contiguous chunk; the owner determines checkpoint frequency.
    ///
    /// # Errors
    ///
    /// Rejects an offset mismatch or data beyond the agreed length.
    pub fn append(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.append_with(offset, bytes, Write::write_all)
    }

    fn append_with(
        &mut self,
        offset: u64,
        bytes: &[u8],
        write: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if offset != self.offset() || bytes.len() as u64 > self.length - offset {
            return Err(invalid("chunk outside contiguous transfer extent"));
        }
        if !self.cursor_at_offset {
            self.data.seek(SeekFrom::Start(offset))?;
        }
        // A failed write may have advanced the file cursor without advancing the verifier.
        self.cursor_at_offset = false;
        write(&mut self.data, bytes)?;
        self.verifier.append(offset, bytes).map_err(invalid)?;
        self.cursor_at_offset = true;
        Ok(())
    }

    /// Synchronizes data, then atomically publishes its manifest and checkpoint.
    ///
    /// # Errors
    ///
    /// Returns storage synchronization and replacement errors.
    pub fn checkpoint(&mut self) -> io::Result<StreamCheckpoint> {
        let point = self.verifier.checkpoint();
        self.data.set_len(point.offset())?;
        self.data.sync_all()?;
        let parent = self
            .state_path
            .parent()
            .ok_or_else(|| invalid("missing transfer state directory"))?;
        let mut temp = NamedTempFile::new_in(parent)?;
        temp.write_all(&self.length.to_be_bytes())?;
        temp.write_all(&self.digest)?;
        temp.write_all(&point.encode())?;
        temp.as_file().sync_all()?;
        temp.persist(&self.state_path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(point)
    }

    /// Verifies completion, publishes a final checkpoint and opens the data read-only.
    /// The application owns retention and deletion of the spool.
    ///
    /// # Errors
    ///
    /// Returns an error for a length or digest mismatch, or a storage failure.
    pub fn finish(mut self) -> io::Result<File> {
        self.verifier
            .verify_complete(self.length, self.digest)
            .map_err(invalid)?;
        self.checkpoint()?;
        File::open(&self.data_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_cursor_and_checkpoint_after_partial_write() {
        let dir = tempfile::tempdir().unwrap();
        let id = TransferId([8; 16]);
        let mut hash = TransferVerifier::new(id);
        hash.append(0, b"abcdef").unwrap();
        let open = || ResumableFile::open(dir.path(), id, 6, hash.checkpoint().digest());
        let mut transfer = open().unwrap();
        transfer.append(0, b"ab").unwrap();
        let error = transfer
            .append_with(2, b"XX", |data, bytes| {
                data.write_all(&bytes[..1])?;
                Err(io::Error::other("injected failure after a short write"))
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(transfer.offset(), 2);
        transfer.append(2, b"cd").unwrap();
        transfer.checkpoint().unwrap();
        assert!(
            transfer
                .append_with(4, b"XX", |data, bytes| {
                    data.write_all(&bytes[..1])?;
                    Err(io::Error::other("injected failure after a short write"))
                })
                .is_err()
        );
        assert_eq!(transfer.checkpoint().unwrap().offset(), 4);
        drop(transfer);
        let mut transfer = open().unwrap();
        assert_eq!(transfer.offset(), 4);
        transfer.append(4, b"e").unwrap();
        transfer.append(5, b"f").unwrap();
        let mut data = Vec::new();
        transfer.finish().unwrap().read_to_end(&mut data).unwrap();
        assert_eq!(data, b"abcdef");
    }

    #[test]
    fn restores_only_verified_committed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let id = TransferId([7; 16]);
        let mut hash = TransferVerifier::new(id);
        hash.append(0, b"abcdef").unwrap();
        let digest = hash.checkpoint().digest();
        let open = || ResumableFile::open(dir.path(), id, 6, digest);
        let mut first = open().unwrap();
        assert!(open().is_err());
        first.append(0, b"abc").unwrap();
        first.checkpoint().unwrap();
        first.append(3, b"XX").unwrap();
        drop(first);
        assert!(ResumableFile::open(dir.path(), id, 6, [0; 32]).is_err());
        let mut resumed = open().unwrap();
        assert_eq!(resumed.offset(), 3);
        assert!(resumed.append(2, b"BAD").is_err());
        resumed.append(3, b"def").unwrap();
        let data_path = resumed.data_path.clone();
        let mut verified = Vec::new();
        resumed
            .finish()
            .unwrap()
            .read_to_end(&mut verified)
            .unwrap();
        assert_eq!(verified, b"abcdef");
        std::fs::write(data_path, b"abcdeg").unwrap();
        assert!(open().is_err());
    }
}
