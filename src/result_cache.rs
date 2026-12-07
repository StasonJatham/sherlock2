use crate::{output_file::StagedFile, probe::Finding};
use anyhow::{Context, Result};
use ring::{
    digest::{self, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    fs::{self, File, TryLockError},
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::PathBuf,
    time::{Duration, SystemTime},
};

const TTL: Duration = Duration::from_secs(15 * 60);
const MAX_BYTES: usize = 16 * 1024 * 1024;
const SLOTS: u8 = 32;

pub(crate) struct Cache {
    directory: PathBuf,
    scope: digest::Context,
}

pub(crate) struct Entry {
    path: PathBuf,
    key: String,
}

impl Cache {
    pub(crate) fn new(directory: PathBuf, scope: &[&[u8]]) -> Result<Self> {
        fs::create_dir_all(&directory)?;
        let mut digest = digest::Context::new(&SHA256);
        for value in scope {
            digest.update(&(value.len() as u64).to_le_bytes());
            digest.update(value);
        }
        Ok(Self {
            directory,
            scope: digest,
        })
    }

    pub(crate) fn entry(&self, username: &str) -> Entry {
        let mut scope = self.scope.clone();
        scope.update(username.as_bytes());
        let hash = scope.finish();
        let slot = hash.as_ref().first().copied().unwrap_or_default() % SLOTS;
        let mut key = String::with_capacity(64);
        const HEX: &[u8] = b"0123456789abcdef";
        for byte in hash.as_ref() {
            if let (Some(high), Some(low)) = (
                HEX.get(usize::from(byte >> 4)),
                HEX.get(usize::from(byte & 15)),
            ) {
                key.push(char::from(*high));
                key.push(char::from(*low));
            }
        }
        Entry {
            path: self.directory.join(format!("{slot}.jsonl")),
            key,
        }
    }
}

pub(crate) struct Hit {
    file: File,
    pub(crate) generation: Option<[u8; 16]>,
}

impl Entry {
    pub(crate) fn read(&self) -> Result<Option<Hit>> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        if metadata.len() > MAX_BYTES as u64
            || SystemTime::now()
                .duration_since(metadata.modified()?)
                .map_or(true, |age| age >= TTL)
        {
            return Ok(None);
        }
        let mut header = [0; 65];
        if file.read_exact(&mut header).is_err() {
            return Ok(None);
        }
        let generation = if header.strip_suffix(b"\n") == Some(self.key.as_bytes()) {
            None
        } else if header.strip_suffix(b":") == Some(self.key.as_bytes()) {
            let mut generation = [0; 16];
            if file.read_exact(&mut generation).is_err() {
                return Ok(None);
            }
            Some(generation)
        } else {
            return Ok(None);
        };
        Ok(Some(Hit { file, generation }))
    }

    pub(crate) fn visit(hit: Hit, mut emit: impl FnMut(&Finding<'_>) -> Result<()>) -> Result<()> {
        let mut reader = BufReader::new(hit.file);
        let mut line = String::new();
        while reader.read_line(&mut line)? != 0 {
            emit(&serde_json::from_str::<Finding<'_>>(&line)?)?;
            line.clear();
        }
        Ok(())
    }

    pub(crate) async fn lock(&self) -> Result<File> {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.path.with_extension("lock"))
            .context("opening result cache lock")?;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
        }
    }

    pub(crate) fn stage(&self) -> Result<Writer> {
        let mut file = BufWriter::new(StagedFile::new(self.path.clone())?);
        let mut generation = [0; 16];
        SystemRandom::new()
            .fill(&mut generation)
            .map_err(|_| anyhow::anyhow!("could not generate result cache identifier"))?;
        write!(file, "{}:", self.key)?;
        file.write_all(&generation)?;
        Ok(Writer {
            file,
            line: Vec::new(),
            remaining: MAX_BYTES - 65 - generation.len(),
        })
    }
}

pub(crate) struct Writer {
    file: BufWriter<StagedFile>,
    line: Vec<u8>,
    remaining: usize,
}

impl Writer {
    pub(crate) fn record(&mut self, finding: &Finding<'_>) -> Result<()> {
        self.line.clear();
        serde_json::to_writer(&mut self.line, finding)?;
        self.line.push(b'\n');
        self.remaining = self
            .remaining
            .checked_sub(self.line.len())
            .context("result exceeds cache size limit")?;
        self.file.write_all(&self.line)?;
        Ok(())
    }

    pub(crate) fn commit(mut self) -> Result<()> {
        self.file.flush()?;
        self.file.into_parts().0.commit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_generation_changes_on_atomic_replacement_and_reads_legacy_files() {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::new(directory.path().to_owned(), &[b"fixture"]).unwrap();
        let entry = cache.entry("example");

        fs::write(&entry.path, format!("{}\n", entry.key)).unwrap();
        assert_eq!(entry.read().unwrap().unwrap().generation, None);

        entry.stage().unwrap().commit().unwrap();
        let first = entry.read().unwrap().unwrap().generation.unwrap();
        assert_eq!(entry.read().unwrap().unwrap().generation, Some(first));

        entry.stage().unwrap().commit().unwrap();
        assert_ne!(entry.read().unwrap().unwrap().generation, Some(first));
    }
}
