use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[derive(Default)]
pub(crate) struct Destinations(HashSet<PathBuf>);

impl Destinations {
    pub(crate) fn claim(&mut self, path: &Path) -> Result<PathBuf> {
        let name = path.file_name().context("expected a report filename")?;
        let path = parent(path)
            .canonicalize()
            .with_context(|| format!("resolving report directory for {}", path.display()))?
            .join(name);
        let key = if cfg!(any(target_os = "macos", windows)) {
            PathBuf::from(path.to_string_lossy().to_lowercase())
        } else {
            path.clone()
        };
        ensure!(
            self.0.insert(key),
            "reports share a destination: {}",
            path.display()
        );
        Ok(path)
    }
}

pub(crate) struct StagedFile {
    temporary: NamedTempFile,
    destination: PathBuf,
}

impl StagedFile {
    pub(crate) fn new(destination: PathBuf) -> Result<Self> {
        let temporary = NamedTempFile::new_in(parent(&destination))
            .with_context(|| format!("staging {}", destination.display()))?;
        Ok(Self {
            temporary,
            destination,
        })
    }

    pub(crate) fn file(&mut self) -> &mut File {
        self.temporary.as_file_mut()
    }

    pub(crate) fn commit(self) -> Result<()> {
        self.temporary
            .persist(&self.destination)
            .map_err(|error| error.error)
            .with_context(|| format!("saving {}", self.destination.display()))?;
        Ok(())
    }
}

impl Write for StagedFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn discarded_report_preserves_the_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("report.txt");
        fs::write(&destination, "previous report").unwrap();

        let mut staged = StagedFile::new(destination.clone()).unwrap();
        staged.write_all(b"incomplete report").unwrap();
        drop(staged);

        assert_eq!(fs::read_to_string(destination).unwrap(), "previous report");
    }

    #[test]
    fn overlapping_report_paths_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("child");
        fs::create_dir(&child).unwrap();
        let mut destinations = Destinations::default();
        destinations.claim(&dir.path().join("report.xlsx")).unwrap();

        assert!(destinations.claim(&child.join("../report.xlsx")).is_err());
    }
}
