use crate::{catalog, output_file::StagedFile, rule_sync};
use anyhow::Result;
use std::{
    collections::HashMap,
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const FILE: &str = ".sherlock2-latency-ms.json";
const FLUSH_INTERVAL: Duration = Duration::from_secs(5);

pub(crate) struct Timing {
    path: Option<PathBuf>,
    history: HashMap<String, u64>,
    samples: HashMap<String, u64>,
    next_flush: Instant,
}

fn read(path: &Path) -> HashMap<String, u64> {
    catalog::read_limited(path, catalog::MAX_SYNC_CATALOG_BYTES)
        .ok()
        .and_then(|data| serde_json::from_str(&data).ok())
        .unwrap_or_default()
}

impl Timing {
    pub(crate) fn load() -> Self {
        let dedicated_cache =
            env::var_os("SHERLOCK_CACHE_DIR").is_some_and(|path| !path.is_empty());
        let project = if dedicated_cache {
            None
        } else {
            env::current_dir().ok().and_then(|directory| {
                directory
                    .ancestors()
                    .find(|ancestor| {
                        ancestor.join("Cargo.toml").is_file()
                            && ancestor.join("skills/sherlock2/SKILL.md").is_file()
                    })
                    .map(Path::to_path_buf)
            })
        };
        let path = project
            .or_else(rule_sync::cache_dir)
            .map(|directory| directory.join(FILE));
        let history = path.as_deref().map_or_else(HashMap::new, read);
        Self {
            path,
            history,
            samples: HashMap::new(),
            next_flush: Instant::now(),
        }
    }

    pub(crate) fn priority(&self, site: &catalog::Site) -> u64 {
        self.history
            .get(&site.name)
            .copied()
            .unwrap_or(if site.source.is_none() { 750 } else { 1_500 })
    }

    pub(crate) fn record(&mut self, site: &str, elapsed: Duration) {
        if self.path.is_none() {
            return;
        }
        let millis = u64::try_from(elapsed.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self.samples.insert(site.to_owned(), millis);
        if Instant::now() >= self.next_flush {
            let _ = self.flush();
            self.next_flush = Instant::now() + FLUSH_INTERVAL;
        }
    }

    fn flush(&mut self) -> Result<()> {
        let Some(path) = self.path.as_ref().filter(|_| !self.samples.is_empty()) else {
            return Ok(());
        };
        if let Some(directory) = path.parent() {
            fs::create_dir_all(directory)?;
        }
        let lock = fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        if lock.try_lock().is_err() {
            return Ok(());
        }
        let mut history = read(path);
        for (site, sample) in &self.samples {
            history
                .entry(site.clone())
                .and_modify(|average| {
                    *average = ((*average as u128 * 3 + *sample as u128) / 4) as u64;
                })
                .or_insert(*sample);
        }
        let mut staged = StagedFile::new(path.clone())?;
        {
            use std::io::Write;
            let mut writer = std::io::BufWriter::new(staged.file());
            serde_json::to_writer(&mut writer, &history)?;
            writer.flush()?;
        }
        staged.commit()?;
        self.samples.clear();
        Ok(())
    }
}

impl Drop for Timing {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}
