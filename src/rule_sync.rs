use crate::bounded::Bytes;
use crate::catalog::{self, MAX_CATALOG_BYTES, MAX_EXCLUSIONS_BYTES, MAX_SYNC_CATALOG_BYTES};
use crate::catalog_import::{self, ImportCount};
use anyhow::{Context, Result, ensure};
use reqwest::{Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    fs::{File, TryLockError},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use tempfile::NamedTempFile;

const CATALOG_URL: &str = "https://raw.githubusercontent.com/sherlock-project/sherlock/refs/heads/master/sherlock_project/resources/data.json";
const EXCLUSIONS_URL: &str = "https://raw.githubusercontent.com/sherlock-project/sherlock/refs/heads/exclusions/false_positive_exclusions.txt";
const MAIGRET_URL: &str =
    "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json";
const WMN_URL: &str =
    "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json";
const SOCIAL_URL: &str =
    "https://raw.githubusercontent.com/qeeqbox/social-analyzer/main/data/sites.json";
const MAX_EXTERNAL_CATALOG_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHE_BYTES: usize = 2 * (MAX_SYNC_CATALOG_BYTES + MAX_EXCLUSIONS_BYTES) + 4096;
const REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const RETRY_INTERVAL: Duration = Duration::from_secs(15 * 60);

#[derive(Deserialize, Serialize)]
pub(crate) struct Snapshot {
    pub(crate) catalog: String,
    pub(crate) exclusions: String,
    #[serde(default)]
    pub(crate) imports: Vec<ImportCount>,
}

pub(crate) fn cache_dir() -> Option<PathBuf> {
    if let Some(directory) = env::var_os("SHERLOCK_CACHE_DIR").filter(|p| !p.is_empty()) {
        return Some(directory.into());
    }
    if cfg!(target_os = "windows") {
        return env::var_os("LOCALAPPDATA")
            .map(|directory| PathBuf::from(directory).join("sherlock"));
    }
    if let Some(directory) = env::var_os("XDG_CACHE_HOME").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(directory).join("sherlock"));
    }
    let home = PathBuf::from(env::var_os("HOME")?);
    let base = if cfg!(target_os = "macos") {
        "Library/Caches"
    } else {
        ".cache"
    };
    Some(home.join(base).join("sherlock"))
}

fn fresh(path: &Path, interval: Duration) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age < interval)
}

pub(crate) async fn download(client: &Client, url: &str, max_bytes: usize) -> Result<String> {
    let mut response = client.get(url).send().await?.error_for_status()?;
    let mut data = Bytes::new(max_bytes);
    while let Some(chunk) = response.chunk().await? {
        data.write_all(&chunk).with_context(|| {
            format!("could not buffer upstream rules (limit: {max_bytes} bytes)")
        })?;
    }
    String::from_utf8(data.into_vec()).context("upstream rules are not UTF-8")
}

pub(crate) async fn load_catalog(value: &str, client: &Client) -> Result<String> {
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        let number = value
            .parse::<u64>()
            .context("invalid upstream pull request number")?;
        ensure!(number > 0, "upstream pull request number must be positive");
        #[derive(Deserialize)]
        struct PullRequest {
            head: PullHead,
        }

        #[derive(Deserialize)]
        struct PullHead {
            sha: String,
        }

        let pr: PullRequest = serde_json::from_str(
            &download(
                client,
                &format!("https://api.github.com/repos/sherlock-project/sherlock/pulls/{number}"),
                MAX_CATALOG_BYTES,
            )
            .await?,
        )
        .context("invalid upstream pull request response")?;
        ensure!(
            pr.head.sha.len() == 40 && pr.head.sha.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid upstream pull request commit"
        );
        let url = format!(
            "https://raw.githubusercontent.com/sherlock-project/sherlock/{}/sherlock_project/resources/data.json",
            pr.head.sha
        );
        return download(client, &url, MAX_CATALOG_BYTES).await;
    }
    if value
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || value
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        let url = url::Url::parse(value)?;
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "catalog URLs must not contain credentials"
        );
        return download(client, url.as_str(), MAX_CATALOG_BYTES).await;
    }
    catalog::read_limited(Path::new(value), MAX_CATALOG_BYTES)
}

fn store(directory: &Path, path: &Path, snapshot: &Snapshot) -> Result<()> {
    let mut temporary = NamedTempFile::new_in(directory)?;
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, temporary.as_file_mut());
        serde_json::to_writer(&mut writer, snapshot)?;
        writer.flush()?;
    }
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub(crate) async fn load(
    refresh: bool,
    force: bool,
    resolver: Option<&std::sync::Arc<crate::dns::Doh>>,
) -> Result<Option<Snapshot>> {
    let Some(directory) = cache_dir() else {
        ensure!(!force, "no cache directory; set SHERLOCK_CACHE_DIR");
        return Ok(None);
    };
    let path = directory.join("rules.json");
    let read = || {
        catalog::read_limited(&path, MAX_CACHE_BYTES)
            .ok()
            .and_then(|data| serde_json::from_str::<Snapshot>(&data).ok())
    };
    let mut cached = read();
    let attempt = directory.join("refresh-attempt");
    let can_reuse = |snapshot: Option<&Snapshot>| {
        snapshot.is_some_and(|snapshot| !snapshot.imports.is_empty())
            && fresh(&path, REFRESH_INTERVAL)
    };
    if !force && (!refresh || can_reuse(cached.as_ref()) || fresh(&attempt, RETRY_INTERVAL)) {
        return Ok(cached);
    }
    let result = async {
        fs::create_dir_all(&directory)?;
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("refresh.lock"))?;
        let _lock = loop {
            match lock.try_lock() {
                Ok(()) => break lock,
                Err(TryLockError::WouldBlock) if !force => return Ok(None),
                Err(TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
        };
        if !force && fresh(&attempt, RETRY_INTERVAL) {
            cached = read();
            return Ok(None);
        }
        fs::write(attempt, [])?;
        let client = crate::dns::configure(
            Client::builder()
                .user_agent(concat!("sherlock-rust/", env!("CARGO_PKG_VERSION")))
                .timeout(Duration::from_secs(4))
                .redirect(Policy::none()),
            resolver,
        )
        .build()?;
        let (sherlock, maigret, wmn, social) = tokio::try_join!(
            download(&client, CATALOG_URL, MAX_CATALOG_BYTES),
            download(&client, MAIGRET_URL, MAX_EXTERNAL_CATALOG_BYTES),
            download(&client, WMN_URL, MAX_EXTERNAL_CATALOG_BYTES),
            download(&client, SOCIAL_URL, MAX_EXTERNAL_CATALOG_BYTES),
        )?;
        let exclusions = download(&client, EXCLUSIONS_URL, MAX_EXCLUSIONS_BYTES).await?;
        catalog::load(&sherlock, &exclusions, &[])
            .context("upstream Sherlock rule validation failed")?;
        let (catalog, imports) = catalog_import::merge(&sherlock, &maigret, &wmn, &social)?;
        let snapshot = Snapshot {
            catalog,
            exclusions,
            imports,
        };
        catalog::load_synced(&snapshot.catalog, &snapshot.exclusions, &[])
            .context("merged rule validation failed")?;
        store(&directory, &path, &snapshot)?;
        Ok::<_, anyhow::Error>(Some(snapshot))
    }
    .await;
    match result {
        Ok(snapshot) => Ok(snapshot.or(cached)),
        Err(error) if force => Err(error),
        Err(error) => {
            eprintln!("using existing rules; upstream refresh failed: {error:#}");
            Ok(cached)
        }
    }
}
