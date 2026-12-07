use crate::{
    catalog::Site,
    probe::{self, Finding, Lookup},
    result_cache::{Cache, Entry},
    timing::Timing,
};
use anyhow::Result;
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{future::pending, time::Duration};
use tokio::time::{Instant, sleep_until};

const SLOW_AFTER: Duration = Duration::from_secs(2);
const DEFAULT_FOREGROUND: usize = 12;
const MAX_BACKGROUND: usize = 10;
pub(crate) const DEFAULT_JOBS: u32 = (DEFAULT_FOREGROUND + MAX_BACKGROUND) as u32;

struct Active {
    index: usize,
    started: Instant,
    background: bool,
}

async fn check_site<'a>(
    index: usize,
    username: &'a str,
    site: &'a Site,
    lookup: &Lookup,
) -> (usize, Finding<'a>) {
    (index, probe::check(username, site, lookup).await)
}

pub(crate) struct Search {
    pub(crate) sites: Vec<Site>,
    pub(crate) lookup: Lookup,
    pub(crate) jobs: usize,
}

impl Search {
    pub(crate) async fn run<'a>(
        &'a self,
        username: &'a str,
        cache: Option<&Cache>,
        cache_required: bool,
        mut update_background: impl FnMut(usize),
        mut emit: impl FnMut(&Finding<'_>) -> Result<()>,
    ) -> Result<()> {
        let entry = cache.map(|cache| cache.entry(username));
        let mut lock = None;
        let mut writer = None;
        if let Some(entry) = &entry {
            let prepare = async {
                if let Some(reader) = entry.read()? {
                    return Ok(Some(reader));
                }
                lock = Some(entry.lock().await?);
                if let Some(reader) = entry.read()? {
                    return Ok(Some(reader));
                }
                writer = Some(entry.stage()?);
                Ok::<_, anyhow::Error>(None)
            };
            match prepare.await {
                Ok(Some(reader)) => return Entry::visit(reader, emit),
                Ok(None) => {}
                Err(error) if cache_required => return Err(error),
                Err(error) => eprintln!("result cache unavailable: {error:#}"),
            }
        }
        let mut timing = Timing::load();
        let mut queue: Vec<_> = self.sites.iter().enumerate().collect();
        queue.sort_by_cached_key(|(_, site)| timing.priority(site));
        let mut queue = queue.into_iter().peekable();
        let reserve = MAX_BACKGROUND.min(self.jobs.saturating_sub(DEFAULT_FOREGROUND));
        let foreground = self.jobs - reserve;
        let mut active = Vec::<Active>::with_capacity(self.jobs);
        let mut results = FuturesUnordered::new();
        loop {
            let now = Instant::now();
            let mut background = active.iter().filter(|job| job.background).count();
            if queue.peek().is_some() {
                for job in &mut active {
                    if background == reserve {
                        break;
                    }
                    if !job.background && now.duration_since(job.started) >= SLOW_AFTER {
                        job.background = true;
                        background += 1;
                    }
                }
            }
            update_background(background);
            while active.len() - background < foreground {
                let Some((index, site)) = queue.next() else {
                    break;
                };
                active.push(Active {
                    index,
                    started: Instant::now(),
                    background: false,
                });
                results.push(check_site(index, username, site, &self.lookup));
            }
            if active.is_empty() {
                break;
            }
            let promotion = if background < reserve && queue.peek().is_some() {
                active
                    .iter()
                    .filter(|job| !job.background)
                    .map(|job| job.started + SLOW_AFTER)
                    .min()
            } else {
                None
            };
            let (index, finding) = tokio::select! {
                result = results.next() => result.ok_or_else(|| anyhow::anyhow!("active lookups are missing"))?,
                _ = async {
                    match promotion {
                        Some(deadline) => sleep_until(deadline).await,
                        None => pending().await,
                    }
                } => continue,
            };
            let position = active
                .iter()
                .position(|job| job.index == index)
                .ok_or_else(|| anyhow::anyhow!("completed lookup is missing from queue"))?;
            let job = active.swap_remove(position);
            if finding.verdict != probe::Verdict::Skipped {
                timing.record(&finding.site, job.started.elapsed());
            }
            if let Some(file) = &mut writer
                && let Err(error) = file.record(&finding)
            {
                if cache_required {
                    return Err(error);
                }
                eprintln!("could not cache lookup: {error:#}");
                writer = None;
            }
            emit(&finding)?;
        }
        if let Some(writer) = writer
            && let Err(error) = writer.commit()
        {
            if cache_required {
                return Err(error);
            }
            eprintln!("could not cache lookup: {error:#}");
        }
        Ok(())
    }
}
