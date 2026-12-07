use crate::{
    catalog::{RequestMethod, Site, Transport},
    probe::{self, Finding, Lookup},
    result_cache::{Cache, Entry},
    timing::Timing,
};
use anyhow::Result;
use futures_util::{
    StreamExt,
    future::{AbortHandle, AbortRegistration, Abortable},
    stream::FuturesUnordered,
};
use std::{
    collections::VecDeque,
    future::pending,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, sleep_until};

const SLOW_AFTER: Duration = Duration::from_secs(2);
const RETRY_POLL: Duration = Duration::from_millis(200);
const DEFAULT_FOREGROUND: usize = 12;
const MAX_BACKGROUND: usize = 10;
pub(crate) const DEFAULT_JOBS: u32 = (DEFAULT_FOREGROUND + MAX_BACKGROUND) as u32;

struct Deferrable {
    abort: AbortHandle,
    headers_received: Arc<AtomicBool>,
}

enum Lane {
    Regular(Option<Deferrable>),
    Background,
    Parking,
}

struct Active {
    index: usize,
    started: Instant,
    lane: Lane,
}

fn can_defer(site: &Site) -> bool {
    !site.browser
        && site.transport == Transport::Http
        && matches!(
            site.method,
            None | Some(RequestMethod::Get | RequestMethod::Head)
        )
        && site.payload.is_none()
        && site.request_form.is_none()
}

async fn check_site<'a>(
    index: usize,
    username: &'a str,
    site: &'a Site,
    lookup: &Lookup,
    retry: Option<(AbortRegistration, Arc<AtomicBool>)>,
) -> (usize, Option<Finding<'a>>) {
    let result = if let Some((registration, headers_received)) = retry {
        Abortable::new(
            probe::check(username, site, lookup, Some(&headers_received)),
            registration,
        )
        .await
        .ok()
    } else {
        Some(probe::check(username, site, lookup, None).await)
    };
    (index, result)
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
        mut update_background: impl FnMut(usize, usize),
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
        let mut deferred = VecDeque::new();
        let mut results = FuturesUnordered::new();
        loop {
            let now = Instant::now();
            let mut background = active
                .iter()
                .filter(|job| matches!(job.lane, Lane::Background))
                .count();
            let parking = active
                .iter()
                .filter(|job| matches!(job.lane, Lane::Parking))
                .count();
            let mut retry_slots = reserve.saturating_sub(deferred.len() + parking);
            let open = foreground.saturating_sub(active.len() - background - parking);
            let mut needed = queue.len().saturating_sub(open);
            for job in &mut active {
                if needed == 0 {
                    break;
                }
                if now.duration_since(job.started) < SLOW_AFTER {
                    continue;
                }
                if let Lane::Regular(abort) = &job.lane {
                    if background < reserve {
                        job.lane = Lane::Background;
                        background += 1;
                    } else if let Some(retry) = abort
                        && retry_slots > 0
                        && retry.headers_received.load(Ordering::Relaxed)
                    {
                        retry.abort.abort();
                        job.lane = Lane::Parking;
                        retry_slots -= 1;
                    } else {
                        continue;
                    }
                    needed -= 1;
                }
            }
            while background < reserve {
                let Some((index, site)) = deferred.pop_front() else {
                    break;
                };
                active.push(Active {
                    index,
                    started: Instant::now(),
                    lane: Lane::Background,
                });
                results.push(check_site(index, username, site, &self.lookup, None));
                background += 1;
            }
            update_background(background, deferred.len());
            while active.len() - background < foreground {
                let Some((index, site)) = queue.next() else {
                    break;
                };
                let (abort, retry) = if reserve > 0 && can_defer(site) {
                    let (abort, registration) = AbortHandle::new_pair();
                    let headers_received = Arc::new(AtomicBool::new(false));
                    (
                        Some(Deferrable {
                            abort,
                            headers_received: Arc::clone(&headers_received),
                        }),
                        Some((registration, headers_received)),
                    )
                } else {
                    (None, None)
                };
                active.push(Active {
                    index,
                    started: Instant::now(),
                    lane: Lane::Regular(abort),
                });
                results.push(check_site(index, username, site, &self.lookup, retry));
            }
            if active.is_empty() {
                break;
            }
            let promotion = if queue.peek().is_some() {
                active
                    .iter()
                    .filter_map(|job| match &job.lane {
                        Lane::Regular(_) if background < reserve => Some(job.started + SLOW_AFTER),
                        Lane::Regular(Some(_)) if retry_slots > 0 => {
                            Some((job.started + SLOW_AFTER).max(now + RETRY_POLL))
                        }
                        _ => None,
                    })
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
            let Some(finding) = finding else {
                let site = self
                    .sites
                    .get(index)
                    .ok_or_else(|| anyhow::anyhow!("deferred site is missing"))?;
                deferred.push_back((index, site));
                continue;
            };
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
