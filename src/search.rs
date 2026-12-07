use crate::{
    catalog::Site,
    probe::{self, Finding, Lookup},
    result_cache::{Cache, Entry},
};
use anyhow::Result;
use futures_util::{StreamExt, stream::FuturesUnordered};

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
        let mut sites = self.sites.iter();
        let mut results = FuturesUnordered::new();
        for site in sites.by_ref().take(self.jobs) {
            results.push(probe::check(username, site, &self.lookup));
        }
        while let Some(finding) = results.next().await {
            if let Some(site) = sites.next() {
                results.push(probe::check(username, site, &self.lookup));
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
