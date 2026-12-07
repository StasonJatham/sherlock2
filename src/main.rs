#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

mod api;
mod bounded;
mod catalog;
mod catalog_import;
mod dns;
mod legacy;
mod output_file;
mod probe;
mod progress;
mod report;
mod result_cache;
mod rule_sync;
mod search;
mod timing;

use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use output_file::StagedFile;
use probe::Verdict;
use report::Report;
use reqwest::{Client, Proxy, redirect::Policy};
use std::{
    collections::HashSet,
    ffi::OsString,
    io::{self, BufWriter, IsTerminal, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Csv,
}

#[derive(Parser)]
#[command(
    name = "sherlock2",
    version,
    about = "Check public profile URLs across Sherlock's site catalog"
)]
struct Args {
    #[arg(value_name = "USERNAME", required_unless_present_any = ["list_sites", "sync_rules", "http"])]
    usernames: Vec<String>,
    #[arg(long, num_args = 0..=1, default_missing_value = "8080", value_name = "PORT",
        conflicts_with_all = ["usernames", "list_sites", "sync_rules", "no_cache", "dump_response", "browse", "output", "folderoutput", "txt", "csv", "xlsx", "pipe"],
        help = "Serve the local HTTP API, default port 8080")]
    http: Option<u16>,
    #[arg(
        long,
        help = "Run a fresh CLI lookup without reading or writing cached results"
    )]
    no_cache: bool,
    #[arg(long, help = "Check only this site; repeat to select multiple sites")]
    site: Vec<String>,
    #[arg(
        long,
        conflicts_with = "usernames",
        help = "List selected sites without profile requests"
    )]
    list_sites: bool,
    #[arg(
        long,
        conflicts_with = "json_source",
        help = "Load a local Sherlock site catalog"
    )]
    site_data: Option<PathBuf>,
    #[arg(
        short = 'j',
        long = "json",
        value_name = "FILE_URL_OR_PR",
        help = "Load a Sherlock site catalog from a file, URL, or pull request number"
    )]
    json_source: Option<String>,
    #[arg(
        long,
        conflicts_with = "sync_rules",
        help = "Use cached or bundled rules without refreshing"
    )]
    offline: bool,
    #[arg(short = 'l', long, help = "Use the bundled site catalog")]
    local: bool,
    #[arg(long, conflicts_with_all = ["usernames", "site", "list_sites", "site_data", "json_source", "local"], help = "Fetch and validate the latest upstream rules now")]
    sync_rules: bool,
    #[arg(
        short = 'v',
        visible_short_alias = 'd',
        long,
        visible_alias = "debug",
        help = "Show response timing and HTTP status"
    )]
    verbose: bool,
    #[arg(
        short,
        long,
        value_name = "PROXY_URL",
        help = "Use an HTTP, HTTPS, or SOCKS proxy for profile checks"
    )]
    proxy: Option<String>,
    #[arg(
        long,
        default_value = "username",
        help = "Search Maigret identifiers such as orcid, gaia_id, or steam_id"
    )]
    id_type: String,
    #[arg(
        long,
        value_name = "SOCKS5H_URL",
        help = "Route Tor rules through a remote-DNS SOCKS5 proxy"
    )]
    tor_proxy: Option<String>,
    #[arg(
        long,
        value_name = "HTTP_PROXY_URL",
        help = "Route I2P rules through an HTTP proxy"
    )]
    i2p_proxy: Option<String>,
    #[arg(
        long,
        value_name = "CHROMIUM_PATH",
        help = "Render browser-only rules with a local Chromium executable"
    )]
    browser: Option<PathBuf>,
    #[arg(long, help = "Dump bounded HTTP responses for debugging")]
    dump_response: bool,
    #[arg(long, help = "Disable terminal colors")]
    no_color: bool,
    #[arg(
        short,
        long,
        help = "Open candidate profile URLs in the default browser"
    )]
    browse: bool,
    #[arg(long, help = "Include adult sites, including with --upstream-defaults")]
    nsfw: bool,
    #[arg(
        long,
        help = "Include rules flagged as unreliable or disabled by their source"
    )]
    ignore_exclusions: bool,
    #[arg(long, help = "Use upstream's default site filtering")]
    upstream_defaults: bool,
    #[arg(
        long,
        value_name = "HTTPS_URL",
        help = "Use an IP-address DNS-over-HTTPS JSON endpoint instead of the system resolver"
    )]
    dns_over_https: Option<url::Url>,
    #[arg(long, default_value = "15", value_parser = parse_timeout, help = "Request timeout in seconds, including fractional seconds")]
    timeout: Duration,
    #[arg(long, default_value_t = search::DEFAULT_JOBS, value_parser = clap::value_parser!(u32).range(1..=100), help = "Maximum concurrent requests")]
    jobs: u32,
    #[arg(long, value_enum, default_value = "text", help = "Report format")]
    format: Format,
    #[arg(
        short,
        long,
        conflicts_with = "folderoutput",
        help = "Write the report to this file"
    )]
    output: Option<PathBuf>,
    #[arg(
        long,
        help = "Write per-username TXT and CSV reports to this directory (alias: -fo)"
    )]
    folderoutput: Option<PathBuf>,
    #[arg(long, help = "Write a TXT report per username")]
    txt: bool,
    #[arg(long, help = "Write a Sherlock-compatible CSV report per username")]
    csv: bool,
    #[arg(long, help = "Write an XLSX report per username")]
    xlsx: bool,
    #[arg(long, help = "Include all verdicts in the report")]
    print_all: bool,
    #[arg(long, help = "Only report candidate matches")]
    print_found: bool,
    #[arg(long, conflicts_with_all = ["output", "print_all", "dump_response"], help = "Stream only profile URLs to stdout")]
    pipe: bool,
}

fn usernames(inputs: &[String]) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for input in inputs {
        ensure!(
            !input.is_empty() && input.len() <= 128 && !input.chars().any(char::is_control),
            "usernames must contain 1–128 UTF-8 bytes and no control characters"
        );
        let variants = if input.contains("{?}") {
            ['_', '-', '.']
                .map(|c| input.replace("{?}", &c.to_string()))
                .to_vec()
        } else {
            vec![input.clone()]
        };
        for name in variants {
            ensure!(
                !matches!(name.as_str(), "." | ".."),
                "invalid username {name:?}"
            );
            if seen.insert(name.clone()) {
                names.push(name);
            }
        }
    }
    Ok(names)
}

fn parse_timeout(value: &str) -> Result<Duration, String> {
    let seconds = value.parse::<f64>().map_err(|error| error.to_string())?;
    let timeout = Duration::try_from_secs_f64(seconds).map_err(|error| error.to_string())?;
    if timeout.is_zero() || std::time::Instant::now().checked_add(timeout).is_none() {
        return Err("timeout must be a positive, representable duration".into());
    }
    Ok(timeout)
}

fn client(
    timeout: Duration,
    redirects: Policy,
    proxy: Option<&str>,
    resolver: Option<&Arc<dns::Doh>>,
) -> Result<Client> {
    let mut builder = Client::builder()
        .user_agent(concat!("sherlock-rust/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .connect_timeout(timeout.min(dns::CONNECT_BUDGET))
        .redirect(redirects)
        .no_proxy();
    if let Some(proxy) = proxy {
        builder = builder.proxy(Proxy::all(proxy).map_err(reqwest::Error::without_url)?);
    }
    Ok(dns::configure(builder, resolver).build()?)
}

fn network_proxy(
    timeout: Duration,
    proxy: Option<&str>,
    schemes: &[&str],
    resolver: Option<&Arc<dns::Doh>>,
) -> Result<Option<Client>> {
    proxy
        .map(|proxy| {
            let url =
                url::Url::parse(proxy).map_err(|_| anyhow::anyhow!("invalid network proxy URL"))?;
            ensure!(
                schemes.contains(&url.scheme()),
                "network proxy requires one of: {}",
                schemes.join(", ")
            );
            client(timeout, Policy::none(), Some(proxy), resolver)
        })
        .transpose()
}

fn normalize_arguments(
    arguments: impl IntoIterator<Item = OsString>,
) -> impl Iterator<Item = OsString> {
    let mut options = true;
    arguments.into_iter().map(move |argument| {
        if argument == "--" {
            options = false;
        }
        if options {
            if argument == "-fo" {
                return "--folderoutput".into();
            }
            if let Some(value) = argument
                .to_str()
                .and_then(|value| value.strip_prefix("-fo="))
            {
                return format!("--folderoutput={value}").into();
            }
        }
        argument
    })
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(32)
        .build()?;
    let result = runtime.block_on(run_cli());
    runtime.shutdown_timeout(Duration::from_millis(200));
    result
}

async fn run_cli() -> Result<()> {
    let args = Args::parse_from(normalize_arguments(std::env::args_os()));
    let pipe = args.pipe;
    match run(args).await {
        Err(error)
            if pipe
                && error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe) =>
        {
            Ok(())
        }
        result => result,
    }
}

async fn run(args: Args) -> Result<()> {
    ensure!(
        !args.pipe || args.format == Format::Text,
        "--pipe requires text output"
    );
    let resolver = args
        .dns_over_https
        .clone()
        .map(dns::Doh::new)
        .transpose()?
        .map(Arc::new);
    let show_progress = args.format == Format::Text
        && !args.pipe
        && !args.dump_response
        && args.http.is_none()
        && !args.list_sites
        && !args.sync_rules
        && io::stderr().is_terminal();
    let loading = progress::Progress::new(show_progress, None);
    let (custom, snapshot) = loading
        .watch(async {
            let custom = if args.local {
                None
            } else if let Some(source) = args.json_source.as_deref() {
                let catalog_client = client(
                    Duration::from_secs(30),
                    Policy::limited(5),
                    None,
                    resolver.as_ref(),
                )?;
                Some(rule_sync::load_catalog(source, &catalog_client).await?)
            } else {
                args.site_data
                    .as_deref()
                    .map(|path| catalog::read_limited(path, catalog::MAX_CATALOG_BYTES))
                    .transpose()?
            };
            let snapshot = if custom.is_none() && !args.local {
                rule_sync::load(
                    !args.offline && !args.list_sites,
                    args.sync_rules,
                    resolver.as_ref(),
                )
                .await?
            } else {
                None
            };
            Ok::<_, anyhow::Error>((custom, snapshot))
        })
        .await?;
    if args.sync_rules {
        if let Some(snapshot) = snapshot {
            println!("Upstream rules synchronized");
            for count in snapshot.imports {
                println!(
                    "{}: {} added, {} duplicates, {} rejected, {} without executable checks",
                    count.source,
                    count.added,
                    count.duplicate,
                    count.unsupported,
                    count.unavailable.len()
                );
                for (site, reason) in count.unavailable {
                    println!("  {site}: {reason}");
                }
            }
        }
        return Ok(());
    }
    let mut sites = match (custom.as_deref(), snapshot.as_ref()) {
        (Some(data), _) => catalog::load(data, catalog::EXCLUSIONS, &args.site)?,
        (None, Some(snapshot)) => {
            catalog::load_with_community(&snapshot.catalog, &snapshot.exclusions, &args.site, true)?
        }
        (None, None) => {
            catalog::load_with_community(catalog::BUILTIN, catalog::EXCLUSIONS, &args.site, false)?
        }
    };
    if !args.list_sites && args.id_type != "username" {
        sites.retain(|site| site.identifier_type.as_deref() == Some(args.id_type.as_str()));
        ensure!(
            !sites.is_empty(),
            "no selected sites accept identifier type {:?}",
            args.id_type
        );
    }
    if args.upstream_defaults && args.site.is_empty() {
        sites.retain(|site| site.source.is_none() && (args.nsfw || !site.nsfw));
        ensure!(!sites.is_empty(), "no sites selected");
    }
    if !args.ignore_exclusions {
        sites.retain(|site| !site.upstream_excluded);
        ensure!(
            !sites.is_empty(),
            "all selected rules were flagged by their source. Use --ignore-exclusions to include them"
        );
    }
    if args.list_sites {
        let mut output = BufWriter::new(io::stdout().lock());
        for site in sites {
            writeln!(output, "{}", site.name)?;
        }
        output.flush()?;
        return Ok(());
    }

    let uses_no_redirect = sites
        .iter()
        .any(|site| site.no_redirects || site.detection.contains(catalog::Detection::ResponseUrl));
    let follow = client(
        args.timeout,
        Policy::custom(|attempt| {
            if probe::private_network(attempt.url()).is_some() {
                attempt.stop()
            } else if attempt.previous().len() >= 5 {
                attempt.error("too many redirects")
            } else {
                attempt.follow()
            }
        }),
        args.proxy.as_deref(),
        resolver.as_ref(),
    )?;
    let no_redirect = if uses_no_redirect {
        client(
            args.timeout,
            Policy::none(),
            args.proxy.as_deref(),
            resolver.as_ref(),
        )?
    } else {
        follow.clone()
    };
    let tor = network_proxy(
        args.timeout,
        args.tor_proxy.as_deref(),
        &["socks5h"],
        resolver.as_ref(),
    )?;
    let i2p = network_proxy(
        args.timeout,
        args.i2p_proxy.as_deref(),
        &["http", "https"],
        resolver.as_ref(),
    )?;
    let directory = rule_sync::cache_dir().map(|directory| directory.join("results-v1"));
    let cache = if args.no_cache || args.dump_response {
        None
    } else {
        let (data, exclusions) = if let Some(data) = custom.as_deref() {
            (data, catalog::EXCLUSIONS)
        } else if let Some(snapshot) = &snapshot {
            (snapshot.catalog.as_str(), snapshot.exclusions.as_str())
        } else {
            (catalog::BUILTIN, catalog::EXCLUSIONS)
        };
        let selection = sites
            .iter()
            .map(|site| site.name.as_str())
            .collect::<Vec<_>>()
            .join("\0");
        let cache = directory
            .context("no result cache directory")
            .and_then(|directory| {
                result_cache::Cache::new(
                    directory,
                    &[
                        env!("CARGO_PKG_VERSION").as_bytes(),
                        data.as_bytes(),
                        exclusions.as_bytes(),
                        catalog::COMMUNITY.as_bytes(),
                        selection.as_bytes(),
                        args.id_type.as_bytes(),
                        args.dns_over_https
                            .as_ref()
                            .map_or("", url::Url::as_str)
                            .as_bytes(),
                        &args.timeout.as_nanos().to_le_bytes(),
                        &args.jobs.to_le_bytes(),
                        args.proxy.as_deref().unwrap_or("").as_bytes(),
                        args.tor_proxy.as_deref().unwrap_or("").as_bytes(),
                        args.i2p_proxy.as_deref().unwrap_or("").as_bytes(),
                        args.browser
                            .as_deref()
                            .map_or(&[], |path| path.as_os_str().as_encoded_bytes()),
                    ],
                )
            });
        match cache {
            Ok(cache) => Some(cache),
            Err(error) if args.http.is_none() => {
                eprintln!("result cache unavailable: {error:#}");
                None
            }
            Err(error) => return Err(error),
        }
    };
    drop(custom);
    drop(snapshot);
    let search = search::Search {
        sites,
        jobs: if args.dump_response {
            args.jobs.min(4)
        } else {
            args.jobs
        } as usize,
        lookup: probe::Lookup {
            follow,
            no_redirect,
            resolver,
            tor,
            i2p,
            browser: args.browser.clone(),
            timeout: args.timeout,
            proxied: args.proxy.is_some(),
            identifier_type: args.id_type.clone(),
            dump: args.dump_response,
        },
    };
    if let Some(port) = args.http {
        return api::serve(
            port,
            search,
            cache.context("HTTP mode requires the result cache")?,
        )
        .await;
    }

    let names = usernames(&args.usernames)?;
    ensure!(
        args.output.is_none() || args.format != Format::Text || names.len() == 1,
        "--output with text requires a single username"
    );
    let legacy::OutputPlan {
        structured,
        per_user,
    } = legacy::plan(&args, &names)?;
    let color = args.format == Format::Text
        && !args.pipe
        && !args.no_color
        && io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none();
    let mut staged = structured.map(StagedFile::new).transpose()?;
    let output: Box<dyn Write> = match staged.as_mut() {
        Some(file) => Box::new(file),
        None => Box::new(io::stdout().lock()),
    };
    let mut report = match args.format {
        Format::Text if args.pipe => Report::pipe(output),
        Format::Text => Report::text(output, color, args.verbose),
        Format::Json => Report::json(output)?,
        Format::Csv => Report::csv(output)?,
    };
    let only_found =
        args.pipe || (!args.print_all && (args.print_found || args.format == Format::Text));
    let mut total_found = 0;
    for (username, paths) in names.iter().zip(per_user) {
        report.text_notice(format_args!("[*] Checking username {username} on:\n"))?;
        let progress = progress::Progress::new(show_progress, Some(search.sites.len()));
        if show_progress {
            report.flush_text()?;
        }
        let mut exports = legacy::Exports::new(paths)?;
        let mut found = 0;
        progress
            .watch(search.run(
                username,
                cache.as_ref(),
                false,
                |background, queued| progress.set_background(background, queued),
                |finding| {
                    progress.advance(finding.verdict == Verdict::Skipped);
                    found += usize::from(finding.verdict == Verdict::Found);
                    report.dump(finding)?;
                    if !only_found || finding.verdict == Verdict::Found {
                        progress.clear();
                        report.record(finding)?;
                        if show_progress {
                            report.flush_text()?;
                        }
                    }
                    if args.browse
                        && finding.verdict == Verdict::Found
                        && let Some(url) = &finding.url
                        && let Err(error) = open::that_detached(url.as_str())
                    {
                        progress.clear();
                        eprintln!("{}: could not open browser: {error}", finding.site);
                    }
                    exports.record(finding, args.print_all)
                },
            ))
            .await?;
        progress.finish();
        exports.finish(found)?;
        total_found += found;
    }
    report.text_notice(format_args!(
        "\n[*] Search completed with {total_found} results"
    ))?;
    report.finish()?;
    if let Some(staged) = staged {
        staged.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_lookup_bounds() {
        let args = Args::try_parse_from(["sherlock2", "alice"]).unwrap();
        assert_eq!(args.jobs, 22);
        assert_eq!(args.timeout, Duration::from_secs(15));
    }

    #[test]
    fn jobs_can_be_raised_to_one_hundred() {
        let args = Args::try_parse_from(["sherlock2", "alice", "--jobs", "100"]).unwrap();
        assert_eq!(args.jobs, 100);
        assert!(Args::try_parse_from(["sherlock2", "alice", "--jobs", "101"]).is_err());
    }

    #[test]
    fn http_port_is_optional_and_conflicts_with_cli_lookups() {
        assert_eq!(
            Args::try_parse_from(["sherlock2", "--http"]).unwrap().http,
            Some(8080)
        );
        assert_eq!(
            Args::try_parse_from(["sherlock2", "--http", "8085"])
                .unwrap()
                .http,
            Some(8085)
        );
        assert!(Args::try_parse_from(["sherlock2", "--http", "8085", "alice"]).is_err());
    }

    #[test]
    fn username_variants_preserve_order_and_skip_duplicates() {
        let result = usernames(&["a{?}b".into(), "a_b".into(), "alícia".into()]).unwrap();
        assert_eq!(result, ["a_b", "a-b", "a.b", "alícia"]);
    }
    #[test]
    fn sherlock_flags_and_aliases_are_accepted() {
        let args = [
            "sherlock2",
            "alice",
            "-d",
            "-fo=out",
            "-j",
            "rules.json",
            "-p",
            "socks5://127.0.0.1:1080",
            "-b",
            "-l",
            "--timeout",
            "0.5",
            "--jobs",
            "4",
            "--print-found",
            "--print-all",
            "--csv",
            "--xlsx",
            "--txt",
            "--dump-response",
            "--no-color",
            "--nsfw",
            "--ignore-exclusions",
        ]
        .map(OsString::from);
        let parsed = Args::try_parse_from(normalize_arguments(args)).unwrap();
        assert_eq!(parsed.jobs, 4);
        assert_eq!(parsed.folderoutput, Some(PathBuf::from("out")));
        assert_eq!(parsed.timeout, Duration::from_millis(500));
        assert!(
            parsed.verbose
                && parsed.browse
                && parsed.local
                && parsed.csv
                && parsed.xlsx
                && parsed.txt
        );
    }
}
