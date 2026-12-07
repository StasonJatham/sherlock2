use crate::{
    bounded::Bytes,
    catalog::{
        Detection, MAX_MARKER_BYTES, MAX_REQUEST_BYTES, RequestMethod, Site, Transport, build_url,
    },
};
use anyhow::{Context, Result, ensure};
use memchr::memmem::Finder;
use reqwest::{Client, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::{
    borrow::Cow,
    io::Write,
    path::PathBuf,
    process::Stdio,
    sync::LazyLock,
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};
use url::Url;

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    Found,
    NotFound,
    Inconclusive,
    Skipped,
}

impl Verdict {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::NotFound => "not_found",
            Self::Inconclusive => "inconclusive",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Finding<'a> {
    #[serde(borrow)]
    pub(crate) username: Cow<'a, str>,
    #[serde(borrow)]
    pub(crate) site: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(borrow)]
    pub(crate) source: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(crate) home_url: Option<Cow<'a, str>>,
    pub(crate) url: Option<Url>,
    pub(crate) verdict: Verdict,
    pub(crate) http_status: Option<u16>,
    pub(crate) detail: Option<String>,
    pub(crate) response_time_s: Option<f64>,
    #[serde(skip)]
    pub(crate) dump: Option<ResponseDump>,
    pub(crate) upstream_excluded: bool,
    pub(crate) nsfw: bool,
}

pub(crate) struct ResponseDump {
    pub(crate) bytes: Vec<u8>,
    pub(crate) truncated: bool,
}

pub(crate) struct Lookup {
    pub(crate) follow: Client,
    pub(crate) resolver: Option<Arc<crate::dns::Doh>>,
    pub(crate) no_redirect: Client,
    pub(crate) tor: Option<Client>,
    pub(crate) i2p: Option<Client>,
    pub(crate) browser: Option<PathBuf>,
    pub(crate) timeout: Duration,
    pub(crate) proxied: bool,
    pub(crate) identifier_type: String,
    pub(crate) dump: bool,
}

pub(crate) fn private_network(url: &Url) -> Option<Transport> {
    let host = url.host_str()?.trim_end_matches('.');
    if host.ends_with(".onion") {
        Some(Transport::Tor)
    } else if host.ends_with(".i2p") {
        Some(Transport::I2p)
    } else {
        None
    }
}

pub(crate) async fn check<'a>(
    username: &'a str,
    site: &'a Site,
    lookup: &Lookup,
    headers_received: Option<&AtomicBool>,
) -> Finding<'a> {
    let mut finding = Finding {
        username: Cow::Borrowed(username),
        site: Cow::Borrowed(&site.name),
        source: site.source.as_deref().map(Cow::Borrowed),
        home_url: site.home_url.as_deref().map(Cow::Borrowed),
        url: None,
        verdict: Verdict::Inconclusive,
        http_status: None,
        detail: None,
        response_time_s: None,
        dump: None,
        upstream_excluded: site.upstream_excluded,
        nsfw: site.nsfw,
    };
    match inspect(username, site, lookup, &mut finding, headers_received).await {
        Ok(verdict) => finding.verdict = verdict,
        Err(error) => finding.detail = Some(format!("{error:#}")),
    }
    finding
}

async fn inspect(
    username: &str,
    site: &Site,
    lookup: &Lookup,
    finding: &mut Finding<'_>,
    headers_received: Option<&AtomicBool>,
) -> Result<Verdict> {
    if site.identifier_type.as_deref().unwrap_or("username") != lookup.identifier_type {
        finding.detail = Some(format!(
            "requires --id-type {}",
            site.identifier_type.as_deref().unwrap_or("username")
        ));
        return Ok(Verdict::Skipped);
    }
    if let Some(reason) = &site.unavailable {
        finding.detail = Some(reason.clone());
        return Ok(Verdict::Inconclusive);
    }
    if let Some(pattern) = &site.username_pattern
        && !pattern.is_match(username)?
    {
        finding.detail = Some("username is not valid for this site".into());
        return Ok(Verdict::Skipped);
    }
    let username = site
        .strip_bad_chars
        .as_deref()
        .filter(|chars| username.chars().any(|character| chars.contains(character)))
        .map_or_else(
            || Cow::Borrowed(username),
            |chars| {
                Cow::Owned(
                    username
                        .chars()
                        .filter(|character| !chars.contains(*character))
                        .collect(),
                )
            },
        );
    let username = username.as_ref();
    if username.is_empty() {
        finding.detail = Some("username is empty after site normalization".into());
        return Ok(Verdict::Skipped);
    }
    if site.transport == Transport::Dns
        && (username.len() > 63
            || username.starts_with('-')
            || username.ends_with('-')
            || !username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    {
        finding.detail = Some("DNS rule requires one valid ASCII hostname label".into());
        return Ok(Verdict::Skipped);
    }
    let check_body = site.detection.contains(Detection::Message);
    let method = match site.method {
        None if check_body => Method::GET,
        None | Some(RequestMethod::Head) => Method::HEAD,
        Some(RequestMethod::Get) => Method::GET,
        Some(RequestMethod::Post) => Method::POST,
        Some(RequestMethod::Put) => Method::PUT,
    };
    let profile = build_url(&site.url, username)?;
    let url = site
        .probe
        .as_deref()
        .map(|template| build_url(template, username))
        .transpose()?
        .unwrap_or_else(|| profile.clone());
    finding.url = Some(profile);
    let redirects_indicate_missing = site.detection.contains(Detection::ResponseUrl);
    if site.transport == Transport::Dns {
        ensure!(
            !lookup.proxied,
            "DNS rule uses the local resolver and is unavailable with --proxy"
        );
        let host = url.host_str().context("missing DNS name")?;
        let started = Instant::now();
        let connected = timeout(lookup.timeout.min(crate::dns::CONNECT_BUDGET), async {
            if let Some(resolver) = &lookup.resolver {
                Ok::<_, anyhow::Error>(!resolver.lookup(host).await?.is_empty())
            } else {
                Ok(tokio::net::lookup_host((host, 0)).await?.next().is_some())
            }
        })
        .await
        .context("DNS lookup timed out")??;
        finding.response_time_s = Some(started.elapsed().as_secs_f64());
        finding.detail = Some(
            if connected {
                "DNS name resolves; this is a domain lead"
            } else {
                "DNS resolver returned no addresses"
            }
            .into(),
        );
        return Ok(Verdict::Inconclusive);
    }
    let transport = private_network(&url).unwrap_or(Transport::Http);
    ensure!(
        site.transport == Transport::Http || site.transport == transport,
        "network rule host does not match its transport"
    );
    if site.browser {
        ensure!(
            !lookup.proxied && transport == Transport::Http,
            "browser rules require a direct HTTP connection"
        );
        return inspect_browser(lookup, site, &url, username, finding).await;
    }
    let client = match transport {
        Transport::Tor => lookup
            .tor
            .as_ref()
            .context("Tor rule requires --tor-proxy")?,
        Transport::I2p => lookup
            .i2p
            .as_ref()
            .context("I2P rule requires --i2p-proxy")?,
        _ if redirects_indicate_missing || site.no_redirects => &lookup.no_redirect,
        _ => &lookup.follow,
    };
    let retry_head = method == Method::HEAD;
    let retry_url = retry_head.then(|| url.clone());
    let mut request = client.request(method, url);
    if !site.headers.is_empty() {
        request = request.headers(site.headers.clone());
    }
    if let Some(payload) = &site.payload {
        let mut payload_value: Value = serde_json::from_str(payload.get())?;
        let mut expansion_budget = MAX_REQUEST_BYTES
            .checked_sub(payload.get().len())
            .context("request payload exceeds 64 KiB")?;
        interpolate(&mut payload_value, username, &mut expansion_budget)?;
        let mut encoded = Bytes::new(MAX_REQUEST_BYTES);
        serde_json::to_writer(&mut encoded, &payload_value)
            .context("could not encode request payload (64 KiB limit)")?;
        request = request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(encoded.into_vec());
    }
    if let Some(fields) = &site.request_form {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        let mut budget = MAX_REQUEST_BYTES / 3;
        for (name, value) in fields {
            budget = budget
                .checked_sub(name.len().saturating_add(value.len()).saturating_add(2))
                .context("request form exceeds 64 KiB")?;
            let mut value = Value::String(value.clone());
            interpolate(&mut value, username, &mut budget)?;
            serializer.append_pair(name, value.as_str().context("invalid request form value")?);
        }
        request = request
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(serializer.finish());
    }
    let started = Instant::now();
    let mut response = request.send().await.map_err(reqwest::Error::without_url)?;
    if let Some(url) = retry_url
        && response.status() == StatusCode::METHOD_NOT_ALLOWED
    {
        response = client
            .get(url)
            .headers(site.headers.clone())
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
    }
    if let Some(flag) = headers_received {
        flag.store(true, Ordering::Relaxed);
    }
    let status = response.status();
    finding.response_time_s = Some(started.elapsed().as_secs_f64());
    finding.http_status = Some(status.as_u16());
    if lookup.dump {
        finding.dump = Some(read_dump(&mut response).await?);
    }
    if response
        .headers()
        .get("cf-mitigated")
        .is_some_and(|value| value == "challenge")
    {
        finding.detail = Some("provider returned a verification challenge".into());
        return Ok(Verdict::Inconclusive);
    }
    if status.is_server_error() || matches!(status.as_u16(), 401 | 403 | 429) {
        finding.detail = Some("provider blocked, rate-limited, or failed the request".into());
        return Ok(Verdict::Inconclusive);
    }
    if let (Some(present), Some(missing)) = (site.presence_status, site.absence_status) {
        if status.as_u16() != present && status.as_u16() != missing {
            return Ok(Verdict::Inconclusive);
        }
        if !check_body {
            return Ok(signature_verdict(site, status.as_u16(), false, false));
        }
    } else {
        if site.error_codes.contains(&status.as_u16())
            || matches!(status.as_u16(), 404 | 410)
            || (redirects_indicate_missing && status.is_redirection())
        {
            if matches!(status.as_u16(), 404 | 410)
                && response
                    .content_length()
                    .is_some_and(|length| length <= 8192)
            {
                let _ = timeout(std::time::Duration::from_millis(10), async {
                    let mut remaining = 8192usize;
                    while let Ok(Some(chunk)) = response.chunk().await {
                        let Some(left) = remaining.checked_sub(chunk.len()) else {
                            break;
                        };
                        remaining = left;
                    }
                })
                .await;
            }
            return Ok(Verdict::NotFound);
        }
        if !status.is_success() {
            return Ok(Verdict::Inconclusive);
        }
    }
    if check_body {
        let missing = expand_markers(&site.error_messages, username)?;
        let present = expand_markers(&site.presence_messages, username)?;
        let mut scanner = BodyScanner::new(&missing, &present);
        if let Some(dump) = &finding.dump {
            ensure!(!dump.truncated, "provider response exceeds the 2 MiB limit");
            let challenge = scanner.observe(&dump.bytes);
            return Ok(message_verdict(site, &scanner, challenge, finding));
        }
        return check_message(response, site, scanner, finding).await;
    }
    Ok(Verdict::Found)
}

async fn inspect_browser(
    lookup: &Lookup,
    site: &Site,
    url: &Url,
    username: &str,
    finding: &mut Finding<'_>,
) -> Result<Verdict> {
    let browser = lookup
        .browser
        .as_deref()
        .context("rendered detection requires --browser")?;
    static BROWSERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let _permit = BROWSERS.acquire().await?;
    let profile = tempfile::tempdir()?;
    let started = Instant::now();
    let mut child = Command::new(browser)
        .args([
            "--headless",
            "--dump-dom",
            "--virtual-time-budget=3000",
            "--disable-background-networking",
            "--no-first-run",
            "--no-default-browser-check",
            "--host-resolver-rules=MAP *.onion ~NOTFOUND, MAP *.i2p ~NOTFOUND",
        ])
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg(url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("could not start Chromium")?;
    let result = timeout(lookup.timeout, async {
        let stdout = child.stdout.take().context("missing Chromium stdout")?;
        let mut html = Vec::new();
        stdout
            .take(MAX_BODY_BYTES as u64 + 1)
            .read_to_end(&mut html)
            .await?;
        ensure!(
            html.len() <= MAX_BODY_BYTES,
            "rendered page exceeds the 2 MiB limit"
        );
        ensure!(
            child.wait().await?.success(),
            "Chromium could not render the page"
        );
        Ok::<_, anyhow::Error>(html)
    })
    .await;
    let html = match result {
        Ok(Ok(html)) => html,
        error => {
            let _ = child.kill().await;
            error.context("browser lookup timed out")??
        }
    };
    finding.response_time_s = Some(started.elapsed().as_secs_f64());
    let missing = expand_markers(&site.error_messages, username)?;
    let present = expand_markers(&site.presence_messages, username)?;
    let mut scanner = BodyScanner::new(&missing, &present);
    let challenge = scanner.observe(&html);
    if !challenge && !scanner.missing && present.is_empty() {
        finding.detail = Some("rendered page has no positive detection marker".into());
        return Ok(Verdict::Inconclusive);
    }
    Ok(message_verdict(site, &scanner, challenge, finding))
}

fn expand_markers<'a>(markers: &'a [String], username: &str) -> Result<Cow<'a, [String]>> {
    const TOKEN: &str = "{username}";
    if !markers.iter().any(|marker| marker.contains(TOKEN)) {
        return Ok(Cow::Borrowed(markers));
    }
    let expanded = markers
        .iter()
        .map(|marker| {
            let growth = marker
                .matches(TOKEN)
                .count()
                .saturating_mul(username.len().saturating_sub(TOKEN.len()));
            ensure!(
                marker.len().saturating_add(growth) <= MAX_MARKER_BYTES,
                "expanded response marker exceeds 4 KiB"
            );
            Ok(marker.replace(TOKEN, username))
        })
        .collect::<Result<_>>()?;
    Ok(Cow::Owned(expanded))
}

fn signature_verdict(site: &Site, status: u16, present: bool, missing: bool) -> Verdict {
    let present =
        site.presence_status == Some(status) && (site.presence_messages.is_empty() || present);
    let missing =
        site.absence_status == Some(status) && (site.error_messages.is_empty() || missing);
    match (present, missing) {
        (true, false) => Verdict::Found,
        (false, true) => Verdict::NotFound,
        _ => Verdict::Inconclusive,
    }
}

fn interpolate(value: &mut Value, username: &str, budget: &mut usize) -> Result<()> {
    match value {
        Value::String(text) if text.contains("{}") => {
            let growth = text
                .matches("{}")
                .count()
                .checked_mul(username.len().saturating_sub(2))
                .context("request payload expansion overflow")?;
            *budget = budget
                .checked_sub(growth)
                .context("request payload exceeds 64 KiB")?;
            *text = text.replace("{}", username);
        }
        Value::Array(values) => {
            for value in values {
                interpolate(value, username, budget)?;
            }
        }
        Value::Object(values) => {
            for value in values.values_mut() {
                interpolate(value, username, budget)?;
            }
        }
        _ => {}
    }
    Ok(())
}

static CHALLENGES: LazyLock<[Finder<'static>; 4]> = LazyLock::new(|| {
    [
        b"<span id=\"challenge-error-text\">".as_slice(),
        b"AwsWafIntegration.forceRefreshToken",
        b"window._cf_chl_opt",
        b"perimeterxIdentifiers",
    ]
    .map(Finder::new)
});

struct BodyScanner<'a> {
    missing_markers: Vec<Finder<'a>>,
    presence_markers: Vec<Finder<'a>>,
    overlap: usize,
    tail: Vec<u8>,
    utf8_tail: Vec<u8>,
    missing: bool,
    present: bool,
    nonblank: bool,
}

impl<'a> BodyScanner<'a> {
    fn new(markers: &'a [String], presence: &'a [String]) -> Self {
        let missing_markers: Vec<_> = markers
            .iter()
            .map(|marker| Finder::new(marker.as_bytes()))
            .collect();
        let presence_markers: Vec<_> = presence
            .iter()
            .map(|marker| Finder::new(marker.as_bytes()))
            .collect();
        let overlap = CHALLENGES
            .iter()
            .chain(&missing_markers)
            .chain(&presence_markers)
            .map(|finder| finder.needle().len())
            .max()
            .unwrap_or_default()
            .saturating_sub(1);
        Self {
            missing_markers,
            presence_markers,
            overlap,
            tail: Vec::with_capacity(overlap * 2),
            utf8_tail: Vec::new(),
            missing: false,
            present: false,
            nonblank: false,
        }
    }

    fn observe(&mut self, data: &[u8]) -> bool {
        if !self.nonblank {
            self.observe_text(data);
        }
        let boundary = if self.tail.is_empty() {
            &[][..]
        } else {
            self.tail
                .extend_from_slice(data.get(..self.overlap).unwrap_or(data));
            self.tail.as_slice()
        };
        if CHALLENGES
            .iter()
            .any(|finder| finder.find(boundary).is_some() || finder.find(data).is_some())
        {
            return true;
        }
        self.missing |= !self.missing
            && self
                .missing_markers
                .iter()
                .any(|finder| finder.find(boundary).is_some() || finder.find(data).is_some());
        self.present |= !self.present
            && self
                .presence_markers
                .iter()
                .any(|finder| finder.find(boundary).is_some() || finder.find(data).is_some());
        let suffix = data
            .len()
            .checked_sub(self.overlap)
            .and_then(|start| data.get(start..));
        if let Some(suffix) = suffix {
            self.tail.clear();
            self.tail.extend_from_slice(suffix);
        } else {
            if boundary.is_empty() {
                self.tail.extend_from_slice(data);
            }
            let start = self.tail.len().saturating_sub(self.overlap);
            self.tail.copy_within(start.., 0);
            self.tail.truncate(self.tail.len() - start);
        }
        false
    }

    fn observe_text(&mut self, mut data: &[u8]) {
        while !self.utf8_tail.is_empty() && !data.is_empty() && !self.nonblank {
            let count = 4usize.saturating_sub(self.utf8_tail.len());
            let (prefix, rest) = data.split_at_checked(count).unwrap_or((data, &[]));
            self.utf8_tail.extend_from_slice(prefix);
            let remaining = partial_whitespace(&self.utf8_tail, &mut self.nonblank).len();
            let start = self.utf8_tail.len() - remaining;
            self.utf8_tail.copy_within(start.., 0);
            self.utf8_tail.truncate(remaining);
            data = rest;
        }
        if !self.nonblank && self.utf8_tail.is_empty() {
            self.utf8_tail
                .extend_from_slice(partial_whitespace(data, &mut self.nonblank));
        }
    }

    fn is_blank(&self) -> bool {
        !self.nonblank && self.utf8_tail.is_empty()
    }
}

fn partial_whitespace<'a>(data: &'a [u8], nonblank: &mut bool) -> &'a [u8] {
    if data
        .first()
        .is_some_and(|byte| byte.is_ascii() && !byte.is_ascii_whitespace() && *byte != b'\x0b')
    {
        *nonblank = true;
        return &[];
    }
    match std::str::from_utf8(data) {
        Ok(text) => *nonblank = !text.trim().is_empty(),
        Err(error) if error.error_len().is_none() => {
            let (prefix, tail) = data
                .split_at_checked(error.valid_up_to())
                .unwrap_or((data, &[]));
            *nonblank = std::str::from_utf8(prefix).is_ok_and(|text| !text.trim().is_empty());
            return tail;
        }
        Err(_) => *nonblank = true,
    }
    &[]
}

async fn read_dump(response: &mut Response) -> Result<ResponseDump> {
    let mut bytes = Bytes::new(MAX_BODY_BYTES);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        let (prefix, excess) = chunk
            .split_at_checked(bytes.remaining())
            .unwrap_or((&chunk, &[]));
        bytes.write_all(prefix)?;
        if !excess.is_empty() {
            return Ok(ResponseDump {
                bytes: bytes.into_vec(),
                truncated: true,
            });
        }
    }
    Ok(ResponseDump {
        bytes: bytes.into_vec(),
        truncated: false,
    })
}

fn message_verdict(
    site: &Site,
    scanner: &BodyScanner<'_>,
    challenge: bool,
    finding: &mut Finding<'_>,
) -> Verdict {
    if challenge {
        finding.detail = Some("provider returned a verification challenge".into());
        return Verdict::Inconclusive;
    }
    if site.presence_status.is_some()
        && let Some(status) = finding.http_status
    {
        return signature_verdict(site, status, scanner.present, scanner.missing);
    }
    if scanner.is_blank() {
        finding.detail = Some("provider returned an empty response".into());
        return Verdict::Inconclusive;
    }
    if scanner.missing {
        return Verdict::NotFound;
    }
    if !site.presence_messages.is_empty() && !scanner.present {
        return Verdict::Inconclusive;
    }
    Verdict::Found
}

async fn check_message(
    mut response: Response,
    site: &Site,
    mut scanner: BodyScanner<'_>,
    finding: &mut Finding<'_>,
) -> Result<Verdict> {
    let mut remaining = MAX_BODY_BYTES;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        remaining = remaining
            .checked_sub(chunk.len())
            .context("provider response exceeds the 2 MiB limit")?;
        if scanner.observe(&chunk) {
            return Ok(message_verdict(site, &scanner, true, finding));
        }
    }
    Ok(message_verdict(site, &scanner, false, finding))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_is_encoded_as_one_url_component() {
        let url = build_url("https://example.test/profile/{}", "a/b?#é").unwrap();
        assert_eq!(
            url.as_str(),
            "https://example.test/profile/a%2Fb%3F%23%C3%A9"
        );
    }
    #[test]
    fn username_substitution_preserves_json_structure() {
        let mut value = serde_json::json!({"query":"query { x }","variables":[{"name":"{}"}]});
        let mut budget = MAX_REQUEST_BYTES;
        interpolate(&mut value, "name\"{}", &mut budget).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"query":"query { x }","variables":[{"name":"name\"{}"}]})
        );
    }
    #[test]
    fn response_markers_match_across_single_byte_chunks() {
        let markers = ["not a user".to_owned()];
        let mut scanner = BodyScanner::new(&markers, &[]);
        for byte in b"prefix not a user suffix" {
            assert!(!scanner.observe(std::slice::from_ref(byte)));
        }
        assert!(scanner.missing);
        assert!(
            b"window._cf_chl_opt"
                .iter()
                .any(|byte| scanner.observe(std::slice::from_ref(byte)))
        );
    }

    #[test]
    fn challenge_marker_is_detected_across_every_chunk_boundary() {
        let challenge = b"before window._cf_chl_opt after";
        for split in 0..=challenge.len() {
            let (left, right) = challenge.split_at(split);
            let mut scanner = BodyScanner::new(&[], &[]);
            assert!(scanner.observe(left) || scanner.observe(right));
        }
        let mut scanner = BodyScanner::new(&[], &[]);
        assert!(!scanner.observe(b" \x0b\t"));
        assert!(scanner.is_blank());
    }

    #[test]
    fn split_unicode_whitespace_is_blank() {
        let mut scanner = BodyScanner::new(&[], &[]);
        for byte in "\t\u{2003}\u{00a0}".as_bytes() {
            assert!(!scanner.observe(std::slice::from_ref(byte)));
        }
        assert!(scanner.is_blank());
        assert!(!scanner.observe(b"x"));
        assert!(!scanner.is_blank());
    }
    #[test]
    fn oversized_payload_substitution_fails_before_expanding_the_value() {
        let mut payload = Value::String("{}".repeat(1024));
        let original = payload.clone();
        let mut budget = 32;
        assert!(interpolate(&mut payload, "a-long-username", &mut budget).is_err());
        assert_eq!(payload, original);
    }
}
