use crate::bounded::Bytes;
use anyhow::{Context, Result, ensure};
use fancy_regex::{Regex, RegexBuilder};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::header::{ACCEPT, ACCEPT_LANGUAGE, HeaderMap, HeaderValue};
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
use serde_json::value::RawValue;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    fs::File,
    io,
    path::Path,
    sync::Arc,
};

pub(crate) const BUILTIN: &str = include_str!("../data/sites.json");
pub(crate) const COMMUNITY: &str = include_str!("../data/community.json");
pub(crate) const EXCLUSIONS: &str = include_str!("../data/exclusions.txt");
pub(crate) const MAX_CATALOG_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_EXCLUSIONS_BYTES: usize = 64 * 1024;
const MAX_RULES: usize = 4096;
const MAX_SYNC_RULES: usize = 24_000;
pub(crate) const MAX_SYNC_CATALOG_BYTES: usize = 32 * 1024 * 1024;
const MAX_PATTERN_BYTES: usize = 4096;
pub(crate) const MAX_MARKER_BYTES: usize = 4096;
const MAX_URL_BYTES: usize = 8 * 1024;
pub(crate) const MAX_REQUEST_BYTES: usize = 64 * 1024;
const URL_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

struct Manifest<'a>(BTreeMap<String, &'a RawValue>);

impl<'de> Deserialize<'de> for Manifest<'de> {
    fn deserialize<D: Deserializer<'de>>(parser: D) -> Result<Self, D::Error> {
        struct Sites;

        impl<'de> Visitor<'de> for Sites {
            type Value = Manifest<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of site names to rules")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
                let mut entries = BTreeMap::new();
                while let Some((name, value)) = source.next_entry::<String, &RawValue>()? {
                    if entries.len() == MAX_SYNC_RULES {
                        return Err(A::Error::custom("site catalog exceeds 24000 entries"));
                    }
                    match entries.entry(name) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(value);
                        }
                        std::collections::btree_map::Entry::Occupied(entry) => {
                            return Err(A::Error::custom(format_args!(
                                "duplicate catalog entry {:?}",
                                entry.key()
                            )));
                        }
                    }
                }
                Ok(Manifest(entries))
            }
        }

        parser.deserialize_map(Sites)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Detection {
    StatusCode,
    Message,
    ResponseUrl,
}

pub(crate) struct DetectionSet(u8);

impl DetectionSet {
    fn new(modes: OneOrMany<Detection>) -> Self {
        match modes {
            OneOrMany::One(mode) => Self(1 << (mode as u8)),
            OneOrMany::Many(modes) => Self(
                modes
                    .into_iter()
                    .fold(0, |set, mode| set | (1 << (mode as u8))),
            ),
        }
    }

    pub(crate) fn contains(&self, mode: Detection) -> bool {
        self.0 & (1 << (mode as u8)) != 0
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum RequestMethod {
    Get,
    Head,
    Post,
    Put,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Transport {
    #[default]
    Http,
    Dns,
    Tor,
    I2p,
}

#[derive(Deserialize)]
struct Rule<'a> {
    #[serde(rename = "urlMain")]
    home_url: Option<String>,
    url: String,
    #[serde(rename = "urlProbe")]
    probe: Option<String>,
    #[serde(rename = "errorType")]
    detection: OneOrMany<Detection>,
    #[serde(rename = "errorMsg")]
    error_messages: Option<OneOrMany<String>>,
    #[serde(rename = "errorCode")]
    error_codes: Option<OneOrMany<u16>>,
    #[serde(rename = "presenceMsg", default)]
    presence_messages: Vec<String>,
    #[serde(rename = "presenceStatus")]
    presence_status: Option<u16>,
    #[serde(rename = "absenceStatus")]
    absence_status: Option<u16>,
    #[serde(rename = "noRedirects", default)]
    no_redirects: bool,
    #[serde(rename = "upstreamExcluded", default)]
    upstream_excluded: bool,
    #[serde(rename = "stripBadChars")]
    strip_bad_chars: Option<String>,
    #[serde(rename = "requestForm")]
    request_form: Option<Vec<(String, String)>>,
    source: Option<String>,
    #[serde(rename = "identifierType")]
    identifier_type: Option<String>,
    unavailable: Option<String>,
    #[serde(default)]
    transport: Transport,
    #[serde(default)]
    browser: bool,
    #[serde(rename = "regexCheck")]
    username_pattern: Option<String>,
    #[serde(rename = "isNSFW", default)]
    nsfw: bool,
    #[serde(rename = "request_method")]
    method: Option<RequestMethod>,
    #[serde(borrow)]
    request_payload: Option<&'a RawValue>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

pub(crate) struct Site {
    pub(crate) name: String,
    pub(crate) home_url: Option<String>,
    pub(crate) url: String,
    pub(crate) probe: Option<String>,
    pub(crate) detection: DetectionSet,
    pub(crate) error_messages: Vec<String>,
    pub(crate) error_codes: Vec<u16>,
    pub(crate) presence_messages: Vec<String>,
    pub(crate) presence_status: Option<u16>,
    pub(crate) absence_status: Option<u16>,
    pub(crate) no_redirects: bool,
    pub(crate) strip_bad_chars: Option<String>,
    pub(crate) request_form: Option<Vec<(String, String)>>,
    pub(crate) source: Option<String>,
    pub(crate) identifier_type: Option<String>,
    pub(crate) unavailable: Option<String>,
    pub(crate) transport: Transport,
    pub(crate) browser: bool,
    pub(crate) username_pattern: Option<Arc<Regex>>,
    pub(crate) method: Option<RequestMethod>,
    pub(crate) payload: Option<Box<RawValue>>,
    pub(crate) upstream_excluded: bool,
    pub(crate) nsfw: bool,
    pub(crate) headers: HeaderMap,
}

pub(crate) fn read_limited(path: &Path, limit: usize) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let length = file.metadata()?.len();
    ensure!(length <= limit as u64, "input exceeds {limit} bytes");
    let mut bytes = Bytes::with_capacity(limit, usize::try_from(length)?)?;
    io::copy(&mut file, &mut bytes)
        .with_context(|| format!("reading {} with a {limit}-byte limit", path.display()))?;
    String::from_utf8(bytes.into_vec()).with_context(|| format!("{} is not UTF-8", path.display()))
}

pub(crate) fn build_url(template: &str, username: &str) -> Result<url::Url> {
    let encoded = std::borrow::Cow::from(utf8_percent_encode(username, URL_COMPONENT));
    let growth = template
        .matches("{}")
        .count()
        .checked_mul(encoded.len().saturating_sub(2))
        .context("site URL expansion overflow")?;
    ensure!(
        template
            .len()
            .checked_add(growth)
            .is_some_and(|length| length <= MAX_URL_BYTES),
        "site URL exceeds the {MAX_URL_BYTES}-byte limit"
    );
    let url = if template.contains("{}") {
        url::Url::parse(&template.replace("{}", &encoded))
    } else {
        url::Url::parse(template)
    }
    .context("invalid site URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none(),
        "expected an HTTP(S) URL without credentials"
    );
    Ok(url)
}

pub(crate) fn load(data: &str, exclusions: &str, sites: &[String]) -> Result<Vec<Site>> {
    load_catalog(data, exclusions, sites, MAX_CATALOG_BYTES, MAX_RULES, None)
}

pub(crate) fn load_synced(data: &str, exclusions: &str, sites: &[String]) -> Result<Vec<Site>> {
    load_catalog(
        data,
        exclusions,
        sites,
        MAX_SYNC_CATALOG_BYTES,
        MAX_SYNC_RULES,
        None,
    )
}

pub(crate) fn load_with_community(
    data: &str,
    exclusions: &str,
    sites: &[String],
    synced: bool,
) -> Result<Vec<Site>> {
    let (bytes, rules) = if synced {
        (MAX_SYNC_CATALOG_BYTES, MAX_SYNC_RULES)
    } else {
        (MAX_CATALOG_BYTES, MAX_RULES)
    };
    load_catalog(data, exclusions, sites, bytes, rules, Some(COMMUNITY))
}

fn load_catalog(
    data: &str,
    exclusions: &str,
    sites: &[String],
    max_bytes: usize,
    max_rules: usize,
    community: Option<&str>,
) -> Result<Vec<Site>> {
    ensure!(
        data.len() <= max_bytes,
        "site catalog exceeds {max_bytes} bytes"
    );
    ensure!(
        exclusions.len() <= MAX_EXCLUSIONS_BYTES,
        "exclusion list exceeds 64 KiB"
    );
    let Manifest(mut catalog) = serde_json::from_str(data).context("invalid site catalog")?;
    let mut community_names = HashSet::new();
    if let Some(community) = community {
        let Manifest(extra) =
            serde_json::from_str(community).context("invalid community catalog")?;
        if !extra.is_empty() {
            let names: HashSet<_> = catalog
                .keys()
                .map(|name| name.to_ascii_lowercase())
                .collect();
            for (name, rule) in extra {
                if !names.contains(&name.to_ascii_lowercase()) {
                    community_names.insert(name.clone());
                    catalog.insert(name, rule);
                }
            }
        }
    }
    ensure!(
        catalog.len() <= max_rules,
        "site catalog exceeds {max_rules} entries"
    );
    let exclusions: HashSet<_> = exclusions.lines().map(str::trim).collect();
    let requested: HashSet<_> = sites.iter().map(|name| name.to_ascii_lowercase()).collect();
    let mut result = Vec::with_capacity(if requested.is_empty() {
        catalog.len()
    } else {
        requested.len().min(catalog.len())
    });
    let mut patterns = HashMap::<String, Arc<Regex>>::new();
    let mut seen = HashSet::with_capacity(catalog.len());
    for (name, value) in catalog {
        if name.starts_with('$') {
            continue;
        }
        let key = name.to_ascii_lowercase();
        let selected = requested.is_empty() || requested.contains(&key);
        ensure!(
            seen.insert(key),
            "duplicate case-insensitive site name {name:?}"
        );
        if !selected {
            continue;
        }
        ensure!(
            !name.trim().is_empty() && !name.chars().any(char::is_control),
            "invalid site name {name:?}"
        );
        let rule: Rule<'_> = serde_json::from_str(value.get())
            .with_context(|| format!("invalid rule for {name}"))?;
        for template in std::iter::once(rule.url.as_str())
            .chain(rule.probe.as_deref())
            .chain(rule.home_url.as_deref().filter(|url| !url.is_empty()))
        {
            build_url(template, "sherlock")
                .with_context(|| format!("invalid URL rule for {name}"))?;
        }
        ensure!(
            rule.request_payload
                .is_none_or(|payload| payload.get().len() <= MAX_REQUEST_BYTES),
            "request payload exceeds {MAX_REQUEST_BYTES} bytes for {name}"
        );
        ensure!(
            rule.request_payload.is_none() || rule.request_form.is_none(),
            "multiple request bodies for {name}"
        );
        ensure!(
            rule.request_form.as_ref().is_none_or(|form| {
                form.iter()
                    .try_fold(0usize, |total, (key, value)| {
                        total.checked_add(key.len())?.checked_add(value.len())
                    })
                    .is_some_and(|size| size <= MAX_REQUEST_BYTES)
            }),
            "request form exceeds {MAX_REQUEST_BYTES} bytes for {name}"
        );
        let username_pattern = rule
            .username_pattern
            .map(|pattern| {
                ensure!(
                    pattern.len() <= MAX_PATTERN_BYTES,
                    "username pattern exceeds {MAX_PATTERN_BYTES} bytes for {name}"
                );
                if let Some(compiled) = patterns.get(&pattern) {
                    return Ok(Arc::clone(compiled));
                }
                let compiled = Arc::new(
                    RegexBuilder::new(&pattern)
                        .backtrack_limit(100_000)
                        .delegate_size_limit(8 * 1024 * 1024)
                        .delegate_dfa_size_limit(256 * 1024)
                        .build()
                        .with_context(|| format!("invalid username pattern for {name}"))?,
                );
                patterns.insert(pattern, Arc::clone(&compiled));
                Ok(compiled)
            })
            .transpose()?;
        ensure!(
            matches!((rule.presence_status, rule.absence_status), (None, None))
                || matches!(
                    (rule.presence_status, rule.absence_status),
                    (Some(100..=599), Some(100..=599))
                ),
            "invalid response status signature for {name}"
        );
        let mut headers = HeaderMap::new();
        for (key, value) in rule.headers {
            let header = match key.to_ascii_lowercase().as_str() {
                "accept" => ACCEPT,
                "accept-language" => ACCEPT_LANGUAGE,
                _ => continue,
            };
            headers.insert(header, HeaderValue::from_str(&value)?);
        }
        let detection = DetectionSet::new(rule.detection);
        let error_messages = rule
            .error_messages
            .map_or_else(Vec::new, OneOrMany::into_vec);
        ensure!(detection.0 != 0, "missing detection mode for {name}");
        ensure!(
            !detection.contains(Detection::Message)
                || !error_messages.is_empty()
                || !rule.presence_messages.is_empty(),
            "missing response marker for {name}"
        );
        ensure!(
            error_messages
                .iter()
                .chain(&rule.presence_messages)
                .all(|text| !text.is_empty() && text.len() <= MAX_MARKER_BYTES),
            "error marker exceeds {MAX_MARKER_BYTES} bytes for {name}"
        );
        let source = if community_names.contains(&name) {
            Some("Community".into())
        } else {
            rule.source
        };
        result.push(Site {
            upstream_excluded: rule.upstream_excluded || exclusions.contains(name.as_str()),
            nsfw: rule.nsfw,
            name,
            home_url: rule.home_url,
            url: rule.url,
            probe: rule.probe,
            detection,
            error_messages,
            presence_messages: rule.presence_messages,
            presence_status: rule.presence_status,
            absence_status: rule.absence_status,
            no_redirects: rule.no_redirects,
            strip_bad_chars: rule.strip_bad_chars,
            request_form: rule.request_form,
            source,
            identifier_type: rule.identifier_type,
            unavailable: rule.unavailable,
            transport: rule.transport,
            browser: rule.browser,
            error_codes: rule.error_codes.map_or_else(Vec::new, OneOrMany::into_vec),
            username_pattern,
            method: rule.method,
            payload: rule.request_payload.map(ToOwned::to_owned),
            headers,
        });
    }
    let unknown: Vec<_> = sites
        .iter()
        .filter(|name| {
            !result
                .iter()
                .any(|site| site.name.eq_ignore_ascii_case(name))
        })
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        ensure!(!result.is_empty(), "unknown sites: {}", unknown.join(", "));
        eprintln!("unknown sites: {}", unknown.join(", "));
    }
    ensure!(!result.is_empty(), "no sites selected");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_username_patterns_share_one_compiled_regex() {
        let data = r#"{
            "First":{"url":"https://first.test/{}","errorType":"status_code","regexCheck":"^[a-z]+$"},
            "Second":{"url":"https://second.test/{}","errorType":"status_code","regexCheck":"^[a-z]+$"}
        }"#;
        let sites = load(data, "", &[]).unwrap();
        let mut patterns = sites
            .iter()
            .filter_map(|site| site.username_pattern.as_ref());
        let first = patterns.next().unwrap();
        assert!(Arc::ptr_eq(first, patterns.next().unwrap()));
        assert!(first.is_match("alice").unwrap());
    }

    #[test]
    fn duplicate_catalog_sites_are_rejected() {
        let data = r#"{"Example":{"url":"https://example.test/{}","errorType":"status_code"},"Example":{"url":"https://example.test/{}","errorType":"status_code"}}"#;
        assert!(load(data, "", &[]).is_err());
    }

    #[test]
    fn catalog_urls_with_credentials_are_rejected_before_probing() {
        let data = r#"{"Example":{"url":"https://name:password@example.test/{}","errorType":"status_code"}}"#;
        assert!(load(data, "", &[]).is_err());
    }

    #[test]
    fn community_catalog_is_valid_and_available_with_bundled_rules() {
        let Manifest(rules) = serde_json::from_str(COMMUNITY).unwrap();
        if rules.is_empty() {
            return;
        }
        let community = load(COMMUNITY, "", &[]).unwrap();
        let bundled = load_with_community(BUILTIN, EXCLUSIONS, &[], false).unwrap();
        for rule in community {
            assert!(
                bundled
                    .iter()
                    .any(|site| site.name.eq_ignore_ascii_case(&rule.name))
            );
        }
    }

    #[test]
    fn bundled_catalog_compiles_including_optional_sites() {
        let sites = load(BUILTIN, EXCLUSIONS, &[]).unwrap();
        let data: BTreeMap<String, serde_json::Value> = serde_json::from_str(BUILTIN).unwrap();
        assert_eq!(
            sites.len(),
            data.keys().filter(|name| !name.starts_with('$')).count()
        );
    }
}
