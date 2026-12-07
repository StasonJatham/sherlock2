use crate::{bounded::Bytes, catalog};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};

const SAMPLE: &str = "sherlockcatalogname";

#[derive(Serialize, serde::Deserialize)]
pub(crate) struct ImportCount {
    pub(crate) source: String,
    pub(crate) added: usize,
    pub(crate) duplicate: usize,
    pub(crate) unsupported: usize,
    #[serde(default)]
    pub(crate) unavailable: BTreeMap<String, String>,
}

fn profile_key(template: &str) -> Option<String> {
    let url = catalog::build_url(template, SAMPLE).ok()?;
    let host = url.host_str()?;
    let host = host.strip_prefix("www.").unwrap_or(host);
    let path = url.path().trim_end_matches('/');
    let port = url
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    let query = url
        .query()
        .map_or_else(String::new, |query| format!("?{query}"));
    Some(format!("{host}{port}{path}{query}"))
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .into_iter()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .collect()
}

fn merge_rule_payload(value: &mut Value, placeholder: &str) {
    match value {
        Value::String(text) => *text = text.replace(placeholder, "{}"),
        Value::Array(values) => values
            .iter_mut()
            .for_each(|value| merge_rule_payload(value, placeholder)),
        Value::Object(values) => values
            .values_mut()
            .for_each(|value| merge_rule_payload(value, placeholder)),
        _ => {}
    }
}

fn maigret_rule(site: &Value, engines: &Value) -> Option<Value> {
    let explicit = site.as_object()?;
    let inherited = explicit
        .get("engine")
        .and_then(Value::as_str)
        .and_then(|engine| engines.get(engine))
        .and_then(|engine| engine.get("site"))
        .and_then(Value::as_object);
    let field = |key| {
        explicit
            .get(key)
            .or_else(|| inherited.and_then(|engine| engine.get(key)))
    };
    let input = field("type")
        .and_then(Value::as_str)
        .filter(|kind| *kind != "username");
    let protocol = field("protocol").and_then(Value::as_str).unwrap_or("https");
    let unavailable = field("activation").map(|_| "requires provider-specific session activation");
    let home = field("urlMain").and_then(Value::as_str).unwrap_or_default();
    let subpath = field("urlSubpath")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let expand = |template: &str| {
        template
            .replace("{urlMain}", home.trim_end_matches('/'))
            .replace("{urlSubpath}", subpath)
            .replace("{username}", "{}")
    };
    let url = expand(field("url")?.as_str()?);
    let (url, home) = if protocol == "dns" {
        (format!("https://{url}"), String::new())
    } else {
        (url, home.to_owned())
    };
    let check = field("checkType")?.as_str()?;
    let missing = strings(field("absenceStrs"));
    let present = strings(field("presenseStrs").or_else(|| field("presenceStrs")));
    let unavailable = unavailable
        .or(match check {
            "message" if missing.is_empty() && present.is_empty() => {
                Some("upstream rule has no detection markers")
            }
            "message" | "status_code" | "response_url" => None,
            _ => Some("unknown Maigret detection type"),
        })
        .or_else(|| {
            (!matches!(protocol, "http" | "https" | "dns" | "tor" | "i2p"))
                .then_some("unknown Maigret transport")
        });
    let check = if unavailable.is_some() {
        "status_code"
    } else {
        check
    };
    let mut value = json!({
        "url": url, "urlMain": home, "errorType": check,
        "errorMsg": missing, "presenceMsg": present, "source": "Maigret",
        "identifierType": input, "unavailable": unavailable,
        "upstreamExcluded": field("disabled").and_then(Value::as_bool).unwrap_or_default(),
        "isNSFW": strings(field("tags")).iter().any(|tag| matches!(tag.as_str(), "porn" | "adult" | "nsfw")),
    });
    let rule = value.as_object_mut()?;
    if matches!(protocol, "dns" | "tor" | "i2p") {
        rule.insert("transport".into(), json!(protocol));
    }
    if let Some(probe) = field("urlProbe").and_then(Value::as_str) {
        rule.insert("urlProbe".into(), Value::String(expand(probe)));
    }
    for (from, to) in [
        ("regexCheck", "regexCheck"),
        ("headers", "headers"),
        ("requestMethod", "request_method"),
    ] {
        if let Some(value) = field(from) {
            rule.insert(to.into(), value.clone());
        }
    }
    if field("requestHeadOnly").and_then(Value::as_bool) == Some(true) {
        rule.entry("request_method")
            .or_insert_with(|| json!("HEAD"));
    } else {
        rule.entry("request_method").or_insert_with(|| json!("GET"));
    }
    if let Some(value) = field("requestPayload") {
        let mut payload = value.clone();
        merge_rule_payload(&mut payload, "{username}");
        rule.insert("request_payload".into(), payload);
    }
    Some(value)
}

fn wmn_rule(site: &Value) -> Option<Value> {
    let probe = site.get("uri_check")?.as_str()?.replace("{account}", "{}");
    let url = site
        .get("uri_pretty")
        .and_then(Value::as_str)
        .map_or_else(|| probe.clone(), |url| url.replace("{account}", "{}"));
    let positive = site.get("e_string")?.as_str()?;
    let negative = site.get("m_string")?.as_str()?;
    let present_status = site.get("e_code")?.as_u64()?;
    let missing_status = site.get("m_code")?.as_u64()?;
    let presence_messages: Vec<_> = [positive]
        .into_iter()
        .filter(|text| !text.is_empty())
        .map(|text| text.replace("{account}", "{username}"))
        .collect();
    let absence_messages: Vec<_> = [negative]
        .into_iter()
        .filter(|text| !text.is_empty())
        .map(|text| text.replace("{account}", "{username}"))
        .collect();
    let mut value = json!({
        "url": url, "urlProbe": probe, "errorType": if positive.is_empty() && negative.is_empty() { "status_code" } else { "message" },
        "presenceMsg": presence_messages,
        "errorMsg": absence_messages,
        "presenceStatus": present_status, "absenceStatus": missing_status, "source": "WhatsMyName",
        "noRedirects": (300..400).contains(&present_status) || (300..400).contains(&missing_status),
        "request_method": "GET",
        "isNSFW": site.get("cat").and_then(Value::as_str) == Some("porn"),
    });
    let rule = value.as_object_mut()?;
    if let Some(strip) = site.get("strip_bad_char").and_then(Value::as_str) {
        rule.insert("stripBadChars".into(), json!(strip));
    }
    if let Some(headers) = site.get("headers") {
        rule.insert("headers".into(), headers.clone());
    }
    if let Some(body) = site.get("post_body").and_then(Value::as_str) {
        rule.insert("request_method".into(), json!("POST"));
        if let Ok(mut payload) = serde_json::from_str::<Value>(body) {
            merge_rule_payload(&mut payload, "{account}");
            rule.insert("request_payload".into(), payload);
        } else {
            let content_type = site
                .get("headers")
                .and_then(Value::as_object)?
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))?
                .1
                .as_str()?;
            if !content_type.starts_with("application/x-www-form-urlencoded") {
                return None;
            }
            let pairs: Vec<_> = url::form_urlencoded::parse(body.as_bytes())
                .map(|(key, value)| (key.into_owned(), value.replace("{account}", "{}")))
                .collect();
            rule.insert("requestForm".into(), json!(pairs));
        }
    }
    Some(value)
}

fn social_rule(site: &Value, shared: &BTreeMap<&str, &Value>) -> Option<(String, Value)> {
    let url = site.get("url")?.as_str()?.replace("{username}", "{}");
    let sample = catalog::build_url(&url, SAMPLE).ok()?;
    let host = sample.host_str()?;
    let name = host
        .strip_prefix("www.")
        .unwrap_or(host)
        .strip_prefix(&format!("{SAMPLE}."))
        .unwrap_or_else(|| host.strip_prefix("www.").unwrap_or(host));
    let mut present = Vec::new();
    let mut missing = Vec::new();
    let mut advanced_present = Vec::new();
    let mut advanced_missing = Vec::new();
    let mut special = false;
    for detection in site.get("detections")?.as_array()? {
        let detections = detection
            .get("name")
            .and_then(Value::as_str)
            .and_then(|name| shared.get(name))
            .and_then(|rule| rule.get("detections"))
            .and_then(Value::as_array)
            .map_or_else(|| std::slice::from_ref(detection), Vec::as_slice);
        for detection in detections {
            let (present, missing) = match detection.get("type").and_then(Value::as_str) {
                Some("normal") => (&mut present, &mut missing),
                Some("advanced") => (&mut advanced_present, &mut advanced_missing),
                Some("special") => {
                    special = true;
                    continue;
                }
                _ => continue,
            };
            let Some(text) = detection
                .get("string")
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
            else {
                continue;
            };
            match detection.get("return").and_then(Value::as_str) {
                Some("true") => present.push(text),
                Some("false") => missing.push(text),
                _ => {}
            }
        }
    }
    let browser = present.is_empty()
        && missing.is_empty()
        && !(advanced_present.is_empty() && advanced_missing.is_empty());
    if browser {
        (present, missing) = (advanced_present, advanced_missing);
    }
    let unavailable = if present.is_empty() && missing.is_empty() {
        Some(if special {
            "requires a provider-specific Social Analyzer function"
        } else {
            "upstream entry has no detection logic"
        })
    } else {
        None
    };
    Some((
        name.to_owned(),
        json!({
            "url": url, "errorType": if unavailable.is_some() { "status_code" } else { "message" },
            "presenceMsg": present, "errorMsg": missing, "unavailable": unavailable,
            "browser": browser,
            "source": "Social Analyzer", "isNSFW": site.get("nsfw").and_then(Value::as_str) == Some("true"),
        }),
    ))
}

struct Merge {
    data: Map<String, Value>,
    names: HashSet<String>,
    profiles: HashSet<String>,
}

impl Merge {
    fn add(&mut self, candidate: Option<(String, Value)>, count: &mut ImportCount) {
        let Some((mut name, rule)) = candidate else {
            count.unsupported += 1;
            return;
        };
        let Some(key) = rule
            .get("url")
            .and_then(Value::as_str)
            .and_then(profile_key)
        else {
            count.unsupported += 1;
            return;
        };
        let unavailable = rule.get("unavailable").and_then(Value::as_str);
        let variant = rule
            .get("identifierType")
            .and_then(Value::as_str)
            .or_else(|| rule.get("transport").and_then(Value::as_str))
            .or_else(|| {
                (rule.get("browser").and_then(Value::as_bool) == Some(true)).then_some("browser")
            });
        let special = unavailable.is_some() || variant.is_some();
        let mut folded = name.to_ascii_lowercase();
        if special && self.names.contains(&folded) {
            name = format!("{name} [{}]", key.replace(SAMPLE, "{username}"));
            folded = name.to_ascii_lowercase();
        }
        if let Some(reason) = unavailable {
            count.unavailable.insert(name.clone(), reason.into());
        }
        let key = match variant {
            Some(variant) => format!("{variant} {key}"),
            None => key,
        };
        if self.names.contains(&folded) || self.profiles.contains(&key) {
            count.duplicate += 1;
            return;
        }
        let optional_urls_valid = ["urlMain", "urlProbe"].into_iter().all(|field| {
            rule.get(field)
                .and_then(Value::as_str)
                .is_none_or(|url| url.is_empty() || catalog::build_url(url, SAMPLE).is_ok())
        });
        if !optional_urls_valid
            || name.starts_with('$')
            || name.trim().is_empty()
            || name.chars().any(char::is_control)
        {
            count.unsupported += 1;
            return;
        }
        self.names.insert(folded);
        self.profiles.insert(key);
        self.data.insert(name, rule);
        count.added += 1;
    }
}

fn imports(source: &str) -> ImportCount {
    ImportCount {
        source: source.into(),
        added: 0,
        duplicate: 0,
        unsupported: 0,
        unavailable: BTreeMap::new(),
    }
}

pub(crate) fn merge(
    sherlock: &str,
    maigret: &str,
    wmn: &str,
    social: &str,
) -> Result<(String, Vec<ImportCount>)> {
    let data: Map<String, Value> =
        serde_json::from_str(sherlock).context("invalid Sherlock rules")?;
    let names = data.keys().map(|name| name.to_ascii_lowercase()).collect();
    let profiles = data
        .values()
        .filter_map(|rule| {
            rule.get("url")
                .and_then(Value::as_str)
                .and_then(profile_key)
        })
        .collect();
    let mut merge = Merge {
        data,
        names,
        profiles,
    };
    let mut maigret_count = imports("Maigret");
    let mut wmn_count = imports("WhatsMyName");
    let mut social_count = imports("Social Analyzer");
    let mut deferred = Vec::new();

    {
        let data: Value = serde_json::from_str(wmn).context("invalid WhatsMyName rules")?;
        let sites = data
            .get("sites")
            .and_then(Value::as_array)
            .context("WhatsMyName sites missing")?;
        ensure!(!sites.is_empty(), "WhatsMyName sites are empty");
        for site in sites {
            let candidate = site
                .get("name")
                .and_then(Value::as_str)
                .and_then(|name| wmn_rule(site).map(|rule| (name.into(), rule)));
            merge.add(candidate, &mut wmn_count);
        }
    }
    {
        let data: Value = serde_json::from_str(maigret).context("invalid Maigret rules")?;
        let sites = data
            .get("sites")
            .and_then(Value::as_object)
            .context("Maigret sites missing")?;
        ensure!(!sites.is_empty(), "Maigret sites are empty");
        let engines = data.get("engines").context("Maigret engines missing")?;
        for (name, site) in sites {
            let candidate = maigret_rule(site, engines).map(|rule| (name.clone(), rule));
            if candidate
                .as_ref()
                .is_some_and(|(_, rule)| rule["unavailable"].is_string())
            {
                deferred.push(candidate);
            } else {
                merge.add(candidate, &mut maigret_count);
            }
        }
    }
    {
        let data: Value = serde_json::from_str(social).context("invalid Social Analyzer rules")?;
        let sites = data
            .get("websites_entries")
            .and_then(Value::as_array)
            .context("Social Analyzer sites missing")?;
        ensure!(!sites.is_empty(), "Social Analyzer sites are empty");
        let shared: BTreeMap<_, _> = data
            .get("shared_detections")
            .and_then(Value::as_array)
            .context("Social Analyzer shared detections missing")?
            .iter()
            .filter_map(|rule| Some((rule.get("name")?.as_str()?, rule)))
            .collect();
        for site in sites {
            merge.add(social_rule(site, &shared), &mut social_count);
        }
    }

    for candidate in deferred {
        merge.add(candidate, &mut maigret_count);
    }

    merge.data.insert(
        "$sources".into(),
        json!({
            "Sherlock": "https://github.com/sherlock-project/sherlock",
            "WhatsMyName": "https://github.com/WebBreacher/WhatsMyName",
            "Maigret": "https://github.com/soxoj/maigret",
            "Social Analyzer": "https://github.com/qeeqbox/social-analyzer",
        }),
    );
    let mut bytes = Bytes::new(catalog::MAX_SYNC_CATALOG_BYTES);
    serde_json::to_writer(&mut bytes, &merge.data).context("merged catalog is too large")?;
    Ok((
        String::from_utf8(bytes.into_vec())?,
        vec![wmn_count, maigret_count, social_count],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_rules_preserve_lookup_requirements_and_detection_gaps() {
        let sources = merge(
            r#"{"Example":{"url":"https://example.test/{}","errorType":"status_code"}}"#,
            r#"{"sites":{
                "Typed":{"url":"https://example.test/{username}","checkType":"status_code","type":"orcid"},
                "Domain":{"url":"{username}.com","checkType":"status_code","protocol":"dns"},
                "Session":{"url":"https://session.test/{username}","checkType":"status_code","activation":{}}
            },"engines":{}}"#,
            r#"{"sites":[{"name":"WMN","uri_check":"https://wmn.test/{account}","e_code":200,"e_string":"","m_code":404,"m_string":""}]}"#,
            r#"{"websites_entries":[
               {"url":"https://example.test/{username}","detections":[{"type":"advanced","return":"true","string":"marker"}]},
               {"url":"https://empty.test/{username}","detections":[]}
            ],"shared_detections":[]}"#,
        ).unwrap();
        let sites = catalog::load_synced(&sources.0, "", &[]).unwrap();
        assert_eq!(sites.len(), 7);
        assert!(
            sites
                .iter()
                .any(|site| site.identifier_type.as_deref() == Some("orcid"))
        );
        assert!(
            sites
                .iter()
                .any(|site| site.transport == catalog::Transport::Dns)
        );
        assert!(
            sites
                .iter()
                .any(|site| site.browser && site.presence_messages == ["marker"])
        );
        assert_eq!(
            sites
                .iter()
                .filter(|site| site.unavailable.is_some())
                .count(),
            2
        );
    }

    #[test]
    fn merge_keeps_sherlock_and_imports_unique_rules_from_all_sources() {
        let sherlock =
            r#"{"Original":{"url":"https://www.example.test/users/{}","errorType":"status_code"}}"#;
        let wmn = r#"{"sites":[
          {"name":"Same profile","uri_check":"http://example.test/users/{account}/","e_code":200,"e_string":"yes","m_code":404,"m_string":""},
          {"name":"Unique WMN","uri_check":"https://wmn.test/{account}","e_code":200,"e_string":"yes","m_code":200,"m_string":"no"}
        ]}"#;
        let maigret = r#"{"sites":{"Unique Maigret":{"urlMain":"https://maigret.test","engine":"forum"}},
          "engines":{"forum":{"site":{"url":"{urlMain}/member/{username}","checkType":"message","presenseStrs":["profile"]}}}}"#;
        let social = r#"{"websites_entries":[{"url":"https://social.test/{username}","detections":[{"name":"shared","type":"shared"}]}],
          "shared_detections":[{"name":"shared","detections":[{"return":"true","type":"normal","string":"user"}]}]}"#;
        let (data, counts) = merge(sherlock, maigret, wmn, social).unwrap();
        let sites = catalog::load_synced(&data, "", &[]).unwrap();
        assert_eq!(sites.len(), 4);
        assert!(
            sites
                .iter()
                .any(|site| site.name == "Original" && site.source.is_none())
        );
        assert!(
            sites.iter().any(|site| site.name == "Unique Maigret"
                && site.url == "https://maigret.test/member/{}")
        );
        assert!(
            sites
                .iter()
                .any(|site| site.name == "social.test" && site.presence_messages == ["user"])
        );
        assert_eq!(
            counts
                .iter()
                .map(|count| (count.added, count.duplicate))
                .collect::<Vec<_>>(),
            [(1, 1), (1, 0), (1, 0)]
        );
    }
}
