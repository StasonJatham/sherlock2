use crate::bounded::Bytes;
use anyhow::{Context, Result, ensure};
use reqwest::{
    Client, ClientBuilder, Url,
    dns::{Addrs, Name, Resolve, Resolving},
    redirect::Policy,
};
use serde::Deserialize;
use std::{
    io::Write,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

pub(crate) const CONNECT_BUDGET: Duration = Duration::from_secs(4);

#[derive(Clone)]
pub(crate) struct Doh {
    client: Client,
    endpoint: Url,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

#[derive(Deserialize)]
struct Reply {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "Answer", default)]
    answers: Vec<Answer>,
}

impl Doh {
    pub(crate) fn new(endpoint: Url) -> Result<Self> {
        ensure!(
            endpoint.scheme() == "https"
                && matches!(
                    endpoint.host(),
                    Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))
                )
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "--dns-over-https requires an HTTPS URL with a literal IP address and no credentials, query, or fragment"
        );
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(CONNECT_BUDGET)
            .build()?;
        Ok(Self { client, endpoint })
    }

    async fn query(&self, host: &str, kind: u16) -> Result<Vec<SocketAddr>> {
        let mut response = self
            .client
            .get(self.endpoint.clone())
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .query(&[
                ("name", host),
                ("type", if kind == 1 { "A" } else { "AAAA" }),
            ])
            .send()
            .await
            .map_err(reqwest::Error::without_url)?
            .error_for_status()
            .map_err(reqwest::Error::without_url)?;
        let mut body = Bytes::new(64 * 1024);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            body.write_all(&chunk)
                .context("DNS response exceeds 64 KiB")?;
        }
        let reply: Reply = serde_json::from_slice(&body.into_vec())?;
        ensure!(
            matches!(reply.status, 0 | 3),
            "DNS resolver returned status {}",
            reply.status
        );
        if reply.status == 3 {
            return Ok(Vec::new());
        }
        Ok(reply
            .answers
            .into_iter()
            .filter(|answer| answer.kind == kind)
            .filter_map(|answer| answer.data.parse::<IpAddr>().ok())
            .filter(|ip| ip.is_ipv4() == (kind == 1))
            .map(|ip| SocketAddr::new(ip, 0))
            .collect())
    }

    pub(crate) async fn lookup(&self, host: &str) -> Result<Vec<SocketAddr>> {
        let (ipv4, ipv6) = tokio::join!(self.query(host, 1), self.query(host, 28));
        match (ipv4, ipv6) {
            (Ok(mut left), Ok(right)) => {
                left.extend(right);
                Ok(left)
            }
            (Ok(addrs), Err(_)) | (Err(_), Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }
}

impl Resolve for Doh {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        Box::pin(async move {
            let addresses = resolver
                .lookup(name.as_str())
                .await
                .context("custom DNS lookup failed")
                .map_err(anyhow::Error::into_boxed_dyn_error)?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

pub(crate) fn configure(builder: ClientBuilder, resolver: Option<&Arc<Doh>>) -> ClientBuilder {
    match resolver {
        Some(resolver) => builder.dns_resolver(Arc::clone(resolver)),
        None => builder,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn doh_requires_https_and_a_literal_ip() {
        for endpoint in [
            "http://1.1.1.1/dns-query",
            "https://cloudflare-dns.com/dns-query",
            "https://1.1.1.1/dns-query?name=example.com",
        ] {
            assert!(Doh::new(Url::parse(endpoint).unwrap()).is_err());
        }
        assert!(Doh::new(Url::parse("https://1.1.1.1/dns-query").unwrap()).is_ok());
    }
}
