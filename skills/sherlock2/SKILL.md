---
name: sherlock2
description: Use Sherlock2 to check public profiles by username through its Rust CLI or local HTTP API. Interpret candidate matches, missing profiles, skipped checks, and inconclusive results.
---

# Sherlock2

Use the `sherlock2` executable. From a repository checkout the release binary is `target/release/sherlock2` on macOS and Linux, or `target\release\sherlock2.exe` on Windows.

## CLI

```sh
sherlock2 USERNAME --format json --print-all
sherlock2 USERNAME --format json --print-all --no-cache
```

Omit `--site` to search all applicable rules in the available catalogs. Rules flagged by their source are skipped by default. Use `--ignore-exclusions` to include them. Repeat `--site` to limit the search when the request names specific sites. Run `--list-sites` to discover exact site names. Use `--offline` to avoid refreshing rules while still querying providers. Use `--no-cache` to force a fresh lookup when freshness matters.

Prefer JSON when you need evidence or per-site outcomes. Use `--pipe` for candidate URLs alone. It omits sites that produced other outcomes.

## Local HTTP API

```sh
sherlock2 --http 8080
```

Start the server separately. Submit one literal username as a URL-encoded query parameter.

```sh
curl -sS -G --data-urlencode 'username=USERNAME' http://127.0.0.1:8080/start
curl -sS -G --data-urlencode 'username=USERNAME' http://127.0.0.1:8080/result
```

- `200 complete` returns candidate matches as site and URL pairs.
- `202 running` means the job is in progress. Poll `/result` about once a second.
- `404 missing` on `/result` means there is no active or cached job for that username. Use `/start` when a lookup is wanted.
- `429` on `/start` means the server is working on a different username. Wait before retrying.

Repeated starts reuse an active job or a cached result. CLI and API share a cache with a 15-minute TTL. Read [OpenAPI](../../docs/openapi.json) for the full response contract.

## Interpret results

| CLI verdict | Meaning |
| --- | --- |
| `found` | The site returned the rule's positive signal. A username match does not establish who owns the profile. |
| `not_found` | The site returned the rule's absence signal at lookup time. |
| `inconclusive` | The available response was insufficient. Read `detail` and `http_status` for rate limits, challenges, network errors, or missing detection support. |
| `skipped` | The identifier did not fit the rule's requirements. Read `detail` for the reason. |

Report matches as candidates with their site and profile URL when available. For `Discord (User)`, report `username taken`. Its URL is the username availability endpoint, and the result gives no evidence of account ownership. Flag `upstream_excluded` entries as possible false positives, and inspect `nsfw` before sharing links. An empty API result means no candidates were returned. Use CLI JSON to distinguish misses from blocked, skipped, or inconclusive checks.
