# Sherlock2 reference

## Rule coverage

A measured sync produced **17,224 deduplicated entries** across four catalogs.
The counts reflect the rules retained from each source after deduplication
and can change as the catalogs evolve.

| Source | Retained entries |
| --- | ---: |
| Sherlock Project | 481 |
| WhatsMyName | 458 |
| Maigret | 15,912 |
| Social Analyzer | 373 |

```sh
sherlock2 --sync-rules
sherlock2 --list-sites
```

Normal lookups refresh the cached catalogs every 24 hours. An existing
cache stays usable when a refresh fails, with an automatic retry after
15 minutes. `--sync-rules` forces a refresh and prints the number of rules
added, deduplicated, or rejected for each project. It also names entries
that lack an executable check, including entries matched by deduplication.
`--offline` uses existing cached or bundled rules. `--local` selects bundled
Sherlock and community rules. Listing sites does not trigger a refresh.

Sherlock rules take precedence, followed by WhatsMyName, Maigret, and
Social Analyzer. Duplication is checked by case-insensitive site name and
normalized profile URL. New rules identify their source in JSON findings.
The importer processes all four catalogs. Of the
[81 previously unsupported entries](rule-coverage.md), 50 now have a
lookup path. The other 31 are reported by name because they have no detection
logic, require provider sessions, or rely on sign-in or sign-up flows. A rule
can be accounted for as a duplicate when an existing rule covers the same URL.
WhatsMyName is archived, so its source data is expected to stay fixed.

| Rule type | How Sherlock runs it |
| --- | --- |
| HTTP | Uses the upstream status, body, redirect, or request signature. Includes Maigret engine templates and Social Analyzer shared HTTP detections |
| Typed identifiers | Use `--id-type orcid`, `--id-type gaia_id`, or the matching Maigret identifier type. Only matching rules receive the supplied ID |
| DNS | Uses the local resolver in direct mode. A resolving name is reported as an inconclusive domain lead with `--print-all` or `--format json` |
| Tor and I2P | Use `--tor-proxy socks5h://127.0.0.1:9050` or `--i2p-proxy http://127.0.0.1:4444`. Network-specific rules stay inconclusive without their proxy |
| Rendered pages | Use `--browser /path/to/chromium` for Social Analyzer's advanced markers. Sherlock runs one browser process at a time. A rendered page with no matching marker stays inconclusive |
| Missing detection logic, provider session activation, or special provider functions | Retained for visibility where unique. These entries report an explicit inconclusive reason |

```sh
sherlock2 0000-0002-1825-0097 --id-type orcid --site ORCID --print-all
sherlock2 example --site '{username}.com' --print-all
sherlock2 example --site anilist.co --browser /path/to/chromium --print-all
```

Default scans include applicable username rules, including adult sites, and
skip rules flagged by their source. Use `--ignore-exclusions` to include
flagged rules. Text reports warn about possible false matches, and JSON and
CSV expose the `upstream_excluded` and `nsfw` flags. The `Discord (User)` text
result says `username taken` when Discord reports the name is unavailable.
Use `--site` or `--local` to narrow a large lookup.

The bundled [site catalog](../data/sites.json) comes from Sherlock commit
`8d04b63`. The bundled [exclusion list](../data/exclusions.txt) is pinned
to commit `79a5164` of the upstream exclusions branch. Additional catalogs
are downloaded into the local cache. Set `SHERLOCK_CACHE_DIR` to override
its location.

## Lookup speed

Sherlock2 defaults to 12 regular checks, up to 10 slow background checks, and a 15-second request timeout.
After two seconds, a check can move to the background to open a slot for
another site. The default allows up to 22 concurrent checks.
Set `--jobs` to a total of up to 100. The scheduler reserves up to 10 slots
for slow checks from the part of that budget above 12.

If background slots are full and there are untried sites, slow read-only
response bodies can be queued for one retry. A retry is eligible after
response headers arrive. The retry queue holds at most as many entries as
there are background slots. The progress line shows active background checks
and queued retries.

Sherlock2 uses recent per-site lookup durations to prioritize faster sites on
later runs. It records a weighted average in milliseconds in
`.sherlock2-latency-ms.json` in the project directory when run from a checkout.
Installed use elsewhere stores it in the cache directory. An explicit
`SHERLOCK_CACHE_DIR` also directs timing data to that cache. Skipped checks and
cached results do not update timings.

Connection setup, including DNS, has a four-second budget or the
`--timeout` value when it is shorter. Use `--jobs 4` to lower resource use
or `--timeout 60` to give slow responses more time. A timed-out check is
inconclusive.

## Custom DNS resolver

Use a DNS-over-HTTPS JSON endpoint with a literal-IP HTTPS URL. For example:

```sh
sherlock2 NAME --dns-over-https https://1.1.1.1/dns-query
```

This applies only to Sherlock2. The selected provider receives hostname
queries. Browser rendering and DNS handled by remote proxies use their own
resolvers. The IP-address URL lets the resolver work even when system DNS
is unavailable. [Cloudflare DNS JSON API](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/)

## CLI compatibility

The Rust CLI accepts every flag and alias from upstream Sherlock 0.16.2
at commit `8d04b63`. These examples use the upstream flag names:

```sh
sherlock2 user1 --site GitHub -d --no-color --timeout 2.5
sherlock2 user1 -fo reports --txt --csv --xlsx
sherlock2 user1 user2 --csv --print-all
sherlock2 user1 -j ./data/sites.json --site GitHub
sherlock2 user1 --local --site GitHub --dump-response
```

| Flags | Behavior |
| --- | --- |
| `-h`, `--help`, `--version` | Show CLI help or the installed Rust version |
| `--verbose`, `--debug`, `-v`, `-d` | Show timing and HTTP status |
| `--folderoutput`, `-fo` | Directory for TXT and CSV reports. XLSX goes to the working directory, as upstream does |
| `--output`, `-o` | Choose the single-username TXT path or the structured `--format` destination |
| `--txt`, `--csv`, `--xlsx` | Create the corresponding per-username reports |
| `--site` | Select a site case-insensitively. Repeat to select more than one |
| `--proxy`, `-p` | Use an HTTP, HTTPS, or SOCKS proxy for profile lookups |
| `--dump-response` | Dump up to 2 MiB per HTTP response. With JSON or CSV stdout, dumps go to stderr |
| `--json`, `-j` | Load a Sherlock data file, HTTP(S) URL, or upstream pull request number |
| `--timeout` | Set the request timeout in seconds, including fractions |
| `--print-all`, `--print-found` | Show all verdicts or candidate matches. `--print-all` takes precedence |
| `--no-color` | Disable terminal colors |
| `--browse`, `-b` | Open candidate profiles in the system default browser |
| `--local`, `-l` | Force the bundled rules without refreshing |
| `--nsfw` | Include adult sites when using `--upstream-defaults` |
| `--ignore-exclusions` | Include rules flagged by their source, even with an explicit `--site` |

Use `--upstream-defaults` to apply upstream's default Sherlock-only site
filtering. Explicit `--site` selections remain available under either policy.
Results can arrive in completion order because profile checks run concurrently.

## Input limits

Custom catalogs are capped at 4 MiB and 4,096 entries. The merged cache
is capped at 32 MiB for catalog data and 24,000 entries. Duplicate site
names and invalid profile or probe URLs are rejected before lookups.
Rules accept HTTP(S) URLs without embedded credentials. Expanded URLs are
limited to 8 KiB and encoded JSON request bodies to 64 KiB.

Response marker checks stop at 2 MiB. Explicit response dumps retain at most
2 MiB per request and run at most four requests concurrently. These limits
apply to data Sherlock reads and retains. Total process memory also includes
the catalog, regular expressions, TLS, and the HTTP runtime.

Report destinations are checked before profile requests begin. Each file
is staged in its destination directory and replaced only after that report
has been written successfully.
