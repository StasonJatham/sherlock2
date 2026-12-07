# Sherlock in Rust

Search for public username profiles with a low-memory Rust CLI or a local HTTP API. Sherlock in Rust combines the Sherlock Project, WhatsMyName, Maigret, and Social Analyzer catalogs in one deduplicated search. Use it when you want broad rule coverage, streaming CLI output, or an API for local integrations.

[Quickstart](#quickstart) · [HTTP API](#http-api) · [Rule coverage](#rule-coverage) · [Benchmarks](#cold-lookup-benchmarks) · [Credits](#license-and-credits)

## Quickstart

With Rust and Cargo installed, install and try a lookup.

```sh
cargo install --git https://github.com/StasonJatham/sherlock-rust --locked
sherlock sherlock-project --site GitHub
```

From a clone, use `cargo build --release --locked`. The binary is
`target/release/sherlock` on macOS and Linux, or `target\release\sherlock.exe` on Windows.

| Task | Example |
| --- | --- |
| Check multiple usernames | `sherlock user1 user2` |
| Try separator variants | `sherlock 'user{?}name'` |
| Select sites | `sherlock user1 --site GitHub --site GitLab` |
| List sites without network requests | `sherlock --list-sites` |
| Refresh upstream rules now | `sherlock --sync-rules` |
| Use cached or bundled rules | `sherlock user1 --offline` |
| Show every verdict | `sherlock user1 --print-all` |
| Export JSON | `sherlock user1 --format json -o results.json` |
| Export CSV matches | `sherlock user1 --format csv --print-found -o matches.csv` |
| Stream candidate URLs | `sherlock user1 --pipe` |
| Use a local Sherlock-format catalog | `sherlock user1 --site-data sites.json` |

The default is four concurrent requests with a 60-second per-request timeout.
Use `--jobs` and `--timeout` to adjust them. The program supports GET, HEAD, POST, and PUT
lookup rules. It scans each response in chunks up to a total of 2 MiB,
retaining only the overlap needed to detect markers across chunk boundaries. Rate limits, verification challenges, and
unavailable services appear as inconclusive. A candidate is evidence that
a profile URL may exist. The same username can belong to different people.

## HTTP API

Run `sherlock --http` to listen on `127.0.0.1:8080`, or pass a port as
`sherlock --http 8085`. The API uses the same lookup settings as the CLI,
including `--site`, `--offline`, and `--jobs`.

```sh
sherlock --http 8080 --site GitHub
curl --get --data-urlencode 'username=sherlock-project' http://127.0.0.1:8080/start
curl --get --data-urlencode 'username=sherlock-project' http://127.0.0.1:8080/result
```

- `GET /start?username=…` starts or joins a lookup. It returns an existing result when available.
- `GET /result?username=…` returns the current status without starting a lookup.
- `GET /openapi.json` serves the [OpenAPI document](docs/openapi.json).

A running job returns **202** with `{"username":"example","status":"running"}`.
Poll once a second until it returns **200** with
`{"username":"example","status":"complete","results":[]}`. On a match, each
result contains the site and profile URL. `/result` returns **404** when
there is no active or cached lookup. Each server runs one username at a time
and returns **429** for a different uncached username while busy.

The CLI and HTTP API share the on-disk cache. Identical usernames and
lookup settings reuse completed work for up to 15 minutes. Concurrent
identical lookups share a file lock across processes. The cache holds up to
32 results, with up to 16 MiB per result, and can evict results early.
`--no-cache` requests a fresh CLI lookup. Raw response dumps always run fresh.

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
sherlock --sync-rules
sherlock --list-sites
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
[81 previously unsupported entries](docs/rule-coverage.md), 50 now have a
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
sherlock 0000-0002-1825-0097 --id-type orcid --site ORCID --print-all
sherlock example --site '{username}.com' --print-all
sherlock example --site anilist.co --browser /path/to/chromium --print-all
```

All applicable username rules are enabled by default, including adult sites and
upstream false-positive exclusions. JSON and CSV carry the `nsfw` and
`upstream_excluded` flags. A lookup honors the site's input format. Use
`--site` or `--local` to narrow a large lookup.

The bundled [site catalog](data/sites.json) comes from Sherlock commit
`8d04b63`. The bundled [exclusion list](data/exclusions.txt) is pinned
to commit `79a5164` of the upstream exclusions branch. Additional catalogs
are downloaded into the local cache. Set `SHERLOCK_CACHE_DIR` to override
its location.

## Cold lookup benchmarks

Median results for 481 uncached checks on Apple M4. Both implementations
used the same endpoints, expected matches, four-worker limit, and 10-second
timeout.

| Responses | Python Sherlock | Sherlock in Rust | Speedup | Peak memory, Python → Rust |
| --- | ---: | ---: | ---: | ---: |
| 256 KiB | 589.76 ms | 30.04 ms | 19.6× | 344.05 → 9.67 MiB |
| 1 MiB | 1,191.59 ms | 83.26 ms | 14.3× | 1,074.84 → 10.30 MiB |
| Mixed 256 KiB and short misses | 421.88 ms | 25.04 ms | 16.8× | 151.77 → 7.94 MiB |

[Reproduce the benchmark](PERFORMANCE.md#cold-lookup-comparison). These are
loopback measurements against upstream Python Sherlock. Live lookups also
depend on provider latency and rate limits.

## CLI compatibility

The Rust CLI accepts every flag and alias from upstream Sherlock 0.16.2
at commit `8d04b63`. These examples use the upstream flag names:

```sh
sherlock user1 --site GitHub -d --no-color --timeout 2.5
sherlock user1 -fo reports --txt --csv --xlsx
sherlock user1 user2 --csv --print-all
sherlock user1 -j ./data/sites.json --site GitHub
sherlock user1 --local --site GitHub --dump-response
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
| `--nsfw`, `--ignore-exclusions` | Include these site groups when using `--upstream-defaults` |

This port selects all applicable username rules by default. Use `--upstream-defaults` to
apply upstream's default Sherlock-only site filtering. Explicit `--site` selections remain
available under either policy. Results can arrive in completion order because
profile checks run concurrently.

## Contribute a rule

Add local rules to [data/community.json](data/community.json). They are
available with bundled and synced catalogs. See the [contribution guide](CONTRIBUTING.md)
for the rule schema, verification commands, and pull request checklist.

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

## License and credits

Sherlock in Rust exists because these projects and their contributors maintain the rules and detection techniques it uses.

- [Sherlock Project](https://github.com/sherlock-project/sherlock) originated the CLI and the bundled MIT-licensed catalog.
- [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) contributes a public account catalog and carefully maintained response signatures under CC BY-SA 4.0.
- [Maigret](https://github.com/soxoj/maigret) contributes a broad site catalog, reusable engine templates, and typed identifier rules under the MIT license.
- [Social Analyzer](https://github.com/qeeqbox/social-analyzer) contributes shared HTTP and rendered-page detections under AGPL-3.0.

Additional catalogs are fetched at runtime and retain their upstream licenses. See [LICENSE](LICENSE) for this repository.
