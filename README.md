# Sherlock2

A fast, low-memory Rust OSINT tool for finding public profiles by username. Sherlock2 combines rules from Sherlock, WhatsMyName, Maigret, and Social Analyzer in one CLI and local HTTP API.

A measured sync produced **17,224 deduplicated catalog entries**. See [rule coverage](docs/usage.md#rule-coverage) for supported checks and limitations.

## Quickstart

With Git and Rust installed, run this in Bash or Zsh on macOS or Linux:

```sh
installer=$(curl -fsSL https://raw.githubusercontent.com/StasonJatham/sherlock2/557b2a39ce31/scripts/install.sh) && eval "$installer"
sherlock2 NAME
```

Replace `NAME` with the username you want to search. The installer updates
PATH in this terminal and your shell profile for future terminals.
Run it again to update. Set `SHERLOCK2_INSTALL_DIR` to change the default
install directory, `~/.local/bin`.

On Windows, run `cargo install --git https://github.com/StasonJatham/sherlock2 --locked`.

Sherlock2 searches all applicable rules from the synced catalogs by default and skips rules flagged by their source. Use `--ignore-exclusions` to include them. Interactive text scans show a live site count on stderr. By default, 12 regular checks run in parallel, with up to 10 slow checks in the background. Slow checks can move to a background queue, and later runs prioritize sites by their recorded response times. Use `--format json` for structured findings, `--pipe` for matching URLs, and `--sync-rules` to refresh the catalogs. Run `sherlock2 --http` to start the local API at `127.0.0.1:8080`. [CLI reference](docs/usage.md) · [OpenAPI](docs/openapi.json) · [Agent skill](skills/sherlock2/SKILL.md)

## Benchmarks

Median of seven uncached runs per fixture on Apple M4. Both tools checked the same 481 sites with four workers and a 10-second timeout.

| Response fixture | Python Sherlock | Sherlock2 | Peak memory, Python → Rust |
| --- | ---: | ---: | ---: |
| 256 KiB | 590 ms | 30 ms | 344 → 9.7 MiB |
| 1 MiB | 1,192 ms | 83 ms | 1,075 → 10.3 MiB |
| Mixed hits and misses | 422 ms | 25 ms | 152 → 7.9 MiB |

These are loopback benchmarks. Live speed depends on provider latency and rate limits. [Reproduce the benchmarks](PERFORMANCE.md#cold-lookup-comparison).

## Contribute

Add site rules to [data/community.json](data/community.json). The [contribution guide](CONTRIBUTING.md) explains how to verify matching and missing profiles before opening a PR.

## License and credits

Sherlock2 is [MIT-licensed](LICENSE). It builds on the original CLI and rule catalog from the [Sherlock Project](https://github.com/sherlock-project/sherlock). Thanks to [WhatsMyName](https://github.com/WebBreacher/WhatsMyName), [Maigret](https://github.com/soxoj/maigret), and [Social Analyzer](https://github.com/qeeqbox/social-analyzer) for their catalogs and detection techniques. Downloaded catalogs retain their upstream licenses.
