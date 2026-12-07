# Sherlock Rust performance audit

Measured on Apple M4 with 16 GiB RAM, macOS 27.2.1, and Rust 1.96.0. The baseline is the Rust implementation immediately before this audit. Most CLI rows use 20 fresh processes per build. The warm HTTP rows at 17,224 and 24,000 rules use repeated polling over a single keep-alive connection for five and four seconds respectively. All controlled workloads use the default four lookup jobs.

## Cold lookup comparison

Seven fresh release processes per workload on Apple M4 with 481 identical
site rules. Each implementation used four workers, a 10-second request
timeout, and HTTP/1.1 fixture responses. Python Sherlock 0.16.2 was pinned
to commit `8d04b63`. The [Python benchmark adapter](scripts/python_reference.py)
sets the worker count on the upstream session constructor. The upstream
request, result classification, and reporting code runs unchanged.
Rust uses `--no-cache`. The benchmark validates the exact matching URL set
and one request per site.

| Fixture | Median wall ms, Python / previous Rust / current Rust | Median CPU ms, Python / previous Rust / current Rust | Peak MiB, Python / previous Rust / current Rust |
| --- | ---: | ---: | ---: |
| 256 KiB matches | 589.76 / 41.67 / 30.04 | 673.69 / 34.34 / 27.80 | 344.05 / 9.53 / 9.67 |
| 1 MiB matches | 1,191.59 / 94.64 / 83.26 | 1,561.47 / 87.80 / 80.76 | 1,074.84 / 11.41 / 10.30 |
| Mixed 256 KiB matches and short 404s | 421.88 / 39.51 / 25.04 | 420.58 / 22.73 / 16.99 | 151.77 / 7.50 / 7.94 |
| Mixed 8 KiB matches and short 404s with 4 ms delay per request | 1,001.43 / 658.05 / 670.40 | 482.96 / 37.60 / 44.27 | 90.12 / 5.97 / 5.91 |

A short 404 or 410 body with a known length of at most 8 KiB can now be
consumed within a 10 ms budget so its HTTP connection can be reused. In the
mixed 256 KiB fixture, Rust opened four sockets after the change, down from
118, and finished 37% sooner. When the fixture added 4 ms of delay per
request, the scan took 2% longer than the previous Rust build. The new
Rust build used 6% more peak memory on the mixed 256 KiB fixture.

The scanner avoids a second HTTP client when no selected rule disables
redirects and avoids request URL cloning for the common GET path.
Preallocating the read buffer for regular catalog files reduced peak memory
when loading the pinned real catalog from 61.34 to 55.36 MiB. File reads
still enforce the configured byte limit.

```sh
python3 -m venv .bench-venv
.bench-venv/bin/python -m pip install 'git+https://github.com/sherlock-project/sherlock.git@8d04b63'
cargo build --release --locked
python3 scripts/benchmark.py --python .bench-venv/bin/sherlock --rounds 7 --jobs 4 --body-kib 256
python3 scripts/benchmark.py --python .bench-venv/bin/sherlock --rounds 7 --jobs 4 --body-kib 1024
python3 scripts/benchmark.py --python .bench-venv/bin/sherlock --rounds 7 --jobs 4 --body-kib 256 --mixed
python3 scripts/benchmark.py --python .bench-venv/bin/sherlock --rounds 7 --jobs 4 --body-kib 8 --mixed --latency-ms 4
```

Pass `--previous /path/to/previous/sherlock` to include an earlier Rust build.
These benchmarks compare with Python Sherlock. Maigret, WhatsMyName, and
Social Analyzer provide catalogs and detection techniques used by this project.

## Results

Latencies are in milliseconds. Throughput is completed commands or HTTP polls per second, calculated as the inverse of mean latency. CPU is median user plus system time per command. RSS is median peak resident memory per command. The smaller runs use 20 samples, so p99 is the slowest observed run.

| Workload | p50 before → after | p95 before → after | p99 before → after | Ops/s before → after | CPU ms before → after | Peak MiB before → after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Bundled catalog listing | 25.46 → 21.19 | 26.24 → 21.82 | 29.39 → 22.40 | 39.1 → 47.0 | 23.72 → 19.75 | 19.30 → 18.42 |
| Synced catalog listing, 17,224 sites | 107.53 → 70.83 | 111.40 → 72.57 | 112.08 → 75.78 | 9.3 → 14.1 | 105.51 → 68.95 | 78.02 → 61.72 |
| One site selected from synced catalog | 22.23 → 21.25 | 22.69 → 21.73 | 22.97 → 21.91 | 44.8 → 47.0 | 20.56 → 19.63 | 33.81 → 33.75 |
| Cold lookup, 32 sites | 5.77 → 5.35 | 6.27 → 6.28 | 7.31 → 6.37 | 174.7 → 184.0 | 3.05 → 2.89 | 5.59 → 5.41 |
| Cold lookup, 481 sites | 23.60 → 24.40 | 28.80 → 25.70 | 30.25 → 26.19 | 40.5 → 40.9 | 12.60 → 12.84 | 6.22 → 5.97 |
| Cold lookup, 4,096 sites | 176.60 → 176.54 | 191.24 → 184.38 | 229.19 → 184.51 | 5.5 → 5.6 | 89.84 → 89.27 | 10.73 → 8.79 |
| Cached CLI, 481 sites | 4.11 → 3.79 | 4.48 → 4.12 | 4.77 → 4.16 | 241.3 → 261.2 | 2.85 → 2.63 | 5.00 → 4.84 |
| Cached CLI, 4,096 sites | 10.74 → 10.15 | 11.02 → 10.48 | 11.08 → 10.80 | 93.4 → 98.4 | 9.43 → 8.77 | 9.57 → 7.67 |
| Cached HTTP, 481 sites | 0.397 → 0.063 | 0.516 → 0.101 | 0.571 → 0.108 | 2,395 → 13,837 | — | — |
| Cached HTTP, 4,096 sites | 2.654 → 0.101 | 2.716 → 0.118 | 2.734 → 0.144 | 376 → 9,608 | — | — |
| Cached HTTP, 17,224 sites | 10.891 → 0.134 | 11.312 → 0.150 | 11.582 → 0.163 | 92 → 7,883 | — | — |
| Cached HTTP, 24,000 sites | 15.416 → 0.142 | 15.893 → 0.158 | 16.157 → 0.171 | 65 → 7,364 | — | — |

The 24,000-site warm polling case improved **109× at p50** and **114× in throughput**. The fixture returns a match for one in sixteen sites and polls one username repeatedly. The first poll, alternating usernames, and responses over the 512 KiB memo limit still require serialization. A repeat on the final portable binary measured 15.449 → 0.142 ms at p50 and 62.5 → 6,396 polls/s, about 102× the original throughput. Cold HTTP lookup throughput was near baseline. The 4,096-site cold lookup used 18% less peak memory.

Full catalog listing used 35% less CPU time and 21% less peak RSS. It remained CPU-bound, averaging 98.1% versus 96.9% of one core. In the 4,096-site cold replay the processes used 50.5% and 50.6% of one core, reflecting socket waits and fixture scheduling. The benchmark reports OS-accounted filesystem blocks, context switches, major faults and output bytes. Warm page-cache CLI runs reported zero block transfers, so those counters do not measure write-call overhead.

### Live rule refresh

Three forced refreshes per build fetched and normalized the four public rule sources. Both builds reported the same import counts. These medians include network variability.

A separate live lookup of the public `sherlock-project` username against GitHub and GitLab returned the same verdicts and HTTP statuses in all five runs per build. Median wall time was 234.71 → 238.37 ms. Network latency dominated this two-site check.

| Metric | Baseline | Optimized |
| --- | ---: | ---: |
| Wall time | 3.30 s | 0.22 s |
| CPU time, user plus system | 3.18 s | 0.18 s |
| System CPU time | 2.87 s | 0.01 s |
| Peak RSS | 123.70 MiB | 110.11 MiB |
| Interposed libc `write` calls, separate run | 1,521,555 | 176 |
| Interposed allocation calls, separate run | 2,769,346 | 2,347,671 |

In a separate instrumented full listing, calls to `malloc`, `calloc`, and `realloc` fell from 1,135,238 to 805,972. The DYLD counters count calls to these symbols from interposable images. They exclude direct allocator-zone calls and run separately from wall-time measurements.

## Changes retained

- Compile each distinct username regex once per loaded catalog. The measured snapshot contained 883 pattern uses across 86 distinct strings. Shared compiled regexes retain the same pattern limits. Detection modes fit in a bitset and URL validation borrows unescaped usernames.
- Buffer snapshot writes in 64 KiB batches. A portable file lock prevents concurrent upstream refreshes. The refresh still validates and atomically publishes the same JSON format.
- Memoize one serialized HTTP result, within a 512 KiB budget. Each poll checks the existing disk cache key, expiration, and generation before reuse, so eviction and CLI writes still take effect. Legacy cache records remain readable. JSONL replay and writing reuse their per-record buffers.
- Preserve the bounded response scanner, challenge checks, redirect policy, input limits, and CLI/API job ownership. A proven nonblank ASCII prefix avoids validating the entire first chunk as UTF-8. Added coverage across every byte boundary of a challenge marker.
- Drain HTTP connections for up to three seconds after Ctrl-C or Unix SIGTERM. Incomplete results remain staged and are discarded.

macOS `sample` captured the original HTTP polling loop inside allocation and file-read paths while replaying 4,096 records. The post-audit hot path serves serialized bytes after the file-header check. Remote lookup latency, response streaming, and parsing the current on-disk catalog remain the main cold-path costs. Selected-site startup still reads and validates the snapshot structure.

## Build and algorithm trials

| Trial | Evidence | Decision |
| --- | --- | --- |
| Multi-pattern Aho–Corasick challenge detection | 481 × 1 MiB replay median rose from 95.12 to 304.27 ms | Reverted. Kept SIMD-backed substring searches from `memchr` |
| Native CPU, fat LTO, eight codegen units on the final crate | Large-body replay improved from 94.20 to 84.60 ms. Synced catalog listing measured 73.12 ms versus 70.83 ms for the portable build | Kept thin LTO, one codegen unit, and portable CPU settings |
| Compiler PGO on the final crate | Trained on the synced catalog and HTTP integration. Full listing measured 69.90 ms, while selecting one site slowed from 21.25 to 22.84 ms | Kept profile-free release settings |
| macOS allocator override `MallocNanoZone=0` | Full listing measured 72.50 ms and 61.33 MiB, versus 70.83 ms and 61.72 MiB with the default environment | Kept the system allocator defaults |
| Async worker pools, mmap, replacement allocator | The profiles and bounded streaming design did not justify adding threads, mappings, or a native allocator dependency for the measured workloads | Kept one Tokio runtime thread and bounded request futures |

The portable release still retains the existing no-unsafe Rust policy.

## Reproduce

Preserve the pre-change release binary and an actual synced snapshot. The measured snapshot SHA-256 was `d01c220772c05fb96a6bc278c35a65c8907b8d3763e9f1660307220d21507d89`. The current checkout does not require that exact snapshot, but use the same file for both binaries.

```sh
cargo build --workspace --release --locked
baseline=/path/to/baseline/sherlock
snapshot=/path/to/pinned/rules.json

for binary in "$baseline" target/release/sherlock2; do
  python3 scripts/benchmark_paths.py "$binary" --snapshot "$snapshot" --rounds 20
  for size in 17224 24000; do
    python3 scripts/benchmark_paths.py "$binary" --snapshot "$snapshot" \
      --only fixture --sizes "$size" --poll-seconds 5 --rounds 25
  done
  for round in 1 2 3; do
    scope="$(mktemp -d)"
    /usr/bin/time -lp env SHERLOCK_CACHE_DIR="$scope" "$binary" --sync-rules
  done
done
```

The benchmark uses loopback with persistent HTTP/1.1 connections and compares returned profile URLs to the fixture. The catalog exercise uses the real pinned rule snapshot. Run independently from other builds and report p99 with the sample count.

To profile on macOS, run the fixture benchmark with `--only fixture --sizes 4096 --poll-seconds 15` and sample its printed API PID with `sample PID 4 1 -file api.sample`. To reproduce the allocation and write counters on macOS, compile the interposer and instrument a separate process.

```sh
clang -dynamiclib -O2 scripts/count_allocations.c -o /tmp/sherlock-counters.dylib
scope="$(mktemp -d)"
cp "$snapshot" "$scope/rules.json"
SHERLOCK_CACHE_DIR="$scope" DYLD_INSERT_LIBRARIES=/tmp/sherlock-counters.dylib \
  target/release/sherlock2 --offline --list-sites >/dev/null
SHERLOCK_CACHE_DIR="$scope" DYLD_INSERT_LIBRARIES=/tmp/sherlock-counters.dylib \
  target/release/sherlock2 --sync-rules >/dev/null
```

The 1 MiB replay can be reproduced with `scripts/benchmark.py --python /path/to/venv/bin/sherlock --previous "$baseline" --rounds 7 --body-kib 1024`. The compiler trial used `cargo rustc --release --locked -- -C target-cpu=native -C lto=fat -C codegen-units=8`. For the PGO trial, compile with `cargo rustc --release --locked -- -C profile-generate=/absolute/path/to/profiles`, run the catalog exercise and `scripts/check_http.py`, merge the raw profiles with `llvm-profdata merge`, and rebuild with `-C profile-use=/absolute/path/to/merged.profdata`. Repeat both the catalog and lookup measurements before changing release settings.

## Verification

The portable release passed formatting, strict workspace Clippy, 22 unit tests, the workspace release build, and the HTTP and CLI concurrency integration test. RustSec scanned the locked dependency graph and reported no advisories. Validation and tests ran on macOS Arm64. The installed stable toolchain does not provide Miri.
