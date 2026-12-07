import argparse
import http.server
import json
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter


def measure(command, directory):
    with tempfile.TemporaryFile() as output:
        start = time.perf_counter()
        env = {**os.environ, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1", "SHERLOCK_CACHE_DIR": str(directory)}
        child = subprocess.Popen(
            command, cwd=directory, stdout=output, stderr=subprocess.STDOUT, env=env
        )
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        elapsed = time.perf_counter() - start
        output.seek(0)
        text = output.read().decode(errors="replace")
        if child.returncode:
            raise RuntimeError(f"{command[0]} exited {child.returncode}: {text[-1200:]}")
    rss_scale = 1024**2 if sys.platform == "darwin" else 1024
    return (elapsed * 1000, (usage.ru_utime + usage.ru_stime) * 1000, usage.ru_maxrss / rss_scale), text


def main():
    parser = argparse.ArgumentParser(description="Compare Sherlock on a loopback HTTP fixture")
    parser.add_argument("--python", type=pathlib.Path, required=True, help="upstream Sherlock executable")
    parser.add_argument("--rust", type=pathlib.Path, default=pathlib.Path("target/release/sherlock2"))
    parser.add_argument("--previous", type=pathlib.Path, help="optional previous Rust executable")
    parser.add_argument("--rust-jobs", type=int, nargs="+", help="compare Rust concurrency levels")
    parser.add_argument("--jobs", type=int, default=4, help="worker cap for both implementations")
    parser.add_argument("--mixed", action="store_true", help="return short HTTP 404 bodies for three quarters of sites")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--sites", type=int, default=481)
    parser.add_argument("--body-kib", type=int, default=256)
    parser.add_argument("--latency-ms", type=float, default=0, help="response delay per request")
    args = parser.parse_args()
    if min(args.rounds, args.sites, args.body_kib, args.jobs) < 1:
        parser.error("rounds, sites and body size must be positive")
    if args.latency_ms < 0:
        parser.error("response delay must be nonnegative")

    visits = Counter()
    connections = []
    lock = threading.Lock()
    body = b"public profile\n" + b"x" * (args.body_kib * 1024)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def handle(self):
            with lock:
                connections.append(None)
            try:
                super().handle()
            except (ConnectionResetError, BrokenPipeError):
                pass

        def log_message(self, *_):
            pass

        def do_GET(self):
            with lock:
                visits[self.path] += 1
            if args.latency_ms:
                time.sleep(args.latency_ms / 1000)
            missing = args.mixed and int(self.path.split("/")[1]) % 4 != 0
            payload = b"profile does not exist" if missing else body
            self.send_response(404 if missing else 200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    class Server(http.server.ThreadingHTTPServer):
        request_queue_size = 128

    print(f"{args.rounds} rounds, {args.sites} sites, {len(body)}-byte bodies, {args.latency_ms:g} ms delay per request")
    print(f"Worker cap {args.jobs} for both implementations, timeout 10 s, mixed={args.mixed}")
    binaries = [("Python upstream", args.python.resolve(), True, args.jobs)]
    if args.previous:
        binaries.append(("Rust previous", args.previous.resolve(), False, args.jobs))
    for jobs in args.rust_jobs or [args.jobs]:
        label = f"Rust jobs={jobs}" if args.rust_jobs else "Rust current"
        binaries.append((label, args.rust.resolve(), False, jobs))

    no_cache = {
        binary: "--no-cache" in subprocess.check_output([binary, "--help"], text=True)
        for _, binary, upstream, _ in binaries if not upstream
    }
    with Server(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as work:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            prefix = f"http://127.0.0.1:{server.server_port}"
            fixture = pathlib.Path(work) / "sites.json"
            fixture.write_text(json.dumps({
                f"Fixture-{i:04d}": {
                    "url": f"{prefix}/{i:04d}/{{}}",
                    "urlMain": prefix,
                    "username_claimed": "example",
                    "errorType": "message",
                    "errorMsg": "profile does not exist",
                }
                for i in range(args.sites)
            }))
            samples = {(name, scenario): [] for name, _, _, _ in binaries for scenario in ("startup", "lookup")}
            for _ in range(args.rounds):
                for name, binary, upstream, jobs in binaries:
                    sample, _ = measure([binary, "--version"], work)
                    samples[name, "startup"].append((*sample, 0))
                    config = ["--json", fixture, "--ignore-exclusions", "--nsfw", "--no-color"] if upstream else ["--site-data", fixture]
                    if not upstream and no_cache[binary]:
                        config += ["--no-cache"]
                    config += ["--timeout", "10"]
                    if upstream:
                        basename = "python.exe" if os.name == "nt" else "python"
                        runner = binary.with_name(basename)
                        entry = [runner, pathlib.Path(__file__).with_name("python_reference.py").resolve(), str(jobs)]
                    else:
                        entry = [binary]
                        config += ["--jobs", str(jobs)]
                    with lock:
                        visits.clear()
                        connections.clear()
                    sample, output = measure([*entry, "example", *config], work)
                    with lock:
                        seen = visits.copy()
                        socket_count = len(connections)
                    expected = {f"{prefix}/{i:04d}/example" for i in range(args.sites) if not args.mixed or i % 4 == 0}
                    reported = {word for word in output.split() if word.startswith(prefix + "/")}
                    if len(seen) != args.sites or set(seen.values()) != {1} or reported != expected:
                        raise RuntimeError(f"{name} did not return every fixture profile exactly once: {len(seen)} requests; {output[-500:]}")
                    samples[name, "lookup"].append((*sample, socket_count))
        finally:
            server.shutdown()
            thread.join()

    print(f"{'Implementation':16} {'Workload':9} {'Wall ms':>10} {'CPU ms':>10} {'Peak MiB':>10} {'Sockets':>9}")
    for (name, scenario), values in samples.items():
        wall, cpu, rss, sockets = map(statistics.median, zip(*values))
        print(f"{name:16} {scenario:9} {wall:10.2f} {cpu:10.2f} {rss:10.2f} {sockets:9.0f}")


if __name__ == "__main__":
    main()
