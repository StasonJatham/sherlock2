import argparse
import http.client
import http.server
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import threading
import time


def summarize(label, times, cpu=(), rss=(), overhead=()):
    ordered = sorted(times)
    p50, p95, p99 = (ordered[math.ceil(q * len(ordered)) - 1] for q in (0.5, 0.95, 0.99))
    line = f"{label:23} {p50:8.3f} {p95:8.3f} {p99:8.3f} {1000 / statistics.mean(times):9.1f}"
    if cpu:
        cpu_ms = statistics.median(cpu)
        utilization = 100 * sum(cpu) / sum(times)
        blocks, switches, faults, output_bytes = map(statistics.median, zip(*overhead))
        line += f" {cpu_ms:8.3f} {utilization:6.1f}% {statistics.median(rss):7.2f} {blocks:7.0f} {switches:8.0f} {faults:8.0f} {output_bytes:10.0f}"
    print(line, flush=True)


def process(args, env):
    with tempfile.TemporaryFile() as output:
        start = time.perf_counter()
        child = subprocess.Popen(args, env=env, stdout=output)
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        elapsed = (time.perf_counter() - start) * 1000
        if child.returncode:
            raise RuntimeError(f"{args} exited {child.returncode}")
        size = output.tell()
        output.seek(0)
        text = output.read().decode()
    scale = 1024**2 if sys.platform == "darwin" else 1024
    return (elapsed, (usage.ru_utime + usage.ru_stime) * 1000, usage.ru_maxrss / scale,
            (usage.ru_inblock + usage.ru_oublock, usage.ru_nvcsw + usage.ru_nivcsw, usage.ru_majflt, size)), text


def main():
    parser = argparse.ArgumentParser(description="Benchmark Sherlock release paths on a pinned catalog and loopback")
    parser.add_argument("binary", type=Path)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--sizes", nargs="+", type=int, default=[32, 481, 4096])
    parser.add_argument("--poll-seconds", type=float, default=0, help="extend polling window for process profilers")
    parser.add_argument("--only", choices=["catalog", "fixture"])
    args = parser.parse_args()
    if args.rounds < 1 or args.poll_seconds < 0 or any(not 1 <= size <= 24000 for size in args.sizes):
        parser.error("rounds must be positive, poll time nonnegative, and sizes in 1–24000")
    binary = args.binary.resolve()
    print("workload                   p50 ms   p95 ms   p99 ms     ops/s   CPU ms  CPU one core  peak MiB  blocks switches   faults     stdout", flush=True)

    def cli(label, cmd, count=None, expected=None):
        values = []
        for _ in range(args.rounds):
            sample, output = process([binary, *cmd], env)
            if count is not None:
                assert len(output.splitlines()) == count
            if expected is not None:
                lines = output.splitlines()
                assert len(lines) == len(expected) and set(lines) == expected
            values.append(sample)
        summarize(label, *zip(*values))

    class Profiles(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def do_GET(self):
            number = int(self.path.split("/")[1])
            marker = b"public profile\n" if number % 16 == 0 else b"missing profile\n"
            body = marker + b"x" * 8192
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with tempfile.TemporaryDirectory() as work, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Profiles) as profiles:
        work = Path(work)
        path = work / "rules.json"
        path.write_bytes(args.snapshot.read_bytes())
        env = dict(os.environ, SHERLOCK_CACHE_DIR=str(work))
        if args.only != "fixture":
            count = sum(not key.startswith("$") for key in json.loads(json.loads(path.read_text())["catalog"]))
            cli("list bundled", ["--local", "--list-sites"])
            cli("list synced", ["--offline", "--list-sites"], count)
            cli("select synced", ["--offline", "--list-sites", "--site", "GitHub"], 1)
        if args.only == "catalog":
            return
        thread = threading.Thread(target=profiles.serve_forever, daemon=True)
        thread.start()
        try:
            for size in args.sizes:
                catalog = work / "sites.json"
                catalog_data = json.dumps({
                    f"Fixture-{i:04d}": {
                        "url": f"http://127.0.0.1:{profiles.server_port}/{i}/{{}}",
                        "errorType": "message",
                        "presenceMsg": ["public profile"]
                    } for i in range(size)
                })
                if size > 4096:
                    path.write_text(json.dumps({"catalog": catalog_data, "exclusions": "", "imports": []}))
                    options = ["--offline", "--timeout", "8", "--jobs", "4"]
                else:
                    catalog.write_text(catalog_data)
                    options = ["--site-data", catalog, "--timeout", "8", "--jobs", "4"]
                expected = {f"http://127.0.0.1:{profiles.server_port}/{i}/example" for i in range(0, size, 16)}
                if not args.poll_seconds:
                    cli(f"cold lookup {size}", [*options, "example", "--pipe", "--no-cache"], expected=expected)
                    process([binary, *options, "example", "--pipe"], env)
                    cli(f"cached CLI {size}", [*options, "example", "--pipe"], expected=expected)
                with subprocess.Popen([binary, *options, "--http", "0"], env=env, stderr=subprocess.PIPE, text=True) as server:
                    connection = None
                    try:
                        port = int(server.stderr.readline().rsplit(":", 1)[-1])
                        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                        connection.request("GET", "/start?username=example")
                        response = connection.getresponse()
                        response.read()
                        warmup_deadline = time.monotonic() + 60
                        while response.status == 202:
                            assert time.monotonic() < warmup_deadline, "initial job did not finish in 60 seconds"
                            time.sleep(0.01)
                            connection.request("GET", "/result?username=example")
                            response = connection.getresponse()
                            response.read()
                        assert response.status == 200
                        print(f"API PID {server.pid} fixture rules {size}", flush=True)
                        values = []
                        deadline = time.monotonic() + args.poll_seconds
                        while len(values) < args.rounds or time.monotonic() < deadline:
                            start = time.perf_counter()
                            connection.request("GET", "/result?username=example")
                            reply = connection.getresponse()
                            payload = reply.read()
                            values.append((time.perf_counter() - start) * 1000)
                            results = json.loads(payload)["results"]
                            assert reply.status == 200 and len(results) == len(expected)
                            assert {result["url"] for result in results} == expected
                        summarize(f"cached HTTP {size}", values)
                    finally:
                        if connection:
                            connection.close()
                        server.terminate()
                        server.wait(timeout=5)
        finally:
            profiles.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
