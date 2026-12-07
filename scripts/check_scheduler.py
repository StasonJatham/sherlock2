import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time


def main():
    active = peak = 0
    slow_count = 10
    delay_headers = False
    events = []
    mutex = threading.Lock()

    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            nonlocal active, peak
            index = int(self.path.split("/")[1])
            with mutex:
                active += 1
                peak = max(peak, active)
                events.append((time.monotonic(), index, "start"))
            body = b"public profile"
            def send_headers():
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()

            try:
                if not delay_headers:
                    send_headers()
                time.sleep(2.7 if index < slow_count else 0.02)
                if delay_headers:
                    send_headers()
                with mutex:
                    events.append((time.monotonic(), index, "finish"))
                    active -= 1
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *_):
            pass

    class Server(http.server.ThreadingHTTPServer):
        request_queue_size = 64

    with Server(("127.0.0.1", 0), Site) as server, tempfile.TemporaryDirectory() as work:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            path = Path(work) / "sites.json"
            def write_catalog(count):
                path.write_text(json.dumps({
                    f"{i:02}": {
                        "url": f"http://127.0.0.1:{server.server_port}/{i}/{{}}",
                        "errorType": "message",
                        "presenceMsg": ["public profile"],
                    }
                    for i in range(count)
                }))

            write_catalog(24)
            command = [
                "target/release/sherlock2", "--site-data", str(path),
                "--no-cache", "--format", "json", "example",
            ]
            env = dict(os.environ, SHERLOCK_CACHE_DIR=work)

            def scan():
                results = json.loads(subprocess.check_output(command, env=env, timeout=15))
                assert len(results) == 24 and all(result["verdict"] == "found" for result in results)
                assert peak <= 22

            scan()
            first_fast = min(t for t, i, event in events if i >= slow_count and event == "start")
            first_slow_done = min(t for t, i, event in events if i < slow_count and event == "finish")
            assert first_fast < first_slow_done, "slow jobs blocked all fast jobs"
            timings = json.loads((Path(work) / ".sherlock2-latency-ms.json").read_text())
            assert timings["10"] < timings["00"]
            events.clear()
            scan()
            first_batch = [i for _, i, event in events if event == "start"][:8]
            assert all(i >= slow_count for i in first_batch), first_batch

            slow_count = 22
            write_catalog(34)
            events.clear()
            env["SHERLOCK_CACHE_DIR"] = str(Path(work) / "saturated")
            results = json.loads(subprocess.check_output(command, env=env, timeout=15))
            assert len(results) == 34 and all(result["verdict"] == "found" for result in results)
            first_fast = min(t for t, i, event in events if i >= slow_count and event == "start")
            first_slow_done = min(t for t, i, event in events if i < slow_count and event == "finish")
            assert first_fast < first_slow_done, "a full background queue blocked new sites"
            assert sum(event == "start" for _, _, event in events) > 34, "deferred jobs were not retried"

            delay_headers = True
            events.clear()
            env["SHERLOCK_CACHE_DIR"] = str(Path(work) / "slow-headers")
            results = json.loads(subprocess.check_output(command, env=env, timeout=15))
            assert len(results) == 34 and all(result["verdict"] == "found" for result in results)
            assert sum(event == "start" for _, _, event in events) == 34, "header waits were retried"


        finally:
            server.shutdown()
            thread.join()
    print("Background promotion, saturated backlog, no retry before headers, and timing priority verified.")


if __name__ == "__main__":
    main()
