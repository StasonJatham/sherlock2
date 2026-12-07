import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/sherlock2").resolve()
    seen = []
    requested = threading.Event()
    release = threading.Event()

    class Profiles(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):
            seen.append(self.path)
            requested.set()
            release.wait(5)
            self.send_response(404 if self.path == "/absent" else 200)
            self.end_headers()

        def log_message(self, *_):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Profiles) as profiles, tempfile.TemporaryDirectory() as work:
        thread = threading.Thread(target=profiles.serve_forever, daemon=True)
        thread.start()
        fixture = f"http://127.0.0.1:{profiles.server_port}"
        catalog = Path(work) / "sites.json"
        catalog.write_text(json.dumps({
            '"Example"': {"url": fixture + "/{}", "errorType": "status_code"},
            "Discord.bio": {"url": fixture + "/excluded/{}", "errorType": "status_code"},
        }))
        env = dict(os.environ, SHERLOCK_CACHE_DIR=work)
        command = [binary, "--site-data", catalog, "--timeout", "8"]

        def cli(username, *options):
            return subprocess.Popen(
                [*command, "--format", "json", username, *options], env=env, stdout=subprocess.PIPE
            )

        def output(process):
            stdout, _ = process.communicate(timeout=10)
            assert process.returncode == 0
            return json.loads(stdout)

        api = subprocess.Popen([*command, "--http", "0"], env=env, stderr=subprocess.PIPE, text=True)
        try:
            address = api.stderr.readline().strip().split()[-1]
            assert address.startswith("http://127.0.0.1:")

            def get(path, username=None, **headers):
                if username is not None:
                    path += "?" + urllib.parse.urlencode({"username": username})
                request = urllib.request.Request(address + path, headers=headers)
                try:
                    response = urllib.request.urlopen(request, timeout=5)
                except urllib.error.HTTPError as error:
                    response = error
                with response:
                    return response.code, json.load(response)

            def result(username):
                for _ in range(100):
                    status, payload = get("/result", username)
                    if status != 202:
                        return status, payload
                    time.sleep(0.05)
                raise AssertionError("lookup did not complete")

            spec = get("/openapi.json")
            assert spec[0] == 200 and set(spec[1]["paths"]) == {"/start", "/result"}
            assert get("/start")[0] == 400
            assert get("/start", "alice", Host="example.test")[0] == 403
            assert get("/result", "alice")[0] == 404
            assert get("/start", "alice")[0] == 202
            assert requested.wait(5)
            assert get("/start", "alice")[0] == 202
            assert get("/result", "alice")[0] == 202
            assert get("/start", "bob")[0] == 429
            with cli("alice") as follower:
                time.sleep(0.15)
                assert follower.poll() is None and seen == ["/alice"]
                release.set()
                assert output(follower)[0]["verdict"] == "found"
            expected = {"username": "alice", "status": "complete", "results": [{
                "site": '"Example"', "url": fixture + "/alice",
            }]}
            assert result("alice") == (200, expected)
            assert get("/start", "alice") == (200, expected)
            assert seen == ["/alice"]

            requested.clear()
            release.clear()
            with cli("absent") as first, cli("absent") as second:
                assert requested.wait(5)
                time.sleep(0.15)
                assert first.poll() is None and second.poll() is None and seen == ["/alice", "/absent"]
                release.set()
                assert output(first) == output(second)
            assert result("absent")[1]["results"] == []
            assert seen == ["/alice", "/absent"]
            with cli("alice", "--no-cache") as fresh:
                assert output(fresh)[0]["verdict"] == "found"
            assert seen == ["/alice", "/absent", "/alice"]
            with cli("alice", "--ignore-exclusions") as opted_in:
                assert {row["site"]: row["upstream_excluded"] for row in output(opted_in)} == {
                    '"Example"': False,
                    "Discord.bio": True,
                }
            assert sorted(seen[3:]) == ["/alice", "/excluded/alice"]
        finally:
            release.set()
            api.terminate()
            api.wait(timeout=5)
            if os.name == "posix":
                assert api.returncode == 0
            profiles.shutdown()


if __name__ == "__main__":
    main()
