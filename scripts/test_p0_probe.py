"""Independent HTTP probe: 300 samples, fail on any miss or mismatch."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import p0_probe as probe


EXPECT = "v1|p0-ok"


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.jump_after = None
        self.jump_by = 0.0
        self.sleeps = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps += 1
        self.now += seconds
        if self.jump_after is not None and self.sleeps == self.jump_after:
            self.now += self.jump_by


class ProbeServer:
    def __init__(self, handler_fn):
        self.hits = 0
        self.handler_fn = handler_fn
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.hits += 1
                outer.handler_fn(self, outer.hits)

            def log_message(self, *_args):
                pass

        class Server(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                err = sys.exc_info()[1]
                if isinstance(err, (BrokenPipeError, ConnectionResetError)):
                    return
                super().handle_error(request, client_address)

        self.httpd = Server(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        host, port = self.httpd.server_address
        return f"http://{host}:{port}/"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def write_body(handler, status, body):
    data = body.encode("utf-8") if isinstance(body, str) else body
    try:
        handler.send_response(status)
        handler.send_header("Content-Type", "text/plain; charset=utf-8")
        handler.send_header("Content-Length", str(len(data)))
        handler.end_headers()
        handler.wfile.write(data)
    except (BrokenPipeError, ConnectionResetError):
        pass


def ok_handler(handler, _hits):
    write_body(handler, 200, EXPECT)


class ProbeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "probe.jsonl"
        self.clock = FakeClock()

    def run_probe(self, url, samples=300):
        argv = ["--url", url, "--expect", EXPECT, "--samples", str(samples),
                "--out", str(self.out)]
        with patch.object(probe, "monotonic", self.clock.monotonic), \
                patch.object(probe, "sleep", self.clock.sleep):
            return probe.main(argv)

    def read_records(self):
        lines = self.out.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines]
        for rec in records:
            self.assertEqual(set(rec), {"seq", "utc", "status", "elapsed_ms",
                                        "matched", "error"})
            dumped = json.dumps(rec)
            self.assertNotIn(EXPECT, dumped)
            self.assertNotIn("v2|p0-ok", dumped)
        return records

    def summarize(self, exit_code):
        records = self.read_records()
        errors = sum(1 for rec in records if (not rec["matched"]) or rec["error"])
        return len(records), errors, exit_code

    def test_probe_requires_all_samples(self):
        server = ProbeServer(ok_handler)
        self.addCleanup(server.close)
        exit_code = self.run_probe(server.url)
        self.assertEqual(self.summarize(exit_code), (300, 0, 0))
        self.assertEqual(server.hits, 300)

        cases = {
            "503": lambda h, n: write_body(h, 503, EXPECT) if n == 10 else ok_handler(h, n),
            "wrong_version": lambda h, n: write_body(h, 200, "v2|p0-ok") if n == 10 else ok_handler(h, n),
            "timeout": lambda h, n: (time.sleep(1.0), ok_handler(h, n)) if n == 10 else ok_handler(h, n),
        }
        for name, handler in cases.items():
            with self.subTest(name=name):
                self.clock = FakeClock()
                self.out = Path(self.tmp.name) / f"{name}.jsonl"
                bad = ProbeServer(handler)
                self.addCleanup(bad.close)
                code = self.run_probe(bad.url)
                self.assertNotEqual(code, 0)
                records = self.read_records()
                self.assertEqual(len(records), 300)
                self.assertTrue(any((not rec["matched"]) or rec["error"] for rec in records))

        with self.subTest(name="missed_second"):
            self.clock = FakeClock()
            self.clock.jump_after = 5
            self.clock.jump_by = 1.5
            self.out = Path(self.tmp.name) / "missed.jsonl"
            missed = ProbeServer(ok_handler)
            self.addCleanup(missed.close)
            code = self.run_probe(missed.url)
            self.assertNotEqual(code, 0)
            records = self.read_records()
            self.assertEqual(len(records), 300)
            self.assertTrue(any((not rec["matched"]) or rec["error"] for rec in records))
            self.assertLess(missed.hits, 300)
