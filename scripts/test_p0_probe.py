"""Independent HTTP probe: 300 samples, fail on any miss or mismatch."""
from datetime import datetime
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

    def failed_records(self, records):
        return [rec for rec in records if (not rec["matched"]) or rec["error"]]

    def test_probe_requires_all_samples(self):
        server = ProbeServer(ok_handler)
        self.addCleanup(server.close)
        exit_code = self.run_probe(server.url)
        self.assertEqual(self.summarize(exit_code), (300, 0, 0))
        self.assertEqual(server.hits, 300)
        self.assertEqual(self.clock.now, 1000.0 + 299)

        cases = {
            "503": (
                lambda h, n: write_body(h, 503, EXPECT) if n == 10 else ok_handler(h, n),
                "status 503",
            ),
            "wrong_version": (
                lambda h, n: write_body(h, 200, "v2|p0-ok") if n == 10 else ok_handler(h, n),
                "mismatch",
            ),
            "timeout": (
                lambda h, n: (time.sleep(1.0), ok_handler(h, n)) if n == 10 else ok_handler(h, n),
                "timeout",
            ),
        }
        for name, (handler, expected_error) in cases.items():
            with self.subTest(name=name):
                self.clock = FakeClock()
                self.out = Path(self.tmp.name) / f"{name}.jsonl"
                bad = ProbeServer(handler)
                self.addCleanup(bad.close)
                code = self.run_probe(bad.url)
                self.assertNotEqual(code, 0)
                records = self.read_records()
                self.assertEqual(len(records), 300)
                failed = self.failed_records(records)
                self.assertEqual(len(failed), 1)
                self.assertEqual(failed[0]["error"], expected_error)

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
            failed = self.failed_records(records)
            self.assertTrue(failed)
            self.assertTrue(all(rec["error"] == "missed" for rec in failed))
            self.assertLess(missed.hits, 300)

        with self.subTest(name="redirect"):
            self.clock = FakeClock()
            self.out = Path(self.tmp.name) / "redirect.jsonl"

            def redirect_handler(handler, _hits):
                try:
                    handler.send_response(302)
                    handler.send_header("Location", "/followed")
                    handler.end_headers()
                except (BrokenPipeError, ConnectionResetError):
                    pass

            redirected = ProbeServer(redirect_handler)
            self.addCleanup(redirected.close)
            code = self.run_probe(redirected.url)
            self.assertNotEqual(code, 0)
            records = self.read_records()
            self.assertEqual(len(records), 300)
            self.assertEqual(redirected.hits, 300)
            failed = self.failed_records(records)
            self.assertEqual(len(failed), 300)
            self.assertTrue(all(rec["status"] == 302 and rec["error"] == "status 302"
                                for rec in failed))

    def test_production_clock_spacing(self):
        server = ProbeServer(ok_handler)
        self.addCleanup(server.close)
        argv = ["--url", server.url, "--expect", EXPECT, "--samples", "2",
                "--out", str(self.out)]
        exit_code = probe.main(argv)
        self.assertEqual(exit_code, 0)
        records = self.read_records()
        self.assertEqual(len(records), 2)
        self.assertEqual(server.hits, 2)
        t1 = datetime.fromisoformat(records[0]["utc"])
        t2 = datetime.fromisoformat(records[1]["utc"])
        delta = (t2 - t1).total_seconds()
        self.assertGreaterEqual(delta, 0.9)
        self.assertLess(delta, 1.5)

    def test_probe_enforces_wall_clock_timeout(self):
        def slow_body(handler, _hits):
            data = EXPECT.encode("utf-8")
            try:
                handler.send_response(200)
                handler.send_header("Content-Type", "text/plain; charset=utf-8")
                handler.send_header("Content-Length", str(len(data)))
                handler.end_headers()
                for i in range(len(data)):
                    handler.wfile.write(data[i:i + 1])
                    handler.wfile.flush()
                    time.sleep(0.2)
            except (BrokenPipeError, ConnectionResetError):
                pass

        server = ProbeServer(slow_body)
        self.addCleanup(server.close)
        argv = ["--url", server.url, "--expect", EXPECT, "--samples", "1",
                "--out", str(self.out)]
        exit_code = probe.main(argv)
        self.assertNotEqual(exit_code, 0)
        records = self.read_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["error"], "timeout")
        self.assertFalse(records[0]["matched"])
        status, elapsed_ms, matched, error = probe.sample_once(server.url, EXPECT)
        self.assertEqual(error, "timeout")
        self.assertFalse(matched)
        self.assertLessEqual(elapsed_ms, 1200)
