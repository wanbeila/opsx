"""Independent business HTTP probe. Observes only; never starts or stops services."""
import argparse
from datetime import datetime, timezone
import json
import sys
import time
import urllib.error
import urllib.request

TIMEOUT_S = 0.8
INTERVAL_S = 1.0

monotonic = time.monotonic
sleep = time.sleep


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sample_once(url, expect):
    started = time.perf_counter()
    status = 0
    matched = False
    error = ""
    req = urllib.request.Request(url, method="GET")
    try:
        with _OPENER.open(req, timeout=TIMEOUT_S) as resp:
            status = int(resp.getcode() or 0)
            body = resp.read()
        text = body.decode("utf-8", errors="replace")
        if status != 200:
            error = f"status {status}"
        elif text != expect:
            error = "mismatch"
        else:
            matched = True
    except urllib.error.HTTPError as exc:
        try:
            status = int(exc.code or 0)
            error = f"status {status}"
        finally:
            exc.close()
    except TimeoutError:
        error = "timeout"
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
            error = "timeout"
        else:
            error = "request failed"
    except Exception:
        error = "request failed"
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return status, elapsed_ms, matched, error


def record(seq, status, elapsed_ms, matched, error):
    return {
        "seq": seq,
        "utc": utc_now(),
        "status": status,
        "elapsed_ms": elapsed_ms,
        "matched": matched,
        "error": error,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Independent business HTTP probe")
    parser.add_argument("--url", required=True)
    parser.add_argument("--expect", required=True)
    parser.add_argument("--samples", type=int, default=300)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    if args.samples < 1:
        return 2

    start = monotonic()
    failed = False
    written = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for i in range(args.samples):
            seq = i + 1
            scheduled = start + i * INTERVAL_S
            deadline = scheduled + INTERVAL_S
            now = monotonic()
            if now < scheduled:
                sleep(scheduled - now)
                now = monotonic()
            if now >= deadline:
                rec = record(seq, 0, 0, False, "missed")
                failed = True
            else:
                status, elapsed_ms, matched, error = sample_once(args.url, args.expect)
                rec = record(seq, status, elapsed_ms, matched, error)
                if (not matched) or error:
                    failed = True
            out.write(json.dumps(rec, separators=(",", ":")) + "\n")
            out.flush()
            written += 1

    if written != args.samples or failed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
