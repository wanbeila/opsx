"""Independent business HTTP probe. Observes only; never starts or stops services."""
import argparse
from datetime import datetime, timezone
import http.client
import json
import socket
import sys
import time
from urllib.parse import urlparse

TIMEOUT_S = 0.8
INTERVAL_S = 1.0

monotonic = time.monotonic
sleep = time.sleep


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("timed out")
    return left


def _set_sock_timeout(sock, deadline):
    left = _remaining(deadline)
    if sock is None:
        return left
    try:
        if sock.fileno() >= 0:
            sock.settimeout(left)
    except OSError:
        pass
    return left


def sample_once(url, expect):
    started = time.perf_counter()
    status = 0
    matched = False
    error = ""
    deadline = time.monotonic() + TIMEOUT_S
    conn = None
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            error = "request failed"
        else:
            timeout = _remaining(deadline)
            if parsed.scheme == "https":
                conn = http.client.HTTPSConnection(
                    parsed.hostname, parsed.port, timeout=timeout
                )
            else:
                conn = http.client.HTTPConnection(
                    parsed.hostname, parsed.port, timeout=timeout
                )
            path = parsed.path or "/"
            if parsed.query:
                path = path + "?" + parsed.query
            conn.request("GET", path)
            # HTTPConnection hands the socket to the response and clears
            # conn.sock, so keep the live socket for remaining-time updates.
            sock = conn.sock
            _set_sock_timeout(sock, deadline)
            resp = conn.getresponse()
            if sock is None:
                sock = conn.sock
            status = int(resp.status or 0)
            chunks = []
            got = 0
            need = resp.length
            # HTTPResponse.read(n) can wait until n bytes or EOF arrive.
            # A slow body that dribbles inside each socket timeout would
            # otherwise outlive the 800 ms sample bound. Read one byte at
            # a time and re-check the remaining wall-clock budget.
            while need is None or got < need:
                _set_sock_timeout(sock, deadline)
                chunk = resp.read(1)
                if not chunk:
                    break
                chunks.append(chunk)
                got += len(chunk)
            if time.monotonic() > deadline:
                raise TimeoutError("timed out")
            body = b"".join(chunks)
            text = body.decode("utf-8", errors="replace")
            if status != 200:
                error = f"status {status}"
            elif text != expect:
                error = "mismatch"
            else:
                matched = True
    except (TimeoutError, socket.timeout):
        error = "timeout"
        matched = False
    except Exception:
        error = "request failed"
        matched = False
    finally:
        if conn is not None:
            conn.close()
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    if matched and elapsed_ms > int(TIMEOUT_S * 1000):
        matched = False
        error = "timeout"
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
