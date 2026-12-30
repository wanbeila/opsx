"""Failure injection for the SSH deployment worker, without a running systemd."""
import contextlib
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import opsx_host as h


class HostTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.multiple(
            h, ROOT=self.base, SITE=self.base / "site.json", LATEST=self.base / "latest",
            BIN=self.base / "installed", BLOCK=self.base / "block", DROP=self.base / "guard.conf"))

    def mock(self, name, **kw):
        return self.stack.enter_context(patch.object(h, name, **kw))

    def test_upload(self):
        src = self.base / "src"
        src.write_bytes(b"data")
        sha = hashlib.sha256(b"data").hexdigest()
        link = self.base / "link"
        link.symlink_to(src)
        with self.assertRaises(OSError):
            h.copy_checked(link, self.base / "unsafe", sha, 4, 0o700)
        with self.assertRaisesRegex(h.Refused, "SHA-256"):
            h.copy_checked(src, self.base / "bad", "0" * 64, 4, 0o700)
        out = self.base / "ok"
        h.copy_checked(src, out, sha, 4, 0o700)
        self.assertEqual(h.digest(out), sha)
        self.assertEqual(out.stat().st_mode & 0o777, 0o700)

    def test_systemd_override(self):
        self.mock("trusted")
        drop = self.base / "override.conf"
        drop.write_text("[Service]\nPrivateTmp=true\n")
        info = {"DropInPaths": str(drop)}
        self.assertIn(str(drop), h.check_dropins(info))
        drop.write_text("[Service]\nEnvironment=OPSX_META_DSN=secret\n")
        with self.assertRaises(h.Refused) as err:
            h.check_dropins(info)
        self.assertNotIn("secret", str(err.exception))

    def test_unfinished_job_stops_deployment(self):
        self.mock("service", return_value={})
        self.mock("latest", return_value={"id": "test", "phase": "replacing"})
        self.stack.enter_context(patch.object(h.platform, "system", return_value="Linux"))
        self.stack.enter_context(patch.object(h.platform, "machine", return_value="aarch64"))
        self.stack.enter_context(patch.object(h.shutil, "which", return_value="tool"))
        with self.assertRaisesRegex(h.Refused, "replacing"):
            h.preview("-", "-", "-")

    def test_reconnection_requires_fresh_heartbeat(self):
        job = dict(cfg={"data-dir": "/site"}, started_ms=10, online={"one": 1, "two": 1})
        self.mock("online", return_value={"one": 12, "two": 8})
        phase = self.mock("phase")
        h.finish(job)
        phase.assert_called_once_with(job, "nodes_pending", pending=["two"])
        self.assertFalse(h.SITE.exists())

    def test_failure_boundary(self):
        plan = dict(kind="update", old="old", schema=41, ca="site", cfg={"data-dir": "/site"})
        self.mock("preview", return_value=plan)
        self.mock("inspect", return_value={"Version": "1.0.0", "TargetSchema": 42})
        self.mock("ensure_dir", side_effect=lambda path: path.mkdir())
        stopped = self.mock("stopped")
        self.mock("unprotect")
        run = self.mock("run")
        verify = self.mock("verify")

        def inject(job, *_):
            h.phase(job, point)
            raise h.Refused("fault")

        self.mock("replace", side_effect=inject)
        for n, point in enumerate(("preparing", "stopping", "replacing", "starting")):
            with self.subTest(point=point):
                task = f"{n:016x}"
                req = dict(task=task, plan=plan, args=[], operator="test", sha="new",
                           commit="abc", unknown=[])
                with self.assertRaisesRegex(h.Refused, "fault"):
                    h.execute(req, self.base)
                if point == "stopping":
                    stopped.assert_called_once()
                    run.assert_called_once_with("systemctl", "start", "opsx")
                    self.assertTrue(verify.call_args.kwargs["old"])
                else:
                    run.assert_not_called()
                run.reset_mock()
                verify.reset_mock()
