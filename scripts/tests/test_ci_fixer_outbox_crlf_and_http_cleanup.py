"""Regression tests for outbox CRLF snapshot normalization and publisher HTTPError stream cleanup."""

from __future__ import annotations

import email.message
import hashlib
import http.client
import importlib.util
import io
import os
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


outbox = _load("ci_outbox_under_test", "scripts/ci/claude_fixer_outbox.py")
publisher = _load("ci_publish_under_test", "scripts/ci/claude_fixer_publish.py")


def _blob_id(data: bytes, digest=hashlib.sha1) -> str:
    return digest(b"blob %d\0" % len(data) + data).hexdigest()


class _TrackedStream(io.BytesIO):
    """In-memory stream that records bytes read and close calls."""

    def __init__(self, payload: bytes, *, read_error: Exception | None = None, close_error: Exception | None = None):
        super().__init__(payload)
        self.read_bytes = 0
        self.close_calls = 0
        self._read_error = read_error
        self._close_error = close_error

    def read(self, size: int | None = -1) -> bytes:
        if self._read_error is not None:
            raise self._read_error
        chunk = super().read(size)
        self.read_bytes += len(chunk)
        return chunk

    def close(self) -> None:
        self.close_calls += 1
        super().close()
        if self._close_error is not None:
            raise self._close_error


class _TrackedResponse:
    """Minimal urlopen response context manager tracking close state."""

    def __init__(self, status: int, payload: bytes):
        self.status = status
        self.stream = _TrackedStream(payload)

    def read(self, size: int = -1) -> bytes:
        return self.stream.read(size)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.stream.close()
        return False


def _http_error(code: int, stream: _TrackedStream) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://api.github.com/test", code, "err", email.message.Message(), stream)


class PublisherHttpCleanupTests(unittest.TestCase):
    def test_oversized_http_error_stream_is_bounded_and_closed(self) -> None:
        stream = _TrackedStream(b"x" * 300_000)
        with mock.patch.object(publisher.urllib.request, "urlopen", side_effect=_http_error(503, stream)):
            with self.assertRaises(publisher.HttpError) as ctx:
                publisher.http_json("GET", "https://api.github.com/test", token="tok")
        self.assertEqual((ctx.exception.status, ctx.exception.data), (503, None))
        self.assertTrue(stream.closed)
        self.assertGreaterEqual(stream.close_calls, 1)
        self.assertLessEqual(stream.read_bytes, 200_000)

    def test_json_http_error_preserves_payload_and_closes_stream(self) -> None:
        stream = _TrackedStream(b'{"message":"Workflow validation failed"}')
        with mock.patch.object(publisher.urllib.request, "urlopen", side_effect=_http_error(401, stream)):
            with self.assertRaises(publisher.HttpError) as ctx:
                publisher.http_json("POST", "https://api.anthropic.com/exchange", token="oidc")
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(ctx.exception.data, {"message": "Workflow validation failed"})
        self.assertTrue(stream.closed)

    def test_http_error_read_and_close_oserrors_still_cleanup_and_wrap(self) -> None:
        read_fail = _TrackedStream(b"{}", read_error=OSError("socket reset"))
        with mock.patch.object(publisher.urllib.request, "urlopen", side_effect=_http_error(502, read_fail)):
            with self.assertRaises(publisher.HttpError) as ctx:
                publisher.http_json("GET", "https://api.github.com/test")
        self.assertEqual((ctx.exception.status, ctx.exception.data), (502, None))
        self.assertTrue(read_fail.closed)

        partial_fail = _TrackedStream(b"{}", read_error=http.client.IncompleteRead(b"{"))
        with mock.patch.object(publisher.urllib.request, "urlopen", side_effect=_http_error(503, partial_fail)):
            with self.assertRaises(publisher.HttpError) as ctx:
                publisher.http_json("GET", "https://api.github.com/test")
        self.assertEqual((ctx.exception.status, ctx.exception.data), (503, None))
        self.assertTrue(partial_fail.closed)

        close_fail = _TrackedStream(b'{"message":"boom"}', close_error=OSError("close fail"))
        with mock.patch.object(publisher.urllib.request, "urlopen", side_effect=_http_error(500, close_fail)):
            with self.assertRaises(publisher.HttpError) as ctx:
                publisher.http_json("GET", "https://api.github.com/test")
        self.assertEqual((ctx.exception.status, ctx.exception.data), (500, {"message": "boom"}))
        self.assertTrue(close_fail.closed)

    def test_success_and_malformed_json_responses_close_streams_and_retries_leak_none(self) -> None:
        ok_resp = _TrackedResponse(200, b'{"ok":true}')
        with mock.patch.object(publisher.urllib.request, "urlopen", return_value=ok_resp):
            self.assertEqual(publisher.http_json("GET", "https://api.github.com/test"), (200, {"ok": True}))
        self.assertTrue(ok_resp.stream.closed)

        bad_resp = _TrackedResponse(200, b"{not-json")
        with mock.patch.object(publisher.urllib.request, "urlopen", return_value=bad_resp):
            with self.assertRaises(publisher.HttpError) as ctx:
                publisher.http_json("GET", "https://api.github.com/test")
        self.assertEqual(ctx.exception.status, 0)
        self.assertTrue(bad_resp.stream.closed)

        s1, s2 = _TrackedStream(b"x" * 250_000), _TrackedStream(b"y" * 250_000)
        r_oidc = _TrackedResponse(200, b'{"value":"eyJoidcvalue1234567890"}')
        r_tok = _TrackedResponse(200, b'{"token":"ghs_validAppTokenValue1234567890"}')
        seq = iter([r_oidc, _http_error(503, s1), _http_error(502, s2), r_tok])

        def fake_urlopen(_req, timeout=20):
            nxt = next(seq)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        env = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example/t", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req"}
        with mock.patch.object(publisher.urllib.request, "urlopen", side_effect=fake_urlopen):
            tok = publisher.mint_app_token(env, out=lambda _m: None, sleep=lambda _s: None)
        self.assertEqual(tok, "ghs_validAppTokenValue1234567890")
        self.assertTrue(all(st.closed for st in (r_oidc.stream, s1, s2, r_tok.stream)))


class OutboxCrlfSnapshotTests(unittest.TestCase):
    def test_canonical_worktree_blob_normalizes_only_clean_text_crlf(self) -> None:
        for digest in (hashlib.sha1, hashlib.sha256):
            lf = b"a = 1\nb = 2\n"
            crlf = b"a = 1\r\nb = 2\r\n"
            lf_oid = _blob_id(lf, digest)
            idx = ("100644", lf_oid)

            # Exact LF match and CRLF-only text match both select ref with LF index oid and bytes.
            self.assertEqual(outbox.canonical_worktree_blob(idx, "100644", lf, digest), ("ref", lf_oid, lf))
            self.assertEqual(outbox.canonical_worktree_blob(idx, "100644", crlf, digest), ("ref", lf_oid, lf))

            # Genuine content change, bare CR, NUL binary, non-text attr, symlink, and untracked stay blob.
            edited = b"a = 2\r\nb = 2\r\n"
            self.assertEqual(
                outbox.canonical_worktree_blob(idx, "100644", edited, digest),
                ("blob", _blob_id(edited, digest), edited),
            )
            bare_cr = b"a = 1\rb = 2\n"
            self.assertEqual(
                outbox.canonical_worktree_blob(idx, "100644", bare_cr, digest),
                ("blob", _blob_id(bare_cr, digest), bare_cr),
            )
            self.assertEqual(
                outbox.canonical_worktree_blob(idx, "100644", crlf, digest, non_text=True),
                ("blob", _blob_id(crlf, digest), crlf),
            )
            self.assertEqual(
                outbox.canonical_worktree_blob(idx, "120000", crlf, digest),
                ("blob", _blob_id(crlf, digest), crlf),
            )
            self.assertEqual(
                outbox.canonical_worktree_blob(None, "100644", crlf, digest),
                ("blob", _blob_id(crlf, digest), crlf),
            )
            bin_lf, bin_crlf = b"\x00a\nb\n", b"\x00a\r\nb\r\n"
            bin_idx = ("100644", _blob_id(bin_lf, digest))
            self.assertEqual(
                outbox.canonical_worktree_blob(bin_idx, "100644", bin_crlf, digest),
                ("blob", _blob_id(bin_crlf, digest), bin_crlf),
            )

    def test_snapshot_ignores_crlf_only_checkout_churn_above_blob_limit(self) -> None:
        gitbin = shutil.which("git")
        self.assertIsNotNone(gitbin)
        git_env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        git_env.update(
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1",
            GIT_AUTHOR_NAME="Tester", GIT_AUTHOR_EMAIL="tester@example.invalid",
            GIT_COMMITTER_NAME="Tester", GIT_COMMITTER_EMAIL="tester@example.invalid",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()

            def run_git(*args: str) -> str:
                return subprocess.check_output(
                    [gitbin, "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args],
                    cwd=root, env=git_env, text=True, stderr=subprocess.PIPE,
                ).strip()

            run_git("init", "-q", "-b", "topic")
            (root / ".gitattributes").write_bytes(b"raw.txt -text\n")
            (root / "raw.txt").write_bytes(b"raw1\nraw2\n")
            (root / "bin.dat").write_bytes(b"\x00bin1\nbin2\n")
            (root / "pkg").mkdir()
            total_py = publisher.MAX_PATHS + 20  # 320 > 300 MAX_PATHS
            for i in range(total_py):
                (root / "pkg" / f"m{i:03d}.py").write_bytes(f"VALUE = {i}\nNEXT = {i + 1}\n".encode("ascii"))
            run_git("add", "-A")
            run_git("commit", "-q", "--no-verify", "-m", "base")
            head = run_git("rev-parse", "HEAD")

            # Simulate Windows core.autocrlf=true checkout across all 320 tracked .py files,
            # plus 1 genuine edit, 1 binary NUL change, and 1 -text attributed CRLF change.
            for i in range(total_py):
                p = root / "pkg" / f"m{i:03d}.py"
                p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
            (root / "pkg" / "m000.py").write_bytes(b"VALUE = 999\r\nNEXT = 1000\r\n")
            (root / "bin.dat").write_bytes(b"\x00bin1\r\nbin2\r\n")
            (root / "raw.txt").write_bytes(b"raw1\r\nraw2\r\n")

            (root / ".claude-fixer-out").mkdir()
            (root / ".claude-fixer-out" / "intent.jsonl").write_bytes(
                b'{"message":"update m000","op":"commit"}\n'
            )

            out_dir = Path(tmp) / "snap"
            out_dir.mkdir()
            config = {"repo": "acme/example", "number": "7", "base": head, "ref": "topic", "mode": "fixer"}
            prev_cwd = os.getcwd()
            try:
                os.chdir(root)
                status = outbox.snapshot(str(out_dir), gitbin, config)
            finally:
                os.chdir(prev_cwd)
            self.assertEqual(status, "snapshot")

            fields = (out_dir / "snapshot.manifest").read_bytes().split(b"\0")[:-1]
            records = {
                fields[i + 4].decode("ascii"): (
                    fields[i].decode("ascii"), fields[i + 1].decode("ascii"),
                    fields[i + 2].decode("ascii"), int(fields[i + 3]),
                )
                for i in range(0, len(fields), 5)
            }
            for i in range(1, total_py):
                rec = records[f"pkg/m{i:03d}.py"]
                want_lf = f"VALUE = {i}\nNEXT = {i + 1}\n".encode("ascii")
                self.assertEqual(rec[0], "ref", f"m{i:03d}.py should stay ref")
                self.assertEqual((rec[2], rec[3]), (_blob_id(want_lf), len(want_lf)))

            for rel in ("pkg/m000.py", "bin.dat", "raw.txt"):
                self.assertEqual(records[rel][0], "blob", rel)

            blob_files = sorted(p.name for p in (out_dir / "blobs").iterdir())
            self.assertEqual(len(blob_files), 3)

            # On POSIX, confirm the real publisher intake accepts the snapshot without hitting MAX_PATHS.
            if os.name != "nt":
                with tempfile.TemporaryDirectory() as pub_tmp:
                    repo = publisher.FreshRepo(pub_tmp)
                    repo.run_git(["fetch", "-q", str(root), head])
                    pub_cfg = {**config, "merge_base": "", "base_ref": "", "restored": False, "receipts": []}
                    parsed_recs, parsed_data = publisher.read_snapshot(repo, pub_cfg, str(out_dir))
                    self.assertEqual(len(parsed_data), 3)
                    self.assertEqual(parsed_recs["pkg/m001.py"][0], "ref")


if __name__ == "__main__":
    unittest.main()
