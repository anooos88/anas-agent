#!/usr/bin/env python3
"""External DB/storage tests: fake S3 stub + restart-survival simulation.
Dummy credentials only. Postgres path runs only if DATABASE_URL_TEST is
set to a disposable database. Run: python3 tests/test_external.py"""
import os, shutil, sys, tempfile, threading, unittest, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STORE = {}  # key -> bytes (the "bucket")

class FakeS3(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _key(self):
        u = urllib.parse.urlparse(self.path)
        parts = urllib.parse.unquote(u.path).lstrip("/").split("/", 1)
        return (parts[1] if len(parts) > 1 else ""), urllib.parse.parse_qs(u.query)
    def do_PUT(self):
        key, _ = self._key()
        STORE[key] = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def do_GET(self):
        key, q = self._key()
        if q.get("list-type") == ["2"]:
            prefix = q.get("prefix", [""])[0]
            items = "".join(
                f"<Contents><Key>{k}</Key></Contents>"
                for k in sorted(STORE) if k.startswith(prefix))
            body = ('<?xml version="1.0"?><ListBucketResult '
                    'xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    f"{items}<IsTruncated>false</IsTruncated>"
                    "</ListBucketResult>").encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        if key not in STORE:
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
        body = STORE[key]
        self.send_response(200); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_DELETE(self):
        key, _ = self._key(); STORE.pop(key, None)
        self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers()

_srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeS3)
threading.Thread(target=_srv.serve_forever, daemon=True).start()

TMP = tempfile.mkdtemp(prefix="anas-agent-ext-")
os.environ.update({
    "AGENT_DATA": TMP, "ADMIN_PASSWORD": "dummy-admin",
    "ENCRYPTION_KEY": "dummy-enc-key",
    "S3_ENDPOINT": f"http://127.0.0.1:{_srv.server_address[1]}",
    "S3_BUCKET": "test-bucket", "S3_ACCESS_KEY_ID": "dummy-access",
    "S3_SECRET_ACCESS_KEY": "dummy-secret", "S3_REGION": "auto",
})
if os.environ.get("DATABASE_URL_TEST"):
    os.environ["DATABASE_URL"] = os.environ["DATABASE_URL_TEST"]
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402


class ExternalStorage(unittest.TestCase):
    def test_sync_wipe_rehydrate_and_delete(self):
        app.init_db()
        work = app.user_work(7)
        app.write_workspace_bytes(work, "notes/a.txt", b"alpha", app.user_uid(7))
        app.write_workspace_bytes(work, "b.txt", b"beta", app.user_uid(7))
        # symlink + .tmp must never sync
        try: os.symlink("/etc/passwd", work / "evil.txt")
        except OSError: pass
        (work / ".tmp").mkdir(exist_ok=True)
        (work / ".tmp" / "scratch").write_bytes(b"x")
        app.sync_workspace(7)
        keys = sorted(STORE)
        self.assertEqual(keys, ["users/7/workspace/b.txt",
                                "users/7/workspace/notes/a.txt"])
        # simulate free-Render restart: wipe local workspace entirely
        shutil.rmtree(work)
        app.HYDRATED.discard(7)
        app.hydrate_workspace(7)
        self.assertEqual(app.read_workspace_bytes(work, "notes/a.txt"), b"alpha")
        self.assertEqual(app.read_workspace_bytes(work, "b.txt"), b"beta")
        # another user sees nothing of user 7
        app.hydrate_workspace(8)
        self.assertEqual(list(app.user_work(8).iterdir()), [])
        # deletion propagates to storage
        (work / "b.txt").unlink()
        app.sync_workspace(7)
        self.assertNotIn("users/7/workspace/b.txt", STORE)
        self.assertIn("users/7/workspace/notes/a.txt", STORE)

    def test_history_in_db(self):
        app.init_db()
        app.save_history(7, [{"goal": "g", "result": "r"}])
        self.assertEqual(app.load_history(7)[0]["result"], "r")

    @unittest.skipUnless(os.environ.get("DATABASE_URL_TEST"),
                         "set DATABASE_URL_TEST for the Postgres path")
    def test_postgres_flows(self):
        self.assertTrue(app.DATABASE_URL)
        app.init_db()
        with app.db() as c:
            cur = c.execute(
                "INSERT INTO users(username,pw_salt,pw_hash,created_at) "
                "VALUES(?,?,?,?) RETURNING id",
                ("pguser", "s", "h", 1.0))
            uid = cur.fetchone()["id"]
            c.execute("INSERT INTO settings VALUES('daily_task_cap','5') "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v")
        self.assertEqual(app.setting("daily_task_cap"), "5")
        self.assertEqual(app.get_user(uid)["username"], "pguser")
        app.save_history(uid, [{"goal": "g", "result": "pg"}])
        self.assertEqual(app.load_history(uid)[0]["result"], "pg")


if __name__ == "__main__":
    unittest.main(verbosity=2)
