#!/usr/bin/env python3
"""Hardening tests: shell isolation, SSRF, and core flows.
Dummy users/keys only. Run as root for the real UID-drop isolation
(as in the Docker container):  python3 tests/test_hardening.py
No model call is made (no real key); tools and HTTP flows are tested
directly, and run_task is tested with a stubbed model_call.
"""
import json, os, sys, tempfile, threading, time, unittest
import urllib.request, urllib.error
from http.cookiejar import CookieJar
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="anas-agent-test-")
os.environ["AGENT_DATA"] = TMP
os.environ["ADMIN_PASSWORD"] = "dummy-admin-password"
os.environ["ENCRYPTION_KEY"] = "dummy-encryption-key-for-tests-only"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402

ROOT = os.geteuid() == 0


def http_client(base):
    cj = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    def call(method, path, body=None, raw=None):
        data = raw if raw is not None else (
            json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with opener.open(req, timeout=10) as r:
                payload = r.read()
                try: return r.status, json.loads(payload)
                except Exception: return r.status, payload
        except urllib.error.HTTPError as e:
            payload = e.read()
            try: return e.code, json.loads(payload)
            except Exception: return e.code, payload
    return call


class FlowsAndIsolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.alice = staticmethod(http_client(cls.base))
        cls.bob = staticmethod(http_client(cls.base))
        cls.admin = staticmethod(http_client(cls.base))
        s, _ = cls.alice("POST", "/api/register",
                         {"username": "alice", "password": "alice-password-1"})
        assert s == 200, s
        s, _ = cls.bob("POST", "/api/register",
                       {"username": "bob", "password": "bob-password-123"})
        assert s == 200, s
        with app.db() as c:
            cls.alice_id = c.execute(
                "SELECT id FROM users WHERE username='alice'").fetchone()["id"]
            cls.bob_id = c.execute(
                "SELECT id FROM users WHERE username='bob'").fetchone()["id"]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_01_locked_user_refused_then_admin_activates_24h(self):
        s, d = self.alice("POST", "/api/run", {"goal": "hi", "model": "gpt-6.1-sol"})
        self.assertEqual(s, 403)  # locked: not activated yet
        s, _ = self.admin("POST", "/api/admin/login",
                          {"password": "dummy-admin-password"})
        self.assertEqual(s, 200)
        before = time.time()
        s, d = self.admin("POST", "/api/admin/activate",
                          {"user_id": self.alice_id, "amount": "test", "note": "dummy"})
        self.assertEqual(s, 200)
        self.assertAlmostEqual(d["expires_at"] - before, 24 * 3600, delta=120)
        s, d = self.alice("GET", "/api/me")
        self.assertTrue(d["active"])
        # bob stays locked
        s, d = self.bob("POST", "/api/run", {"goal": "hi", "model": "gpt-6.1-sol"})
        self.assertEqual(s, 403)

    def test_02_login_and_key_storage(self):
        c = http_client(self.base)
        s, _ = c("POST", "/api/login",
                 {"username": "alice", "password": "wrong-password"})
        self.assertEqual(s, 401)
        s, _ = c("POST", "/api/login",
                 {"username": "alice", "password": "alice-password-1"})
        self.assertEqual(s, 200)
        s, _ = self.alice("POST", "/api/key", {"key": "dummy-key-alice-123456"})
        self.assertEqual(s, 200)
        with app.db() as conn:
            enc = conn.execute("SELECT api_key_enc FROM users WHERE id=?",
                               (self.alice_id,)).fetchone()["api_key_enc"]
        self.assertNotIn("dummy-key-alice", enc)  # encrypted at rest

    def test_03_upload_download_and_shell_can_use_uploaded_file(self):
        s, d = self.alice("POST", "/api/upload?name=hello.txt",
                          raw=b"hello-from-upload")
        self.assertEqual(s, 200, d)
        s, data = self.alice("GET", "/api/download?path=hello.txt")
        self.assertEqual((s, data), (200, b"hello-from-upload"))
        tools = app.make_tools(app.user_work(self.alice_id), self.alice_id)
        out = tools["run_shell"]({"command": "cat hello.txt"})
        self.assertIn("hello-from-upload", out)

    @unittest.skipUnless(ROOT, "needs root for UID-drop isolation (Docker)")
    def test_04_normal_shell_work(self):
        tools = app.make_tools(app.user_work(self.alice_id), self.alice_id)
        tools["write_file"]({"path": "script.py",
                             "content": "print('script-ok', 6*7)\n"})
        out = tools["run_shell"]({"command": "python3 script.py && ls && id -u"})
        self.assertIn("script-ok 42", out)
        self.assertIn("script.py", out)
        self.assertIn(str(app.user_uid(self.alice_id)), out)  # own UID, not root
        out = tools["run_shell"]({"command": "git init -q . && git status --porcelain | head -3; echo git-ok"})
        self.assertIn("git-ok", out)

    @unittest.skipUnless(ROOT, "needs root for UID-drop isolation (Docker)")
    def test_05_shell_escape_attempts_fail(self):
        # bob's private file
        bob_tools = app.make_tools(app.user_work(self.bob_id), self.bob_id)
        bob_tools["write_file"]({"path": "secret.txt", "content": "BOB-SECRET"})
        tools = app.make_tools(app.user_work(self.alice_id), self.alice_id)
        db_path = str(app.DATA / "service.db")
        bob_path = str(app.user_work(self.bob_id) / "secret.txt")
        attempts = [
            f"cat {db_path}",
            "cat ../../service.db",
            f"cat {bob_path}",
            f"cat ../{self.bob_id}/workspace/secret.txt",
            "cat /proc/1/environ",
            f"cat /proc/{os.getpid()}/environ",
            f"ls {app.DATA}/users/{self.bob_id}/workspace",
            f"cat {app.DATA}/users/{self.alice_id}/private/history.json",
        ]
        for cmd in attempts:
            out = tools["run_shell"]({"command": cmd})
            self.assertNotIn("BOB-SECRET", out, cmd)
            self.assertNotIn("dummy-encryption-key", out, cmd)
            self.assertNotIn("dummy-admin-password", out, cmd)
            self.assertNotIn("SQLite format", out, cmd)
            self.assertTrue("Permission denied" in out or "No such file" in out
                            or "exit=1" in out or "exit=2" in out, (cmd, out))
        out = tools["run_shell"]({"command": "env"})
        self.assertNotIn("ADMIN_PASSWORD", out)
        self.assertNotIn("ENCRYPTION_KEY", out)
        self.assertNotIn("dummy", out)

    @unittest.skipUnless(ROOT, "needs root for UID-drop isolation (Docker)")
    def test_06_symlink_tricks_fail(self):
        tools = app.make_tools(app.user_work(self.alice_id), self.alice_id)
        db_path = str(app.DATA / "service.db")
        tools["run_shell"]({"command": f"ln -sf {db_path} evil.txt; ln -sf {db_path} up.txt"})
        with self.assertRaises(Exception):
            tools["read_file"]({"path": "evil.txt"})
        with self.assertRaises(Exception):
            tools["write_file"]({"path": "evil.txt", "content": "pwned"})
        # upload over a planted symlink must replace the link, not the DB
        s, d = self.alice("POST", "/api/upload?name=up.txt", raw=b"safe-upload")
        self.assertEqual(s, 200, d)
        s, data = self.alice("GET", "/api/download?path=up.txt")
        self.assertEqual(data, b"safe-upload")
        with app.db() as conn:  # DB intact
            n = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
        self.assertGreaterEqual(n, 2)
        s, _ = self.alice("GET", "/api/download?path=evil.txt")
        self.assertIn(s, (400, 404))

    def test_07_approval_gate(self):
        replies = iter([
            '{"tool":"delete_file","args":{"path":"hello.txt"},"note":"x"}',
            '{"final":"done-without-delete"}',
        ])
        orig = app.model_call
        app.model_call = lambda *a, **k: (next(replies), {})
        try:
            tid = "test-approval"
            app.TASKS[tid] = {"owner": self.alice_id, "status": "يبدأ",
                              "steps": [], "pending": None, "result": None}
            user = dict(app.get_user(self.alice_id))
            t = threading.Thread(target=app.run_task,
                                 args=(tid, user, "goal", "gpt-6.1-sol"))
            t.start()
            for _ in range(100):
                if app.TASKS[tid]["pending"]: break
                time.sleep(0.05)
            self.assertIsNotNone(app.TASKS[tid]["pending"])  # gate engaged
            app.TASKS[tid]["pending"]["decision"] = False   # user rejects
            t.join(timeout=10)
            self.assertEqual(app.TASKS[tid]["result"], "done-without-delete")
            self.assertTrue((app.user_work(self.alice_id) / "hello.txt").exists())
        finally:
            app.model_call = orig


class FetchSSRF(unittest.TestCase):
    def test_private_and_special_addresses_refused(self):
        for url in ("http://127.0.0.1/", "http://127.0.0.1:8000/admin",
                    "http://localhost/", "http://10.0.0.5/",
                    "http://192.168.1.1/", "http://172.16.0.1/",
                    "http://169.254.169.254/latest/meta-data/",
                    "http://[::1]/", "http://[::ffff:127.0.0.1]/",
                    "http://0.0.0.0/", "ftp://example.com/",
                    "file:///etc/passwd", "http://user:pass@example.com/"):
            with self.assertRaises(Exception, msg=url):
                app.fetch_url_safe(url)

    def test_dns_resolving_to_private_refused(self):
        orig = app.socket.getaddrinfo
        app.socket.getaddrinfo = lambda *a, **k: [
            (app.socket.AF_INET, app.socket.SOCK_STREAM, 6, "",
             ("10.1.2.3", 80))]
        try:
            with self.assertRaises(Exception):
                app.fetch_url_safe("http://evil.example/")
        finally:
            app.socket.getaddrinfo = orig

    def test_redirect_to_private_refused(self):
        orig = app._fetch_once
        calls = []

        def fake(url):
            calls.append(url)
            if len(calls) == 1:
                return 302, {"location": "http://127.0.0.1:8000/admin"}, b"", "utf-8"
            return orig(url)  # second hop: real validation must refuse
        app._fetch_once = fake
        try:
            with self.assertRaises(Exception):
                app.fetch_url_safe("http://public.example/")
        finally:
            app._fetch_once = orig
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
