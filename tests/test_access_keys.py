#!/usr/bin/env python3
"""Access-key service tests with a local mock OpenAI-compatible provider.
Dummy keys only. Run: python3 tests/test_access_keys.py
"""
import hashlib, json, os, sqlite3, sys, tempfile, threading, time, unittest
import urllib.request, urllib.error
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="anas-access-keys-")
os.environ["AGENT_DATA"] = TMP
os.environ["ADMIN_PASSWORD"] = "dummy-admin-password"
os.environ["ENCRYPTION_KEY"] = "dummy-encryption-key-for-tests-only"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Pre-existing old-service database must survive init untouched.
_old = sqlite3.connect(os.path.join(TMP, "service.db"))
_old.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT)")
_old.execute("INSERT INTO users(username) VALUES('legacy-user')")
_old.commit(); _old.close()

import app  # noqa: E402

PROVIDER_KEY = "test-provider-key-1234567890"


class MockProvider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + PROVIDER_KEY:
            return self._json(401, {"error": "bad key"})
        if self.path == "/v1/models":
            return self._json(200, {"data": [{"id": "mock-model"},
                                             {"id": "fail-model"},
                                             {"id": "mock-image"},
                                             {"id": "mock-video"}]})
        if "/videos/" in self.path and self.path.endswith("/content"):
            raw = b"\x00\x00\x00\x18ftypmp42FAKEVIDEO"
            self.send_response(200)
            self.send_header("Content-Type", "video/mp4")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if "/videos/" in self.path:
            MockProvider.polls = getattr(MockProvider, "polls", 0) + 1
            status = "completed" if MockProvider.polls >= 2 else "in_progress"
            if "fail" in self.path:
                status = "failed"
            return self._json(200, {"id": self.path.rsplit("/", 1)[-1],
                                    "status": status})
        return self._json(404, {"error": "nope"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(n) or b"{}")
        if self.headers.get("Authorization") != "Bearer " + PROVIDER_KEY:
            return self._json(401, {"error": "bad key"})
        if payload.get("model") == "fail-model":
            return self._json(503, {"error": "down"})
        if self.path.endswith("/images/generations"):
            if "FAIL" in payload.get("prompt", ""):
                return self._json(500, {"error": "image down"})
            import base64 as _b64
            png = _b64.b64encode(b"\x89PNG-FAKE").decode()
            return self._json(200, {"data": [{"b64_json": png}]})
        if self.path.endswith("/videos"):
            if "FAIL" in payload.get("prompt", ""):
                return self._json(200, {"id": "fail-job", "status": "queued"})
            MockProvider.polls = 0
            return self._json(200, {"id": "vid-job-1", "status": "queued"})
        text = " ".join(m.get("content", "") for m in payload.get("messages", []))
        if "SLOW" in text:
            time.sleep(1.2)
        usage = None if "NOUSAGE" in text else {
            "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        if payload.get("stream"):
            chunks = [
                {"choices": [{"delta": {"content": "مرحبا "}}]},
                {"choices": [{"delta": {"content": "بالعالم"}}]},
            ]
            if usage:
                chunks.append({"choices": [], "usage": usage})
            body = "".join("data: " + json.dumps(c) + "\n\n" for c in chunks)
            body += "data: [DONE]\n\n"
            raw = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            obj = {"choices": [{"message": {"content": "مرحبا بالعالم"}}]}
            if usage:
                obj["usage"] = usage
            self._json(200, obj)


def http_client(base):
    cj = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    def call(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with opener.open(req, timeout=15) as r:
                payload = r.read()
                try:
                    return r.status, json.loads(payload)
                except Exception:
                    return r.status, payload.decode()
        except urllib.error.HTTPError as e:
            payload = e.read()
            try:
                return e.code, json.loads(payload)
            except Exception:
                return e.code, payload.decode()
    return call


class AccessKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.provider = ThreadingHTTPServer(("127.0.0.1", 0), MockProvider)
        threading.Thread(target=cls.provider.serve_forever, daemon=True).start()
        cls.provider_base = ("http://127.0.0.1:%d/v1"
                             % cls.provider.server_address[1])
        app.init_db()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        cls.admin = staticmethod(http_client(cls.base))
        s, _ = cls.admin("POST", "/api/admin/login",
                         {"password": "dummy-admin-password"})
        assert s == 200, s
        s, d = cls.admin("POST", "/api/admin/model-keys", {
            "label": "مزود تجريبي",
            "base_url": cls.provider_base, "key": PROVIDER_KEY,
            "image_token_cost": 100, "video_token_cost_per_sec": 50})
        assert s == 200, d
        cls.mid = d["id"]

    def gen(self, **kw):
        s, d = self.admin("POST",
                          "/api/admin/model-keys/%d/access-keys" % self.mid, kw)
        self.assertEqual(s, 200, d)
        return d["access_key"]

    def customer(self, key):
        c = http_client(self.base)
        s, d = c("POST", "/api/login", {"key": key})
        return c, s, d

    def chat(self, c, text="مرحبا", model="mock-model"):
        return c("POST", "/api/chat",
                 {"model": model,
                  "messages": [{"role": "user", "content": text}]})

    def test_01_old_db_survives(self):
        with app.db() as c:
            row = c.execute("SELECT username FROM users").fetchone()
        self.assertEqual(row[0], "legacy-user")

    def test_02_admin_auth_and_key_encryption(self):
        bad = http_client(self.base)
        s, _ = bad("POST", "/api/admin/login", {"password": "wrong"})
        self.assertEqual(s, 401)
        s, d = self.admin("GET", "/api/admin/state")
        self.assertEqual(s, 200)
        blob = json.dumps(d, ensure_ascii=False)
        self.assertNotIn(PROVIDER_KEY, blob)
        mk = [m for m in d["model_keys"] if m["id"] == self.mid][0]
        self.assertTrue(mk["key_hint"].endswith(PROVIDER_KEY[-4:]))
        with app.db() as c:
            enc = c.execute("SELECT key_enc FROM model_keys WHERE id=?",
                            (self.mid,)).fetchone()[0]
        self.assertNotIn(PROVIDER_KEY, enc)
        self.assertEqual(app.decrypt_secret(enc), PROVIDER_KEY)

    def test_03_test_model_key(self):
        s, d = self.admin("POST",
                          "/api/admin/model-keys/%d/test" % self.mid, {})
        self.assertEqual(s, 200)
        self.assertTrue(d["ok"], d)

    def test_04_two_access_keys_same_model_concurrent(self):
        k1 = self.gen(hours=2, token_cap=1000, label="زبون١", note="تجربة")
        k2 = self.gen(hours=2, token_cap=1000, label="زبون٢")
        # access key stored hashed only
        with app.db() as c:
            hashes = [r[0] for r in c.execute(
                "SELECT key_hash FROM access_keys").fetchall()]
        self.assertIn(hashlib.sha256(k1.encode()).hexdigest(), hashes)
        self.assertNotIn(k1, hashes)
        c1, s1, _ = self.customer(k1)
        c2, s2, _ = self.customer(k2)
        self.assertEqual((s1, s2), (200, 200))
        results = {}
        def run(name, c):
            results[name] = self.chat(c, "SLOW مرحبا")
        threads = [threading.Thread(target=run, args=("a", c1)),
                   threading.Thread(target=run, args=("b", c2))]
        [t.start() for t in threads]
        time.sleep(0.4)
        s, d = self.admin("GET", "/api/admin/state")
        mk = [m for m in d["model_keys"] if m["id"] == self.mid][0]
        self.assertGreaterEqual(mk["inflight"], 1)
        self.assertGreaterEqual(mk["active_access_keys"], 2)
        [t.join() for t in threads]
        for name in ("a", "b"):
            s, body = results[name]
            self.assertEqual(s, 200, body)
            self.assertIn("مرحبا", body)
            self.assertIn('"used_tokens": 15', body)
        for c in (c1, c2):
            s, d = c("GET", "/api/me")
            self.assertEqual(s, 200)
            self.assertEqual(d["tokens_used"], 15)
            self.assertEqual(d["tokens_left"], 985)
            blob = json.dumps(d, ensure_ascii=False)
            self.assertNotIn(PROVIDER_KEY, blob)
            self.assertNotIn(self.provider_base, blob)

    def test_05_wrong_key(self):
        c, s, d = self.customer("key-does-not-exist")
        self.assertEqual(s, 401)

    def test_06_token_cap_exhaustion(self):
        k = self.gen(token_cap=15)
        c, s, _ = self.customer(k)
        self.assertEqual(s, 200)
        s, body = self.chat(c)
        self.assertEqual(s, 200)
        s, d = c("GET", "/api/me")
        self.assertEqual(s, 403)
        self.assertTrue(d["closed"])
        s, d = self.chat(c)
        self.assertEqual(s, 403)

    def test_07_expiry_and_extend(self):
        k = self.gen(hours=0.0002)  # <1 second
        c, s, _ = self.customer(k)
        self.assertEqual(s, 200)
        time.sleep(1.0)
        s, d = c("GET", "/api/me")
        self.assertEqual(s, 403)
        with app.db() as conn:
            aid = conn.execute(
                "SELECT id FROM access_keys WHERE key_hash=?",
                (hashlib.sha256(k.encode()).hexdigest(),)).fetchone()[0]
        s, d = self.admin("POST", "/api/admin/access-keys/%d/extend" % aid,
                          {"hours": 1})
        self.assertEqual(s, 200)
        s, d = c("GET", "/api/me")
        self.assertEqual(s, 200)

    def test_08_revoke(self):
        k = self.gen(hours=5)
        c, s, _ = self.customer(k)
        self.assertEqual(s, 200)
        with app.db() as conn:
            aid = conn.execute(
                "SELECT id FROM access_keys WHERE key_hash=?",
                (hashlib.sha256(k.encode()).hexdigest(),)).fetchone()[0]
        s, _ = self.admin("POST", "/api/admin/access-keys/%d/revoke" % aid, {})
        self.assertEqual(s, 200)
        s, d = c("GET", "/api/me")
        self.assertEqual(s, 403)
        s, d = self.chat(c)
        self.assertEqual(s, 403)

    def test_09_provider_failure_no_deduction(self):
        k = self.gen(hours=1, token_cap=100)
        c, s, _ = self.customer(k)
        self.assertEqual(s, 200)
        s, d = self.chat(c, model="fail-model")
        self.assertEqual(s, 502)
        s, d = c("GET", "/api/me")
        self.assertEqual(d["tokens_used"], 0)

    def test_10_no_usage_estimated(self):
        k = self.gen(token_cap=10000)
        c, s, _ = self.customer(k)
        self.assertEqual(s, 200)
        s, body = self.chat(c, "NOUSAGE مرحبا بالعالم")
        self.assertEqual(s, 200)
        self.assertIn('"estimated": true', body)
        s, d = c("GET", "/api/me")
        self.assertGreater(d["tokens_used"], 0)

    def test_11_generate_requires_limit(self):
        s, d = self.admin(
            "POST", "/api/admin/model-keys/%d/access-keys" % self.mid, {})
        self.assertEqual(s, 400)

    def test_12_models_fetched_and_classified(self):
        s, d = self.admin("GET", "/api/admin/state")
        mk = [m for m in d["model_keys"] if m["id"] == self.mid][0]
        kinds = {m["name"]: m["kind"] for m in mk["models"]}
        self.assertEqual(kinds["mock-model"], "chat")
        self.assertEqual(kinds["mock-image"], "image")
        self.assertEqual(kinds["mock-video"], "video")
        k = self.gen(hours=1)
        c, s, d = self.customer(k)
        self.assertEqual(s, 200)
        self.assertEqual(len(d["models"]), 4)
        # disabling a model hides it from the customer
        pm = [m for m in mk["models"] if m["name"] == "fail-model"][0]
        s, _ = self.admin("POST",
                          "/api/admin/provider-models/%d/toggle" % pm["id"],
                          {"enabled": 0})
        self.assertEqual(s, 200)
        s, d = c("GET", "/api/me")
        self.assertNotIn("fail-model", [m["name"] for m in d["models"]])
        s, d = self.chat(c, model="fail-model")
        self.assertEqual(s, 400)
        s, _ = self.admin("POST",
                          "/api/admin/provider-models/%d/toggle" % pm["id"],
                          {"enabled": 1})
        self.assertEqual(s, 200)

    def test_13_image_generation_and_cost(self):
        k = self.gen(token_cap=250)
        c, s, _ = self.customer(k)
        self.assertEqual(s, 200)
        s, d = c("POST", "/api/image",
                 {"model": "mock-image", "prompt": "قطة", "size": "1024x1024"})
        self.assertEqual(s, 200, d)
        self.assertTrue(d["image"].startswith("data:image/png;base64,"))
        self.assertEqual(d["used_tokens"], 100)
        self.assertEqual(d["tokens_left"], 150)
        # failure deducts nothing
        s, d = c("POST", "/api/image",
                 {"model": "mock-image", "prompt": "FAIL"})
        self.assertEqual(s, 502)
        s, d = c("GET", "/api/me")
        self.assertEqual(d["tokens_used"], 100)
        # chat model cannot generate images and vice versa
        s, d = c("POST", "/api/image",
                 {"model": "mock-model", "prompt": "قطة"})
        self.assertEqual(s, 400)

    def test_14_video_job_poll_and_charge_once(self):
        k = self.gen(token_cap=1000)
        c, s, _ = self.customer(k)
        self.assertEqual(s, 200)
        s, d = c("POST", "/api/video",
                 {"model": "mock-video", "prompt": "بحر", "seconds": 8,
                  "size": "1280x720"})
        self.assertEqual(s, 200, d)
        self.assertEqual(d["cost"], 400)  # 50/sec x 8
        job = d["job_id"]
        s, d = c("GET", "/api/video/%d" % job)
        self.assertEqual(d["status"], "in_progress")
        s, d = c("GET", "/api/video/%d" % job)
        self.assertEqual(d["status"], "completed")
        self.assertTrue(d["charged"])
        self.assertEqual(d["tokens_used"], 400)
        s, d = c("GET", "/api/video/%d" % job)
        self.assertEqual(d["tokens_used"], 400)  # no double charge
        s, body = c("GET", "/api/video/%d/content" % job)
        self.assertEqual(s, 200)
        self.assertIn("FAKEVIDEO", body)

    def test_15_video_failure_no_charge(self):
        k = self.gen(token_cap=1000)
        c, s, _ = self.customer(k)
        s, d = c("POST", "/api/video",
                 {"model": "mock-video", "prompt": "FAIL", "seconds": 4})
        self.assertEqual(s, 200, d)
        s, d = c("GET", "/api/video/%d" % d["job_id"])
        self.assertEqual(d["status"], "failed")
        self.assertEqual(d["tokens_used"], 0)

    def test_16_manual_models_when_no_list(self):
        s, d = self.admin("POST", "/api/admin/model-keys", {
            "label": "يدوي", "base_url": self.provider_base + "x",
            "key": PROVIDER_KEY,
            "manual_models": "manual-chat\nmanual-image-x"})
        self.assertEqual(s, 200, d)
        self.assertFalse(d["fetched"])
        self.assertEqual(d["models"], 2)

    def test_17_pages(self):
        anon = http_client(self.base)
        s, body = anon("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn("أدخل مفتاح الدخول", body)
        self.assertNotIn(PROVIDER_KEY, body)
        s, body = anon("GET", "/admin")
        self.assertEqual(s, 200)
        self.assertIn("لوحة الأدمن", body)
        s, d = anon("GET", "/health")
        self.assertTrue(d["ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
