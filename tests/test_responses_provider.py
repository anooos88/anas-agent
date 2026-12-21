#!/usr/bin/env python3
"""Responses-only provider (OpenMinds) adapter tests, mock SSE server.

Dummy keys only, no network beyond 127.0.0.1. The mock host is added to
app.RESPONSES_HOSTS so routing triggers exactly as for openminds.one.
Run: python3 tests/test_responses_provider.py
"""
import json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="anas-responses-")
os.environ["AGENT_DATA"] = TMP
os.environ["ADMIN_PASSWORD"] = "dummy-admin-password"
os.environ["ENCRYPTION_KEY"] = "dummy-encryption-key-for-tests-only"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402

PROVIDER_KEY = "test-provider-key-1234567890"
app.RESPONSES_HOSTS = ("127.0.0.1",)


class MockResponses(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = []          # (method, path, user_agent)
    last_payload = None
    models_ok = True

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sse(self, events):
        body = "".join("data: " + json.dumps(e, ensure_ascii=False) + "\n\n"
                       for e in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        MockResponses.seen.append(("GET", self.path,
                                   self.headers.get("User-Agent")))
        if self.headers.get("Authorization") != "Bearer " + PROVIDER_KEY:
            return self._json(401, {"error": {"message": "bad key"}})
        if self.path == "/v1/models":
            if self.headers.get("User-Agent") != "codex-cli/0.156.0":
                return self._json(403, {"error": "cloudflare 1010"})
            if not MockResponses.models_ok:
                return self._json(404, {"error": "no models endpoint"})
            return self._json(200, {"data": [{"id": "gpt-6-astra"},
                                             {"id": "gpt-6.1-sol"}]})
        return self._json(404, {"error": "nope"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(n) or b"{}")
        MockResponses.seen.append(("POST", self.path,
                                   self.headers.get("User-Agent")))
        MockResponses.last_payload = payload
        if self.headers.get("Authorization") != "Bearer " + PROVIDER_KEY:
            return self._json(401, {"error": {"message": "Invalid API key"}})
        if self.path.endswith("/chat/completions"):
            return self._json(404, {"error": {
                "message": "This service only supports Codex CLI",
                "code": "unsupported_endpoint"}})
        if not self.path.endswith("/responses"):
            return self._json(404, {"error": "nope"})
        if payload.get("model") == "quota-model":
            return self._sse([{"type": "error", "error": {
                "code": "INSUFFICIENT_BALANCE",
                "message": "insufficient balance"}}])
        if payload.get("model") == "daily-model":
            return self._json(403, {"error": {"code": "sol_daily_limit",
                                              "message": "daily limit"}})
        return self._sse([
            {"type": "response.created", "response": {"id": "r1"}},
            {"type": "response.output_text.delta", "delta": "مر"},
            {"type": "response.output_text.delta", "delta": "حبا"},
            {"type": "response.completed", "response": {
                "id": "r1", "usage": {"input_tokens": 11,
                                      "output_tokens": 5,
                                      "total_tokens": 16}}},
        ])


class ResponsesProvider(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockResponses)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d/v1" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def mk(self, key=PROVIDER_KEY):
        return {"id": 1, "base_url": self.base, "model": "gpt-6-astra",
                "key_enc": app.encrypt_secret(key)}

    def test_01_detection(self):
        real = app.RESPONSES_HOSTS
        app.RESPONSES_HOSTS = ("openminds.one",)
        try:
            self.assertTrue(app.is_responses_provider(
                {"base_url": "https://openminds.one/v1"}))
            self.assertTrue(app.is_responses_provider(
                "https://openminds.one/v1/responses"))
            self.assertFalse(app.is_responses_provider(
                {"base_url": "https://api.openai.com/v1"}))
            self.assertFalse(app.is_responses_provider(
                {"base_url": "https://openminds.one.evil.example/v1"}))
        finally:
            app.RESPONSES_HOSTS = real

    def test_02_stream_deltas_usage_and_request_shape(self):
        MockResponses.seen = []
        deltas = []
        reply, pt, ct, estimated = app.provider_chat_stream(
            self.mk(),
            [{"role": "system", "content": "كن موجزاً"},
             {"role": "user", "content": "مرحبا"},
             {"role": "assistant", "content": "أهلاً"},
             {"role": "tool", "content": "نتيجة"}],
            deltas.append, "gpt-6-astra")
        self.assertEqual(reply, "مرحبا")
        self.assertEqual(deltas, ["مر", "حبا"])
        self.assertEqual((pt, ct, estimated), (11, 5, 0))
        self.assertEqual(MockResponses.seen,
                         [("POST", "/v1/responses", "codex-cli/0.156.0")])
        payload = MockResponses.last_payload
        self.assertTrue(payload["stream"])
        self.assertEqual([i["role"] for i in payload["input"]],
                         ["system", "user", "assistant", "user"])
        self.assertTrue(payload["input"][3]["content"].startswith("TOOL_RESULT"))

    def test_03_once_folds_stream(self):
        deltas = []
        reply, pt, ct, estimated = app.provider_chat_once(
            self.mk(), [{"role": "user", "content": "ping"}],
            deltas.append, "gpt-6.1-sol")
        self.assertEqual((reply, pt, ct, estimated), ("مرحبا", 11, 5, 0))
        self.assertEqual("".join(deltas), "مرحبا")

    def test_04_error_event_is_balance_not_bad_key(self):
        with self.assertRaises(app.ProviderError) as cm:
            app.provider_chat_stream(
                self.mk(), [{"role": "user", "content": "x"}],
                lambda d: None, "quota-model")
        self.assertIn("رصيد", cm.exception.msg_ar)

    def test_05_daily_limit_and_bad_key_distinguished(self):
        with self.assertRaises(app.ProviderError) as cm:
            app.provider_chat_once(
                self.mk(), [{"role": "user", "content": "x"}],
                lambda d: None, "daily-model")
        self.assertIn("حصته اليومية", cm.exception.msg_ar)
        with self.assertRaises(app.ProviderError) as cm:
            app.provider_chat_once(
                self.mk(key="wrong-key"),
                [{"role": "user", "content": "x"}], lambda d: None,
                "gpt-6-astra")
        self.assertIn("مرفوض", cm.exception.msg_ar)

    def test_06_fetch_models_sends_cli_user_agent(self):
        names = app.fetch_provider_models(self.base, PROVIDER_KEY)
        self.assertEqual(names, ["gpt-6-astra", "gpt-6.1-sol"])

    def test_07_test_model_key_via_models_and_via_tiny_call(self):
        with app.db() as c:
            cur = c.execute(
                "INSERT INTO model_keys(label, base_url, model, key_enc,"
                " created_at) VALUES(?,?,?,?,0)",
                ("mock-openminds", self.base, "gpt-6-astra",
                 app.encrypt_secret(PROVIDER_KEY)))
            mid = cur.lastrowid
            c.execute("INSERT INTO provider_models(model_key_id, name, kind)"
                      " VALUES(?,?, 'chat')", (mid, "gpt-6-astra"))
        mk = app.get_model_key(mid)
        ok, msg = app.test_model_key(mk)
        self.assertTrue(ok, msg)
        self.assertIn("2", msg)
        MockResponses.models_ok = False
        try:
            ok, msg = app.test_model_key(mk)
        finally:
            MockResponses.models_ok = True
        self.assertTrue(ok, msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
