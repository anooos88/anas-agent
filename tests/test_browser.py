#!/usr/bin/env python3
"""Browser + secure login card tests with a local mock site/provider.
Dummy credentials only. Run: python3 tests/test_browser.py
Needs a Chromium binary (system, Playwright cache, or download)."""
import hashlib, json, os, sys, tempfile, threading, time, unittest
import urllib.parse, urllib.request
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="anas-browser-")
os.environ["AGENT_DATA"] = TMP
os.environ["ADMIN_PASSWORD"] = "dummy-admin-password"
os.environ["ENCRYPTION_KEY"] = "dummy-encryption-key-for-tests-only"
os.environ["BROWSER_ALLOW_PRIVATE"] = "1"  # local mock site only
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402

SITE_PASSWORD = "secret-pass-123"
PROVIDER_KEY = "test-provider-key-1234567890"

LOGIN_PAGE = """<html><head><title>دخول</title></head><body>
<h1>تسجيل الدخول</h1>
<form method="POST" action="/login">
<input name="username" placeholder="اسم المستخدم">
<input name="password" type="password" placeholder="كلمة السر">
<button type="submit">دخول</button></form></body></html>"""

HOME_PAGE = """<html><head><title>الرئيسية</title></head><body>
<h1>أهلاً بك في الموقع الوهمي</h1>
<form method="GET" action="/search">
<input id="q" name="q" placeholder="ابحث هنا">
<button type="submit">بحث</button></form>
<a href="/login">صفحة الدخول</a></body></html>"""


class MockSite(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8",
              extra=None):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        if p.path == "/":
            return self._send(200, HOME_PAGE)
        if p.path == "/login":
            return self._send(200, LOGIN_PAGE)
        if p.path == "/search":
            q = urllib.parse.parse_qs(p.query).get("q", [""])[0]
            return self._send(200, "<html><body>نتائج البحث عن: %s"
                              "</body></html>" % q)
        if p.path == "/setcookie":
            v = urllib.parse.parse_qs(p.query).get("v", [""])[0]
            return self._send(200, "<html><body>تم الضبط</body></html>",
                              extra={"Set-Cookie": "who=" + v + "; Path=/"})
        if p.path == "/who":
            return self._send(200, "<html><body>كوكيز: %s</body></html>"
                              % (self.headers.get("Cookie") or "لا شيء"))
        if p.path == "/verify":
            return self._send(200, """<html><head><title>تحقق</title>
</head><body><h1>رمز التحقق</h1><p>أدخل رمز التحقق المرسل إليك</p>
<form method="POST" action="/verify">
<input name="code" placeholder="رمز التحقق">
<button type="submit">تأكيد</button></form></body></html>""")
        if p.path == "/home":
            cookie = self.headers.get("Cookie") or ""
            if "session=alice" in cookie:
                return self._send(200, "<html><body>أهلاً alice، "
                                  "أنت داخل حسابك</body></html>")
            return self._send(200, LOGIN_PAGE)
        return self._send(404, "nope")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode())
        if self.path == "/verify":
            code = form.get("code", [""])[0]
            if code == "123456":
                return self._send(200, "<html><body>تم التحقق بنجاح، "
                                  "أهلاً بك</body></html>")
            return self._send(200, "<html><body>رمز التحقق خاطئ"
                              "</body></html>")
        if self.path == "/login":
            user = form.get("username", [""])[0]
            pw = form.get("password", [""])[0]
            if user == "alice" and pw == SITE_PASSWORD:
                return self._send(
                    302, "", extra={"Location": "/home",
                                    "Set-Cookie": "session=alice; Path=/"})
            return self._send(200, LOGIN_PAGE + "<p>بيانات خاطئة</p>")
        return self._send(404, "nope")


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
        if self.path == "/v1/models":
            return self._json(200, {"data": [{"id": "mock-model"}]})
        return self._json(404, {"error": "nope"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(n) or b"{}")
        usage = {"prompt_tokens": 10, "completion_tokens": 5,
                 "total_tokens": 15}
        msgs = payload.get("messages") or []
        tool_msgs = [m for m in msgs if m.get("role") == "tool"]
        if tool_msgs:
            return self._json(200, {"choices": [{"message": {
                "content": "نتيجة الأداة: " +
                str(tool_msgs[-1].get("content"))}}], "usage": usage})
        text = " ".join(m.get("content", "") for m in msgs
                        if isinstance(m.get("content"), str))
        if "BROWSEROPEN" in text:
            url = text.split("BROWSEROPEN", 1)[1].strip().split()[0]
            call = {"id": "c1", "type": "function", "function": {
                "name": "browser_open",
                "arguments": json.dumps({"url": url})}}
        else:
            call = {"id": "c1", "type": "function", "function": {
                "name": "login_to_account",
                "arguments": json.dumps({"site_name": "موقعي"})}}
        return self._json(200, {"choices": [{"message": {
            "content": "", "tool_calls": [call]}}], "usage": usage})


def http_client(base):
    cj = CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj))

    def call(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            base + path, data=data, method=method,
            headers={"Content-Type": "application/json"})
        try:
            with opener.open(req, timeout=30) as r:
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


class BrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = ThreadingHTTPServer(("127.0.0.1", 0), MockSite)
        threading.Thread(target=cls.site.serve_forever,
                         daemon=True).start()
        cls.site_base = "http://127.0.0.1:%d" % cls.site.server_address[1]
        cls.provider = ThreadingHTTPServer(("127.0.0.1", 0), MockProvider)
        threading.Thread(target=cls.provider.serve_forever,
                         daemon=True).start()
        provider_base = ("http://127.0.0.1:%d/v1"
                         % cls.provider.server_address[1])
        app.init_db()
        app.BROWSER.ensure_async()
        deadline = time.time() + 120
        while time.time() < deadline:
            if app.browser_status()["state"] in ("ready", "unavailable"):
                break
            time.sleep(0.5)
        cls.browser_ready = app.browser_status()["available"]
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        threading.Thread(target=cls.server.serve_forever,
                         daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        cls.admin = staticmethod(http_client(cls.base))
        s, _ = cls.admin("POST", "/api/admin/login",
                         {"password": "dummy-admin-password"})
        assert s == 200, s
        s, d = cls.admin("POST", "/api/admin/model-keys", {
            "label": "مزود وهمي", "base_url": provider_base,
            "key": PROVIDER_KEY})
        assert s == 200, d
        cls.mid = d["id"]

    def setUp(self):
        if not self.browser_ready:
            self.skipTest("no Chromium available: "
                          + app.browser_status()["reason"])

    def tearDown(self):
        for ak_id in list(app.BROWSER.contexts):
            app.BROWSER._close_context(ak_id)

    def gen_customer(self):
        s, d = self.admin(
            "POST", "/api/admin/model-keys/%d/access-keys" % self.mid,
            {"token_cap": 100000})
        self.assertEqual(s, 200, d)
        key = d["access_key"]
        c = http_client(self.base)
        s, d = c("POST", "/api/login", {"key": key})
        self.assertEqual(s, 200, d)
        with app.db() as conn:
            aid = conn.execute(
                "SELECT id FROM access_keys WHERE key_hash=?",
                (hashlib.sha256(key.encode()).hexdigest(),)).fetchone()[0]
        return c, aid

    def test_01_open_type_click_submit_approval(self):
        ak = 101
        summary = app.BROWSER.open_tab(ak, self.site_base + "/")
        self.assertIn("أهلاً بك", summary)
        out = app.BROWSER.type_text(ak, None, "#q", "", "قطط",
                                    approve=lambda s: True)
        self.assertIn("كُتب النص", out)
        refused = app.BROWSER.submit(ak, None, "",
                                     approve=lambda s: False)
        self.assertIn("رفض الزبون", refused)
        done = app.BROWSER.submit(ak, None, "",
                                  approve=lambda s: True)
        self.assertIn("نتائج البحث عن: قطط", done)
        tabs = app.BROWSER.tabs_list(ak)
        self.assertIn("تبويب 1", tabs)

    def test_02_cookie_isolation_between_access_keys(self):
        app.BROWSER.open_tab(201, self.site_base + "/setcookie?v=one")
        who1 = app.BROWSER.goto(201, None, self.site_base + "/who")
        self.assertIn("who=one", who1)
        app.BROWSER.open_tab(202, self.site_base + "/who")
        who2 = app.BROWSER.read(202, None)
        self.assertNotIn("who=one", who2)

    def test_03_tab_limit_and_screenshot_and_close(self):
        ak = 301
        for _ in range(app.BROWSER_MAX_TABS):
            app.BROWSER.open_tab(ak, self.site_base + "/")
        with self.assertRaises(app.BrowserError):
            app.BROWSER.open_tab(ak, self.site_base + "/")
        shot = app.BROWSER.screenshot(ak, None)
        self.assertTrue(shot.startswith("data:image/jpeg;base64,"))
        self.assertGreater(len(shot), 1000)
        out = app.BROWSER.close_tab(ak, 1)
        self.assertIn("أُغلق التبويب 1", out)

    def test_04_internal_and_file_urls_blocked(self):
        os.environ["BROWSER_ALLOW_PRIVATE"] = "0"
        try:
            for url in ("http://127.0.0.1:9/", "http://169.254.169.254/",
                        "file:///etc/passwd", "http://localhost/"):
                with self.assertRaises(app.BrowserError, msg=url):
                    app.BROWSER.open_tab(401, url)
        finally:
            os.environ["BROWSER_ALLOW_PRIVATE"] = "1"

    def test_05_login_card_save_list_test_delete(self):
        c, aid = self.gen_customer()
        s, d = c("POST", "/api/accounts", {
            "site_name": "موقعي", "login_url": self.site_base + "/login",
            "username": "alice", "password": SITE_PASSWORD})
        self.assertEqual(s, 200, d)
        self.assertNotIn(SITE_PASSWORD, json.dumps(d))
        s, d = c("GET", "/api/accounts")
        self.assertEqual([a["site_name"] for a in d["accounts"]],
                         ["موقعي"])
        blob = json.dumps(d, ensure_ascii=False)
        self.assertNotIn(SITE_PASSWORD, blob)
        self.assertNotIn("alice", blob)
        s, d = self.admin("GET", "/api/admin/state")
        self.assertNotIn(SITE_PASSWORD, json.dumps(d, ensure_ascii=False))
        with app.db() as conn:
            row = conn.execute(
                "SELECT username_enc, password_enc FROM browser_accounts "
                "WHERE access_key_id=?", (aid,)).fetchone()
        self.assertNotIn(SITE_PASSWORD, row[1])
        self.assertNotIn("alice", row[0])
        s, d = c("POST", "/api/accounts/test", {"site_name": "موقعي"})
        self.assertEqual(s, 200, d)
        self.assertIn("تم الدخول", d["status"])
        s, d = c("POST", "/api/accounts/delete", {"site_name": "موقعي"})
        self.assertTrue(d["deleted"])
        s, d = c("GET", "/api/accounts")
        self.assertEqual(d["accounts"], [])

    def _agent_with_approval(self, key, approve):
        cj = CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj))

        def raw(method, path, body=None):
            data = json.dumps(body).encode() if body is not None else None
            req = urllib.request.Request(
                self.base + path, data=data, method=method,
                headers={"Content-Type": "application/json"})
            return opener.open(req, timeout=60)

        raw("POST", "/api/login", {"key": key}).read()
        resp = raw("POST", "/api/agent",
                   {"model": "mock-model", "messages": [
                       {"role": "user", "content": "LOGINACC ادخل موقعي"}]})
        lines, approval_id = [], [None]

        def reader():
            for raw_line in resp:
                line = raw_line.decode("utf-8", "replace")
                lines.append(line)
                if '"approval"' in line:
                    approval_id[0] = json.loads(
                        line[5:])["approval"]["id"]

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        for _ in range(200):
            if approval_id[0]:
                break
            time.sleep(0.1)
        self.assertIsNotNone(approval_id[0])
        raw("POST", "/api/agent/approve",
            {"approval_id": approval_id[0], "approve": approve}).read()
        t.join(timeout=60)
        return "".join(lines)

    def test_06_agent_login_needs_approval(self):
        c, aid = self.gen_customer()
        s, d = c("POST", "/api/accounts", {
            "site_name": "موقعي", "login_url": self.site_base + "/login",
            "username": "alice", "password": SITE_PASSWORD})
        self.assertEqual(s, 200, d)
        # Recover the plain access key by generating a second customer
        # whose key we keep, then save the same account for it.
        s, d = self.admin(
            "POST", "/api/admin/model-keys/%d/access-keys" % self.mid,
            {"token_cap": 100000})
        key = d["access_key"]
        c2 = http_client(self.base)
        s, _ = c2("POST", "/api/login", {"key": key})
        self.assertEqual(s, 200)
        s, d = c2("POST", "/api/accounts", {
            "site_name": "موقعي", "login_url": self.site_base + "/login",
            "username": "alice", "password": SITE_PASSWORD})
        self.assertEqual(s, 200, d)
        body = self._agent_with_approval(key, approve=False)
        self.assertIn("رفض الزبون تسجيل الدخول", body)
        self.assertNotIn(SITE_PASSWORD, body)
        body = self._agent_with_approval(key, approve=True)
        self.assertIn("تم الدخول", body)
        self.assertNotIn(SITE_PASSWORD, body)


    def _agent_intervention(self, key, url, act):
        """Run agent opening url; when intervention card arrives, act()
        receives (raw_post, intervention) and resolves it."""
        cj = CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj))

        def raw(method, path, body=None):
            data = json.dumps(body).encode() if body is not None else None
            req = urllib.request.Request(
                self.base + path, data=data, method=method,
                headers={"Content-Type": "application/json"})
            return opener.open(req, timeout=60)

        def call(method, path, body=None):
            with raw(method, path, body) as r:
                return r.status, json.loads(r.read() or b"{}")

        raw("POST", "/api/login", {"key": key}).read()
        resp = raw("POST", "/api/agent",
                   {"model": "mock-model", "messages": [
                       {"role": "user",
                        "content": "BROWSEROPEN " + url}]})
        lines, found = [], [None]

        def reader():
            for raw_line in resp:
                line = raw_line.decode("utf-8", "replace")
                lines.append(line)
                if '"intervention"' in line:
                    found[0] = json.loads(line[5:])["intervention"]

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        for _ in range(300):
            if found[0]:
                break
            time.sleep(0.1)
        self.assertIsNotNone(found[0], "".join(lines))
        self.assertIn("رمز تحقق", found[0]["reason"])
        self.assertTrue(found[0]["image"].startswith(
            "data:image/jpeg;base64,"))
        act(call, found[0])
        t.join(timeout=60)
        return "".join(lines)

    def _fresh_key(self):
        s, d = self.admin(
            "POST", "/api/admin/model-keys/%d/access-keys" % self.mid,
            {"token_cap": 100000})
        self.assertEqual(s, 200, d)
        return d["access_key"]

    def test_08_intervention_code_entry_resumes(self):
        key = self._fresh_key()

        def act(call, iv):
            s, d = call("POST", "/api/agent/intervene", {
                "intervention_id": iv["id"], "action": "code",
                "code": "123456"})
            self.assertEqual(s, 200, d)

        body = self._agent_intervention(
            key, self.site_base + "/verify", act)
        self.assertIn("تم التحقق بنجاح", body)
        self.assertNotIn("123456", body)

    def test_09_intervention_takeover_click_type_resume(self):
        key = self._fresh_key()

        def act(call, iv):
            s, d = call("GET", "/api/browser/screenshot?tab=%s"
                        % iv["tab"])
            self.assertEqual(s, 200, d)
            self.assertTrue(d["image"].startswith(
                "data:image/jpeg;base64,"))
            # click the code field, type the code, press Enter
            with app.db() as conn:
                aid = conn.execute(
                    "SELECT id FROM access_keys WHERE key_hash=?",
                    (hashlib.sha256(key.encode()).hexdigest(),)
                ).fetchone()[0]
            ctx = app.BROWSER.contexts[aid]
            tab = app.BROWSER._tab(ctx, iv["tab"])
            rect = app.BROWSER._eval(tab, """
              (()=>{var e=document.querySelector('input[name=code]');
               var r=e.getBoundingClientRect();
               return {x:r.left+r.width/2,y:r.top+r.height/2};})()""")
            s, d = call("POST", "/api/browser/input", {
                "tab": iv["tab"], "type": "click",
                "x": rect["x"], "y": rect["y"]})
            self.assertEqual(s, 200, d)
            s, d = call("POST", "/api/browser/input", {
                "tab": iv["tab"], "type": "type", "text": "123456"})
            self.assertEqual(s, 200, d)
            # out-of-bounds click rejected
            try:
                s, d = call("POST", "/api/browser/input", {
                    "tab": iv["tab"], "type": "click",
                    "x": 99999, "y": 10})
                self.assertEqual(s, 400, d)
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 400)
            s, d = call("POST", "/api/browser/input", {
                "tab": iv["tab"], "type": "key", "key": "Enter"})
            self.assertEqual(s, 200, d)
            time.sleep(1)
            s, d = call("POST", "/api/agent/intervene", {
                "intervention_id": iv["id"], "action": "done"})
            self.assertEqual(s, 200, d)

        body = self._agent_intervention(
            key, self.site_base + "/verify", act)
        self.assertIn("تولى المستخدم التحكم", body)
        self.assertIn("تم التحقق بنجاح", body)
        self.assertNotIn("123456", body)

    def test_10_intervention_cancel(self):
        key = self._fresh_key()

        def act(call, iv):
            s, d = call("POST", "/api/agent/intervene", {
                "intervention_id": iv["id"], "action": "cancel"})
            self.assertEqual(s, 200, d)

        body = self._agent_intervention(
            key, self.site_base + "/verify", act)
        self.assertIn("ألغى المستخدم المهمة", body)

    def test_07_health_reports_browser(self):
        anon = http_client(self.base)
        s, d = anon("GET", "/health")
        self.assertEqual(s, 200)
        self.assertTrue(d["browser"]["available"], d["browser"])
        s, body = anon("GET", "/chat")
        self.assertIn("بطاقة دخول آمنة", body)
        self.assertIn("إضافة حساب", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
