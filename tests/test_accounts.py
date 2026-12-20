#!/usr/bin/env python3
"""Site-account login tests: encryption, isolation, credential never in
prompt/logs/model-facing output, mock form login, CAPTCHA/2FA stop,
approval gate, same-host restriction. Dummy credentials only.
Run: python3 tests/test_accounts.py"""
import json, os, sys, tempfile, threading, unittest
import urllib.request, urllib.error
from http.cookiejar import CookieJar
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="anas-agent-accounts-")
os.environ["AGENT_DATA"] = TMP
os.environ["ADMIN_PASSWORD"] = "dummy-admin-password"
os.environ["ENCRYPTION_KEY"] = "dummy-encryption-key-for-tests-only"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402

SECRET_PW = "Dummy-Passw0rd!42"
SECRET_USER = "owner@example.com"

LOGIN_PAGE = """<html><head><title>دخول</title></head><body>
<form method="post" action="/do-login">
<input type="hidden" name="csrf" value="tok123">
<input type="email" name="email" placeholder="البريد">
<input type="password" name="password">
<input type="checkbox" name="remember_me" value="1">
<button type="submit">دخول</button></form></body></html>"""

DASH = """<html><head><title>لوحة التحكم</title></head><body><main>
<h1>مرحباً بك في حسابك</h1><p>رصيدك ونقاطك هنا.</p>
<a href="/logout">تسجيل الخروج</a><a href="/orders">طلباتي</a>
</main></body></html>"""


def http_client(base):
    cj = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    def call(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with opener.open(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())
    return call


class Accounts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.u = staticmethod(http_client(cls.base))
        cls.other = staticmethod(http_client(cls.base))
        cls.admin = staticmethod(http_client(cls.base))
        s, _ = cls.u("POST", "/api/register",
                     {"username": "acctuser", "password": "acct-password-1"})
        assert s == 200, s
        s, _ = cls.other("POST", "/api/register",
                         {"username": "otheruser", "password": "other-password-1"})
        assert s == 200, s
        with app.db() as c:
            cls.uid = c.execute("SELECT id FROM users WHERE username='acctuser'"
                                ).fetchone()["id"]
            cls.oid = c.execute("SELECT id FROM users WHERE username='otheruser'"
                                ).fetchone()["id"]
        cls.admin("POST", "/api/admin/login", {"password": "dummy-admin-password"})
        cls.admin("POST", "/api/admin/activate",
                  {"user_id": cls.uid, "amount": "0", "note": "test"})

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def save_account(self):
        s, d = self.u("POST", "/api/accounts", {
            "site_name": "موقعي", "login_url": "https://example.com/login",
            "username": SECRET_USER, "password": SECRET_PW})
        self.assertEqual(s, 200, d)

    def test_01_save_encrypted_and_metadata_only(self):
        self.save_account()
        with app.db() as c:
            row = c.execute("SELECT * FROM site_accounts WHERE user_id=?",
                            (self.uid,)).fetchone()
        self.assertNotIn(SECRET_PW, row["password_enc"])
        self.assertNotIn(SECRET_USER, row["username_enc"])
        self.assertEqual(app.decrypt_secret(row["password_enc"]), SECRET_PW)
        s, d = self.u("GET", "/api/accounts")
        self.assertEqual(s, 200)
        blob = json.dumps(d, ensure_ascii=False)
        self.assertNotIn(SECRET_PW, blob)
        self.assertNotIn(SECRET_USER, blob)
        self.assertIn("موقعي", blob)

    def test_02_isolation_other_user_and_admin(self):
        s, d = self.other("GET", "/api/accounts")
        self.assertEqual(d["accounts"], [])
        s, d = self.admin("GET", "/api/admin/overview")
        blob = json.dumps(d, ensure_ascii=False)
        self.assertNotIn(SECRET_PW, blob)
        self.assertNotIn("موقعي", blob)
        # other user cannot delete or test owner's account
        with app.db() as c:
            aid = c.execute("SELECT id FROM site_accounts WHERE user_id=?",
                            (self.uid,)).fetchone()["id"]
        self.other("POST", "/api/accounts/delete", {"id": aid})
        s, d = self.other("POST", "/api/accounts/test", {"id": aid})
        self.assertIn(s, (403, 404))  # inactive or not owner: refused
        with app.db() as c:
            self.assertIsNotNone(c.execute(
                "SELECT id FROM site_accounts WHERE id=?", (aid,)).fetchone())

    def test_03_mock_form_login_and_session_reuse(self):
        calls = []

        def fake_http(url, method="GET", body=None, extra_headers=None):
            calls.append((method, url, body, dict(extra_headers or {})))
            if url == "https://example.com/login":
                return 200, [("Content-Type", "text/html")], \
                    LOGIN_PAGE.encode(), "utf-8"
            if url == "https://example.com/do-login" and method == "POST":
                form = dict(x.split("=", 1) for x in body.decode().split("&"))
                assert form["csrf"] == "tok123"
                from urllib.parse import unquote_plus
                assert unquote_plus(form["email"]) == SECRET_USER
                assert unquote_plus(form["password"]) == SECRET_PW
                return 302, [("Location", "/dashboard"),
                             ("Set-Cookie", "sess=abc123; Path=/; Secure; HttpOnly")], \
                    b"", "utf-8"
            if url == "https://example.com/dashboard":
                assert "sess=abc123" in (extra_headers or {}).get("Cookie", "")
                return 200, [("Content-Type", "text/html")], DASH.encode(), "utf-8"
            if url == "https://example.com/orders":
                assert "sess=abc123" in (extra_headers or {}).get("Cookie", "")
                return 200, [("Content-Type", "text/html")], \
                    DASH.replace("رصيدك", "طلباتك").encode(), "utf-8"
            raise AssertionError(f"unexpected {method} {url}")

        orig = app._http_once
        app._http_once = fake_http
        try:
            out = app.login_to_account(self.uid, "موقعي")
            self.assertIn("تم تسجيل الدخول", out)
            self.assertIn("مرحباً بك", out)
            self.assertNotIn(SECRET_PW, out)
            self.assertNotIn(SECRET_USER, out)
            # cookies persisted encrypted
            with app.db() as c:
                row = c.execute("SELECT cookies_enc FROM site_accounts "
                                "WHERE user_id=?", (self.uid,)).fetchone()
            self.assertNotIn("abc123", row["cookies_enc"])
            # authenticated fetch reuses session, no second password POST
            posts_before = sum(1 for m, *_ in calls if m == "POST")
            out2 = app.fetch_account_page(self.uid, "موقعي",
                                          "https://example.com/orders")
            self.assertIn("طلباتك", out2)
            self.assertEqual(sum(1 for m, *_ in calls if m == "POST"),
                             posts_before)
            # same-host restriction
            with self.assertRaises(ValueError):
                app.fetch_account_page(self.uid, "موقعي",
                                       "https://evil.example.net/x")
            # action cannot exfiltrate the stored password
            with self.assertRaises(ValueError):
                app.account_action(self.uid, "موقعي",
                                   "https://example.com/orders",
                                   {"note": SECRET_PW})
        finally:
            app._http_once = orig

    def test_04_captcha_and_2fa_stop(self):
        for page, word in (
                (LOGIN_PAGE.replace("</form>",
                                    '<div class="g-recaptcha"></div></form>'),
                 "CAPTCHA"),
                (LOGIN_PAGE + "<p>أدخل رمز التحقق</p>", "خطوتين")):
            orig = app._http_once
            app._http_once = lambda url, method="GET", body=None, \
                extra_headers=None, p=page: (
                    200, [("Content-Type", "text/html")], p.encode(), "utf-8")
            try:
                # clear saved session so fresh login path runs
                with app.db() as c:
                    c.execute("UPDATE site_accounts SET cookies_enc='' "
                              "WHERE user_id=?", (self.uid,))
                out = app.login_to_account(self.uid, "موقعي")
                self.assertIn(word, out)
                self.assertNotIn(SECRET_PW, out)
            finally:
                app._http_once = orig

    def test_05_prompt_tools_approval_no_credentials(self):
        self.assertNotIn(SECRET_PW, app.SYSTEM)
        self.assertIn("login_to_site{site_name,url}", app.SYSTEM)
        self.assertIn("لا تطلب كلمة سر", app.SYSTEM)
        tools = app.make_tools(app.Path(tempfile.mkdtemp()), self.uid)
        for name in ("list_my_sites", "login_to_site", "fetch_my_site",
                     "site_action"):
            self.assertIn(name, tools)
        listing = tools["list_my_sites"]({})
        self.assertIn("موقعي", listing)
        self.assertNotIn(SECRET_PW, listing)
        self.assertNotIn(SECRET_USER, listing)
        for tool, args in (("login_to_site", {"site_name": "موقعي"}),
                           ("fetch_my_site", {"site_name": "موقعي",
                                              "url": "https://example.com/"}),
                           ("site_action", {"site_name": "موقعي",
                                            "url": "https://example.com/",
                                            "fields": {"a": "b"}})):
            why = app.needs_approval({"tool": tool, "args": args})
            self.assertTrue(why, tool)
            self.assertNotIn(SECRET_PW, why)

    def test_06_validation_and_delete(self):
        s, d = self.u("POST", "/api/accounts", {
            "site_name": "x", "login_url": "http://example.com/login",
            "username": "u", "password": "p"})
        self.assertEqual(s, 400)  # https only for credentials
        with app.db() as c:
            aid = c.execute("SELECT id FROM site_accounts WHERE user_id=?",
                            (self.uid,)).fetchone()["id"]
        s, d = self.u("POST", "/api/accounts/delete", {"id": aid})
        self.assertEqual(s, 200)
        s, d = self.u("GET", "/api/accounts")
        self.assertEqual(d["accounts"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
