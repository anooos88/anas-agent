#!/usr/bin/env python3
"""UI upgrade tests: full-page chat, settings page, usage counter.
Dummy user/key only, model_call stubbed. Run: python3 tests/test_ui.py
"""
import json, os, re, shutil, subprocess, sys, tempfile, threading, time, unittest
import urllib.request, urllib.error
from http.cookiejar import CookieJar
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="anas-agent-ui-")
os.environ["AGENT_DATA"] = TMP
os.environ["ADMIN_PASSWORD"] = "dummy-admin-password"
os.environ["ENCRYPTION_KEY"] = "dummy-encryption-key-for-tests-only"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402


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
                except Exception: return r.status, payload.decode()
        except urllib.error.HTTPError as e:
            payload = e.read()
            try: return e.code, json.loads(payload)
            except Exception: return e.code, payload.decode()
    return call


class UiUpgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.u = staticmethod(http_client(cls.base))
        cls.admin = staticmethod(http_client(cls.base))
        s, _ = cls.u("POST", "/api/register",
                     {"username": "uiuser", "password": "ui-password-123"})
        assert s == 200, s
        with app.db() as c:
            cls.uid = c.execute("SELECT id FROM users WHERE username='uiuser'"
                                ).fetchone()["id"]
        cls.admin("POST", "/api/admin/login", {"password": "dummy-admin-password"})
        cls.admin("POST", "/api/admin/activate",
                  {"user_id": cls.uid, "amount": "0", "note": "test"})

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_chat_page_full_page_no_key_section(self):
        s, html = self.u("GET", "/app")
        self.assertEqual(s, 200)
        for marker in ('class="chat min-h-dvh', 'id="msgs"', 'class="composer ',
                       'class="counter goldcard', 'id="cTasks"', 'id="cTokens"',
                       'href="/settings"', 'اختيار ملف', 'id="chosen"',
                       'class="filebtn primary"', 'class="modelswitch ',
                       'msg agent', 'accept="*/*"', 'id="cBar"', 'steplog',
                       'تجديد', 'class="chips ',
                       'class="disclaimer ', 'function md(', 'datediv',
                       '0 من 40', 'class="attach ', 'إعادة المحاولة',
                       'تم تنفيذ', 'class="avatar"', 'subbar',
                       # golden variant 1: Tailwind inlined, font, sidebar
                       'Tailwind CSS', 'IBM Plex Sans Arabic', 'goldcard',
                       'hidden lg:flex', 'id="sTasks"', 'id="sBar"',
                       'محادثة جديدة', 'modelon'):
            self.assertIn(marker, html)
        self.assertNotIn('مهام اليوم: —', html)   # counter never dashes
        self.assertNotIn('الاشتراك: —', html)
        self.assertNotIn('id="key"', html)          # key moved to settings
        self.assertNotIn('حفظ المفتاح', html)
        self.assertNotIn('bubble', html)              # no SMS bubbles
        self.assertNotIn('type="file" id="up"><button', html)  # no white native btn row

    def test_chat_script_valid_and_counter_wiring(self):
        """Regression: a literal newline inside a JS string in the Python
        triple-quoted page killed the whole script, so me() never ran and
        the counter stayed on dashes. The script must parse, every
        onclick handler must exist, and me() must fill the counter."""
        s, html = self.u("GET", "/app")
        self.assertEqual(s, 200)
        script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
        self.assertNotIn("split('\n')", script)  # literal newline in JS string
        for fn in ("me", "run", "poll", "renew", "fillGoal", "toggleFiles",
                   "logout", "decide", "upload", "chosenName", "loadFiles",
                   "setModel", "addUser", "md", "copyText", "newChat"):
            self.assertIn(f"function {fn}(", script, fn)
        # counter placeholders are real values, never the old dashes
        self.assertNotIn('id="cTasks">—', html)
        self.assertIn("getElementById('cTasks').textContent="
                      "d.tasks_today+' من '+d.daily_task_cap", script)
        self.assertIn("getElementById('cSub')", script)
        self.assertIn("getElementById('cTokens')", script)
        self.assertIn("setInterval(()=>me(),60000)", script)  # stays fresh
        # regression: setModel wiped button classes (className='on'), so the
        # model pill collapsed/wrapped after the first switch (2026-12-20)
        self.assertNotIn("className=model.endsWith", script)
        self.assertIn("whitespace-nowrap '", script)
        self.assertIn("modelon text-white", script)
        # compact gold card + positioned logout menu (missing Tailwind
        # utilities made the menu a huge inline box squeezing the pill)
        for marker in ('class="c-row"', 'class="c-bolt bolt"',
                       '.menu{position:absolute', '.counter{padding:8px 12px',
                       '.modelswitch button{white-space:nowrap',
                       # clean flowing conversation, chips never overlay text
                       '#msgs{min-height:0;padding-bottom:30px',
                       '.msg.agent{background:transparent;border:0',
                       '.composer-wrap{flex:none'):
            self.assertIn(marker, html)
        node = shutil.which("node")
        if node:
            js = Path(TMP) / "chat.js"
            js.write_text(script, encoding="utf-8")
            r = subprocess.run([node, "--check", str(js)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        # /api/me supplies every field the counter renders, on page load
        s, d = self.u("GET", "/api/me")
        self.assertEqual(s, 200)
        for k in ("tasks_today", "daily_task_cap", "active", "expires_at",
                  "last_tokens", "has_key"):
            self.assertIn(k, d)
        self.assertGreater(d["expires_at"], 0)  # activated in setUpClass

    def test_settings_page_has_key_management(self):
        s, html = self.u("GET", "/settings")
        self.assertEqual(s, 200)
        for marker in ('id="key"', 'حفظ المفتاح', 'حذف المفتاح', 'href="/app"'):
            self.assertIn(marker, html)
        anon = http_client(self.base)
        s, html = anon("GET", "/settings")
        self.assertIn('تسجيل الدخول', html)  # logged-out gets auth page

    def test_counter_and_key_flow_and_task_tokens(self):
        s, d = self.u("GET", "/api/me")
        self.assertEqual((d["tasks_today"], d["daily_task_cap"], d["last_tokens"]),
                         (0, 40, 0))
        self.assertFalse(d["has_key"])
        s, _ = self.u("POST", "/api/key", {"key": "dummy-ui-key-123456"})
        self.assertEqual(s, 200)
        s, d = self.u("GET", "/api/me")
        self.assertTrue(d["has_key"])

        orig = app.model_call
        app.model_call = lambda *a, **k: (
            '{"final":"تمت المهمة التجريبية"}', {"total_tokens": 175})
        try:
            s, d = self.u("POST", "/api/run",
                          {"goal": "مرحبا", "model": "gpt-6-astra"})
            self.assertEqual(s, 200, d)
            tid = d["id"]
            for _ in range(50):
                s, t = self.u("GET", "/api/task/" + tid)
                if t["status"] in ("اكتمل", "خطأ"):
                    break
                time.sleep(0.1)
        finally:
            app.model_call = orig
        self.assertEqual(t["status"], "اكتمل")
        self.assertEqual(t["tokens"], 175)
        s, d = self.u("GET", "/api/me")
        self.assertEqual(d["tasks_today"], 1)       # counter updated
        self.assertEqual(d["last_tokens"], 175)     # last-task tokens

        s, _ = self.u("POST", "/api/key/delete")
        self.assertEqual(s, 200)
        s, d = self.u("GET", "/api/me")
        self.assertFalse(d["has_key"])

    def test_file_upload_list_download(self):
        s, d = self.u("POST", "/api/upload?name=note.txt", raw=b"ui-file-body")
        self.assertEqual(s, 200, d)
        s, d = self.u("GET", "/api/files")
        self.assertIn("note.txt", d["files"])
        s, data = self.u("GET", "/api/download?path=note.txt")
        self.assertEqual(data, "ui-file-body")


if __name__ == "__main__":
    unittest.main(verbosity=2)
