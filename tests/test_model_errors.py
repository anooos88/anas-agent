#!/usr/bin/env python3
"""OpenMinds error translation + daily-task refund.

Bodies below are the exact shapes seen live on 2026-12-20 (sol site-wide
daily limit, Astra 503). No network, no real key.
Run: python3 tests/test_model_errors.py
"""
import os, sys, tempfile, unittest
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="anas-agent-model-errors-")
os.environ["AGENT_DATA"] = TMP
os.environ["ADMIN_PASSWORD"] = "dummy-admin-password"
os.environ["ENCRYPTION_KEY"] = "dummy-encryption-key-for-tests-only"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402


class FriendlyErrors(unittest.TestCase):
    def test_sol_daily_limit_is_site_wide_not_the_user(self):
        body = ('{"error":{"code":"sol_daily_limit","message":"今日 '
                'gpt-6.1-sol 全站额度已用完，北京时间 0 点恢复，'
                '其他模型可继续使用。","type":"sol_daily_limit"}}')
        msg = app.friendly_model_error(403, body, "gpt-6.1-sol")
        self.assertIn("ليست حصتك وحدك", msg)
        self.assertIn("19:00", msg)
        self.assertIn("gpt-6-astra", msg)
        self.assertNotIn("sol_daily_limit", msg)
        self.assertNotIn("全站", msg)

    def test_astra_temporarily_unavailable(self):
        body = ('{"error":{"message":"Service temporarily unavailable",'
                '"type":"api_error"}}')
        msg = app.friendly_model_error(503, body, "gpt-6-astra")
        self.assertIn("متوقف مؤقتاً", msg)
        self.assertIn("ليس خطأ في مفتاحك", msg)
        self.assertNotIn("temporarily", msg)

    def test_empty_balance_tells_user_to_claim(self):
        msg = app.friendly_model_error(
            403, '{"code":"INSUFFICIENT_BALANCE"}', "gpt-6.1-sol")
        self.assertIn("طالب بالحصة اليومية", msg)

    def test_bad_key(self):
        msg = app.friendly_model_error(
            401, '{"error":{"message":"Invalid API key"}}', "gpt-6.1-sol")
        self.assertIn("رفض OpenMinds مفتاحك", msg)

    def test_unknown_error_hides_raw_body(self):
        msg = app.friendly_model_error(500, '{"secret":"nope"}', "gpt-6-astra")
        self.assertIn("HTTP 500", msg)
        self.assertNotIn("nope", msg)


class RefundWhenModelNeverStarts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        with app.db() as c:
            c.execute("INSERT INTO users(username,pw_hash,api_key_enc,"
                      "created_at) VALUES(?,?,?,0)",
                      ("refund-user", "x", "y"))
            cls.uid = c.execute("SELECT id FROM users WHERE username=?",
                                ("refund-user",)).fetchone()["id"]
            c.execute("INSERT INTO task_counts VALUES(?,?,1)",
                      (cls.uid, app.time.strftime("%Y-%m-%d")))

    def test_failed_first_call_refunds_daily_task(self):
        orig = app.model_call
        app.model_call = lambda *a, **k: (_ for _ in ()).throw(
            app.ModelError(app.friendly_model_error(
                503, "Service temporarily unavailable", "gpt-6-astra")))
        try:
            tid = "test-refund"
            app.TASKS[tid] = {"owner": self.uid, "status": "يبدأ",
                              "steps": [], "pending": None, "result": None}
            user = dict(app.get_user(self.uid))
            app.run_task(tid, user, "مرحبا", "gpt-6-astra")
        finally:
            app.model_call = orig
        self.assertEqual(app.TASKS[tid]["status"], "خطأ")
        self.assertIn("لم تُحسب هذه المحاولة", app.TASKS[tid]["result"])
        self.assertEqual(app.tasks_today(self.uid), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
