import unittest
from fastapi.testclient import TestClient
from app import create_app, User, password_matches
from sqlalchemy import select

class AccountTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("sqlite:///:memory:", "t" * 40, secure_cookie=False)
        self.client = TestClient(self.app)
        self.origin = "http://testserver"
    def tearDown(self):
        self.app.state.factory.kw["bind"].dispose()
    def test_signup_zero_balance_login_logout(self):
        r = self.client.post("/api/register", headers={"Origin":self.origin}, json={"email":"Wayne@example.com","password":"a-long-safe-password"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["balance_points"], 0)
        self.assertTrue(r.headers["set-cookie"].startswith("nsplay_session="))
        cookie = self.client.cookies.get("nsplay_session")
        self.assertNotIn("a-long-safe-password", str(self.client.cookies))
        me = self.client.get("/api/me")
        self.assertEqual(me.status_code, 200, me.text)
        self.assertEqual(me.json()["email"], "wayne@example.com")
        self.assertEqual(len(me.json()["ledger"]), 1)
        self.assertEqual(me.json()["ledger"][0]["points"], 0)
        self.assertEqual(me.json()["ledger"][0]["reason"], "Saldo inicial")
        self.assertFalse(me.json()["withdrawals_enabled"])
        self.assertFalse(me.json()["surveys_enabled"])
        self.assertFalse(me.json()["offers_enabled"])
        with self.app.state.factory() as db:
            user = db.scalar(select(User))
            self.assertNotEqual(user.password_hash, "a-long-safe-password")
            self.assertTrue(password_matches("a-long-safe-password", user.password_hash))
        self.client.post("/api/logout", headers={"Origin":self.origin})
        self.assertEqual(self.client.get("/api/me").status_code, 401)
        self.client.cookies.clear()
        login = self.client.post("/api/login", headers={"Origin":self.origin}, json={"email":"WAYNE@example.com","password":"a-long-safe-password"})
        self.assertEqual(login.status_code, 200, login.text)
    def test_cross_origin_write_rejected(self):
        r = self.client.post("/api/register", headers={"Origin":"https://evil.example"}, json={"email":"a@example.com","password":"a-long-safe-password"})
        self.assertEqual(r.status_code, 403)
    def test_weak_password_rejected(self):
        r = self.client.post("/api/register", headers={"Origin":self.origin}, json={"email":"a@example.com","password":"short"})
        self.assertEqual(r.status_code, 422)
    def test_bad_login_no_account_enumeration(self):
        a = self.client.post("/api/login", headers={"Origin":self.origin}, json={"email":"not-here@example.com","password":"a-long-safe-password"})
        self.client.post("/api/register", headers={"Origin":self.origin}, json={"email":"known@example.com","password":"a-long-safe-password"})
        self.client.post("/api/logout", headers={"Origin":self.origin})
        b = self.client.post("/api/login", headers={"Origin":self.origin}, json={"email":"known@example.com","password":"wrong-password-here"})
        self.assertEqual(a.status_code, b.status_code)
        self.assertEqual(a.json(), b.json())

if __name__ == "__main__":
    unittest.main()
