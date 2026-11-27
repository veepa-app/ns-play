from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import os
import unittest
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app import (COOKIE_NAME, OAUTH_COOKIE_NAME, User, create_app, password_matches,
                 password_hash)

CLIENT_ID = "test-client.apps.googleusercontent.com"
CLIENT_SECRET = "test-secret"


def good_claims(nonce, **overrides):
    claims = {"iss": "https://accounts.google.com", "aud": CLIENT_ID,
              "exp": (datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp(),
              "nonce": nonce, "email": "google@example.com",
              "email_verified": True, "sub": "google-sub-123"}
    claims.update(overrides)
    return claims


class BaseTests(unittest.TestCase):
    def make_app(self):
        self.app = create_app("sqlite:///:memory:", "t" * 40,
                              secure_cookie=False,
                              oauth_redirect_uri="http://testserver/auth/google/callback")
        self.client = TestClient(self.app)
        self.origin = "http://testserver"

    def tearDown(self):
        if getattr(self, "app", None):
            self.app.state.factory.kw["bind"].dispose()


class AccountTests(BaseTests):
    def setUp(self):
        self.make_app()

    def test_signup_password_login_logout_and_rewards_disabled(self):
        r = self.client.post("/api/register", headers={"Origin": self.origin},
                             json={"email": "Wayne@example.com", "password": "a-long-safe-password"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["balance_points"], 0); manifest_response = self.client.get("/manifest.webmanifest"); self.assertEqual(manifest_response.status_code, 200); self.assertIn("application/manifest+json", manifest_response.headers["content-type"]); manifest = manifest_response.json(); self.assertEqual(manifest["start_url"], "/"); self.assertEqual(manifest["scope"], "/"); icon = self.client.get("/icons/icon.svg"); self.assertEqual(icon.status_code, 200); self.assertIn("image/svg+xml", icon.headers["content-type"]); self.assertTrue(icon.text.lstrip().startswith("<svg")); worker = self.client.get("/sw.js"); self.assertEqual(worker.status_code, 200); self.assertIn("javascript", worker.headers["content-type"]); self.assertIn("Service-Worker-Allowed", worker.headers); self.assertIn("no-cache", worker.headers["cache-control"]); self.assertIn('const SHELL = ["/", "/manifest.webmanifest", "/icons/icon.svg"]', worker.text); self.assertIn("url.pathname", worker.text); self.assertNotIn("/api/me", worker.text)
        self.assertTrue(r.headers["set-cookie"].startswith(COOKIE_NAME + "="))
        self.assertNotIn("a-long-safe-password", str(self.client.cookies))
        me = self.client.get("/api/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["email"], "wayne@example.com")
        self.assertEqual(len(me.json()["ledger"]), 1)
        self.assertEqual(me.json()["ledger"][0]["points"], 0)
        self.assertFalse(me.json()["withdrawals_enabled"])
        self.assertFalse(me.json()["surveys_enabled"])
        self.assertFalse(me.json()["offers_enabled"])
        with self.app.state.factory() as db:
            user = db.scalar(select(User))
            self.assertNotEqual(user.password_hash, "a-long-safe-password")
            self.assertTrue(password_matches("a-long-safe-password", user.password_hash))
        self.client.post("/api/logout", headers={"Origin": self.origin})
        self.assertEqual(self.client.get("/api/me").status_code, 401)
        self.client.cookies.clear()
        login = self.client.post("/api/login", headers={"Origin": self.origin}, json={"email": "WAYNE@example.com", "password": "a-long-safe-password"})
        self.assertEqual(login.status_code, 200, login.text)
        self.client.post("/api/logout", headers={"Origin": self.origin})
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_cross_origin_write_rejected(self):
        r = self.client.post("/api/register", headers={"Origin": "https://evil.example"}, json={"email": "a@example.com", "password": "a-long-safe-password"})
        self.assertEqual(r.status_code, 403)

    def test_weak_password_rejected(self):
        r = self.client.post("/api/register", headers={"Origin": self.origin}, json={"email": "a@example.com", "password": "short"})
        self.assertEqual(r.status_code, 422)

    def test_bad_login_no_account_enumeration(self):
        a = self.client.post("/api/login", headers={"Origin": self.origin}, json={"email": "not-here@example.com", "password": "a-long-safe-password"})
        self.client.post("/api/register", headers={"Origin": self.origin}, json={"email": "known@example.com", "password": "a-long-safe-password"})
        self.client.post("/api/logout", headers={"Origin": self.origin})
        b = self.client.post("/api/login", headers={"Origin": self.origin}, json={"email": "known@example.com", "password": "wrong-password-here"})
        self.assertEqual(a.status_code, b.status_code)
        self.assertEqual(a.json(), b.json())

    def test_legacy_sqlite_migration_preserves_existing_account(self):
        import sqlite3, tempfile
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            con = sqlite3.connect(path)
            con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(254) NOT NULL UNIQUE, password_hash VARCHAR(256) NOT NULL, created_at DATETIME NOT NULL)")
            encoded = password_hash("a-long-safe-password")
            con.execute("INSERT INTO users(id,email,password_hash,created_at) VALUES (7,?,?,?)", ("legacy@example.com", encoded, datetime.now(timezone.utc).isoformat()))
            con.commit(); con.close()
            app = create_app("sqlite:///" + path, "m" * 40, secure_cookie=False,
                             oauth_redirect_uri="http://testserver/auth/google/callback")
            with app.state.factory() as db:
                user = db.get(User, 7)
                self.assertEqual(user.email, "legacy@example.com")
                self.assertTrue(password_matches("a-long-safe-password", user.password_hash))
                self.assertIsNone(user.google_sub)
                cols = {row[1] for row in db.execute(text("PRAGMA table_info(users)"))}
                self.assertIn("google_sub", cols)
            app.state.factory.kw["bind"].dispose()
        finally:
            os.unlink(path)


class GoogleLoginTests(BaseTests):
    def setUp(self):
        self.env = patch.dict(os.environ, {"GOOGLE_CLIENT_ID": CLIENT_ID, "GOOGLE_CLIENT_SECRET": CLIENT_SECRET})
        self.env.start()
        self.app = create_app("sqlite:///:memory:", "g" * 40, secure_cookie=False,
                              oauth_redirect_uri="http://testserver/auth/google/callback")
        self.client = TestClient(self.app)

    def tearDown(self):
        super().tearDown()
        self.env.stop()

    def begin(self, client=None):
        client = client or self.client
        r = client.get("/auth/google", follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        q = parse_qs(urlparse(r.headers["location"]).query)
        self.assertEqual(q["redirect_uri"][0], "http://testserver/auth/google/callback")
        self.assertIn("Secure" if self.app.state.secure_cookie else "HttpOnly", r.headers["set-cookie"])
        self.assertIn("HttpOnly", r.headers["set-cookie"])
        self.assertIn("SameSite=lax", r.headers["set-cookie"])
        return q["state"][0], q["nonce"][0]

    def token_exchange(self, post, nonce, claims=None):
        post.return_value.raise_for_status.return_value = None
        post.return_value.json.return_value = {"id_token": "signed-token"}
        return patch("app.id_token.verify_oauth2_token", return_value=claims or good_claims(nonce))

    def test_button_status_and_fixed_trusted_callback(self):
        self.assertTrue(self.client.get("/auth/google/status").json()["available"])
        state, _ = self.begin()
        self.assertTrue(state)
        # Host header cannot redirect OAuth authorization/token exchange away from the configured URI.
        r = self.client.get("/auth/google", headers={"Host": "attacker.example"}, follow_redirects=False)
        q = parse_qs(urlparse(r.headers["location"]).query)
        self.assertEqual(q["redirect_uri"][0], "http://testserver/auth/google/callback")

    @patch("app.requests.post")
    def test_login_zero_balance_one_use_and_logout(self, post):
        state, nonce = self.begin()
        verifier = self.token_exchange(post, nonce)
        with verifier:
            r = self.client.get("/auth/google/callback", params={"state": state, "code": "auth-code"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303, r.text)
        self.assertEqual(post.call_args.kwargs["data"]["redirect_uri"], "http://testserver/auth/google/callback")
        me = self.client.get("/api/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["balance_points"], 0)
        self.assertFalse(me.json()["surveys_enabled"])
        with self.app.state.factory() as db:
            user = db.scalar(select(User).where(User.google_sub == "google-sub-123"))
            self.assertIsNotNone(user)
            self.assertTrue(user.password_hash.startswith("google-only$"))
            self.assertFalse(password_matches("anything-long-enough", user.password_hash))
        replay = self.client.get("/auth/google/callback", params={"state": state, "code": "auth-code"})
        self.assertEqual(replay.status_code, 400)
        self.client.post("/api/logout", headers={"Origin": "http://testserver"})
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_missing_or_wrong_browser_cookie_does_not_consume_state(self):
        state, nonce = self.begin()
        second = TestClient(self.app)
        missing = second.get("/auth/google/callback", params={"state": state, "code": "code"})
        self.assertEqual(missing.status_code, 400)
        wrong = TestClient(self.app)
        wrong.cookies.set(OAUTH_COOKIE_NAME, "x" * 43)
        rejected = wrong.get("/auth/google/callback", params={"state": state, "code": "code"})
        self.assertEqual(rejected.status_code, 400)
        # Original browser can still complete the transaction.
        with patch("app.requests.post") as post:
            verifier = self.token_exchange(post, nonce)
            with verifier:
                good = self.client.get("/auth/google/callback", params={"state": state, "code": "code"}, follow_redirects=False)
        self.assertEqual(good.status_code, 303)

    def test_expired_state_is_rejected(self):
        state, _ = self.begin()
        with self.app.state.factory.begin() as db:
            db.execute(text("UPDATE google_oauth_states SET expires_at = :expired"),
                       {"expired": datetime.now(timezone.utc) - timedelta(minutes=1)})
        response = self.client.get("/auth/google/callback", params={"state": state, "code": "code"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_tampered_state_does_not_consume_valid_state(self):
        state, nonce = self.begin()
        bad = self.client.get("/auth/google/callback", params={"state": state + "x", "code": "code"})
        self.assertEqual(bad.status_code, 400)
        with patch("app.requests.post") as post:
            verifier = self.token_exchange(post, nonce)
            with verifier:
                good = self.client.get("/auth/google/callback", params={"state": state, "code": "code"}, follow_redirects=False)
        self.assertEqual(good.status_code, 303)

    def test_concurrent_callback_consumption_is_one_use(self):
        # File-backed SQLite gives each concurrent request its own DB connection;
        # the production atomic DELETE RETURNING behavior is likewise used on PostgreSQL.
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        app = create_app("sqlite:///" + path, "g" * 40, secure_cookie=False,
                         oauth_redirect_uri="http://testserver/auth/google/callback")
        try:
            starter = TestClient(app)
            r = starter.get("/auth/google", follow_redirects=False)
            state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
            cookie = starter.cookies.get(OAUTH_COOKIE_NAME)
            def consume(_):
                c = TestClient(app)
                c.cookies.set(OAUTH_COOKIE_NAME, cookie)
                return c.get("/auth/google/callback", params={"state": state, "code": "code"}).status_code
            with patch("app.requests.post", side_effect=RuntimeError("network disabled in test")):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    statuses = list(pool.map(consume, range(2)))
            self.assertEqual(sorted(statuses), [400, 400])
            with app.state.factory() as db:
                self.assertEqual(db.execute(text("SELECT count(*) FROM google_oauth_states")).scalar(), 0)
        finally:
            app.state.factory.kw["bind"].dispose()
            os.unlink(path)

    def test_nonce_mismatch_rejected(self):
        state, nonce = self.begin()
        with patch("app.requests.post") as post:
            verifier = self.token_exchange(post, nonce, good_claims("wrong-nonce"))
            with verifier:
                r = self.client.get("/auth/google/callback", params={"state": state, "code": "code"})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_invalid_issuer_audience_expiry_and_signature_rejected(self):
        bad_cases = [
            good_claims("N", iss="https://evil.example"),
            good_claims("N", aud="other-client"),
            good_claims("N", exp=(datetime.now(timezone.utc)-timedelta(minutes=5)).timestamp()),
        ]
        for claims in bad_cases:
            with self.subTest(claims=claims):
                self.client.cookies.clear()
                state, nonce = self.begin()
                claims["nonce"] = nonce
                with patch("app.requests.post") as post:
                    verifier = self.token_exchange(post, nonce, claims)
                    with verifier:
                        r = self.client.get("/auth/google/callback", params={"state": state, "code": "code"})
                self.assertEqual(r.status_code, 400)
        self.client.cookies.clear()
        state, _ = self.begin()
        with patch("app.requests.post") as post, patch("app.id_token.verify_oauth2_token", side_effect=ValueError("invalid signature")):
            post.return_value.raise_for_status.return_value = None
            post.return_value.json.return_value = {"id_token": "forged"}
            r = self.client.get("/auth/google/callback", params={"state": state, "code": "code"})
        self.assertEqual(r.status_code, 400)

    def test_unverified_email_rejected(self):
        state, nonce = self.begin()
        with patch("app.requests.post") as post:
            verifier = self.token_exchange(post, nonce, good_claims(nonce, email_verified=False))
            with verifier:
                r = self.client.get("/auth/google/callback", params={"state": state, "code": "code"})
        self.assertEqual(r.status_code, 400)

    def test_existing_password_account_not_auto_linked(self):
        self.client.post("/api/register", headers={"Origin": "http://testserver"}, json={"email": "google@example.com", "password": "a-long-safe-password"})
        self.client.post("/api/logout", headers={"Origin": "http://testserver"})
        state, nonce = self.begin()
        with patch("app.requests.post") as post:
            verifier = self.token_exchange(post, nonce, good_claims(nonce, sub="different-google-sub"))
            with verifier:
                r = self.client.get("/auth/google/callback", params={"state": state, "code": "code"})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.client.get("/api/me").status_code, 401)
        with self.app.state.factory() as db:
            user = db.scalar(select(User).where(User.email == "google@example.com"))
            self.assertTrue(password_matches("a-long-safe-password", user.password_hash))
            self.assertIsNone(user.google_sub)

    def test_google_only_account_cannot_password_login_and_earnings_off(self):
        state, nonce = self.begin()
        with patch("app.requests.post") as post:
            verifier = self.token_exchange(post, nonce)
            with verifier:
                self.client.get("/auth/google/callback", params={"state": state, "code": "code"})
        self.client.post("/api/logout", headers={"Origin": "http://testserver"})
        login = self.client.post("/api/login", headers={"Origin": "http://testserver"}, json={"email": "google@example.com", "password": "a-long-safe-password"})
        self.assertEqual(login.status_code, 401)
        self.assertEqual(login.json()["detail"], "E-mail ou senha incorretos")
        self.client.post("/api/login", headers={"Origin": "http://testserver"}, json={"email": "google@example.com", "password": "a-long-safe-password"})
        self.assertEqual(self.client.get("/api/me").status_code, 401)


if __name__ == "__main__":
    unittest.main()
