import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

import requests
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2 import id_token

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, String, create_engine, func, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).parent
SESSION_DAYS = 7
COOKIE_NAME = "nsplay_session"
OAUTH_COOKIE_NAME = "nsplay_oauth_browser"
OAUTH_COOKIE_SECONDS = 600
PRODUCTION_CALLBACK = "https://ns-play.onrender.com/auth/google/callback"

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False, index=True)
    password_hash: Mapped[str | None] = mapped_column(String(256), nullable=True)
    google_sub: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

class Session(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

class LedgerEntry(Base):
    __tablename__ = "ledger_entries"
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    amount_points: Mapped[int] = mapped_column(Integer, nullable=False)
    reason: Mapped[str] = mapped_column(String(120), nullable=False)
    reference: Mapped[str | None] = mapped_column(String(120), nullable=True, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

class AuthAttempt(Base):
    __tablename__ = "auth_attempts"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_started: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

class GoogleOAuthState(Base):
    __tablename__ = "google_oauth_states"
    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    browser_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

# Store a scrypt hash with an independent random salt; never store plaintext passwords.
def password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${digest.hex()}"

def password_matches(password: str, encoded: str) -> bool:
    try:
        algo, n, r, p, salt_hex, digest_hex = encoded.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False

def normalize_email(email: str) -> str:
    return email.strip().lower()

def create_app(database_url: str | None = None, session_secret: str | None = None, secure_cookie: bool = True, *, oauth_redirect_uri: str = PRODUCTION_CALLBACK) -> FastAPI:
    db_url = database_url or os.getenv("DATABASE_URL", "")
    secret = session_secret or os.getenv("SESSION_SECRET", "")
    if not db_url or not secret:
        raise RuntimeError("DATABASE_URL and SESSION_SECRET are required")
    if db_url.startswith("postgres://"):
        db_url = "postgresql+psycopg://" + db_url[len("postgres://"):]
    if not (db_url.startswith("postgresql://") or db_url.startswith("postgresql+psycopg://") or db_url.startswith("sqlite://")):
        raise RuntimeError("Production requires PostgreSQL (SQLite is not a supported persistent database)")
    if len(secret.encode()) < 32:
        raise RuntimeError("SESSION_SECRET must contain at least 32 bytes")
    if db_url.startswith("sqlite://") and os.getenv("ALLOW_TEST_SQLITE") != "1":
        raise RuntimeError("SQLite is test-only; configure persistent PostgreSQL")
    engine_options = {"connect_args": {"check_same_thread": False}, "poolclass": StaticPool} if db_url == "sqlite:///:memory:" else ({"connect_args": {"check_same_thread": False}} if db_url.startswith("sqlite") else {})
    engine = create_engine(db_url, pool_pre_ping=True, pool_recycle=300, **engine_options)
    factory = sessionmaker(engine, expire_on_commit=False)
    Base.metadata.create_all(engine)
    # Additive migration only: preserve legacy password hashes and all user/ledger/session rows.
    # Google-only accounts receive a non-usable random password marker, so password_hash
    # can remain NOT NULL on existing production schemas.
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS google_sub VARCHAR(255)"))
        elif engine.dialect.name == "sqlite":
            existing = {row[1] for row in conn.execute(text("PRAGMA table_info(users)"))}
            if "google_sub" not in existing:
                conn.execute(text("ALTER TABLE users ADD COLUMN google_sub VARCHAR(255)"))
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_users_google_sub ON users (google_sub)"))
    app = FastAPI(title="NS Play API", docs_url=None, redoc_url=None)
    app.state.factory = factory
    app.state.secret = secret.encode()
    app.state.secure_cookie = secure_cookie
    app.state.oauth_redirect_uri = oauth_redirect_uri

    def now():
        return datetime.now(timezone.utc)

    def session_digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def csrf_guard(request: Request):
        origin = request.headers.get("origin")
        # Never accept a missing/cross-site Origin on cookie-authenticated writes.
        if not origin or origin.rstrip("/") != str(request.base_url).rstrip("/"):
            raise HTTPException(403, "Origem inválida")

    def current_user(request: Request):
        token = request.cookies.get(COOKIE_NAME)
        if not token or len(token) != 64:
            return None
        with factory() as db:
            row = db.execute(select(Session, User).join(User).where(Session.token_hash == session_digest(token))).first()
            if not row:
                return None
            sess, user = row
            expires = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=timezone.utc)
            if expires <= now():
                db.delete(sess)
                db.commit()
                return None
            return user

    def rate_limit(request: Request, purpose: str, limit: int = 12):
        ip = request.client.host if request.client else "unknown"
        key = hmac.new(app.state.secret, f"{purpose}:{ip}".encode(), hashlib.sha256).hexdigest()
        current = now()
        with factory.begin() as db:
            item = db.get(AuthAttempt, key)
            started = item.window_started if item and item.window_started.tzinfo else (item.window_started.replace(tzinfo=timezone.utc) if item else current)
            if not item or current - started > timedelta(minutes=15):
                if item:
                    item.window_started, item.count = current, 1
                else:
                    db.add(AuthAttempt(key=key, window_started=current, count=1))
            else:
                item.count += 1
                if item.count > limit:
                    raise HTTPException(429, "Muitas tentativas. Tente novamente em 15 minutos.")

    def validate_credentials(data: Credentials):
        email = normalize_email(data.email)
        if not EMAIL_RE.fullmatch(email):
            raise HTTPException(422, "Informe um e-mail válido")
        return email

    def issue_session(user: User, response: Response):
        token = secrets.token_urlsafe(48)[:64]
        with factory.begin() as db:
            db.add(Session(token_hash=session_digest(token), user_id=user.id, expires_at=now() + timedelta(days=SESSION_DAYS)))
        response.set_cookie(COOKIE_NAME, token, max_age=SESSION_DAYS * 86400, httponly=True, secure=app.state.secure_cookie, samesite="lax", path="/")

    @app.get("/", include_in_schema=False)
    def home():
        return FileResponse(ROOT / "index.html")

    @app.get("/auth/google/status")
    def google_status():
        return {"available": bool(os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"))}

    def sha256_hex(value: str) -> str:
        return hashlib.sha256(value.encode("ascii")).hexdigest()

    def browser_cookie_value(request: Request) -> str:
        value = request.cookies.get(OAUTH_COOKIE_NAME, "")
        # Only accept our URL-safe, fixed-size random cookie format.
        if len(value) != 43 or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
            return secrets.token_urlsafe(32)
        return value

    @app.get("/auth/google/status")
    def google_status():
        return {"available": bool(os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"))}

    @app.get("/auth/google")
    def google_start(request: Request):
        client_id = os.getenv("GOOGLE_CLIENT_ID")
        if not client_id or not os.getenv("GOOGLE_CLIENT_SECRET"):
            raise HTTPException(503, "A entrada com Google ainda está sendo configurada")
        rate_limit(request, "google", 20)
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        browser_cookie = browser_cookie_value(request)
        browser_hash = sha256_hex(browser_cookie)
        current = now()
        with factory.begin() as db:
            db.execute(text("DELETE FROM google_oauth_states WHERE expires_at <= :current"), {"current": current})
            db.add(GoogleOAuthState(state_hash=sha256_hex(state), browser_hash=browser_hash, nonce=nonce, expires_at=current+timedelta(seconds=OAUTH_COOKIE_SECONDS)))
        from fastapi.responses import RedirectResponse
        params = {"client_id":client_id,"redirect_uri":app.state.oauth_redirect_uri,"response_type":"code","scope":"openid email profile","state":state,"nonce":nonce,"prompt":"select_account"}
        response = RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?"+urlencode(params), status_code=302)
        response.set_cookie(OAUTH_COOKIE_NAME, browser_cookie, max_age=OAUTH_COOKIE_SECONDS, httponly=True, secure=app.state.secure_cookie, samesite="lax", path="/")
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/auth/google/callback")
    def google_callback(request: Request, state: str = "", code: str = "", error: str = ""):
        if error or not state or not code or len(state) > 256 or len(code) > 4096:
            raise HTTPException(400, "Não foi possível concluir a entrada pelo Google")
        browser_cookie = request.cookies.get(OAUTH_COOKIE_NAME, "")
        if len(browser_cookie) != 43 or not re.fullmatch(r"[A-Za-z0-9_-]{43}", browser_cookie):
            raise HTTPException(400, "Solicitação de entrada inválida ou expirada")
        state_hash = sha256_hex(state)
        browser_hash = sha256_hex(browser_cookie)
        # Atomic one-use consumption: wrong-browser, replayed and expired callbacks
        # cannot consume another browser's transaction or win a concurrency race.
        current = now()
        with factory.begin() as db:
            stmt = text("DELETE FROM google_oauth_states WHERE state_hash = :state_hash AND browser_hash = :browser_hash AND expires_at > :current RETURNING nonce")
            consumed_nonce = db.execute(stmt, {"state_hash": state_hash, "browser_hash": browser_hash, "current": current}).scalar_one_or_none()
        if consumed_nonce is None:
            raise HTTPException(400, "Solicitação de entrada inválida ou expirada")
        client_id = os.getenv("GOOGLE_CLIENT_ID", "")
        client_secret = os.getenv("GOOGLE_CLIENT_SECRET", "")
        try:
            token_response = requests.post("https://oauth2.googleapis.com/token", data={"code":code,"client_id":client_id,"client_secret":client_secret,"redirect_uri":app.state.oauth_redirect_uri,"grant_type":"authorization_code"}, timeout=(4, 12))
            token_response.raise_for_status()
            token_payload = token_response.json()
            id_token_value = token_payload.get("id_token") if isinstance(token_payload, dict) else None
            if not isinstance(id_token_value, str) or len(id_token_value) > 16384:
                raise ValueError("missing or oversized ID token")
            # google-auth verifies signature/JWKS, issuer, audience and expiry; explicit
            # claim checks below provide defense in depth and bind the transaction nonce.
            claims = id_token.verify_oauth2_token(id_token_value, GoogleAuthRequest(), client_id)
            if not isinstance(claims, dict):
                raise ValueError("invalid claims")
            if claims.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
                raise ValueError("invalid issuer")
            if claims.get("aud") != client_id:
                raise ValueError("invalid audience")
            if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] <= now().timestamp():
                raise ValueError("expired token")
            if not isinstance(claims.get("nonce"), str) or not hmac.compare_digest(claims["nonce"], consumed_nonce):
                raise ValueError("nonce mismatch")
            raw_email = claims.get("email")
            subject = claims.get("sub")
            if claims.get("email_verified") is not True or not isinstance(raw_email, str) or not isinstance(subject, str):
                raise ValueError("unverified identity")
            email = normalize_email(raw_email)
            if not EMAIL_RE.fullmatch(email) or not subject or len(subject) > 255:
                raise ValueError("invalid identity")
        except Exception:
            # Never include provider responses, token contents, code, or exception text.
            raise HTTPException(400, "O Google não confirmou a identidade. Tente novamente")
        try:
            with factory.begin() as db:
                user = db.scalar(select(User).where(User.google_sub == subject))
                if user is None:
                    # Never silently attach Google to a password account based only on email.
                    if db.scalar(select(User).where(User.email == email)) is not None:
                        raise HTTPException(409, "Este e-mail já possui uma conta. Entre pelo método original")
                    # The marker cannot be used to password-authenticate and preserves
                    # NOT NULL compatibility with the live legacy PostgreSQL schema.
                    user = User(email=email, password_hash="google-only$" + secrets.token_urlsafe(32), google_sub=subject, created_at=now())
                    db.add(user)
                    db.flush()
                    db.add(LedgerEntry(user_id=user.id, amount_points=0, reason="Saldo inicial", reference=f"signup:{user.id}", created_at=now()))
                user_id = user.id
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(409, "Não foi possível criar a conta Google")
        from fastapi.responses import RedirectResponse
        response = RedirectResponse("/", status_code=303)
        with factory() as db:
            user = db.get(User, user_id)
        issue_session(user, response)
        response.delete_cookie(OAUTH_COOKIE_NAME, path="/", httponly=True, secure=app.state.secure_cookie, samesite="lax")
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/healthz")
    def health():
        try:
            with factory() as db:
                db.execute(select(1))
            return {"status": "ok"}
        except Exception:
            return JSONResponse({"status": "unavailable"}, status_code=503)

    @app.post("/api/register")
    def register(data: Credentials, request: Request, response: Response):
        csrf_guard(request)
        rate_limit(request, "register", 8)
        email = validate_credentials(data)
        if len(data.password) < 12:
            raise HTTPException(422, "A senha precisa ter pelo menos 12 caracteres")
        user = User(email=email, password_hash=password_hash(data.password), created_at=now())
        try:
            with factory.begin() as db:
                db.add(user)
                db.flush()
                db.add(LedgerEntry(user_id=user.id, amount_points=0, reason="Saldo inicial", reference=f"signup:{user.id}", created_at=now()))
        except Exception:
            # Generic response avoids disclosing which addresses already have an account.
            raise HTTPException(409, "Não foi possível criar a conta com esses dados")
        issue_session(user, response)
        return {"id": user.id, "email": user.email, "balance_points": 0, "currency": "PTS"}

    @app.post("/api/login")
    def login(data: Credentials, request: Request, response: Response):
        csrf_guard(request)
        rate_limit(request, "login", 12)
        email = validate_credentials(data)
        with factory() as db:
            user = db.scalar(select(User).where(User.email == email))
        if not user or not user.password_hash or not password_matches(data.password, user.password_hash):
            raise HTTPException(401, "E-mail ou senha incorretos")
        issue_session(user, response)
        return {"id": user.id, "email": user.email}

    @app.post("/api/logout")
    def logout(request: Request, response: Response):
        csrf_guard(request)
        token = request.cookies.get(COOKIE_NAME)
        if token:
            with factory.begin() as db:
                row = db.get(Session, session_digest(token))
                if row:
                    db.delete(row)
        response.delete_cookie(COOKIE_NAME, path="/", httponly=True, secure=app.state.secure_cookie, samesite="lax")
        return {"ok": True}

    @app.get("/api/me")
    def me(request: Request):
        user = current_user(request)
        if not user:
            raise HTTPException(401, "Entre na sua conta")
        with factory() as db:
            balance = db.scalar(select(func.coalesce(func.sum(LedgerEntry.amount_points), 0)).where(LedgerEntry.user_id == user.id)) or 0
            items = db.scalars(select(LedgerEntry).where(LedgerEntry.user_id == user.id).order_by(LedgerEntry.created_at.desc()).limit(50)).all()
        return {"id": user.id, "email": user.email, "balance_points": balance, "currency": "PTS", "ledger": [{"points": x.amount_points, "reason": x.reason, "created_at": x.created_at.isoformat()} for x in items], "withdrawals_enabled": False, "offers_enabled": False, "surveys_enabled": False}

    app.add_api_route("/manifest.webmanifest", lambda: FileResponse(ROOT / "manifest.webmanifest", media_type="application/manifest+json", headers={"Cache-Control": "public, max-age=3600"}), methods=["GET"], include_in_schema=False); app.add_api_route("/icons/icon.svg", lambda: FileResponse(ROOT / "icons" / "icon.svg", media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"}), methods=["GET"], include_in_schema=False); app.add_api_route("/sw.js", lambda: FileResponse(ROOT / "sw.js", media_type="application/javascript", headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"}), methods=["GET"], include_in_schema=False); return app

app = None
if os.getenv("DATABASE_URL") and os.getenv("SESSION_SECRET"):
    app = create_app()
