import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, String, create_engine, func, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).parent
SESSION_DAYS = 7
COOKIE_NAME = "nsplay_session"

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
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

def create_app(database_url: str | None = None, session_secret: str | None = None, secure_cookie: bool = True) -> FastAPI:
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
    app = FastAPI(title="NS Play API", docs_url=None, redoc_url=None)
    app.state.factory = factory
    app.state.secret = secret.encode()
    app.state.secure_cookie = secure_cookie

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
        if not user or not password_matches(data.password, user.password_hash):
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

    return app

app = None
if os.getenv("DATABASE_URL") and os.getenv("SESSION_SECRET"):
    app = create_app()
