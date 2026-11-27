# NS Play — secure account and zero-balance foundation

This app is a small same-origin FastAPI/PostgreSQL application: create an account, sign in/out, and read a server-computed points balance and a ledger with no public mutation endpoint. Each new account has no ledger credits, therefore starts at **0 PTS**. There is deliberately no endpoint to create a credit, start an offer, or withdraw. Game offers and paid surveys are separate product categories, both unavailable until real providers have been approved, securely configured, and their signed/verified postbacks tested.

## Deploy requirements

- A persistent managed PostgreSQL database; **do not use SQLite or ephemeral filesystem storage in production**.
- `DATABASE_URL` for that PostgreSQL database and a private random `SESSION_SECRET` of at least 32 bytes. Never commit either value or print it in logs.
- HTTPS and same-origin hosting (the app serves its UI and API together). Secure HttpOnly, SameSite=Lax session cookie; state-changing requests require same-origin `Origin`.
- Render Blueprint is a free web service and accepts externally supplied `DATABASE_URL`; it does not provision a database. Verify database price, retention, backups and free-tier limits before setting one up; do not use a database free tier that expires or sleeps in ways incompatible with a wallet.

## Local tests

Python 3.11+; install `requirements.txt`. Tests explicitly opt into temporary SQLite only for development; production startup refuses SQLite. Set `ALLOW_TEST_SQLITE=1`, then `python -m unittest -v`.

## Integration gate

The games provider and survey provider are different integrations and must not be conflated. CPX survey integration requires publisher approval/App ID, private server-side credentials, a stable opaque user identifier and validated authenticated postback. Keep its credentials out of source/browser; do not add iframe/API or credit callback until approval and security review. For any offerwall, validate signatures, idempotency, event status, reversal handling, replay resistance and per-user attribution before writing a ledger credit. Withdrawals need separate approved payout rails, fraud controls, thresholds, terms, support and legal review. No paid earnings are claimed by this build.

## Account caveats

Passwords are salted scrypt hashes. Sessions are random opaque bearer secrets stored only as SHA-256 hashes and expire after seven days. Basic per-IP database-backed registration/login throttling is included. Email verification, password reset, account deletion, anti-fraud operations and transactional ledger crediting are not yet implemented; do not enable real-money operation before those controls and policies exist.
