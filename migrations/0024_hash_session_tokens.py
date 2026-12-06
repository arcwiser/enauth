import hashlib


VERSION = 24

SESSION_TABLES = (
    "sessions",
    "admin_sessions",
    "auth_sessions",
    "reseller_sessions",
    "portal_sessions",
    "temp_2fa_sessions",
)


async def apply(db):
    """Replace existing bearer credentials with one-way SHA-256 digests."""
    for table in SESSION_TABLES:
        async with db.execute(f"SELECT id,token FROM {table}") as cur:
            sessions = await cur.fetchall()
        for session in sessions:
            digest = hashlib.sha256(session["token"].encode("utf-8")).hexdigest()
            await db.execute(
                f"UPDATE {table} SET token=? WHERE id=?",
                (digest, session["id"]),
            )
