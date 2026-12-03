VERSION = 22


async def apply(db):
    # Older versions allowed any number of active recovery credentials. Retain
    # only the most recently inserted row for each user before enforcing the
    # invariant at the database layer.
    await db.execute(
        """DELETE FROM password_reset_tokens
           WHERE rowid NOT IN (
               SELECT MAX(rowid) FROM password_reset_tokens GROUP BY user_id
           )"""
    )
    await db.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_password_reset_user "
        "ON password_reset_tokens(user_id)"
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_password_reset_expiry "
        "ON password_reset_tokens(expires_at)"
    )
