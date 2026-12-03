VERSION = 21


async def apply(db):
    async with db.execute("PRAGMA table_info(temp_2fa_sessions)") as cur:
        challenge_columns = {row[1] for row in await cur.fetchall()}
    if "failed_attempts" not in challenge_columns:
        await db.execute(
            "ALTER TABLE temp_2fa_sessions ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0"
        )

    async with db.execute("PRAGMA table_info(admin_users)") as cur:
        admin_columns = {row[1] for row in await cur.fetchall()}
    if "last_two_factor_step" not in admin_columns:
        await db.execute("ALTER TABLE admin_users ADD COLUMN last_two_factor_step INTEGER")

    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_temp_2fa_user_expiry "
        "ON temp_2fa_sessions(user_id,expires_at)"
    )
