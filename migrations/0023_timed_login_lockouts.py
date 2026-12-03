VERSION = 23


async def _add_columns(db, table):
    async with db.execute(f"PRAGMA table_info({table})") as cur:
        columns = {row[1] for row in await cur.fetchall()}
    if "login_strikes" not in columns:
        await db.execute(
            f"ALTER TABLE {table} ADD COLUMN login_strikes INTEGER NOT NULL DEFAULT 0"
        )
    if "login_locked_until" not in columns:
        await db.execute(f"ALTER TABLE {table} ADD COLUMN login_locked_until DATETIME")


async def apply(db):
    for table in ("admin_users", "resellers", "licenses"):
        await _add_columns(db, table)
