from utils.api_scopes import DISCORD_INTEGRATION_SCOPES_TEXT


VERSION = 25


async def apply(db):
    """Replace Discord credentials' implicit wildcard with explicit bot scopes."""
    await db.execute(
        f"""CREATE TABLE IF NOT EXISTS discord_integrations (
               id TEXT PRIMARY KEY,
               app_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
               key_hash TEXT NOT NULL UNIQUE,
               key_prefix TEXT NOT NULL,
               scopes TEXT NOT NULL DEFAULT '{DISCORD_INTEGRATION_SCOPES_TEXT}',
               created_by TEXT,
               is_active INTEGER NOT NULL DEFAULT 1,
               last_used DATETIME,
               created_at DATETIME DEFAULT CURRENT_TIMESTAMP
           )"""
    )
    async with db.execute("PRAGMA table_info(discord_integrations)") as cur:
        columns = {row["name"] for row in await cur.fetchall()}
    if "scopes" not in columns:
        await db.execute(
            f"ALTER TABLE discord_integrations ADD COLUMN scopes TEXT NOT NULL "
            f"DEFAULT '{DISCORD_INTEGRATION_SCOPES_TEXT}'"
        )
    await db.execute(
        "UPDATE discord_integrations SET scopes=? WHERE scopes IS NULL OR TRIM(scopes)=''",
        (DISCORD_INTEGRATION_SCOPES_TEXT,),
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_discord_integrations_app ON discord_integrations(app_id)"
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_discord_integrations_prefix ON discord_integrations(key_prefix)"
    )
