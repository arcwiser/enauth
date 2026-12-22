# EnAuth Discord Bot

The bot provides private slash commands for license, session, build, news,
variable, and HWID management. Every command requires a role with Discord's
**Administrator** permission in the current server. This applies to server
owners too. Any member with such a role can run `/setup` and `/disconnect`
to replace or remove the server's EnAuth connection.

If you're upgrading, the bot ignores `BOT_ALLOWED_ROLE_ID`. You can remove
that line from `.env`. Keep your existing `BOT_CONFIG_KEY` and database.

License operations include `/bulkgen` (up to 500 keys), `/deletekey`,
`/revealkey`, `/license`, `/keyhistory`, and `/extendproduct`. Use
`/extendproduct key:all ... confirm:true` to extend every non-lifetime license
that owns the selected product. `/addproduct` asks for the license and duration,
then displays a product dropdown instead of requiring a product ID.

Operational controls include `/pauseapp` and `/resumeapp`. Resuming first shows
a compensation preview unless `confirm:true` is supplied. Reseller accounts,
balances, and reseller credentials are intentionally unavailable through the
Discord integration and remain limited to the panel or unbound owner API keys.

The bot intentionally uses a dedicated, revocable, app-bound Discord key rather
than an application secret or general admin API key. Open **Discord bot** in the
EnAuth owner panel, select the application, and generate the key. It is shown
once. `/setup` opens a private modal and stores that key encrypted with
`BOT_CONFIG_KEY`.

## Ubuntu installation

```bash
cd /root/enauth/discord_bot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Put the Discord bot token and generated encryption key in `.env`, then install
the service.

```bash
cp enauth-bot.service.example /etc/systemd/system/enauth-bot.service
systemctl daemon-reload
systemctl enable --now enauth-bot
journalctl -u enauth-bot -f
```

Set `DISCORD_CLIENT_ID` in the main EnAuth server's `.env`, restart EnAuth, then
use **Invite bot to server** on the panel's Discord bot page. Have a member
with a role that grants **Administrator** run `/setup` with the Discord
integration key. Run `/whoami` to check your access.
