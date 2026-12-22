import os
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import discord
from cryptography.fernet import Fernet

with patch("dotenv.load_dotenv"), patch.dict(
    os.environ, DISCORD_BOT_TOKEN="test", BOT_CONFIG_KEY=Fernet.generate_key().decode()
):
    os.environ.pop("BOT_ALLOWED_ROLE_ID", None)
    from discord_bot import bot


class BotAccessTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.staff = SimpleNamespace(name="Staff", permissions=discord.Permissions(administrator=True))
        self.member = Mock(spec=discord.Member, id=42)
        self.member.roles = [SimpleNamespace(name="Admin", permissions=discord.Permissions(manage_guild=True))]
        self.interaction = SimpleNamespace(guild=Mock(), user=self.member, response=AsyncMock())

    def test_all_commands_use_the_access_check(self):
        commands = bot.bot.tree.get_commands()
        self.assertTrue(commands)
        for command in commands:
            self.assertIn(bot.require_keygen, command.checks, command.name)

    async def test_any_role_granting_administrator_is_enough(self):
        self.member.roles.append(self.staff)
        self.assertTrue(await bot.require_keygen(self.interaction))

    async def test_role_name_and_implicit_owner_permissions_are_insufficient(self):
        self.member.guild_permissions = discord.Permissions.all()
        with self.assertRaisesRegex(discord.app_commands.CheckFailure, "Administrator"):
            await bot.require_keygen(self.interaction)

    def test_access_requires_a_server_member(self):
        self.member.roles.append(self.staff)
        self.interaction.guild = None
        self.assertFalse(bot.has_bot_access(self.interaction))
        self.interaction.guild = Mock()
        self.interaction.user = Mock(spec=discord.User)
        self.assertFalse(bot.has_bot_access(self.interaction))

    async def test_autocomplete_checks_access_before_loading_products(self):
        with patch.object(bot, "configured_app", return_value="app") as configured, patch.object(bot, "api") as api:
            api.return_value = {"products": [{"id": "1", "name": "Basic", "level": "basic"}]}
            self.assertEqual(await bot.product_choices(self.interaction, ""), [])
            configured.assert_not_called()
            api.assert_not_awaited()
            self.member.roles.append(self.staff)
            choices = await bot.product_choices(self.interaction, "")
            self.assertEqual([choice.value for choice in choices], ["1"])

    async def test_components_recheck_permissions_after_role_removal(self):
        self.member.roles.append(self.staff)
        modal = bot.SetupModal()
        select = bot.AddProductSelect("license", 1, [{"id": "1", "name": "Basic", "level": "basic"}])
        view = bot.DangerConfirmView(self.member.id, "Confirm", AsyncMock())
        self.assertTrue(await view.interaction_check(self.interaction))
        self.member.roles.remove(self.staff)
        self.assertFalse(await view.interaction_check(self.interaction))
        self.interaction.response.send_message.assert_awaited_once_with(bot.ADMIN_ROLE_REQUIRED, ephemeral=True)
        for callback in (modal.on_submit, select.callback):
            with self.subTest(callback=callback):
                self.interaction.response.reset_mock()
                await callback(self.interaction)
                self.interaction.response.send_message.assert_awaited_once_with(bot.ADMIN_ROLE_REQUIRED, ephemeral=True)

    async def test_another_admin_cannot_confirm_for_requester(self):
        self.member.roles.append(self.staff)
        view = bot.DangerConfirmView(99, "Confirm", AsyncMock())
        self.assertFalse(await view.interaction_check(self.interaction))
