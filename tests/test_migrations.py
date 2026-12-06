import importlib
import hashlib
import logging
import os
import shutil
import sqlite3
import sys
import unittest
import uuid
from pathlib import Path

import aiosqlite


class DatabaseMigrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.workdir = Path(__file__).resolve().parent / f"_migrate-{uuid.uuid4().hex}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.workdir / "enauth.db"

        os.environ["DB_PATH"] = str(self.db_path)
        os.environ["LICENSE_KEY_PEPPER"] = "test-license-pepper-that-is-long-enough"

        sys.modules.pop("database", None)
        self.database = importlib.import_module("database")

    async def asyncTearDown(self):
        logger = logging.getLogger("root")
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)
        shutil.rmtree(self.workdir, ignore_errors=True)

    async def test_init_db_sets_latest_version(self):
        await self.database.init_db()

        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA user_version") as cur:
                version = (await cur.fetchone())[0]
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='temp_2fa_sessions'"
            ) as cur:
                temp_table = await cur.fetchone()

        self.assertEqual(version, self.database.LATEST_SCHEMA_VERSION)
        self.assertIsNotNone(temp_table)

    async def test_security_migration_hashes_existing_license_keys(self):
        plaintext_key = "ABCDEF-ABCDEF-ABCDEF-ABCDEF-ABCDEF-ABCDEF"
        async with self.database.aiosqlite.connect(self.db_path) as db:
            db.row_factory = self.database.aiosqlite.Row
            await self.database._apply_schema_v1(db)
            await self.database._apply_schema_v2(db)
            await self.database._apply_schema_v3(db)
            await db.execute(
                "INSERT INTO applications(id, name, secret_key, version) VALUES (?, ?, ?, ?)",
                ("app-1", "Test", "s" * 64, "1.0.0"),
            )
            await db.execute(
                "INSERT INTO licenses(id, key, key_hash, app_id) VALUES (?, ?, NULL, ?)",
                ("lic-1", plaintext_key, "app-1"),
            )
            await db.execute("PRAGMA user_version = 3")
            await db.commit()

        await self.database.init_db()

        async with self.database.aiosqlite.connect(self.db_path) as db:
            db.row_factory = self.database.aiosqlite.Row
            async with db.execute("SELECT key, key_hash FROM licenses WHERE id = 'lic-1'") as cur:
                license_row = await cur.fetchone()

        self.assertNotEqual(license_row["key"], plaintext_key)
        self.assertEqual(len(license_row["key_hash"]), 64)

    async def test_init_db_upgrades_version_1_database(self):
        async with self.database.aiosqlite.connect(self.db_path) as db:
            db.row_factory = self.database.aiosqlite.Row
            await self.database._apply_schema_v1(db)
            await db.execute("PRAGMA user_version = 1")
            await db.commit()

        await self.database.init_db()

        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA user_version") as cur:
                version = (await cur.fetchone())[0]
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='temp_2fa_sessions'"
            ) as cur:
                temp_table = await cur.fetchone()

        self.assertEqual(version, self.database.LATEST_SCHEMA_VERSION)
        self.assertIsNotNone(temp_table)

    async def test_outage_schema_supports_per_product_expiration(self):
        await self.database.init_db()
        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA table_info(applications)") as cur:
                app_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA table_info(products)") as cur:
                product_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA table_info(license_products)") as cur:
                entitlement_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA table_info(sessions)") as cur:
                session_columns = {row[1] for row in await cur.fetchall()}

        self.assertTrue({"is_paused", "paused_at", "pause_reason"} <= app_columns)
        self.assertTrue({"is_paused", "paused_at", "pause_reason"} <= product_columns)
        self.assertIn("expires_at", entitlement_columns)
        self.assertIn("product_id", session_columns)

    async def test_api_key_rate_limit_schema(self):
        await self.database.init_db()
        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA table_info(api_keys)") as cur:
                columns = {row[1] for row in await cur.fetchall()}
        self.assertTrue({"rate_limit_per_minute", "rate_window_minute", "rate_window_count"} <= columns)

    async def test_api_idempotency_schema(self):
        await self.database.init_db()
        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='api_idempotency_keys'"
            ) as cur:
                table = await cur.fetchone()
            async with db.execute("PRAGMA table_info(api_idempotency_keys)") as cur:
                columns = {row[1] for row in await cur.fetchall()}
        self.assertIsNotNone(table)
        self.assertTrue({"credential_id", "operation", "idempotency_key_hash", "request_hash",
                         "result_json", "expires_at"} <= columns)

    async def test_mfa_replay_protection_schema(self):
        await self.database.init_db()
        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA table_info(temp_2fa_sessions)") as cur:
                challenge_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA table_info(admin_users)") as cur:
                admin_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name='idx_temp_2fa_user_expiry'"
            ) as cur:
                index = await cur.fetchone()
        self.assertIn("failed_attempts", challenge_columns)
        self.assertIn("last_two_factor_step", admin_columns)
        self.assertIsNotNone(index)

    async def test_password_reset_state_is_bounded_by_schema(self):
        await self.database.init_db()
        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name IN "
                "('idx_password_reset_user','idx_password_reset_expiry')"
            ) as cur:
                indexes = {row[0] for row in await cur.fetchall()}
            async with db.execute("PRAGMA index_list(password_reset_tokens)") as cur:
                index_rows = await cur.fetchall()
        self.assertEqual(
            indexes, {"idx_password_reset_user", "idx_password_reset_expiry"}
        )
        unique_by_name = {row[1]: row[2] for row in index_rows}
        self.assertEqual(unique_by_name["idx_password_reset_user"], 1)

    async def test_timed_login_lockout_schema(self):
        await self.database.init_db()
        async with self.database.aiosqlite.connect(self.db_path) as db:
            for table in ("admin_users", "resellers", "licenses"):
                async with db.execute(f"PRAGMA table_info({table})") as cur:
                    columns = {row[1] for row in await cur.fetchall()}
                self.assertTrue({"login_strikes", "login_locked_until"} <= columns)

    async def test_existing_bearer_session_tokens_are_hashed_during_upgrade(self):
        plaintext = {
            "sessions": "sdk-session-token",
            "admin_sessions": "admin-session-token",
            "auth_sessions": "auth-session-token",
            "reseller_sessions": "reseller-session-token",
            "portal_sessions": "portal-session-token",
            "temp_2fa_sessions": "temporary-2fa-token",
        }
        async with self.database.aiosqlite.connect(self.db_path) as db:
            db.row_factory = self.database.aiosqlite.Row
            await self.database._apply_schema_v1(db)
            await self.database._apply_schema_v2(db)
            await db.execute(
                "INSERT INTO admin_users(id,username,password_hash) VALUES('admin-1','admin','hash')"
            )
            await db.execute(
                "INSERT INTO auth_users(id,username,password_hash) VALUES('auth-1','tenant','hash')"
            )
            await db.execute(
                "INSERT INTO applications(id,name,secret_key) VALUES('app-1','App',?)",
                ("s" * 64,),
            )
            await db.execute(
                "INSERT INTO licenses(id,key,key_hash,app_id) VALUES('license-1','masked',?,'app-1')",
                ("a" * 64,),
            )
            await db.execute(
                "INSERT INTO resellers(id,username,password_hash) VALUES('reseller-1','seller','hash')"
            )
            await db.execute(
                """INSERT INTO sessions(id,token,license_id,hwid,ip,app_id,expires_at)
                   VALUES('session-1',?,'license-1',?,'127.0.0.1','app-1',datetime('now','+1 hour'))""",
                (plaintext["sessions"], "h" * 64),
            )
            await db.execute(
                """INSERT INTO admin_sessions(id,user_id,token,expires_at)
                   VALUES('admin-session-1','admin-1',?,datetime('now','+1 hour'))""",
                (plaintext["admin_sessions"],),
            )
            await db.execute(
                """INSERT INTO auth_sessions(id,user_id,token,expires_at)
                   VALUES('auth-session-1','auth-1',?,datetime('now','+1 hour'))""",
                (plaintext["auth_sessions"],),
            )
            await db.execute(
                """INSERT INTO reseller_sessions(id,reseller_id,token,expires_at)
                   VALUES('reseller-session-1','reseller-1',?,datetime('now','+1 hour'))""",
                (plaintext["reseller_sessions"],),
            )
            await db.execute(
                """INSERT INTO portal_sessions(id,license_id,token,expires_at)
                   VALUES('portal-session-1','license-1',?,datetime('now','+1 hour'))""",
                (plaintext["portal_sessions"],),
            )
            await db.execute(
                """INSERT INTO temp_2fa_sessions(id,user_id,role,token,expires_at)
                   VALUES('temp-session-1','admin-1','owner',?,datetime('now','+5 minutes'))""",
                (plaintext["temp_2fa_sessions"],),
            )
            await db.execute("PRAGMA user_version=23")
            await db.commit()

        await self.database.init_db()

        async with self.database.aiosqlite.connect(self.db_path) as db:
            for table, raw_token in plaintext.items():
                async with db.execute(f"SELECT token FROM {table}") as cur:
                    stored = (await cur.fetchone())[0]
                self.assertEqual(stored, hashlib.sha256(raw_token.encode("utf-8")).hexdigest())
                self.assertNotEqual(stored, raw_token)

    async def test_existing_discord_credentials_receive_restricted_scopes(self):
        async with self.database.aiosqlite.connect(self.db_path) as db:
            db.row_factory = self.database.aiosqlite.Row
            await self.database._apply_schema_v1(db)
            await self.database._apply_schema_v2(db)
            await db.execute(
                """CREATE TABLE discord_integrations (
                       id TEXT PRIMARY KEY,
                       app_id TEXT NOT NULL,
                       key_hash TEXT NOT NULL UNIQUE,
                       key_prefix TEXT NOT NULL,
                       created_by TEXT,
                       is_active INTEGER NOT NULL DEFAULT 1,
                       last_used DATETIME,
                       created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                   )"""
            )
            await db.execute(
                "INSERT INTO applications(id,name,secret_key) VALUES('app-1','App',?)",
                ("s" * 64,),
            )
            await db.execute(
                """INSERT INTO discord_integrations(id,app_id,key_hash,key_prefix)
                   VALUES('discord-1','app-1',?,?)""",
                ("h" * 64, "enauth_discord_test"),
            )
            # Simulate a database created by the original v10 migration, before
            # Discord credentials carried explicit scopes.
            await db.execute("PRAGMA user_version=10")
            await db.commit()

        await self.database.init_db()

        async with self.database.aiosqlite.connect(self.db_path) as db:
            db.row_factory = self.database.aiosqlite.Row
            async with db.execute(
                "SELECT scopes FROM discord_integrations WHERE id='discord-1'"
            ) as cur:
                scopes = (await cur.fetchone())["scopes"]
        configured = set(scopes.split(","))
        self.assertIn("licenses.generate", configured)
        self.assertIn("sessions.modify", configured)
        self.assertNotIn("apps.secrets", configured)
        self.assertNotIn("apps.delete", configured)
        self.assertNotIn("products.delete", configured)

    async def test_license_query_indexes(self):
        await self.database.init_db()
        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name IN "
                "('idx_licenses_app_status_created','idx_products_app_level')"
            ) as cur:
                indexes = {row[0] for row in await cur.fetchall()}
        self.assertEqual(indexes, {"idx_licenses_app_status_created", "idx_products_app_level"})

    async def test_status_portal_and_entitlement_schema(self):
        await self.database.init_db()
        async with self.database.aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA table_info(products)") as cur:
                product_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA table_info(license_products)") as cur:
                entitlement_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA table_info(app_files)") as cur:
                file_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA table_info(licenses)") as cur:
                license_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='outage_events'") as cur:
                outage_table = await cur.fetchone()

        self.assertTrue({"service_status", "status_message", "status_color"} <= product_columns)
        self.assertTrue({"is_paused", "paused_at", "pause_reason", "total_compensation_seconds"} <= entitlement_columns)
        self.assertTrue({"portal_visible", "product_id"} <= file_columns)
        self.assertIn("key_ciphertext", license_columns)
        self.assertIsNotNone(outage_table)

    async def test_release_file_schema(self):
        await self.database.init_db()
        async with aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA table_info(app_files)") as cur:
                columns = {row[1] for row in await cur.fetchall()}
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('app_file_products','file_download_events')"
            ) as cur:
                tables = {row[0] for row in await cur.fetchall()}
        self.assertTrue({"release_version", "channel", "file_type", "platform", "architecture",
                         "file_size", "is_active", "is_archived", "download_limit"} <= columns)
        self.assertEqual(tables, {"app_file_products", "file_download_events"})

    async def test_version_8_database_receives_release_repair(self):
        await self.database.init_db()
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("DROP TABLE file_download_events")
            await db.execute("DROP TABLE app_file_products")
            await db.execute("ALTER TABLE app_files RENAME TO app_files_current")
            await db.execute(
                """CREATE TABLE app_files (
                       id TEXT PRIMARY KEY, app_id TEXT NOT NULL, name TEXT NOT NULL,
                       content BLOB NOT NULL, file_sha256 TEXT, is_secret INTEGER DEFAULT 0,
                       portal_visible INTEGER NOT NULL DEFAULT 0, product_id TEXT,
                       created_at DATETIME DEFAULT CURRENT_TIMESTAMP, UNIQUE(app_id,name)
                   )"""
            )
            await db.execute("DROP TABLE app_files_current")
            await db.execute("PRAGMA user_version=8")
            await db.commit()
        await self.database.init_db()
        async with aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA user_version") as cur:
                version = (await cur.fetchone())[0]
            async with db.execute("PRAGMA table_info(app_files)") as cur:
                columns = {row[1] for row in await cur.fetchall()}
            self.assertEqual(version, self.database.LATEST_SCHEMA_VERSION)
        self.assertTrue({"release_version", "channel", "file_type", "is_archived"} <= columns)

    async def test_platform_management_schema(self):
        await self.database.init_db()
        async with aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA table_info(sessions)") as cur:
                session_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA table_info(reseller_product_access)") as cur:
                reseller_columns = {row[1] for row in await cur.fetchall()}
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
                "('sdk_releases','sdk_compatibility','portal_device_names','hwid_reset_requests')"
            ) as cur:
                tables = {row[0] for row in await cur.fetchall()}
        self.assertIn("sdk_version", session_columns)
        self.assertTrue({"monthly_quota", "monthly_used", "quota_reset_at"} <= reseller_columns)
        self.assertEqual(tables, {"sdk_releases", "sdk_compatibility", "portal_device_names", "hwid_reset_requests"})

    async def test_license_key_version_schema(self):
        await self.database.init_db()
        async with aiosqlite.connect(self.db_path) as db:
            async with db.execute("PRAGMA table_info(licenses)") as cur:
                columns = {row[1] for row in await cur.fetchall()}
            async with db.execute("PRAGMA user_version") as cur:
                version = (await cur.fetchone())[0]
        self.assertIn("key_hash_version", columns)
        self.assertGreaterEqual(version, 17)


if __name__ == "__main__":
    unittest.main()
