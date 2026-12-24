import importlib
import asyncio
import base64
import hashlib
import json
import logging
import os
import shutil
import sys
import time
import uuid
import unittest
from pathlib import Path

import aiosqlite
from fastapi import HTTPException
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from utils.crypto import (
    compute_signature, decrypt_bytes, decrypt_payload, derive_session_download_secret,
    derive_ticket_download_secret, encrypt_payload, hash_license_key, mask_license_key,
    license_lookup_hashes,
)


MODULES_TO_RESET = [
    "database",
    "routes.admin",
    "routes.client",
    "utils.logger",
    "utils.response_signing",
]


class _FakeClient:
    def __init__(self, host: str):
        self.host = host


class _FakeRequest:
    def __init__(self, host: str = "127.0.0.1", headers: dict | None = None,
                 path: str = "/api/client/test"):
        self.client = _FakeClient(host)
        self.headers = headers or {}
        self.url = type("FakeUrl", (), {"path": path})()


class ClientEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.workdir = Path(__file__).resolve().parent / f"_client-{uuid.uuid4().hex}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.workdir / "enauth.db"
        self.log_path = self.workdir / "server.log"

        os.environ["DB_PATH"] = str(self.db_path)
        os.environ["LOG_FILE"] = str(self.log_path)
        os.environ["LOG_LEVEL"] = "INFO"
        os.environ["LOG_MAX_BYTES"] = str(1024 * 1024)
        os.environ["LOG_BACKUP_COUNT"] = "1"
        os.environ["DEBUG"] = "false"
        os.environ["TIMESTAMP_TOLERANCE"] = "60"
        os.environ["SESSION_DURATION"] = "86400"
        os.environ["MAX_LOGIN_STRIKES"] = "5"
        os.environ["NONCE_CACHE_SIZE"] = "10000"
        os.environ["NONCE_TTL"] = "120"
        os.environ["REQUIRE_SESSION_HWID"] = "false"
        os.environ["ALLOW_LEGACY_PROTOCOL"] = "true"
        os.environ["LICENSE_KEY_PEPPER"] = "test-license-pepper-that-is-long-enough"
        os.environ["RESPONSE_SIGNING_KEY_PATH"] = str(self.workdir / "response-signing-key.pem")

        for name in MODULES_TO_RESET:
            sys.modules.pop(name, None)

        self.database = importlib.import_module("database")
        self.client = importlib.import_module("routes.client")
        self.response_signing = importlib.import_module("utils.response_signing")
        await self.database.init_db()

    async def asyncTearDown(self):
        logger = logging.getLogger("root")
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)
        shutil.rmtree(self.workdir, ignore_errors=True)

    async def test_sdk_license_lockout_expires_and_restarts_strike_window(self):
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute(
                "INSERT INTO applications(id,name,secret_key) VALUES('lock-app','Lock App',?)",
                ("k" * 64,),
            )
            await db.execute(
                """INSERT INTO licenses(id,key,key_hash,app_id)
                   VALUES('lock-license','masked-lock',?,'lock-app')""",
                ("a" * 64,),
            )
            await db.commit()
            for expected in range(1, self.client.MAX_LOGIN_STRIKES + 1):
                async with db.execute(
                    "SELECT * FROM licenses WHERE id='lock-license'"
                ) as cur:
                    license_row = await cur.fetchone()
                strikes, locked = await self.client.record_license_login_failure(db, license_row)
                await db.commit()
                self.assertEqual(strikes, expected)
                self.assertEqual(locked, expected >= self.client.MAX_LOGIN_STRIKES)
            async with db.execute("SELECT * FROM licenses WHERE id='lock-license'") as cur:
                locked_row = await cur.fetchone()
            self.assertTrue(self.client.license_login_lock_active(locked_row))

            await db.execute(
                """UPDATE licenses SET login_locked_until='2000-01-01 00:00:00'
                   WHERE id='lock-license'"""
            )
            await db.commit()
            async with db.execute("SELECT * FROM licenses WHERE id='lock-license'") as cur:
                expired_row = await cur.fetchone()
            strikes, locked = await self.client.record_license_login_failure(db, expired_row)
            await db.commit()
            self.assertEqual(strikes, 1)
            self.assertFalse(locked)
            async with db.execute(
                "SELECT login_strikes,login_locked_until FROM licenses WHERE id='lock-license'"
            ) as cur:
                restarted = await cur.fetchone()
            self.assertEqual(restarted["login_strikes"], 1)
            self.assertIsNone(restarted["login_locked_until"])

    async def _seed_app(self):
        app_id = "app-1"
        secret = "a" * 64
        license_id = "lic-1"
        license_key = "ABCDEF-ABCDEF-ABCDEF-ABCDEF-ABCDEF-ABCDEF"
        file_id = "file-1"

        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute(
                "INSERT INTO applications (id, name, secret_key, version) VALUES (?, ?, ?, ?)",
                (app_id, "Test App", secret, "1.0.0"),
            )
            await db.execute(
                """
                INSERT INTO licenses (id, key, key_hash, app_id, status, max_hwids, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (license_id, mask_license_key(license_key), hash_license_key(license_key), app_id, "active", 2, "2099-12-31 23:59:59"),
            )
            await db.execute(
                "INSERT INTO app_files (id, app_id, name, content, is_secret) VALUES (?, ?, ?, ?, ?)",
                (file_id, app_id, "payload.bin", b"hello world", 0),
            )
            await db.commit()

        return {
            "app_id": app_id,
            "secret": secret,
            "license_id": license_id,
            "license_key": license_key,
            "file_id": file_id,
        }

    def _encrypted_request(self, app_id: str, secret: str, payload: dict, nonce: str | None = None):
        ts = int(time.time())
        data = encrypt_payload(payload, secret)
        sig = compute_signature(secret, data, ts, app_id)
        return self.client.EncryptedRequest(
            app_id=app_id,
            data=data,
            sig=sig,
            ts=ts,
            nonce=nonce or uuid.uuid4().hex,
        )

    def _decrypt_response(self, response, secret: str):
        body = json.loads(response.body.decode("utf-8"))
        return decrypt_payload(body["data"], secret)

    def _v2_request(self, app_id: str, payload: dict, nonce: str | None = None):
        encoded = base64.b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        return self.client.EncryptedRequest(
            protocol=2, app_id=app_id, payload=encoded,
            ts=int(time.time()), nonce=nonce or uuid.uuid4().hex,
        )

    def _verify_v2_response(self, response, endpoint: str, nonce: str):
        body = json.loads(response.body.decode("utf-8"))
        self.assertEqual(body["protocol"], 2)
        self.assertEqual(body["endpoint"], endpoint)
        self.assertEqual(body["request_nonce"], nonce)
        message = (
            f'v2|{body["app_id"]}|{endpoint}|{nonce}|{body["ts"]}|'
            f'{body["valid_until"]}|{body["payload"]}'
        )
        raw_key = bytes.fromhex(self.response_signing.response_public_key_hex())
        public_key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(raw_key[:32], "big"), int.from_bytes(raw_key[32:], "big"),
            ec.SECP256R1(),
        ).public_key()
        raw_sig = base64.b64decode(body["server_sig"], validate=True)
        der_sig = encode_dss_signature(
            int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big")
        )
        public_key.verify(der_sig, message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return json.loads(base64.b64decode(body["payload"], validate=True))

    async def test_login_validate_heartbeat_and_download(self):
        seeded = await self._seed_app()
        fake_request = _FakeRequest(headers={"User-Agent": "EnAuthTest/1.0"})

        login_req = self._encrypted_request(
            seeded["app_id"],
            seeded["secret"],
            {
                "version": "1.0.0",
                "license_key": seeded["license_key"],
                "hwid": "a" * 64,
            },
        )

        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            login_resp = await self.client.client_login.__wrapped__(
                request=fake_request,
                req=login_req,
                db=db,
            )

            login_payload = self._decrypt_response(login_resp, seeded["secret"])
            self.assertTrue(login_payload["success"])
            self.assertIn("token", login_payload)
            self.assertEqual(login_payload["license_expires_at"], "2099-12-31 23:59:59")
            self.assertIsInstance(login_payload["variables"], str)

            async with db.execute(
                "SELECT token, hwid, ip, expires_at FROM sessions WHERE token = ?",
                (self.client.hash_session_token(login_payload["token"]),),
            ) as cur:
                session = await cur.fetchone()
            self.assertIsNotNone(session)
            self.assertEqual(login_payload["expires_at"], session["expires_at"])
            self.assertNotEqual(session["token"], login_payload["token"])
            self.assertEqual(session["ip"], "127.0.0.1")

            validate_req = self._encrypted_request(
                seeded["app_id"],
                seeded["secret"],
                {"token": login_payload["token"], "hwid": "a" * 64},
            )
            validate_resp = await self.client.client_validate.__wrapped__(
                request=fake_request,
                req=validate_req,
                db=db,
            )
            validate_payload = self._decrypt_response(validate_resp, seeded["secret"])
            self.assertTrue(validate_payload["success"])
            self.assertEqual(validate_payload["expires_at"], session["expires_at"])

            heartbeat_req = self._encrypted_request(
                seeded["app_id"],
                seeded["secret"],
                {"token": login_payload["token"], "hwid": "a" * 64},
            )
            heartbeat_resp = await self.client.client_heartbeat.__wrapped__(
                request=fake_request,
                req=heartbeat_req,
                db=db,
            )
            heartbeat_payload = self._decrypt_response(heartbeat_resp, seeded["secret"])
            self.assertTrue(heartbeat_payload["success"])

            # Even an explicitly enabled legacy session cannot fetch private files.
            private_req = self._encrypted_request(
                seeded["app_id"], seeded["secret"],
                {"token": login_payload["token"], "hwid": "a" * 64, "name": "payload.bin"},
            )
            private_resp = await self.client.client_download.__wrapped__(fake_request, private_req, db)
            private = self._decrypt_response(private_resp, seeded["secret"])
            self.assertEqual(private["message"], "CLIENT_UPDATE_REQUIRED")
            self.assertNotIn("data", private)
            await db.execute("UPDATE app_files SET portal_visible=1 WHERE id=?", (seeded["file_id"],))
            await db.commit()

            download_req = self._encrypted_request(
                seeded["app_id"],
                seeded["secret"],
                {"token": login_payload["token"], "hwid": "a" * 64, "name": "payload.bin"},
            )
            download_resp = await self.client.client_download.__wrapped__(
                request=fake_request,
                req=download_req,
                db=db,
            )
            download_payload = self._decrypt_response(download_resp, seeded["secret"])
            self.assertTrue(download_payload["success"])
            self.assertEqual(download_payload["name"], "payload.bin")
            self.assertEqual(download_payload["encryption"], "AES-256-GCM-SESSION-v1")
            self.assertEqual(download_payload["sha256"], hashlib.sha256(b"hello world").hexdigest())
            download_secret = derive_session_download_secret(
                seeded["secret"], login_payload["token"], "a" * 64, seeded["file_id"]
            )
            self.assertEqual(decrypt_bytes(download_payload["data"], download_secret), b"hello world")

            wrong_session_secret = derive_session_download_secret(
                seeded["secret"], "different-session", "a" * 64, seeded["file_id"]
            )
            with self.assertRaises(ValueError):
                decrypt_bytes(download_payload["data"], wrong_session_secret)

    async def test_login_lazily_rotates_legacy_license_keys(self):
        seeded = await self._seed_app()
        names = (
            "LICENSE_LOOKUP_KEY_ID", "LICENSE_LOOKUP_KEY", "LICENSE_LOOKUP_PREVIOUS_KEYS",
            "LICENSE_ENCRYPTION_KEY_ID", "LICENSE_ENCRYPTION_KEY",
        )
        original = {name: os.environ.get(name) for name in names}
        try:
            os.environ["LICENSE_LOOKUP_KEY_ID"] = "lookup-v2"
            os.environ["LICENSE_LOOKUP_KEY"] = "L" * 32
            os.environ["LICENSE_LOOKUP_PREVIOUS_KEYS"] = json.dumps({
                "legacy-v1": os.environ["LICENSE_KEY_PEPPER"]
            })
            os.environ["LICENSE_ENCRYPTION_KEY_ID"] = "enc-v2"
            os.environ["LICENSE_ENCRYPTION_KEY"] = "E" * 32
            request = self._encrypted_request(seeded["app_id"], seeded["secret"], {
                "version": "1.0.0", "license_key": seeded["license_key"], "hwid": "e" * 64,
            })
            async with aiosqlite.connect(self.db_path) as db:
                db.row_factory = aiosqlite.Row
                response = await self.client.client_login.__wrapped__(_FakeRequest(), request, db)
                self.assertTrue(self._decrypt_response(response, seeded["secret"])["success"])
                async with db.execute(
                    "SELECT key_hash,key_hash_version,key_ciphertext FROM licenses WHERE id=?",
                    (seeded["license_id"],),
                ) as cur:
                    row = await cur.fetchone()
            self.assertEqual(row["key_hash_version"], "lookup-v2")
            self.assertEqual(row["key_hash"], license_lookup_hashes(seeded["license_key"])[0][1])
            self.assertTrue(row["key_ciphertext"].startswith("v2.enc-v2."))
        finally:
            for name, value in original.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    async def test_session_is_revoked_when_hwid_changes(self):
        seeded = await self._seed_app()
        fake_request = _FakeRequest(headers={"User-Agent": "EnAuthTest/1.0"})

        login_req = self._encrypted_request(
            seeded["app_id"], seeded["secret"],
            {"version": "1.0.0", "license_key": seeded["license_key"], "hwid": "a" * 64},
        )
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            login_resp = await self.client.client_login.__wrapped__(fake_request, login_req, db)
            token = self._decrypt_response(login_resp, seeded["secret"])["token"]

            validate_req = self._encrypted_request(
                seeded["app_id"], seeded["secret"],
                {"token": token, "hwid": "b" * 64},
            )
            validate_resp = await self.client.client_validate.__wrapped__(fake_request, validate_req, db)
            validate_payload = self._decrypt_response(validate_resp, seeded["secret"])
            self.assertFalse(validate_payload["success"])
            self.assertEqual(validate_payload["message"], "SESSION_IDENTITY_MISMATCH")

            async with db.execute(
                "SELECT COUNT(*) FROM sessions WHERE token=?",
                (self.client.hash_session_token(token),),
            ) as cur:
                self.assertEqual((await cur.fetchone())[0], 0)

    async def test_session_cannot_cross_application_boundary(self):
        seeded = await self._seed_app()
        fake_request = _FakeRequest(headers={"User-Agent": "EnAuthTest/1.0"})
        other_secret = "b" * 64

        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute(
                "INSERT INTO applications (id, name, secret_key, version) VALUES (?, ?, ?, ?)",
                ("app-2", "Other App", other_secret, "1.0.0"),
            )
            await db.commit()

            login_req = self._encrypted_request(
                seeded["app_id"], seeded["secret"],
                {"version": "1.0.0", "license_key": seeded["license_key"], "hwid": "a" * 64},
            )
            login_resp = await self.client.client_login.__wrapped__(fake_request, login_req, db)
            token = self._decrypt_response(login_resp, seeded["secret"])["token"]

            cross_app_req = self._encrypted_request(
                "app-2", other_secret, {"token": token, "hwid": "a" * 64},
            )
            response = await self.client.client_validate.__wrapped__(fake_request, cross_app_req, db)
            payload = self._decrypt_response(response, other_secret)
            self.assertFalse(payload["success"])
            self.assertEqual(payload["message"], "SESSION_EXPIRED")

    async def test_protected_request_rechecks_license_status(self):
        seeded = await self._seed_app()
        fake_request = _FakeRequest(headers={"User-Agent": "EnAuthTest/1.0"})

        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            login_req = self._encrypted_request(
                seeded["app_id"], seeded["secret"],
                {"version": "1.0.0", "license_key": seeded["license_key"], "hwid": "a" * 64},
            )
            login_resp = await self.client.client_login.__wrapped__(fake_request, login_req, db)
            token = self._decrypt_response(login_resp, seeded["secret"])["token"]
            await db.execute("UPDATE licenses SET status='banned' WHERE id=?", (seeded["license_id"],))
            await db.commit()

            validate_req = self._encrypted_request(
                seeded["app_id"], seeded["secret"], {"token": token, "hwid": "a" * 64},
            )
            response = await self.client.client_validate.__wrapped__(fake_request, validate_req, db)
            payload = self._decrypt_response(response, seeded["secret"])
            self.assertFalse(payload["success"])
            self.assertEqual(payload["message"], "BANNED_KEY")
            async with db.execute(
                "SELECT COUNT(*) FROM sessions WHERE token=?",
                (self.client.hash_session_token(token),),
            ) as cur:
                self.assertEqual((await cur.fetchone())[0], 0)

    async def test_invalid_signature_does_not_consume_nonce(self):
        seeded = await self._seed_app()
        req = self._encrypted_request(seeded["app_id"], seeded["secret"], {"version": "1.0.0"})
        req.sig = "0" * 64

        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            with self.assertRaises(Exception):
                await self.client.parse_request(req, db)
            async with db.execute("SELECT COUNT(*) FROM request_nonces") as cur:
                self.assertEqual((await cur.fetchone())[0], 0)

    async def test_concurrent_activation_cannot_overallocate_hwid_seats(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as setup_db:
            await setup_db.execute(
                "UPDATE licenses SET max_hwids=1 WHERE id=?", (seeded["license_id"],)
            )
            await setup_db.commit()

        ready = asyncio.Event()
        arrived = 0
        arrival_lock = asyncio.Lock()

        async def activate(hwid: str):
            nonlocal arrived
            async with aiosqlite.connect(self.db_path) as db:
                db.row_factory = aiosqlite.Row
                async with arrival_lock:
                    arrived += 1
                    if arrived == 2:
                        ready.set()
                await ready.wait()
                req = self._v2_request(seeded["app_id"], {
                    "version": "1.0.0", "license_key": seeded["license_key"],
                    "hwid": hwid, "sdk_version": "2.3.0",
                })
                response = await self.client.client_login.__wrapped__(
                    _FakeRequest(path="/api/client/login"), req, db,
                )
                return self._verify_v2_response(response, "/api/client/login", req.nonce)

        results = await asyncio.gather(activate("a" * 64), activate("b" * 64))
        self.assertEqual(sum(bool(item["success"]) for item in results), 1)
        self.assertEqual(
            [item["message"] for item in results if not item["success"]], ["MAX_HWIDS"]
        )
        async with aiosqlite.connect(self.db_path) as verify_db:
            async with verify_db.execute(
                "SELECT COUNT(*) FROM hwids WHERE license_id=?", (seeded["license_id"],)
            ) as cur:
                self.assertEqual((await cur.fetchone())[0], 1)
            async with verify_db.execute(
                "SELECT COUNT(*) FROM sessions WHERE license_id=?", (seeded["license_id"],)
            ) as cur:
                self.assertEqual((await cur.fetchone())[0], 1)

    async def test_expired_license_never_allocates_seat_or_session(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as setup_db:
            await setup_db.execute(
                "UPDATE licenses SET max_hwids=1,expires_at='2000-01-01 00:00:00' WHERE id=?",
                (seeded["license_id"],),
            )
            await setup_db.commit()

        async def attempt(hwid: str):
            async with aiosqlite.connect(self.db_path) as db:
                db.row_factory = aiosqlite.Row
                req = self._v2_request(seeded["app_id"], {
                    "version": "1.0.0", "license_key": seeded["license_key"],
                    "hwid": hwid, "sdk_version": "2.3.0",
                })
                response = await self.client.client_login.__wrapped__(
                    _FakeRequest(path="/api/client/login"), req, db,
                )
                return self._verify_v2_response(response, "/api/client/login", req.nonce)

        results = await asyncio.gather(attempt("c" * 64), attempt("d" * 64))
        self.assertEqual([item["message"] for item in results], ["EXPIRED_KEY", "EXPIRED_KEY"])
        async with aiosqlite.connect(self.db_path) as verify_db:
            for table in ("hwids", "sessions"):
                async with verify_db.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE license_id=?", (seeded["license_id"],)
                ) as cur:
                    self.assertEqual((await cur.fetchone())[0], 0)

    async def test_duplicate_nonce_is_atomic_across_connections(self):
        nonce = uuid.uuid4().hex
        now = time.time()
        ready = asyncio.Event()
        arrived = 0
        arrival_lock = asyncio.Lock()

        async def consume():
            nonlocal arrived
            async with aiosqlite.connect(self.db_path) as db:
                db.row_factory = aiosqlite.Row
                async with arrival_lock:
                    arrived += 1
                    if arrived == 2:
                        ready.set()
                await ready.wait()
                return await self.client._check_and_store_nonce(db, nonce, now)

        outcomes = await asyncio.gather(consume(), consume())
        self.assertEqual(sorted(outcomes), [False, True])
        async with aiosqlite.connect(self.db_path) as db:
            async with db.execute("SELECT COUNT(*) FROM request_nonces") as cur:
                self.assertEqual((await cur.fetchone())[0], 1)

    async def test_replay_survives_module_reload_and_expired_timestamp_is_not_stored(self):
        seeded = await self._seed_app()
        request = self._v2_request(seeded["app_id"], {"version": "1.0.0"})
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await self.client.parse_request(request, db, "/api/client/init")
            await db.rollback()

        sys.modules.pop("routes.client", None)
        restarted_client = importlib.import_module("routes.client")
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            with self.assertRaises(HTTPException) as replay:
                await restarted_client.parse_request(request, db, "/api/client/init")
            self.assertEqual(replay.exception.detail, "REPLAY_ATTACK")

            stale = self._v2_request(seeded["app_id"], {"version": "1.0.0"})
            stale.ts = int(time.time()) - restarted_client.TIMESTAMP_TOLERANCE - 1
            with self.assertRaises(HTTPException) as expired:
                await restarted_client.parse_request(stale, db, "/api/client/init")
            self.assertEqual(expired.exception.detail, "REPLAY_ATTACK")
            stale_hash = hashlib.sha256(stale.nonce.encode("utf-8")).hexdigest()
            async with db.execute(
                "SELECT COUNT(*) FROM request_nonces WHERE nonce_hash=?", (stale_hash,)
            ) as cur:
                self.assertEqual((await cur.fetchone())[0], 0)

    async def test_paused_product_does_not_block_an_online_product(self):
        seeded = await self._seed_app()
        fake_request = _FakeRequest(headers={"User-Agent": "EnAuthTest/1.0"})
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute(
                "INSERT INTO products(id, app_id, name, level, is_paused) VALUES(?,?,?,?,?)",
                ("product-1", seeded["app_id"], "Product One", "one", 1),
            )
            await db.execute(
                "INSERT INTO products(id, app_id, name, level, is_paused) VALUES(?,?,?,?,?)",
                ("product-2", seeded["app_id"], "Product Two", "two", 0),
            )
            for product_id in ("product-1", "product-2"):
                await db.execute(
                    "INSERT INTO license_products(id, license_id, product_id, expires_at) VALUES(?,?,?,?)",
                    (f"ent-{product_id}", seeded["license_id"], product_id, "2099-12-31 23:59:59"),
                )
            await db.commit()

            paused_req = self._encrypted_request(
                seeded["app_id"], seeded["secret"],
                {"license_key": seeded["license_key"], "hwid": "b" * 64, "level": "one"},
            )
            paused_resp = await self.client.client_login.__wrapped__(fake_request, paused_req, db)
            self.assertEqual(self._decrypt_response(paused_resp, seeded["secret"])["message"], "PRODUCT_PAUSED")

            online_req = self._encrypted_request(
                seeded["app_id"], seeded["secret"],
                {"license_key": seeded["license_key"], "hwid": "b" * 64, "level": "two"},
            )
            online_resp = await self.client.client_login.__wrapped__(fake_request, online_req, db)
            self.assertTrue(self._decrypt_response(online_resp, seeded["secret"])["success"])

    async def test_paused_entitlement_blocks_only_that_license_product(self):
        seeded = await self._seed_app()
        fake_request = _FakeRequest(headers={"User-Agent": "EnAuthTest/1.0"})
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute("INSERT INTO products(id,app_id,name,level) VALUES(?,?,?,?)",
                             ("product-1", seeded["app_id"], "Product", "one"))
            await db.execute(
                """INSERT INTO license_products(id,license_id,product_id,expires_at,is_paused)
                   VALUES(?,?,?,?,1)""",
                ("ent-1", seeded["license_id"], "product-1", "2099-12-31 23:59:59"),
            )
            await db.commit()
            req = self._encrypted_request(seeded["app_id"], seeded["secret"], {
                "license_key": seeded["license_key"], "hwid": "c" * 64, "level": "one"
            })
            response = await self.client.client_login.__wrapped__(fake_request, req, db)
            self.assertEqual(self._decrypt_response(response, seeded["secret"])["message"], "ENTITLEMENT_PAUSED")

    async def test_login_returns_license_expiry_independently_of_product_and_session(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute("INSERT INTO products(id,app_id,name,level) VALUES('pro',?,'Pro','pro')",
                             (seeded["app_id"],))
            await db.execute(
                """INSERT INTO license_products(id,license_id,product_id,expires_at)
                   VALUES('ent',?,'pro','2099-06-01 00:00:00')""", (seeded["license_id"],)
            )
            for expiry, expected in (("2099-01-23 16:22:31", "2099-01-23 16:22:31"), (None, "lifetime")):
                with self.subTest(expiry=expiry):
                    await db.execute("UPDATE licenses SET expires_at=? WHERE id=?",
                                     (expiry, seeded["license_id"]))
                    await db.commit()
                    login = await self._login_v2(db, seeded, product_id="pro")
                    self.assertTrue(login["success"])
                    self.assertEqual(login["license_expires_at"], expected)
                    session = await self.client.get_app_session(db, login["token"], seeded["app_id"])
                    self.assertEqual(login["expires_at"], session["expires_at"])

    async def test_protocol_v2_login_validate_and_download_without_app_secret(self):
        seeded = await self._seed_app()
        login_path = "/api/client/login"
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            login_req = self._v2_request(seeded["app_id"], {
                "version": "1.0.0", "license_key": seeded["license_key"], "hwid": "d" * 64,
                "sdk_version": "2.2.0",
            })
            login_resp = await self.client.client_login.__wrapped__(
                _FakeRequest(path=login_path), login_req, db
            )
            login = self._verify_v2_response(login_resp, login_path, login_req.nonce)
            self.assertTrue(login["success"])

            validate_path = "/api/client/validate"
            validate_req = self._v2_request(seeded["app_id"], {
                "token": login["token"], "hwid": "d" * 64,
            })
            validate_resp = await self.client.client_validate.__wrapped__(
                _FakeRequest(path=validate_path), validate_req, db
            )
            validated = self._verify_v2_response(validate_resp, validate_path, validate_req.nonce)
            self.assertTrue(validated["success"])
            self.assertNotEqual(validated["token"], login["token"])
            self.assertIsNone(await self.client.get_app_session(db, login["token"], seeded["app_id"]))

            download_path = "/api/client/download"
            ticket_path = "/api/client/download-ticket"
            ticket_req = self._v2_request(seeded["app_id"], {
                "token": validated["token"], "hwid": "d" * 64, "name": "payload.bin",
            })
            ticket_resp = await self.client.client_download_ticket.__wrapped__(
                _FakeRequest(path=ticket_path), ticket_req, db
            )
            ticket = self._verify_v2_response(ticket_resp, ticket_path, ticket_req.nonce)
            self.assertTrue(ticket["success"])
            substituted_req = self._v2_request(seeded["app_id"], {
                "token": ticket["token"], "hwid": "d" * 64, "name": "other.bin",
                "ticket": ticket["ticket"],
            })
            substituted_resp = await self.client.client_download.__wrapped__(
                _FakeRequest(path=download_path), substituted_req, db
            )
            substituted = self._verify_v2_response(
                substituted_resp, download_path, substituted_req.nonce
            )
            self.assertEqual(substituted["message"], "INVALID_DOWNLOAD_TICKET")
            download_req = self._v2_request(seeded["app_id"], {
                "token": ticket["token"], "hwid": "d" * 64, "name": "payload.bin",
                "ticket": ticket["ticket"],
            })
            download_resp = await self.client.client_download.__wrapped__(
                _FakeRequest(path=download_path), download_req, db
            )
            download = self._verify_v2_response(download_resp, download_path, download_req.nonce)
            self.assertEqual(download["encryption"], "AES-256-GCM-TICKET-v2")
            download_secret = derive_ticket_download_secret(
                ticket["ticket"], ticket["token"], "d" * 64, seeded["file_id"]
            )
            self.assertEqual(decrypt_bytes(download["data"], download_secret), b"hello world")
            self.assertNotEqual(download["token"], validated["token"])

            replay_req = self._v2_request(seeded["app_id"], {
                "token": download["token"], "hwid": "d" * 64, "name": "payload.bin",
                "ticket": ticket["ticket"],
            })
            replay_resp = await self.client.client_download.__wrapped__(
                _FakeRequest(path=download_path), replay_req, db
            )
            replay = self._verify_v2_response(replay_resp, download_path, replay_req.nonce)
            self.assertEqual(replay["message"], "INVALID_DOWNLOAD_TICKET")

    async def test_attributable_download_misuse_warns_then_bans(self):
        seeded = await self._seed_app()
        hwid = "e" * 64
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute(
                "UPDATE applications SET download_violation_action='warn_ban', download_violation_limit=2 WHERE id=?",
                (seeded["app_id"],),
            )
            await db.commit()
            login_path = "/api/client/login"
            login_req = self._v2_request(seeded["app_id"], {
                "version": "1.0.0", "license_key": seeded["license_key"],
                "hwid": hwid, "sdk_version": "2.2.0",
            })
            login_resp = await self.client.client_login.__wrapped__(
                _FakeRequest(path=login_path), login_req, db
            )
            login = self._verify_v2_response(login_resp, login_path, login_req.nonce)

            for expected_action, remaining in (("warning", 1), ("license_banned", 0)):
                req = self._v2_request(seeded["app_id"], {
                    "token": login["token"], "hwid": hwid, "name": "payload.bin",
                    "ticket": "invalid-ticket-value",
                })
                response = await self.client.client_download.__wrapped__(
                    _FakeRequest(path="/api/client/download"), req, db
                )
                payload = self._verify_v2_response(response, "/api/client/download", req.nonce)
                self.assertEqual(payload["security_action"], expected_action)
                self.assertEqual(payload["warnings_remaining"], remaining)

            async with db.execute("SELECT status FROM licenses WHERE id=?", (seeded["license_id"],)) as cur:
                self.assertEqual((await cur.fetchone())["status"], "banned")

    async def test_sdk_23_upgrades_legacy_hwid_without_consuming_a_slot(self):
        seeded = await self._seed_app()
        legacy_hwid, stronger_hwid = "1" * 64, "2" * 64
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute("UPDATE licenses SET max_hwids=1 WHERE id=?", (seeded["license_id"],))
            await db.execute("INSERT INTO hwids(license_id,hwid_hash) VALUES(?,?)", (seeded["license_id"], legacy_hwid))
            await db.commit()
            req = self._v2_request(seeded["app_id"], {
                "version": "1.0.0", "license_key": seeded["license_key"], "hwid": stronger_hwid,
                "legacy_hwid": legacy_hwid, "sdk_version": "2.3.0",
            })
            response = await self.client.client_login.__wrapped__(
                _FakeRequest(path="/api/client/login"), req, db
            )
            payload = self._verify_v2_response(response, "/api/client/login", req.nonce)
            self.assertTrue(payload["success"])
            async with db.execute("SELECT hwid_hash FROM hwids WHERE license_id=?", (seeded["license_id"],)) as cur:
                hashes = [row["hwid_hash"] for row in await cur.fetchall()]
            self.assertEqual(hashes, [stronger_hwid])

    async def test_product_version_policy_blocks_compromised_client(self):
        seeded = await self._seed_app()
        path = "/api/client/login"
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute(
                """INSERT INTO products
                   (id,app_id,name,level,required_client_version,blocked_client_versions)
                   VALUES(?,?,?,?,?,?)""",
                ("product-v", seeded["app_id"], "Protected", "protected", "2.0.0", '["1.0.0"]'),
            )
            await db.execute(
                "INSERT INTO license_products(id,license_id,product_id,expires_at) VALUES(?,?,?,?)",
                ("ent-v", seeded["license_id"], "product-v", "2099-12-31 23:59:59"),
            )
            await db.commit()
            req = self._v2_request(seeded["app_id"], {
                "version": "1.0.0", "license_key": seeded["license_key"],
                "hwid": "f" * 64, "product_id": "product-v",
            })
            response = await self.client.client_login.__wrapped__(_FakeRequest(path=path), req, db)
            payload = self._verify_v2_response(response, path, req.nonce)
            self.assertEqual(payload["message"], "OUTDATED_VERSION")
            self.assertEqual(payload["required_version"], "2.0.0")

    async def test_protocol_v2_replay_and_fake_license_are_rejected(self):
        seeded = await self._seed_app()
        path = "/api/client/login"
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            fake_req = self._v2_request(seeded["app_id"], {
                "version": "1.0.0", "license_key": "FAKE-KEY", "hwid": "e" * 64,
            })
            fake_resp = await self.client.client_login.__wrapped__(_FakeRequest(path=path), fake_req, db)
            self.assertEqual(
                self._verify_v2_response(fake_resp, path, fake_req.nonce)["message"], "INVALID_KEY"
            )
            with self.assertRaises(Exception) as replay:
                await self.client.parse_request(fake_req, db, path)
            self.assertIn("REPLAY_ATTACK", str(replay.exception))

    async def test_protocol_v2_response_tampering_breaks_signature(self):
        seeded = await self._seed_app()
        path = "/api/client/init"
        req = self._v2_request(seeded["app_id"], {"version": "1.0.0"})
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            response = await self.client.client_init.__wrapped__(_FakeRequest(path=path), req, db)
        body = json.loads(response.body.decode("utf-8"))
        decoded = json.loads(base64.b64decode(body["payload"]))
        decoded["success"] = not decoded["success"]
        body["payload"] = base64.b64encode(
            json.dumps(decoded, separators=(",", ":")).encode()
        ).decode()
        response.body = json.dumps(body).encode()
        with self.assertRaises(InvalidSignature):
            self._verify_v2_response(response, path, req.nonce)

    async def test_legacy_protocol_can_be_disabled_after_migration(self):
        seeded = await self._seed_app()
        req = self._encrypted_request(
            seeded["app_id"], seeded["secret"], {"version": "1.0.0"}
        )
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            previous = self.client.ALLOW_LEGACY_PROTOCOL
            self.client.ALLOW_LEGACY_PROTOCOL = False
            try:
                with self.assertRaises(Exception) as rejected:
                    await self.client.parse_request(req, db, "/api/client/init")
                self.assertIn("CLIENT_UPDATE_REQUIRED", str(rejected.exception))
            finally:
                self.client.ALLOW_LEGACY_PROTOCOL = previous

    async def _call_v2(self, db, seeded, endpoint, payload):
        path = f"/api/client/{endpoint.replace('_', '-')}"
        req = self._v2_request(seeded["app_id"], payload)
        response = await getattr(self.client, f"client_{endpoint}").__wrapped__(
            _FakeRequest(path=path), req, db
        )
        return self._verify_v2_response(response, path, req.nonce)

    async def _login_v2(self, db, seeded, **extra):
        return await self._call_v2(db, seeded, "login", {
            "version": "1.0.0", "license_key": seeded["license_key"], "hwid": "d" * 64,
            "sdk_version": "2.7.1",
            **extra,
        })

    async def _ticket_v2(self, db, seeded, token):
        return await self._call_v2(db, seeded, "download_ticket", {
            "token": token, "hwid": "d" * 64, "name": "payload.bin",
        })

    async def _download_v2(self, db, seeded, ticket):
        return await self._call_v2(db, seeded, "download", {
            "token": ticket["token"], "hwid": "d" * 64, "name": "payload.bin",
            "ticket": ticket["ticket"],
        })

    async def test_private_file_works_through_sdk_only_for_selected_product(self):
        admin = importlib.import_module("routes.admin")
        seeded = await self._seed_app()
        lic = {"id": seeded["license_id"], "app_id": seeded["app_id"]}
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute("INSERT INTO products(id,app_id,name,level) VALUES('pro',?,'Pro','pro')",
                             (seeded["app_id"],))
            await db.execute("INSERT INTO license_products(id,license_id,product_id) VALUES('ent',?,'pro')",
                             (lic["id"],))
            await db.execute("UPDATE app_files SET portal_visible=1, is_secret=1, product_id='pro'")
            await db.execute("INSERT INTO variables(id,name,value,is_secret) VALUES('v','mode','demo',0)")
            await db.commit()
            self.assertEqual(len(await admin.portal_list_files(lic=lic, db=db)), 1)
            await admin.update_file_visibility(
                seeded["file_id"], admin.FileVisibilityBody(portal_visible=False),
                user={"role": "owner"}, db=db,
            )
            unscoped = await self._login_v2(db, seeded)
            denied = await self._ticket_v2(db, seeded, unscoped["token"])
            self.assertEqual(denied["message"], "PRODUCT_NOT_AUTHORIZED")
            self.assertNotIn("ticket", denied)

            login = await self._login_v2(db, seeded, product_id="pro")
            self.assertEqual(login["variables"], {"mode": "demo"})
            missing_update = await self._call_v2(db, seeded, "download_ticket", {
                "token": login["token"], "hwid": "d" * 64, "name": "loader.exe",
            })
            self.assertEqual(missing_update["message"], "FILE_NOT_FOUND")
            ticket = await self._ticket_v2(db, seeded, login["token"])
            self.assertTrue(ticket["success"])
            download = await self._download_v2(db, seeded, ticket)
            self.assertEqual(download["encryption"], "AES-256-GCM-TICKET-v2")
            secret = derive_ticket_download_secret(
                ticket["ticket"], ticket["token"], "d" * 64, seeded["file_id"]
            )
            self.assertEqual(decrypt_bytes(download["data"], secret), b"hello world")
            self.assertEqual(await admin.portal_list_files(lic=lic, db=db), [])
            with self.assertRaises(HTTPException) as hidden:
                await admin.portal_download_file(seeded["file_id"], lic=lic, db=db)
            self.assertEqual(hidden.exception.status_code, 404)
            history = await admin.portal_history(lic=lic, db=db)
            self.assertEqual([item["type"] for item in history], ["entitlement"])
            async with db.execute("SELECT source FROM file_download_events") as cur:
                self.assertEqual([row["source"] for row in await cur.fetchall()], ["sdk"])

            ticket = await self._ticket_v2(db, seeded, download["token"])
            await db.execute("UPDATE products SET is_active=0 WHERE id='pro'")
            await db.commit()
            revoked = await self._download_v2(db, seeded, ticket)
            self.assertEqual(revoked["message"], "LEVEL_NOT_ALLOWED")
            self.assertNotIn("data", revoked)

    async def test_private_file_rejects_legacy_ticket_envelope_even_after_visibility_change(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            login = await self._login_v2(db, seeded, sdk_version="2.1.0")
            denied = await self._ticket_v2(db, seeded, login["token"])
            self.assertEqual(denied["message"], "SDK_UPDATE_REQUIRED")
            self.assertNotIn("ticket", denied)
            await db.execute("UPDATE app_files SET portal_visible=1")
            await db.commit()
            ticket = await self._ticket_v2(db, seeded, login["token"])
            self.assertTrue(ticket["success"])
            await db.execute("UPDATE app_files SET portal_visible=0")
            await db.commit()
            denied = await self._download_v2(db, seeded, ticket)
            self.assertEqual(denied["message"], "SDK_UPDATE_REQUIRED")
            self.assertNotIn("data", denied)

    async def test_v2_session_cannot_downgrade_to_legacy_download(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            login = await self._login_v2(db, seeded)
            req = self._encrypted_request(seeded["app_id"], seeded["secret"], {
                "token": login["token"], "hwid": "d" * 64, "name": "payload.bin",
            })
            response = await self.client.client_download.__wrapped__(_FakeRequest(), req, db)
            payload = self._decrypt_response(response, seeded["secret"])
            self.assertFalse(payload["success"])
            self.assertNotIn("data", payload)

    async def test_download_ticket_rechecks_file_access_window_and_limits(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute("INSERT INTO products(id,app_id,name,level) VALUES(?,?,?,?)",
                             ("private-product", seeded["app_id"], "Private", "private"))
            await db.commit()
            cases = (
                ("UPDATE download_tickets SET expires_at='2000-01-01 00:00:00'", (), "INVALID_DOWNLOAD_TICKET"),
                ("UPDATE app_files SET available_until='2000-01-01 00:00:00'", (), "FILE_NOT_FOUND"),
                ("UPDATE app_files SET available_from='2099-01-01 00:00:00'", (), "FILE_NOT_FOUND"),
                ("INSERT INTO app_file_products(file_id,product_id) VALUES(?,?)",
                 (seeded["file_id"], "private-product"), "PRODUCT_NOT_AUTHORIZED"),
                ("UPDATE app_files SET product_id='private-product'", (), "PRODUCT_NOT_AUTHORIZED"),
                ("UPDATE app_files SET download_limit=1", (), "DOWNLOAD_LIMIT_REACHED"),
            )
            for sql, params, expected in cases:
                with self.subTest(sql=sql):
                    await db.execute("UPDATE app_files SET available_from=NULL,available_until=NULL,product_id=NULL,download_limit=NULL")
                    await db.execute("DELETE FROM app_file_products")
                    await db.execute("DELETE FROM file_download_events")
                    await db.commit()
                    login = await self._login_v2(db, seeded)
                    ticket = await self._ticket_v2(db, seeded, login["token"])
                    self.assertTrue(ticket["success"])
                    await db.execute(sql, params)
                    if expected == "DOWNLOAD_LIMIT_REACHED":
                        await db.execute(
                            "INSERT INTO file_download_events(file_id,license_id,source) VALUES(?,?,?)",
                            (seeded["file_id"], seeded["license_id"], "portal"),
                        )
                    await db.commit()
                    download = await self._download_v2(db, seeded, ticket)
                    self.assertFalse(download["success"])
                    self.assertEqual(download["message"], expected)
                    await db.rollback()

    async def test_download_ticket_rejects_changed_build_or_content(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            for sql in (
                "UPDATE app_files SET release_version='2.0.0'",
                "UPDATE app_files SET content=X'6576696c'",
            ):
                with self.subTest(sql=sql):
                    await db.execute("UPDATE app_files SET release_version='1.0.0',content=?,file_sha256=NULL", (b"hello world",))
                    await db.commit()
                    login = await self._login_v2(db, seeded)
                    ticket = await self._ticket_v2(db, seeded, login["token"])
                    await db.execute(sql)
                    await db.commit()
                    download = await self._download_v2(db, seeded, ticket)
                    self.assertFalse(download["success"])
                    self.assertNotIn("data", download)
                    await db.rollback()

    async def test_protected_routes_enforce_hwid_bans(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            login = await self._login_v2(db, seeded)
            await db.execute("INSERT INTO banned_hwids(hwid,app_id,reason) VALUES(?,?,?)",
                             ("d" * 64, seeded["app_id"], "Compromised"))
            await db.commit()
            response = await self._call_v2(db, seeded, "validate", {
                "token": login["token"], "hwid": "d" * 64,
            })
            self.assertEqual(response["message"], "BANNED_HWID")

    async def test_existing_session_rechecks_product_version_policy(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute("INSERT INTO products(id,app_id,name,level) VALUES(?,?,?,?)",
                             ("product-policy", seeded["app_id"], "Policy", "policy"))
            await db.execute("INSERT INTO license_products(id,license_id,product_id) VALUES(?,?,?)",
                             ("ent-policy", seeded["license_id"], "product-policy"))
            await db.commit()
            for field, value in (("version_kill_switch", 1), ("blocked_client_versions", '["1.0.0"]'),
                                 ("required_client_version", "2.0.0")):
                with self.subTest(field=field):
                    await db.execute("UPDATE products SET version_kill_switch=0,blocked_client_versions='[]',required_client_version=NULL")
                    await db.commit()
                    login = await self._login_v2(db, seeded, product_id="product-policy")
                    self.assertTrue(login["success"])
                    await db.execute(f"UPDATE products SET {field}=?", (value,))
                    await db.commit()
                    response = await self._call_v2(db, seeded, "validate", {
                        "token": login["token"], "hwid": "d" * 64,
                    })
                    self.assertEqual(response["message"], "OUTDATED_VERSION")

    async def test_concurrent_ticket_use_returns_bytes_only_once(self):
        seeded = await self._seed_app()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            login = await self._login_v2(db, seeded)
            ticket = await self._ticket_v2(db, seeded, login["token"])

        async def consume():
            async with aiosqlite.connect(self.db_path) as db:
                db.row_factory = aiosqlite.Row
                return await self._download_v2(db, seeded, ticket)

        results = await asyncio.gather(consume(), consume())
        self.assertEqual(sum(bool(result["success"]) for result in results), 1)
        self.assertEqual(sum("data" in result for result in results), 1)
        async with aiosqlite.connect(self.db_path) as db:
            async with db.execute("SELECT COUNT(*) FROM file_download_events") as cur:
                self.assertEqual((await cur.fetchone())[0], 1)


if __name__ == "__main__":
    unittest.main()
