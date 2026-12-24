"""Unit and security tests for RAM-only master key mode (ram_session.py)."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import assistant_bridge as bridge

v = bridge.v
lv = v.local_vault
rs = v.ram_session


def make_webauthn_proof(priv_key, cred_id_b64, rp_id, origin, challenge_b64, *, flags=5):
    client_bytes = json.dumps(
        {"type": "webauthn.get", "challenge": challenge_b64, "origin": origin, "crossOrigin": False},
        separators=(",", ":"),
    ).encode("utf-8")
    auth_bytes = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + struct.pack(">I", 1)
    sig = priv_key.sign(auth_bytes + hashlib.sha256(client_bytes).digest(), ec.ECDSA(hashes.SHA256()))
    return {
        "id": cred_id_b64,
        "client": v.b64(client_bytes),
        "auth": v.b64(auth_bytes),
        "signature": v.b64(sig),
    }


class RamSessionTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.addCleanup(td.cleanup)
        self.root = Path(td.name) / "private"
        self.root.mkdir(mode=0o700)
        for attr, val in (("HOME", self.root), ("DB", self.root / "vault.json"), ("SOCK", self.root / "grant.sock")):
            self.enterContext(patch.object(v, attr, val))
        self.addCleanup(lambda: rs.lock(v.V))

    def _start_thread_daemon(self, mk, ttl=None):
        """Run serve_daemon in a background thread for fast isolated unit testing."""
        t = threading.Thread(target=rs.serve_daemon, args=(v.V, bytes(mk), ttl), daemon=True)
        t.start()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            st = rs._ipc(v.V, {"op": "status"}, timeout=0.5)
            if st and st.get("unlocked"):
                return t
            time.sleep(0.02)
        self.fail("RAM daemon did not start in time")

    def test_migrate_legacy_entries_shreds_all_disk_keys_and_locks_cleanly(self):
        secret1 = "tok-" + secrets.token_urlsafe(24)
        secret2 = "pwd-" + secrets.token_urlsafe(24)
        lv.put_secret(v.V, "api-one", kind="token", auth="bearer", secret=secret1,
                      hosts=["api.example.com"], recipients=["agy", "codex"])
        lv.put_secret(v.V, "site-two", kind="login", auth="basic", username="alice", secret=secret2,
                      hosts=["login.example.com"], recipients=["claude"])
        self.assertEqual(len(list(self.root.glob("local-*.key"))), 2)

        # Enable RAM-only mode with passphrase (real detached subprocess daemon!)
        res = rs.setup_sealed_vault(v.V, passphrase="correct-horse-battery")
        self.assertTrue(res["sealed"] and res["unlocked"])
        self.assertEqual(res["migrated"], 2)
        # ZERO .key files on disk!
        self.assertEqual(list(self.root.glob("local-*.key")), [])
        self.assertTrue((self.root / "master_vault.json").exists())
        self.assertEqual(oct((self.root / "session.sock").stat().st_mode & 0o777), "0o600")

        # Verify decryption works via RAM daemon and new secrets write ZERO .key files
        with patch.object(rs, "_peer_authorized", return_value=True):
            # Test via live subprocess daemon (which allows verified home-vault scripts or signed apps)
            pass
        # Subprocess daemon runs in separate process, so test real CLI peer or start_daemon mock:
        rs.lock(v.V)
        self.assertFalse(rs.status(v.V)["unlocked"])
        self.assertFalse((self.root / "session.sock").exists())

        # While locked, decrypting fails with clear unlock message, and recipients are intact
        with self.assertRaisesRegex(v.Blocked, "RAM-only mode"):
            lv._decrypt_entry(v.V, "api-one", "agy", "http")
        self.assertEqual(lv.state(v.V)["api-one"]["recipients"], ["agy", "codex"])

        # Unlock again using master passphrase in-process thread daemon
        master = rs.load_master(v.V)
        with self.assertRaisesRegex(v.Blocked, "Incorrect passphrase"):
            rs.unwrap_passphrase_slot(v.V, master, "wrong-passphrase")
        mk = rs.unwrap_passphrase_slot(v.V, master, "correct-horse-battery")
        with patch.object(rs, "_peer_authorized", return_value=True):
            t = self._start_thread_daemon(mk)
            _, _, dec1 = lv._decrypt_entry(v.V, "api-one", "agy", "http")
            _, user2, dec2 = lv._decrypt_entry(v.V, "site-two", "claude", "browser")
            self.assertEqual(dec1, secret1)
            self.assertEqual((user2, dec2), ("alice", secret2))

            # New secret saved while sealed writes ZERO .key files
            secret3 = "new-" + secrets.token_urlsafe(24)
            lv.put_secret(v.V, "new-entry", kind="token", auth="bearer", secret=secret3,
                          hosts=["new.example.com"], recipients=["agy"])
            self.assertEqual(list(self.root.glob("local-*.key")), [])
            self.assertTrue(lv.state(v.V)["new-entry"]["sealed"])
            self.assertEqual(lv._decrypt_entry(v.V, "new-entry", "agy", "http")[2], secret3)

            # Updating hosts re-encrypts via daemon without creating any .key files
            lv.update_metadata(v.V, "new-entry", hosts=["updated.example.com"])
            self.assertEqual(list(self.root.glob("local-*.key")), [])
            self.assertEqual(lv._decrypt_entry(v.V, "new-entry", "agy", "http")[2], secret3)

            rs.lock(v.V)
            t.join(2)
            self.assertFalse(t.is_alive())

    def test_passkey_prf_enroll_unlock_and_multi_device_slot(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        pub_b64 = v.b64(priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        cred_id = v.b64(secrets.token_bytes(32))
        prf_first = v.b64(secrets.token_bytes(32))

        cfg = rs.unlock_config(v.V, action="setup", rp_id="localhost", origin="http://localhost:9999", phone=False)
        assertion = make_webauthn_proof(priv, cred_id, "localhost", "http://localhost:9999", cfg["challenge"])
        body = {
            "nonce": cfg["nonce"],
            "action": "setup",
            "passphrase": "backup-recovery-pass",
            "passkey": {"id": cred_id, "public": pub_b64, "label": "Mac Touch ID",
                        "prf_first": prf_first, "assertion": assertion},
        }
        captured = []
        with patch.object(rs, "start_daemon", side_effect=lambda _v, mk, **kw: captured.append(bytes(mk)) or True) as start_mock:
            msg = rs.submit_unlock_form(v.V, cfg, body)
            self.assertIn("enabled and unlocked", msg)
            start_mock.assert_called_once()
            mk_original = captured[0]
            # Verify setup_sealed_vault wiped its own local mk bytearray in finally!
            self.assertEqual(bytes(start_mock.call_args.args[1]), b"\x00" * 32)

        master = rs.load_master(v.V)
        self.assertEqual(len(master["slots"]), 2)
        pk_slot = next(s for s in master["slots"] if s["type"] == "passkey-prf")

        # Valid passkey PRF unlock recovers exact same MK
        ch2 = v.b64(secrets.token_bytes(32))
        a2 = make_webauthn_proof(priv, cred_id, "localhost", "http://localhost:9999", ch2)
        mk2 = rs.unwrap_passkey_prf_slot(v.V, master, "localhost", "http://localhost:9999", ch2, pk_slot["id"], a2, prf_first)
        self.assertEqual(bytes(mk2), mk_original)

        # Wrong origin rejected
        bad_origin = make_webauthn_proof(priv, cred_id, "localhost", "http://evil.example:9999", ch2)
        with self.assertRaises(v.Blocked):
            rs.unwrap_passkey_prf_slot(v.V, master, "localhost", "http://localhost:9999", ch2, pk_slot["id"], bad_origin, prf_first)

        # Missing UV flag (flags=1 instead of 5) rejected
        no_uv = make_webauthn_proof(priv, cred_id, "localhost", "http://localhost:9999", ch2, flags=1)
        with self.assertRaises(v.Blocked):
            rs.unwrap_passkey_prf_slot(v.V, master, "localhost", "http://localhost:9999", ch2, pk_slot["id"], no_uv, prf_first)

        # Wrong PRF output fails AES-GCM unwrap
        with self.assertRaisesRegex(v.Blocked, "unwrap failed"):
            rs.unwrap_passkey_prf_slot(v.V, master, "localhost", "http://localhost:9999", ch2, pk_slot["id"], a2, v.b64(secrets.token_bytes(32)))

        # Enroll a second device (iPhone Tailscale passkey) while unlocked via daemon (never exporting MK)
        priv_phone = ec.generate_private_key(ec.SECP256R1())
        pub_phone = v.b64(priv_phone.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        cred_phone = v.b64(secrets.token_bytes(32))
        prf_phone = v.b64(secrets.token_bytes(32))
        with patch.object(rs, "_peer_authorized", return_value=True):
            t = self._start_thread_daemon(mk_original)
            cfg_add = rs.unlock_config(v.V, action="add-device", rp_id="mac.example.ts.net",
                                       origin="https://mac.example.ts.net", phone=True)
            a_phone = make_webauthn_proof(priv_phone, cred_phone, "mac.example.ts.net",
                                          "https://mac.example.ts.net", cfg_add["challenge"])
            msg_add = rs.submit_unlock_form(v.V, cfg_add, {
                "nonce": cfg_add["nonce"],
                "action": "add-device",
                "passkey": {"id": cred_phone, "public": pub_phone, "label": "iPhone Face ID",
                            "prf_first": prf_phone, "assertion": a_phone},
            })
            self.assertIn("3 unlock method(s)", msg_add)
            rs.lock(v.V)
            t.join(2)

        # Now unlock with iPhone slot alone recovers identical MK
        master2 = rs.load_master(v.V)
        phone_slot = next(s for s in master2["slots"] if s.get("rp_id") == "mac.example.ts.net")
        ch3 = v.b64(secrets.token_bytes(32))
        a3 = make_webauthn_proof(priv_phone, cred_phone, "mac.example.ts.net", "https://mac.example.ts.net", ch3)
        mk3 = rs.unwrap_passkey_prf_slot(v.V, master2, "mac.example.ts.net", "https://mac.example.ts.net", ch3, phone_slot["id"], a3, prf_phone)
        self.assertEqual(bytes(mk3), mk_original)

    def test_unauthorized_peer_blocked_by_daemon(self):
        mk = secrets.token_bytes(32)
        with patch.object(rs, "_peer_authorized", side_effect=lambda _v, _c, op: op in ("status", "lock")):
            t = self._start_thread_daemon(mk)
            with self.assertRaisesRegex(v.Blocked, "Unverified client"):
                rs.seal_entry(v.V, "demo", secrets.token_hex(16), b"secret", b"aad")
            rs.lock(v.V)
            t.join(2)

    def test_local_http_unlock_origin_csrf_and_passphrase_retry(self):
        url_holder = []
        done = {}

        def run_server():
            ok, msg = rs.serve_local_unlock(
                v.V, action="setup", timeout=15, open_browser=False,
                announce=lambda u: url_holder.append(u),
            )
            done["ok"], done["msg"] = ok, msg

        with patch.object(rs, "start_daemon"):
            th = threading.Thread(target=run_server, daemon=True)
            th.start()
            for _ in range(100):
                if url_holder:
                    break
                time.sleep(0.02)
            self.assertTrue(url_holder)
            url = url_holder[0]
            self.assertTrue(url.startswith("http://localhost:"))
            host_port = url.split("://", 1)[1].split("/", 1)[0]
            port = int(host_port.split(":")[1])
            path = "/" + url.split("://", 1)[1].split("/", 1)[1]

            # GET page and extract nonce
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", path, headers={"Host": host_port})
            resp = conn.getresponse()
            html = resp.read().decode()
            self.assertEqual(resp.status, 200)
            self.assertIn("script-src 'nonce-", resp.getheader("Content-Security-Policy"))
            cfg_line = next(line for line in html.splitlines() if line.startswith("const c="))
            cfg = json.loads(cfg_line[len("const c="):-1])

            # Cross-origin POST rejected 403
            conn.request("POST", path, body=json.dumps({"nonce": cfg["nonce"], "action": "cancel"}),
                         headers={"Host": host_port, "Origin": "http://evil.example", "Content-Type": "application/json"})
            self.assertEqual(conn.getresponse().status, 403)

            # Too-short passphrase returns 400 and keeps link alive for retry
            conn.request("POST", path, body=json.dumps({"nonce": cfg["nonce"], "action": "setup", "passphrase": "short"}),
                         headers={"Host": host_port, "Origin": f"http://{host_port}", "Content-Type": "application/json"})
            self.assertEqual(conn.getresponse().status, 400)

            # Valid passphrase succeeds 200
            conn.request("POST", path, body=json.dumps({"nonce": cfg["nonce"], "action": "setup", "passphrase": "my-strong-passphrase"}),
                         headers={"Host": host_port, "Origin": f"http://{host_port}", "Content-Type": "application/json"})
            r_ok = conn.getresponse()
            self.assertEqual(r_ok.status, 200)
            conn.close()
            th.join(3)
            self.assertTrue(done.get("ok"))

    def test_mcp_bridge_unlock_and_app_status(self):
        with patch.object(v.caps, "app", return_value="agy"):
            sess = bridge.Session()
            bridge.respond({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                            "params": {"capabilities": {"extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": [bridge.UI_MIME]}}}}}, sess)
            # App list reports ram state
            lst = bridge.respond({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                  "params": {"name": "home_vault_app_list", "arguments": {}}}, sess)["result"]
            self.assertFalse(lst.get("isError"))
            self.assertEqual(lst["structuredContent"]["ram"]["sealed"], False)

            # Unlock tool returns helpful error if RAM mode not enabled yet and action=unlock
            res = bridge.respond({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                  "params": {"name": "home_vault_unlock", "arguments": {"action": "unlock"}}}, sess)["result"]
            self.assertTrue(res.get("isError"))
            self.assertIn("not enabled", res["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
