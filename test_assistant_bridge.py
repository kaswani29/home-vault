"""Standalone mocked unit tests for assistant_bridge ongoing share handling."""
import base64
from contextlib import nullcontext
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import re
import time
import types
import unittest
from unittest.mock import MagicMock, patch

DIR = Path(__file__).resolve().parent


def load_sharing():
    spec = importlib.util.spec_from_file_location("sharing_under_test", DIR / "sharing.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_mock_vault(sharing_mod=None):
    v = types.SimpleNamespace()
    caps = types.SimpleNamespace(
        APPS={"claude": "Claude Code", "agy": "Antigravity"},
        SERVICES={"xfinity": "Xfinity gateway check", "github": "GitHub token check"},
        app=MagicMock(return_value="agy"),
        tickets=MagicMock(return_value={}),
        contact=MagicMock(return_value="active"),
        supported=MagicMock(side_effect=lambda db, name: name in db.get("supported", {"xfinity", "github"})),
        digest=MagicMock(side_effect=lambda _v, db, name: db["digests"][name]),
        kind=MagicMock(side_effect=lambda db, name: db.get("kinds", {}).get(name, "password")),
        read=MagicMock(),
        save=MagicMock(),
        github=MagicMock(),
        label=MagicMock(side_effect=lambda _v, who: caps.APPS.get(who, who)),
    )
    gate = types.SimpleNamespace(
        origin=MagicMock(return_value="https://test.invalid:8443"),
        expires=MagicMock(return_value=600),
    )
    transport = types.SimpleNamespace(
        NAME=re.compile(r"^[a-z][a-z0-9-]{0,39}$"),
        ENV={},
    )
    v.BeforeSend = type("BeforeSend", (Exception,), {})
    v.Blocked = type("Blocked", (Exception,), {})
    v.caps = caps
    v.gate = gate
    v.transport = transport
    v.time = time
    v.prepare = MagicMock()
    v.local_vault = types.SimpleNamespace(
        list_entries=MagicMock(return_value=[]),
        http_call=MagicMock(return_value={"status": 200, "content_type": "application/json", "body": '{"ok":true}'}),
        inject_file=MagicMock(return_value={"ok": True, "path": "/private/tmp/user-data", "replacements": 1, "username_replacements": 0}),
        exec_command=MagicMock(return_value={"returncode": 0, "stdout": "deployed\n", "stderr": "", "truncated": False}),
        browser_login=MagicMock(return_value={"ok": True, "filled_username": True, "filled_password": True, "submitted": True, "page_url": "http://10.0.0.42/auth/authorize", "message": "Credentials filled and submitted locally in Chrome."}),
    )
    v.load = MagicMock(return_value={
        "digests": {"xfinity": "dig-xfinity", "github": "dig-github", "printer": "dig-printer"},
        "supported": {"xfinity", "github"},
        "kinds": {"xfinity": "login", "github": "github-token", "printer": "password"},
        "entries": {"xfinity": "enc-xf", "github": "enc-gh", "printer": "enc-pr"},
    })
    v.demand = lambda cond, msg="blocked": (_ for _ in ()).throw(ValueError(msg)) if not cond else None
    v.unique = dict
    v.V = types.SimpleNamespace(name="mock-vault-context")
    if sharing_mod is None:
        v.sharing = types.SimpleNamespace(
            state=MagicMock(return_value={}),
            check=MagicMock(),
            for_recipient=MagicMock(return_value=None),
            run=MagicMock(return_value="Approved request succeeded. Response content withheld."),
        )
    else:
        v.sharing = sharing_mod
    return v


def load_bridge(mock_v):
    real_spec_from_file = importlib.util.spec_from_file_location

    class FakeLoader:
        def create_module(self, spec):
            return mock_v

        def exec_module(self, module):
            return None

    def fake_spec_from_file(name, location, *args, **kwargs):
        if name == "private_vault":
            return importlib.machinery.ModuleSpec("private_vault", FakeLoader())
        return real_spec_from_file(name, location, *args, **kwargs)

    with patch.object(importlib.util, "spec_from_file_location", side_effect=fake_spec_from_file):
        spec = real_spec_from_file("assistant_bridge_under_test", DIR / "assistant_bridge.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


def make_grant(service="xfinity", digest=None, who="agy", url="", paused=False, token="0" * 32):
    digest = digest or f"dig-{service}"
    t = {
        "body": [service, digest, who, "allow", url, "prev-hash", "nonce-1"],
        "proof": {"sig": "ok"},
        "token": token,
        "blob": base64.urlsafe_b64encode(b"0" * 12 + b"secret-payload").decode(),
    }
    if paused:
        t["paused"] = True
    return t


class AssistantBridgeOngoingShareTests(unittest.TestCase):
    def setUp(self):
        self.v = make_mock_vault()
        self.m = load_bridge(self.v)
        self.secret = "SUPER_SECRET_TOKEN_99999"

    def rpc_call(self, name, arguments):
        msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        res = self.m.respond(msg)
        self.assertIn("result", res)
        text = res["result"]["content"][0]["text"]
        self.assertNotIn(self.secret, text)
        return text

    def _legacy_ticket(self, who="agy", mode="hour"):
        return {who: {"body": {"who": who, "mode": mode, "at": 1700000000}}}

    def test_ongoing_permission_and_check_preferred_over_legacy_for_xfinity_and_github(self):
        for service, expected_ok in [
            ("xfinity", "Gateway page accessible. Device freshness unknown."),
            ("github", "GitHub token matched the saved account."),
        ]:
            with self.subTest(service=service):
                self.v = make_mock_vault()
                self.m = load_bridge(self.v)
                grant = make_grant(service=service, who="agy", url="")
                self.v.sharing.state.return_value = {service: {"agy": grant}}
                self.v.sharing.check.return_value = grant["body"]
                # Also supply a legacy ticket to prove ongoing share is preferred.
                self.v.caps.tickets.return_value = self._legacy_ticket("agy")

                perm = self.rpc_call("home_vault_permission", {"service": service})
                self.assertEqual(perm, f"Antigravity · {service} · shared · ongoing")
                self.v.sharing.check.assert_called_once_with(self.v.V, self.v.load.return_value, service, "agy", grant)
                # No login/check or legacy contact on permission query.
                self.v.sharing.run.assert_not_called()
                self.v.caps.tickets.assert_not_called()
                self.v.caps.contact.assert_not_called()

                check_res = self.rpc_call("home_vault_check", {"service": service})
                self.assertEqual(check_res, expected_ok)
                self.v.sharing.run.assert_called_once_with(self.v.V, service, "agy", fixed_only=True)
                self.v.caps.tickets.assert_not_called()
                self.v.caps.contact.assert_not_called()

    def test_paused_ongoing_grant_is_terminal_no_fallthrough_no_run(self):
        grant = make_grant(service="xfinity", who="agy", paused=True)
        self.v.sharing.state.return_value = {"xfinity": {"agy": grant}}
        self.v.sharing.check.return_value = grant["body"]
        self.v.caps.tickets.return_value = self._legacy_ticket("agy")

        perm = self.rpc_call("home_vault_permission", {"service": "xfinity"})
        self.assertEqual(perm, "Antigravity · xfinity · paused · ongoing")
        self.v.caps.tickets.assert_not_called()
        self.v.caps.contact.assert_not_called()
        self.v.sharing.run.assert_not_called()

        check_res = self.rpc_call("home_vault_check", {"service": "xfinity"})
        self.assertEqual(check_res, "Check paused. No retry.")
        self.v.sharing.run.assert_not_called()
        self.v.caps.tickets.assert_not_called()
        self.v.caps.contact.assert_not_called()

    def test_invalid_ongoing_grant_is_terminal_and_hides_exception_details(self):
        grant = make_grant(service="github", who="agy")
        self.v.sharing.state.return_value = {"github": {"agy": grant}}
        self.v.sharing.check.side_effect = RuntimeError(f"bad signature {self.secret}")
        self.v.caps.tickets.return_value = self._legacy_ticket("agy")

        perm = self.rpc_call("home_vault_permission", {"service": "github"})
        self.assertEqual(perm, "Antigravity · github · invalid · ongoing")
        self.assertNotIn("bad signature", perm)
        self.v.caps.tickets.assert_not_called()
        self.v.caps.contact.assert_not_called()

        check_res = self.rpc_call("home_vault_check", {"service": "github"})
        self.assertEqual(check_res, "Check invalid. No retry.")
        self.assertNotIn("bad signature", check_res)
        self.v.sharing.run.assert_not_called()
        self.v.caps.tickets.assert_not_called()
        self.v.caps.contact.assert_not_called()

    def test_corrupt_sharing_state_is_terminal_and_hides_exception_details(self):
        self.v.sharing.state.side_effect = ValueError(f"corrupt json {self.secret}")
        self.v.caps.tickets.return_value = self._legacy_ticket("agy")

        perm = self.rpc_call("home_vault_permission", {"service": "xfinity"})
        self.assertEqual(perm, "Antigravity · xfinity · invalid · ongoing")
        self.assertNotIn("corrupt json", perm)

        check_res = self.rpc_call("home_vault_check", {"service": "xfinity"})
        self.assertEqual(check_res, "Check invalid. No retry.")
        self.assertNotIn("corrupt json", check_res)
        self.v.sharing.run.assert_not_called()
        self.v.caps.tickets.assert_not_called()
        self.v.caps.contact.assert_not_called()

    def test_failed_ongoing_run_is_terminal_no_retry_no_fallthrough_no_leak(self):
        grant = make_grant(service="xfinity", who="agy")
        self.v.sharing.state.return_value = {"xfinity": {"agy": grant}}
        self.v.sharing.check.return_value = grant["body"]
        self.v.sharing.run.side_effect = OSError(f"gateway rejected {self.secret}")
        self.v.caps.tickets.return_value = self._legacy_ticket("agy")

        check_res = self.rpc_call("home_vault_check", {"service": "xfinity"})
        self.assertEqual(check_res, "Check failed. No retry.")
        self.assertNotIn("gateway rejected", check_res)
        self.v.sharing.run.assert_called_once_with(self.v.V, "xfinity", "agy", fixed_only=True)
        self.v.caps.tickets.assert_not_called()
        self.v.caps.contact.assert_not_called()

    def test_non_fixed_url_share_rejected_for_permission_and_check_but_allowed_for_run(self):
        # Legacy 'github' entry (not supported as fixed check) with a URL share.
        db = self.v.load.return_value
        db["supported"] = {"xfinity"}
        grant = make_grant(service="github", who="agy", url="https://example.invalid/hook")
        self.v.sharing.state.return_value = {"github": {"agy": grant}}
        self.v.sharing.check.return_value = grant["body"]
        self.v.caps.tickets.return_value = self._legacy_ticket("agy")

        perm = self.rpc_call("home_vault_permission", {"service": "github"})
        self.assertEqual(perm, "Antigravity · github · invalid · ongoing")
        self.assertNotIn("example.invalid", perm)
        self.v.caps.tickets.assert_not_called()

        check_res = self.rpc_call("home_vault_check", {"service": "github"})
        self.assertEqual(check_res, "Check invalid. No retry.")
        self.v.sharing.run.assert_not_called()
        self.v.caps.tickets.assert_not_called()
        self.v.caps.contact.assert_not_called()

        # Named action via home_vault_run still works as before.
        run_res = self.rpc_call("home_vault_run", {"name": "github"})
        self.assertEqual(run_res, "Approved request succeeded. Response content withheld.")
        self.v.sharing.run.assert_called_once_with(self.v.V, "github", "agy")

    def test_supported_service_with_nonempty_url_is_invalid_terminal(self):
        grant = make_grant(service="xfinity", who="agy", url="https://example.invalid/bad")
        self.v.sharing.state.return_value = {"xfinity": {"agy": grant}}
        self.v.sharing.check.return_value = grant["body"]
        self.v.caps.tickets.return_value = self._legacy_ticket("agy")

        self.assertEqual(
            self.rpc_call("home_vault_permission", {"service": "xfinity"}),
            "Antigravity · xfinity · invalid · ongoing",
        )
        self.assertEqual(
            self.rpc_call("home_vault_check", {"service": "xfinity"}),
            "Check invalid. No retry.",
        )
        self.v.sharing.run.assert_not_called()
        self.v.caps.tickets.assert_not_called()

    def test_other_recipient_or_other_service_share_falls_through_to_legacy(self):
        # Ongoing shares exist for another recipient ('claude') and another service ('github').
        self.v.sharing.state.return_value = {
            "xfinity": {"claude": make_grant(service="xfinity", who="claude")},
            "github": {"agy": make_grant(service="github", who="agy")},
        }
        # First, no legacy grant for ('xfinity', 'agy').
        self.v.caps.tickets.return_value = {}
        self.assertIn("No permission", self.rpc_call("home_vault_permission", {"service": "xfinity"}))
        self.assertIn("No permission", self.rpc_call("home_vault_check", {"service": "xfinity"}))
        self.v.sharing.check.assert_not_called()
        self.v.sharing.run.assert_not_called()

        # Next, legacy temporary grant exists for ('xfinity', 'agy') -> preserved!
        self.v.caps.tickets.return_value = self._legacy_ticket("agy", mode="once")
        self.v.caps.contact.side_effect = ["active", "success"]
        perm = self.rpc_call("home_vault_permission", {"service": "xfinity"})
        self.assertIn("Antigravity · xfinity · active · once until ", perm)
        check_res = self.rpc_call("home_vault_check", {"service": "xfinity"})
        self.assertEqual(check_res, "Gateway page accessible. Device freshness unknown.")
        self.v.sharing.run.assert_not_called()

    def test_unverified_client_and_invalid_arguments_blocked(self):
        self.v.caps.app.return_value = None
        for tool in ("home_vault_permission", "home_vault_check"):
            self.assertEqual(self.rpc_call(tool, {"service": "xfinity"}), "Unverified client. No access.")
        self.assertEqual(self.rpc_call("home_vault_run", {"name": "printer"}), "Unverified client. No access.")
        self.v.sharing.state.assert_not_called()
        self.v.sharing.check.assert_not_called()
        self.v.sharing.run.assert_not_called()
        self.v.caps.tickets.assert_not_called()

        self.v.caps.app.return_value = "agy"
        bad = self.rpc_call("home_vault_check", {"service": "xfinity", "url": self.secret})
        self.assertEqual(bad, "Invalid arguments.")
        bad_service = self.rpc_call("home_vault_permission", {"service": "printer"})
        self.assertEqual(bad_service, "Invalid arguments.")

    def test_home_vault_run_for_named_action_and_safe_failure(self):
        res = self.rpc_call("home_vault_run", {"name": "printer"})
        self.assertEqual(res, "Approved request succeeded. Response content withheld.")
        self.v.sharing.run.assert_called_once_with(self.v.V, "printer", "agy")

        self.v.sharing.run.side_effect = RuntimeError(f"leaked {self.secret}")
        err = self.rpc_call("home_vault_run", {"name": "printer"})
        self.assertEqual(err, "No usable share or request failed. Do not retry.")

    def test_home_vault_list_and_share_tools(self):
        self.v.sharing.for_recipient.side_effect = lambda _ctx, _db, name, _who: "shared" if name == "xfinity" else None
        out = self.rpc_call("home_vault_list", {})
        self.assertIn("xfinity · shared · ongoing", out)
        self.assertIn("printer · not shared", out)
        self.assertNotIn("enc-xf", out)

        with patch.object(self.m, "request", return_value="Private iPhone sharing link. Expires in ten minutes. https://test.invalid:8443/vault/abc") as req:
            res = self.rpc_call("home_vault_share", {"name": "printer"})
            self.assertIn("sharing link", res)
            req.assert_called_once_with("printer")

            missing = self.rpc_call("home_vault_share", {"name": "missing-entry"})
            self.assertEqual(missing, "No saved entry for that label.")
            self.assertEqual(req.call_count, 1)

    def test_approve_uses_ongoing_share(self):
        self.v.phone = MagicMock()
        with patch.object(self.m.os, "getppid", return_value=1234):
            self.m.approve("xfinity", 99)
        self.v.phone.assert_called_once()
        self.assertEqual(self.v.phone.call_args.args[:3], ("share", "xfinity", "agy"))

    def test_home_vault_save_and_http_tools(self):
        with patch.object(self.m, "save_prompt", return_value="Opened Home Vault on your Mac: http://127.0.0.1:12345/vault/tok") as sp:
            out = self.rpc_call("home_vault_save", {"name": "home-assistant", "host": "homeassistant.local:8123", "reason": "HA API"})
            self.assertIn("http://127.0.0.1:12345/vault/tok", out)
            sp.assert_called_once()

        res = self.rpc_call("home_vault_http", {"name": "home-assistant", "url": "http://homeassistant.local:8123/api/", "method": "GET"})
        self.assertEqual(json.loads(res)["status"], 200)
        self.v.local_vault.http_call.assert_called_once()

        self.v.local_vault.list_entries.return_value = ["home-assistant · token · ready · homeassistant.local:8123"]
        listed = self.rpc_call("home_vault_list", {})
        self.assertIn("home-assistant · token · ready · homeassistant.local:8123", listed)

    def test_home_vault_inject_exec_and_browser_login_tools(self):
        inj = json.loads(self.rpc_call("home_vault_inject", {
            "name": "home-wifi", "path": "/private/tmp/user-data", "placeholder": "{{HOME_VAULT:wifi}}", "encoding": "json"
        }))
        self.assertTrue(inj["ok"])
        self.v.local_vault.inject_file.assert_called_once()

        ex = json.loads(self.rpc_call("home_vault_exec", {
            "name": "cloudflare", "env_var": "CLOUDFLARE_API_TOKEN", "command": ["wrangler", "deploy"]
        }))
        self.assertEqual(ex["returncode"], 0)
        self.v.local_vault.exec_command.assert_called_once()

        bl = json.loads(self.rpc_call("home_vault_browser_login", {
            "name": "home-assistant", "url": "http://10.0.0.42"
        }))
        self.assertTrue(bl["ok"])
        self.assertTrue(bl["submitted"])
        self.v.local_vault.browser_login.assert_called_once()


class RealSharingModuleIntegrationTests(unittest.TestCase):
    """Exercise real sharing.py (check + run + pause latch) with fully mocked vault context."""

    def setUp(self):
        self.sharing = load_sharing()
        self.secret = "REAL_SHARING_SECRET_12345"
        self.files = {}
        self.db = {
            "digests": {"xfinity": "dig-xf", "github": "dig-gh"},
            "supported": {"xfinity", "github"},
            "kinds": {"xfinity": "login", "github": "github-token"},
        }
        self.v = make_mock_vault(sharing_mod=self.sharing)

        class FakePath:
            def __init__(self, key):
                self.key = key

            def __truediv__(self, other):
                return FakePath(f"{self.key}/{other}")

            def __str__(self):
                return self.key

        def fake_read(_v, p, default):
            return json.loads(json.dumps(self.files[str(p)])) if str(p) in self.files else default

        def fake_save(_v, p, data):
            self.files[str(p)] = json.loads(json.dumps(data))

        class FakeAESGCM:
            def __init__(self, key):
                self.key = key

            def decrypt(self, nonce, ct, aad):
                return ct

        def fake_demand(cond, msg="blocked"):
            if not cond:
                raise RuntimeError(msg)

        ctx = types.SimpleNamespace(
            HOME=FakePath("mock-home"),
            caps=self.v.caps,
            gate=self.v.gate,
            load=MagicMock(side_effect=lambda: self.db),
            exclusive=MagicMock(side_effect=lambda: nullcontext()),
            allowed=MagicMock(),
            demand=fake_demand,
            encode=lambda obj: json.dumps(obj, separators=(",", ":")).encode(),
            b64=lambda b: base64.urlsafe_b64encode(b).decode().rstrip("="),
            raw=lambda s, n=None: (
                (_ for _ in ()).throw(RuntimeError("missing"))
                if s is None
                else base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
            ),
            verify_assertion=MagicMock(),
            AESGCM=FakeAESGCM,
            router=MagicMock(),
            Blocked=RuntimeError, BeforeSend=self.v.BeforeSend,
            BAD="bad",
        )
        self.v.caps.read.side_effect = fake_read
        self.v.caps.save.side_effect = fake_save
        self.v.load.side_effect = lambda: self.db
        self.v.V = ctx
        self.ctx = ctx
        self.m = load_bridge(self.v)

    def _install_share(self, service="xfinity", who="agy", url="", paused=False, payload=b"creds"):
        token = "a" * 32
        key_b64 = self.ctx.b64(b"k" * 32)
        blob_b64 = self.ctx.b64(b"n" * 12 + payload)
        body = [service, self.db["digests"][service], who, "allow", url, "prev", "nonce"]
        entry = {"body": body, "proof": {"sig": "valid"}, "token": token, "blob": blob_b64}
        if paused:
            entry["paused"] = True
        data = self.files.get("mock-home/sharing.json", {})
        data.setdefault(service, {})[who] = entry
        self.files["mock-home/sharing.json"] = data
        self.files[f"mock-home/share-{token}.key"] = key_b64

    def test_real_sharing_reusable_check_and_pause_on_failure_stays_terminal(self):
        self._install_share("xfinity", "agy", payload=self.secret.encode())
        self.v.caps.tickets.return_value = {"agy": {"body": {"who": "agy", "mode": "hour", "at": 1700000000}}}

        # Permission reports shared without running router.
        self.assertEqual(
            self.m.call("home_vault_permission", {"service": "xfinity"}),
            "Antigravity · xfinity · shared · ongoing",
        )
        self.ctx.router.assert_not_called()

        # Two consecutive successful checks reuse the ongoing share.
        self.assertEqual(
            self.m.call("home_vault_check", {"service": "xfinity"}),
            "Gateway page accessible. Device freshness unknown.",
        )
        self.assertEqual(
            self.m.call("home_vault_check", {"service": "xfinity"}),
            "Gateway page accessible. Device freshness unknown.",
        )
        self.assertEqual(self.ctx.router.call_count, 2)
        self.v.caps.contact.assert_not_called()

        # Failure latches paused=True in sharing.json and is terminal.
        self.ctx.router.side_effect = ValueError(f"router error {self.secret}")
        failed = self.m.call("home_vault_check", {"service": "xfinity"})
        self.assertEqual(failed, "Check failed. No retry.")
        self.assertNotIn(self.secret, failed)
        self.assertEqual(self.ctx.router.call_count, 3)

        # Subsequent permission and check observe paused state and never retry or fall through.
        self.assertEqual(
            self.m.call("home_vault_permission", {"service": "xfinity"}),
            "Antigravity · xfinity · paused · ongoing",
        )
        self.assertEqual(
            self.m.call("home_vault_check", {"service": "xfinity"}),
            "Check paused. No retry.",
        )
        self.assertEqual(self.ctx.router.call_count, 3)
        self.v.caps.contact.assert_not_called()

    def test_real_sharing_rotated_digest_becomes_invalid_terminal(self):
        self._install_share("github", "agy", payload=self.secret.encode())
        # Rotate entry digest in db -> real sharing.check rejects digest mismatch.
        self.db["digests"]["github"] = "dig-gh-rotated"
        self.v.caps.tickets.return_value = {"agy": {"body": {"who": "agy", "mode": "hour", "at": 1700000000}}}

        self.assertEqual(
            self.m.call("home_vault_permission", {"service": "github"}),
            "Antigravity · github · invalid · ongoing",
        )
        self.assertEqual(
            self.m.call("home_vault_check", {"service": "github"}),
            "Check invalid. No retry.",
        )
        self.v.caps.github.assert_not_called()
        self.v.caps.contact.assert_not_called()

    def test_real_sharing_github_fixed_check_succeeds(self):
        self._install_share("github", "agy", payload=b'["user","tok"]')
        self.assertEqual(
            self.m.call("home_vault_check", {"service": "github"}),
            "GitHub token matched the saved account.",
        )
        self.v.caps.github.assert_called_once_with(self.ctx, b'["user","tok"]')


if __name__ == "__main__":
    unittest.main()
