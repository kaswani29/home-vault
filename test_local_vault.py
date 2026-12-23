"""Tests for local encrypted secret entry, host pinning, HTTP auth injection, and secret scrubbing."""
import base64
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import json
from pathlib import Path
import secrets
import subprocess
import threading
import unittest
from urllib.parse import quote
from unittest.mock import patch

REAL_SUBPROCESS_RUN = subprocess.run

spec = importlib.util.spec_from_file_location("base", Path(__file__).with_name("test_private.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
v = base.v
lv = v.local_vault


class EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        if self.path == "/401":
            self.send_response(401)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"unauthorized")
            return
        if self.path == "/404":
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"not found")
            return
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.invalid/?leak=" + self.headers.get("Authorization", ""))
            self.end_headers()
            return
        payload = json.dumps({
            "method": self.command,
            "path": self.path,
            "auth": self.headers.get("Authorization", ""),
            "x_key": self.headers.get("X-API-Key", ""),
            "custom": self.headers.get("X-Custom", ""),
            "body": body,
            "url_encoded": quote(self.headers.get("X-API-Key", "") or self.headers.get("Authorization", "").split()[-1], safe=""),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _reply
    do_POST = _reply
    do_PUT = _reply
    do_DELETE = _reply


class LocalVaultTests(unittest.TestCase):
    setUp = base.Independent.setUp
    tearDown = base.Independent.tearDown
    proof = base.Independent.proof

    def _start_echo(self):
        srv = HTTPServer(("127.0.0.1", 0), EchoHandler)
        t = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), t.join(2)))
        return srv

    def test_local_browser_form_save_update_delete(self):
        secret_val = "tok_" + self.random
        with lv.LocalSaveServer(v.V, "home-assistant", requester="Google Antigravity", host="127.0.0.1:8123") as srv:
            t = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                conn.request("GET", srv.path, headers={"Host": f"127.0.0.1:{srv.server_port}"})
                r = conn.getresponse()
                page = r.read().decode()
                self.assertEqual(r.status, 200)
                self.assertIn("home-assistant", page)
                self.assertIn("127.0.0.1:8123", page)
                conn.close()

                def post(payload, origin=None):
                    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                    c.request(
                        "POST",
                        srv.path,
                        v.encode(payload),
                        {
                            "Host": f"127.0.0.1:{srv.server_port}",
                            "Origin": origin if origin is not None else srv.origin,
                            "Content-Type": "application/json",
                        },
                    )
                    resp = c.getresponse()
                    data = resp.read()
                    c.close()
                    return resp.status, data

                # Bad origin and bad nonce rejected.
                self.assertEqual(post({"nonce": srv.nonce, "secret": secret_val}, origin="http://evil.invalid")[0], 403)
                self.assertEqual(post({"nonce": "wrong", "secret": secret_val})[0], 400)
                # Valid save succeeds and closes the link.
                code, msg = post({
                    "nonce": srv.nonce,
                    "action": "save",
                    "kind": "token",
                    "auth": "bearer",
                    "secret": secret_val,
                    "hosts": "127.0.0.1:8123",
                    "recipients": ["codex", "claude", "agy"],
                })
                self.assertEqual(code, 200)
                self.assertIn(b"Saved 'home-assistant'", msg)
                self.assertNotIn(secret_val.encode(), msg)
                # Replay blocked.
                self.assertEqual(post({"nonce": srv.nonce, "action": "save", "secret": secret_val})[0], 403)
            finally:
                srv.shutdown()
                t.join(2)

        # Stored encrypted, never plaintext on disk.
        raw_store = lv.store_path(v.V).read_bytes()
        self.assertNotIn(secret_val.encode(), raw_store)
        self.assertEqual(len(list(v.HOME.glob("local-*.key"))), 1)
        # Update metadata without re-entering secret.
        lv.update_metadata(v.V, "home-assistant", hosts="127.0.0.1:8123, homeassistant.local:8123", recipients=["agy"])
        self.assertEqual(lv.state(v.V)["home-assistant"]["recipients"], ["agy"])
        # Delete cleans up key file too.
        self.assertTrue(lv.delete_secret(v.V, "home-assistant"))
        self.assertEqual(list(v.HOME.glob("local-*.key")), [])

    def _request(self, server, payload=None, *, phone=False):
        headers = {"Origin":server.origin, "Content-Type":"application/json"}
        if phone:
            headers.update({"Host":server.host, "Tailscale-User-Login":server.login, "X-Forwarded-For":server.ips[0]})
        worker = threading.Thread(target=server.handle_request, daemon=True)
        worker.start()
        conn = http.client.HTTPConnection(*server.server_address, timeout=3)
        try:
            conn.request("GET" if payload is None else "POST", server.path,
                         None if payload is None else v.encode(payload), headers)
            response = conn.getresponse()
            body = response.read()
            self.assertNotIn(self.random.encode(),body)
            return response.status, body
        finally:
            conn.close()
            worker.join(2)

    def test_open_form_cannot_restore_revoked_access(self):
        lv.put_secret(v.V,"demo",kind="token",auth="bearer",secret=self.random,recipients=["agy"])
        with lv.LocalSaveServer(v.V,"demo") as server:
            self.assertEqual(len({r["id"] for r in server.config["recipients"]}), len(server.config["recipients"]))
            lv.update_metadata(v.V,"demo",recipients=[])
            for action in ("update_meta","save","delete"):
                payload = dict(nonce=server.nonce,action=action,recipients=["agy"],secret=self.random,
                               expected_rev=lv.state(v.V)["demo"]["rev"])
                self.assertEqual(self._request(server,payload)[0],400)
            self.assertEqual(lv.state(v.V)["demo"]["recipients"],[])
        with lv.LocalSaveServer(v.V,"new-label") as server:
            lv.unshare_secret(v.V)
            payload = dict(nonce=server.nonce,action="save",secret=self.random,recipients=["codex"])
            self.assertEqual(self._request(server,payload)[0],400)
            self.assertNotIn("new-label",lv.state(v.V))

    def test_phone_verified_save_into_local_store_and_http_use(self):
        echo = self._start_echo()
        host = f"127.0.0.1:{echo.server_port}"
        original = v.DB.read_bytes()
        with v.Link(base.who,"save","service",requester="codex",host=host,actions=["http"]) as server:
            code, html = self._request(server,phone=True)
            self.assertEqual(code,200)
            self.assertIn(b"navigator.credentials.get",html)
            self.assertIn(b"Allowed actions",html)
            self.assertEqual(server.config["hosts"],host)
            assertion = self.proof(server)
            assertion = {k:assertion[k] for k in ("id","auth","signature","client")}
            payload = dict(nonce=server.nonce,assertion=assertion,kind="token",auth="bearer",hosts=[host],
                           actions=["http","file","cli","browser"],secret=self.random,recipients=["codex","claude","agy"])
            self.assertEqual(self._request(server,payload,phone=True)[0],200)
            self.assertEqual(lv.request_status(v.V,server.request_id)["status"],"saved")
            self.assertEqual(self._request(server,payload,phone=True)[0],403)
        self.assertEqual(v.DB.read_bytes(),original)
        for who in ("codex","claude","agy"):
            result = lv.http_call(v.V,"service",who,"http://"+host+"/test")
            self.assertEqual(json.loads(result["body"])["auth"],"Bearer [REDACTED]")
        self.assertEqual(lv.state(v.V)["service"]["actions"],payload["actions"])

    def test_phone_requires_existing_passkey_and_fresh_snapshot(self):
        for case in ("missing", "bad-origin", "lock", "changed"):
            with self.subTest(case=case), v.Link(base.who,"save","demo") as server:
                payload = dict(nonce=server.nonce,secret=self.random,recipients=["codex"])
                if case != "missing":
                    payload["assertion"] = self.proof(server,origin="https://evil.invalid" if case=="bad-origin" else None)
                if case=="lock":
                    lv.unshare_secret(v.V)
                if case=="changed":
                    lv.put_secret(v.V,"demo",kind="token",auth="bearer",secret="other")
                self.assertEqual(self._request(server,payload,phone=True)[0],400)
                self.assertNotIn("codex", lv.state(v.V).get("demo",{}).get("recipients",[]))
                self.assertEqual(lv.request_status(v.V,server.request_id)["status"],"cancelled")
        v.DB.unlink()
        with v.Link(base.who,"save","first") as server:
            self.assertIsNone(server.config["id"])
            payload = dict(nonce=server.nonce,kind="password",secret=self.random,recipients=["agy"])
            self.assertEqual(self._request(server,payload,phone=True)[0],200)
            self.assertFalse(v.DB.exists())
            self.assertEqual(lv.state(v.V)["first"]["actions"],["file"])

    def test_failed_followup_share_does_not_reuse_success(self):
        with v.Link(base.who,"add","lamp") as server:
            first = dict(self.proof(server),share_after=True)
            self.assertEqual(self._request(server,first,phone=True)[0],200)
            self.assertTrue(server.success)
            self.assertEqual(self._request(server,dict(nonce=server.nonce,targets=["agy"]),phone=True)[0],400)
            self.assertFalse(server.success)
            self.assertFalse(v.sharing.state(v.V))

    def test_http_bearer_basic_header_and_scrubbing(self):
        echo = self._start_echo()
        port = echo.server_port
        tok = "mySecret+Token/" + self.random
        lv.put_secret(
            v.V,
            "ha",
            kind="token",
            auth="bearer",
            secret=tok,
            hosts=f"127.0.0.1:{port}",
            recipients=["codex", "agy"],
        )
        res = lv.http_call(
            v.V,
            "ha",
            "agy",
            f"http://127.0.0.1:{port}/api/states",
            method="POST",
            headers={"X-Custom": "hello"},
            body='{"entity":"light.living"}',
        )
        self.assertEqual(res["status"], 200)
        self.assertNotIn(tok, res["body"])
        self.assertNotIn(quote(tok, safe=""), res["body"])
        parsed = json.loads(res["body"])
        self.assertEqual(parsed["method"], "POST")
        self.assertEqual(parsed["path"], "/api/states")
        self.assertEqual(parsed["custom"], "hello")
        self.assertEqual(parsed["auth"], "Bearer [REDACTED]")
        self.assertEqual(parsed["url_encoded"], "[REDACTED]")

        # Codex chat UUID works via app-wide 'codex' recipient.
        res2 = lv.http_call(v.V, "ha", base.B, f"http://127.0.0.1:{port}/api/check")
        self.assertEqual(res2["status"], 200)
        # Unapproved recipient blocked.
        with self.assertRaises(v.Blocked):
            lv.http_call(v.V, "ha", "claude", f"http://127.0.0.1:{port}/api/check")

        # Basic auth + scrubbing.
        pw = "pass_" + self.random
        lv.put_secret(
            v.V,
            "router-api",
            actions=["http"],
            kind="login",
            auth="basic",
            username="admin",
            secret=pw,
            hosts=f"127.0.0.1:{port}",
            recipients=["agy"],
        )
        res_basic = lv.http_call(v.V, "router-api", "agy", f"http://127.0.0.1:{port}/basic")
        b64_pair = base64.b64encode(f"admin:{pw}".encode()).decode()
        self.assertNotIn(pw, res_basic["body"])
        self.assertNotIn(b64_pair, res_basic["body"])
        self.assertEqual(json.loads(res_basic["body"])["auth"], "Basic [REDACTED]")

        # Custom header auth + caller override blocked.
        key_val = "hdr_" + self.random
        lv.put_secret(
            v.V,
            "my-api",
            kind="token",
            auth="header",
            header_name="X-API-Key",
            secret=key_val,
            hosts=f"127.0.0.1:{port}",
            recipients=["agy"],
        )
        res_hdr = lv.http_call(v.V, "my-api", "agy", f"http://127.0.0.1:{port}/hdr")
        self.assertEqual(json.loads(res_hdr["body"])["x_key"], "[REDACTED]")
        with self.assertRaises(v.Blocked):
            lv.http_call(v.V, "my-api", "agy", f"http://127.0.0.1:{port}/hdr", headers={"X-API-Key": "spoof"})

    def test_host_pinning_redirects_and_401_latch(self):
        echo = self._start_echo()
        port = echo.server_port
        tok = "tok_" + self.random
        lv.put_secret(
            v.V,
            "ha",
            kind="token",
            auth="bearer",
            secret=tok,
            hosts=f"127.0.0.1:{port}",
            recipients=["agy"],
        )
        # Wrong port / host blocked.
        with self.assertRaises(v.Blocked):
            lv.http_call(v.V, "ha", "agy", f"http://127.0.0.1:{port + 1}/api")
        with self.assertRaises(v.Blocked):
            lv.http_call(v.V, "ha", "agy", "https://evil.invalid/api")
        # Plain HTTP to public host always blocked even if unpinned.
        lv.put_secret(v.V, "open-https", kind="token", auth="bearer", secret=tok, hosts="", recipients=["agy"])
        with self.assertRaises(v.Blocked):
            lv.http_call(v.V, "open-https", "agy", "http://example.com/api")

        # Redirect is not followed and Location is scrubbed.
        redir = lv.http_call(v.V, "ha", "agy", f"http://127.0.0.1:{port}/redirect")
        self.assertEqual(redir["status"], 302)
        self.assertNotIn(tok, redir.get("location", ""))

        # Normal 404 does NOT pause access.
        r404 = lv.http_call(v.V, "ha", "agy", f"http://127.0.0.1:{port}/404")
        self.assertEqual(r404["status"], 404)
        self.assertFalse(lv.state(v.V)["ha"]["paused"])

        # Two consecutive 401s pause access to prevent lockout.
        r1 = lv.http_call(v.V, "ha", "agy", f"http://127.0.0.1:{port}/401")
        self.assertEqual(r1["status"], 401)
        self.assertFalse(lv.state(v.V)["ha"]["paused"])
        r2 = lv.http_call(v.V, "ha", "agy", f"http://127.0.0.1:{port}/401")
        self.assertEqual(r2["status"], 401)
        self.assertTrue(lv.state(v.V)["ha"]["paused"])
        with self.assertRaises(v.Blocked):
            lv.http_call(v.V, "ha", "agy", f"http://127.0.0.1:{port}/api")

        # CLI unshare clears recipients while preserving entry.
        self.assertEqual(v.main(["unshare", "ha"]), 0)
        self.assertEqual(lv.state(v.V)["ha"]["recipients"], [])

    def test_inject_file_encodings_and_protections(self):
        import tempfile
        pw = 'WiFi"Pass\'$123/' + self.random
        lv.put_secret(
            v.V,
            "home-wifi",
            actions=["file"],
            kind="login",
            auth="basic",
            username="MyHomeWiFi",
            secret=pw,
            hosts="",
            recipients=["codex", "agy"],
        )
        with tempfile.TemporaryDirectory(dir="/private/tmp") as td:
            p = Path(td) / "user-data.yaml"
            p.write_text('ssid: "{{USER}}"\npassword: "{{PASS}}"\n', encoding="utf-8")
            res = lv.inject_file(
                v.V, "home-wifi", "agy", str(p), "{{PASS}}",
                username_placeholder="{{USER}}", encoding="json",
            )
            self.assertEqual(res["ok"], True)
            self.assertEqual(res["replacements"], 1)
            self.assertEqual(res["username_replacements"], 1)
            self.assertNotIn(pw, json.dumps(res))
            written = p.read_text(encoding="utf-8")
            self.assertIn("MyHomeWiFi", written)
            self.assertIn(json.dumps(pw)[1:-1], written)

            # URL encoding for RTSP camera .env
            envf = Path(td) / "cam.env"
            envf.write_text("RTSP=rtsps://{{USER}}:{{PASS}}@10.0.0.200:322/stream0\n", encoding="utf-8")
            res2 = lv.inject_file(
                v.V, "home-wifi", base.A, str(envf), "{{PASS}}",
                username_placeholder="{{USER}}", encoding="url",
            )
            self.assertTrue(res2["ok"])
            self.assertIn(quote(pw, safe=""), envf.read_text(encoding="utf-8"))

            # Missing placeholder fails cleanly.
            with self.assertRaises(v.Blocked):
                lv.inject_file(v.V, "home-wifi", "agy", str(envf), "{{NOT_HERE}}")

            # Protected vault path & symlink rejected.
            link = Path(td) / "sym.env"
            link.symlink_to(envf)
            with self.assertRaises(v.Blocked):
                lv.inject_file(v.V, "home-wifi", "agy", str(link), "{{PASS}}")
            vault_target = v.HOME / "local_secrets.json"
            with self.assertRaises(v.Blocked):
                lv.inject_file(v.V, "home-wifi", "agy", str(vault_target), "home-wifi")

    def test_exec_command_env_injection_scrubbing_and_blocks(self):
        import sys, tempfile
        tok = "cf_tok_" + self.random
        lv.put_secret(
            v.V,
            "cloudflare",
            actions=["cli"],
            kind="token",
            auth="bearer",
            secret=tok,
            hosts="api.cloudflare.com",
            recipients=["agy", "codex"],
        )
        # Blocked shells & dumpers & inline code flags.
        for bad_cmd in (["env"], ["printenv"], ["echo", "hi"], ["sh", "-c", "id"],
                        ["/bin/bash", "-c", "id"], [sys.executable, "-c", "print(1)"]):
            with self.assertRaises(v.Blocked):
                lv.exec_command(v.V, "cloudflare", "agy", "CLOUDFLARE_API_TOKEN", bad_cmd)

        # Legitimate script receives env var; any leaked raw/base64/hex/url secret is scrubbed.
        with tempfile.TemporaryDirectory(dir="/private/tmp") as td:
            script = Path(td) / "deploy.py"
            script.write_text(
                "import base64, os, sys\n"
                "t = os.environ['CLOUDFLARE_API_TOKEN']\n"
                "print('LEN=' + str(len(t)))\n"
                "print('RAW=' + t)\n"
                "print('B64=' + base64.b64encode(t.encode()).decode())\n"
                "print('HEX=' + t.encode().hex(), file=sys.stderr)\n",
                encoding="utf-8",
            )
            with patch.object(lv.subprocess, "run", side_effect=REAL_SUBPROCESS_RUN):
                res = lv.exec_command(
                    v.V, "cloudflare", "agy", "CLOUDFLARE_API_TOKEN",
                    [sys.executable, str(script)], cwd=td,
                )
            self.assertEqual(res["returncode"], 0)
            self.assertIn(f"LEN={len(tok)}", res["stdout"])
            self.assertNotIn(tok, res["stdout"])
            self.assertNotIn(base64.b64encode(tok.encode()).decode(), res["stdout"])
            self.assertNotIn(tok.encode().hex(), res["stderr"])
            self.assertIn("RAW=[REDACTED]", res["stdout"])
            self.assertIn("B64=[REDACTED]", res["stdout"])
            self.assertIn("HEX=[REDACTED]", res["stderr"])

    def test_browser_login_cdp_client_host_pin_and_scrub(self):
        import hashlib, socket, struct, tempfile
        pw = "ha_pass_" + self.random
        lv.put_secret(
            v.V,
            "home-assistant",
            kind="login",
            auth="basic",
            username="owner",
            secret=pw,
            hosts="10.0.0.42",
            recipients=["agy"],
        )
        # Unpinned entry cannot be used for browser login.
        lv.put_secret(v.V, "unpinned", kind="password", auth="bearer", secret=pw, hosts="", recipients=["agy"])
        with self.assertRaises(v.Blocked):
            lv.browser_login(v.V, "unpinned", "agy")

        # Spin up a real RFC 6455 loopback CDP mock server.
        seen_expressions = []
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        port = listener.getsockname()[1]

        def send_ws(conn, obj):
            data = json.dumps(obj).encode()
            hdr = bytearray([0x81])
            if len(data) < 126:
                hdr.append(len(data))
            else:
                hdr.append(126)
                hdr.extend(struct.pack("!H", len(data)))
            conn.sendall(bytes(hdr) + data)

        def recv_ws(conn):
            def rx(n):
                b = b""
                while len(b) < n:
                    c = conn.recv(n - len(b))
                    if not c:
                        raise EOFError
                    b += c
                return b
            b1, b2 = rx(2)
            ln = b2 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", rx(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", rx(8))[0]
            mask = rx(4) if (b2 & 0x80) else None
            payload = rx(ln)
            if mask:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            return json.loads(payload.decode())

        def cdp_server():
            conn, _ = listener.accept()
            try:
                req = b""
                while b"\r\n\r\n" not in req:
                    req += conn.recv(4096)
                key = next(ln.split(":", 1)[1].strip() for ln in req.decode().splitlines() if ln.lower().startswith("sec-websocket-key:"))
                acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
                while True:
                    msg = recv_ws(conn)
                    mid, m = msg["id"], msg["method"]
                    if m == "Target.getTargets":
                        send_ws(conn, {"id": mid, "result": {"targetInfos": [
                            {"targetId": "evil", "type": "page", "url": "https://evil.invalid/login"},
                            {"targetId": "ha1", "type": "page", "url": "http://10.0.0.42/auth/authorize"},
                        ]}})
                    elif m == "Target.activateTarget":
                        send_ws(conn, {"id": mid, "result": {}})
                    elif m == "Target.attachToTarget":
                        send_ws(conn, {"id": mid, "result": {"sessionId": "sid-1"}})
                    elif m == "Runtime.evaluate":
                        seen_expressions.append(msg["params"]["expression"])
                        send_ws(conn, {"id": mid, "result": {"result": {"value": {
                            "ok": True,
                            "filled_username": True,
                            "filled_password": True,
                            "submitted": True,
                            "page_url": "http://10.0.0.42/auth/authorize?echo=" + pw,
                            "message": "Credentials filled and submitted locally in Chrome.",
                        }}}})
                    elif m == "Target.detachFromTarget":
                        send_ws(conn, {"id": mid, "result": {}})
                        break
            except EOFError:
                pass
            finally:
                conn.close()
                listener.close()

        t = threading.Thread(target=cdp_server, daemon=True)
        t.start()
        with tempfile.TemporaryDirectory(dir="/private/tmp") as td:
            pf = Path(td) / "DevToolsActivePort"
            pf.write_text(f"{port}\n/devtools/browser/test-id\n")
            res = lv.browser_login(v.V, "home-assistant", "agy", devtools_port_file=str(pf))
        t.join(2)
        self.assertTrue(res["ok"])
        self.assertTrue(res["filled_password"])
        self.assertTrue(res["submitted"])
        self.assertNotIn(pw, json.dumps(res))
        self.assertIn("[REDACTED]", res["page_url"])
        self.assertEqual(len(seen_expressions), 1)
        self.assertIn('"hosts": ["10.0.0.42"]', seen_expressions[0])


if __name__ == "__main__":
    unittest.main()
