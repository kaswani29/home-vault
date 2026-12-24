"""Home Vault v3 regressions. All storage, credentials and remote responses are synthetic."""
import io
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import assistant_bridge as bridge
import test_private as base

v = bridge.v
lv = v.local_vault


class Identity(unittest.TestCase):
    def test_signed_codex_candidates_require_correct_signature(self):
        exe = "/Library/Python.framework/bin/python"
        with patch.object(v.gate, "proc", return_value=(22,exe)), patch.object(
                v.gate, "ps", return_value=exe+" -IB "+str(v.caps.BRIDGE)), patch.object(
                v.caps, "pidpath") as path, patch.object(v.caps.subprocess, "run") as verify:
            for binary, team, ident in v.caps.SIGNERS["codex"]:
                self.assertEqual((team,ident),("2DC432GLL2","codex"))
                path.return_value = binary.resolve()
                verify.return_value.returncode = 0
                self.assertEqual(v.caps.app(v,123),"codex")
                requirement = verify.call_args.args[0][2]
                self.assertIn('identifier "codex"',requirement)
                self.assertIn('subject.OU] = "2DC432GLL2"',requirement)
                verify.return_value.returncode = 1
                self.assertIsNone(v.caps.app(v,123))

    def test_self_contained_plugin_path_and_fallback_signers(self):
        exe = "/opt/homebrew/bin/python3"
        plugin_script = str(v.ROOT / "assistant_bridge.py")
        with patch.object(v.gate, "proc", return_value=(22, exe)), patch.object(
                v.gate, "ps", return_value=exe + " -IB " + plugin_script), patch.object(
                v.caps, "pidpath", return_value=Path("/opt/homebrew/bin/codex")), patch.object(
                v.caps.subprocess, "run") as verify:
            verify.return_value.returncode = 0
            self.assertEqual(v.caps.app(v, 123), "codex")
            verify.return_value.returncode = 1
            self.assertIsNone(v.caps.app(v, 123))
        # Reject extra arguments or non-bridge scripts
        with patch.object(v.gate, "proc", return_value=(22, exe)), patch.object(
                v.gate, "ps", return_value=exe + " -IB " + plugin_script + " --extra"), patch.object(
                v.caps, "pidpath", return_value=Path("/opt/homebrew/bin/codex")), patch.object(
                v.caps.subprocess, "run") as verify:
            verify.return_value.returncode = 0
            self.assertIsNone(v.caps.app(v, 123))

    def test_shared_vault_data_dir_resolution(self):
        with tempfile.TemporaryDirectory(dir="/private/tmp") as td:
            tmp = Path(td)
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("HOME_VAULT_DATA_DIR", None)
                # /private/tmp test roots stay isolated in <root>/private
                self.assertEqual(v._default_home(tmp), tmp / "private")
                # Non-tmp plugin install root without local private/ uses shared Application Support dir
                fake_plugin = Path("/Users/example/.claude/plugins/cache/home-vault")
                self.assertEqual(
                    v._default_home(fake_plugin),
                    Path.home() / "Library/Application Support/HomeVault/private",
                )
            with patch.dict(os.environ, {"HOME_VAULT_DATA_DIR": str(tmp / "custom")}):
                self.assertEqual(v._default_home(tmp), (tmp / "custom").resolve())


class Core(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for attr, value in (("HOME", self.root), ("DB", self.root/"vault.json"), ("SOCK", self.root/"grant.sock")):
            self.enterContext(patch.object(v, attr, value))
        self.client = self.enterContext(patch.object(v.caps, "app", return_value="codex"))
        self.secret = secrets.token_urlsafe(30)
        self.sess = bridge.Session()

    def put(self, name="service", **options):
        args = dict(kind="token", auth="bearer", secret=self.secret, hosts=["example.org"], recipients=["codex"])
        return lv.put_secret(v.V, name, **{**args, **options})

    def rpc(self, method, **params):
        return bridge.respond(dict(jsonrpc="2.0", id=1, method=method, params=params), self.sess)

    def tool(self, tool, **args):
        result = self.rpc("tools/call", name="home_vault_"+tool, arguments=args)["result"]
        self.assertNotIn(self.secret, json.dumps(result))
        return result

    def data(self, tool, **args):
        res = self.tool(tool, **args)
        self.assertFalse(res.get("isError"), res)
        return res["structuredContent"]

    def apps(self):
        ui = {"io.modelcontextprotocol/ui": {"mimeTypes": [bridge.UI_MIME]}}
        return self.rpc("initialize", capabilities={"extensions":ui})["result"]

    def test_clients_and_optional_labels(self):
        self.assertEqual(v.caps.APPS, {"claude":"Claude Code","agy":"Google Antigravity","codex":"Codex"})
        self.assertEqual(len(v.caps.SIGNERS["codex"]), 2)
        path = self.root/"known_chats.json"
        self.assertEqual(v.gate.known_chats(path), {})
        path.write_text("{")
        self.assertEqual(v.gate.known_chats(path), {})
        path.write_text(json.dumps({base.A:"Demo", "bogus":"Invalid", base.B:8}))
        self.assertEqual(v.gate.known_chats(path), {base.A:"Demo"})

    def test_default_actions_legacy_records_and_no_implicit_network(self):
        for kind, action in [("login","browser"), ("password","file"), ("token","http")]:
            self.assertEqual(self.put(kind, kind=kind, username="owner")["actions"], [action])
        data = lv.state(v.V)
        del data["login"]["actions"], data["login"]["rev"]
        lv.save_state(v.V, data)
        old = lv.state(v.V)["login"]
        self.assertEqual((old["actions"],old["rev"]), (["browser"],1))
        self.assertEqual(lv._decrypt_entry(v.V,"login","codex","browser")[2], self.secret)
        with self.assertRaises(v.Blocked):
            self.put(actions=["invalid"])
        self.put(hosts=[], actions=["http","browser"])
        with self.assertRaisesRegex(v.Blocked,"allowed hosts"):
            lv.http_call(v.V,"service","codex","https://example.org")
        with self.assertRaisesRegex(v.Blocked,"allowed hosts"):
            lv.browser_login(v.V,"service","codex")
        self.put(actions=[])
        path = self.root.parent/("template-"+secrets.token_hex(12))
        self.addCleanup(path.unlink, missing_ok=True)
        path.write_text("{{KEY}}")
        for fn in (lambda:lv.http_call(v.V,"service","codex","https://example.org"),
                   lambda:lv.browser_login(v.V,"service","codex"),
                   lambda:lv.exec_command(v.V,"service","codex","API_KEY",["tool"]),
                   lambda:lv.inject_file(v.V,"service","codex",str(path),"{{KEY}}")):
            with self.assertRaisesRegex(v.Blocked,"action is not allowed"):
                fn()
        self.assertEqual(path.read_text(),"{{KEY}}")

    def test_clean_environment_and_protected_roots(self):
        self.put(actions=["cli", "file"])
        with patch.dict(os.environ, UNRELATED_SECRET="private"), patch.object(lv.subprocess,"run") as run:
            run.return_value = Mock(stdout=b"",stderr=b"",returncode=0)
            lv.exec_command(v.V,"service","codex","API_KEY",["tool"])
            env = run.call_args.kwargs["env"]
            self.assertEqual(env.pop("API_KEY"),self.secret)
            self.assertLessEqual(set(env),{"PATH","HOME","USER","LANG","LC_ALL","TERM","TMPDIR"})
        home = self.root/"home"
        with patch.object(Path,"home",return_value=home), patch.object(v,"HOME",self.root/"other"):
            for d in (".claude",".aws",".gnupg"):
                target = home/d/"config"
                target.parent.mkdir(parents=True)
                target.touch()
                with self.assertRaisesRegex(v.Blocked, "protected directory"):
                    lv._safe_inject_path(v.V, str(target))

    def test_existing_public_http_tab_is_skipped(self):
        self.put(actions=["browser"])
        with patch.object(lv, "_discover_cdp_endpoint", return_value=("localhost",1,"/")), patch.object(lv,"_CDPClient") as factory:
            cdp = factory.return_value.__enter__.return_value
            cdp.send.return_value = {"targetInfos":[dict(type="page",targetId="x",url="http://example.org/login")]}
            for url in ("", "http://example.org/login"):
                with self.assertRaises(v.Blocked):
                    lv.browser_login(v.V, "service", "codex", url=url)
            self.assertEqual([c.args[0] for c in cdp.send.call_args_list], ["Target.getTargets"])
        self.assertIn("allowedHttpHost", lv._FILL_JS_TEMPLATE)

    def test_201_wins_over_bookkeeping_contention(self):
        self.put(hosts=["localhost"])
        lock = v.exclusive
        with patch.object(lv.http.client, "HTTPConnection") as connection, patch.object(
                v, "exclusive", side_effect=[lock(), v.Blocked("Another operation is in progress.")]):
            response = connection.return_value.getresponse.return_value
            response.status = 201
            response.getheader.return_value = self.secret
            response.read.return_value = b"Created"
            result = lv.http_call(v.V, "service", "codex", "http://localhost/", "POST")
            self.assertEqual((result["status"], result["body"]), (201, "Created"))
            self.assertNotIn(self.secret, str(result))

    def test_encoded_and_store_limits_rollback(self):
        old = self.put()
        with self.assertRaisesRegex(v.Blocked,"Encoded entry"):
            self.put(kind="login", username="a", secret="\x01"*8000)
        self.assertEqual(lv.state(v.V)["service"], old)
        self.assertEqual(v.caps.MAX_STORE_BYTES, 2*1024*1024)
        with patch.object(v.caps, "MAX_STORE_BYTES", lv.store_path(v.V).stat().st_size+5):
            with self.assertRaisesRegex(v.Blocked,"size limit"):
                self.put("another")
        self.assertEqual(len(list(self.root.glob("local-*.key"))), 1)
        self.assertEqual(lv.state(v.V), {"service":old})
        big = self.root/"big.json"
        v.caps.save(v.V, big, "x"*600000)
        self.assertEqual(len(v.caps.read(v.V,big,None)), 600000)
        big.write_bytes(b" "*2097153)
        with self.assertRaises(v.Blocked):
            v.caps.read(v.V,big,None)

    def test_discovery_is_filtered_and_redacted(self):
        self.put("public", hosts=["*.example.org:8443"], note=self.secret)
        self.put("private", recipients=["agy"])
        self.put("offline", hosts=[])
        self.put("paused")
        data = lv.state(v.V)
        data["paused"]["paused"] = True
        lv.save_state(v.V, data)
        found = self.data("find", host="api.example.org:8443", query="PUB", action="http")
        self.assertEqual(found["entries"], [dict(name="public",kind="token",hosts=["*.example.org:8443"],actions=["http"])])
        self.assertEqual(lv.find_entries(v.V,base.A), found["entries"])
        self.assertEqual(lv.find_entries(v.V,"codex",host="api.example.org"), [])
        self.assertEqual(lv.find_entries(v.V,"codex",action="cli"), [])
        self.assertEqual(lv.find_entries(v.V,"claude"), [])

    def test_form_versions_revocation_and_request_lifecycle(self):
        self.put()
        def form():
            return lv.form_config(v.V,"service","nonce")
        def submit(cfg, **fields):
            return lv.submit_form(v.V,cfg,dict(recipients=["codex"],secret=self.secret,**fields))
        cfg = form()
        lv.unshare_secret(v.V,"service")
        with self.assertRaises(v.Blocked):
            submit(cfg, expected_rev=2)
        self.assertFalse(lv.state(v.V)["service"]["recipients"])
        cfg = form()
        lv.delete_secret(v.V,"service")
        self.put()
        with self.assertRaises(v.Blocked):
            submit(cfg)
        cfg = form()
        lv.unshare_secret(v.V)
        self.assertEqual(json.loads((self.root/"local_meta.json").read_text())["lock_gen"],1)
        with self.assertRaises(v.Blocked):
            submit(cfg, expected_lock_gen=1)
        cfg = form()
        self.assertEqual(lv.request_status(v.V,cfg["request_id"])["status"],"pending")
        submit(cfg, action="cancel")
        self.assertEqual(lv.request_status(v.V,cfg["request_id"])["status"],"cancelled")
        cfg = form()
        with patch.object(lv.time,"time",return_value=lv.time.time()+601):
            self.assertEqual(lv.request_status(v.V,cfg["request_id"])["status"],"expired")
            with self.assertRaises(v.Blocked):
                submit(cfg)

    def test_protocol_resources_and_visibility(self):
        self.assertFalse(any("app_" in t["name"] for t in self.rpc("tools/list")["result"]["tools"]))
        self.assertTrue(self.tool("app_lock")["isError"])
        init = self.apps()
        self.assertEqual(init["serverInfo"]["version"], "3.2.0")
        self.assertEqual(init["capabilities"], {"tools":{}, "resources":{}})
        tools = {t["name"]:t for t in self.rpc("tools/list")["result"]["tools"]}
        for name in ("list","save","lock","delete","phone_link","status"):
            self.assertEqual(tools["home_vault_app_"+name]["_meta"],{"ui":{"visibility":["app"]}})
        for name in ("home_vault_manage","home_vault_save"):
            self.assertEqual(tools[name]["_meta"]["ui"],{"resourceUri":bridge.UI_URI})
        self.assertEqual([e["type"] for e in tools["home_vault_manage"]["_meta"]["com.google.antigravity/ui"]["entrypoints"]],["aux_pane","global"])
        self.assertEqual(self.rpc("resources/list")["result"]["resources"][0]["uri"],bridge.UI_URI)
        with patch.object(bridge,"ROOT",self.root), patch.object(Path,"is_file",return_value=True), patch.object(Path,"read_text",return_value="<html>test</html>") as read:
            self.assertIn("error", self.rpc("resources/read",uri="file:///private"))
            read.assert_not_called()
            item = self.rpc("resources/read",uri=bridge.UI_URI)["result"]["contents"][0]
            self.assertEqual((item["text"], item["mimeType"], item["_meta"]),("<html>test</html>",bridge.UI_MIME,{"ui":{"prefersBorder":False}}))
        self.client.return_value = None
        for name in ("app_list","app_lock","manage","find"):
            self.assertTrue(self.tool(name)["isError"])
        self.assertEqual(lv.lock_gen(v.V),0)

    def test_mcp_inline_save_metadata_lock_and_delete(self):
        self.apps()
        self.assertEqual(self.data("manage")["view"],"manage")
        cfg = self.data("save",name="shop",kind="login",host="example.org",reason="Sign in")
        self.assertEqual((cfg["actions"],cfg["host"],cfg["rev"],cfg["lock_gen"]),(["browser"],"example.org",0,0))
        rid = cfg["request_id"]
        self.assertEqual(self.data("request_status",request_id=rid)["status"], "pending")
        args = dict(name="shop",kind="login",hosts=["example.org"],actions=["browser","file"],recipients=["codex","agy"],
                    expected_lock_gen=0,expected_rev=0)
        saved = self.data("app_save",**args,secret=self.secret,username="private-user",note=self.secret)
        self.assertEqual(self.data("app_status",request_id=rid)["status"],"saved")
        with patch.object(v,"load",return_value={"entries":{"printer":self.secret}}):
            listing = self.data("app_list")
        self.assertEqual(listing["passkey"][0]["name"],"printer")
        self.assertNotIn("private-user", str(listing))
        self.assertNotIn("blob",str(listing))
        cf = self.data("save",name="shop")
        self.assertEqual(cf["existing"],listing["local"][0])
        self.assertEqual(cf["rev"],saved["rev"])
        self.assertTrue(self.tool("app_save",**args,secret=self.secret)["isError"])
        # Widening hosts/actions/recipients without re-entering secret is blocked.
        self.assertTrue(self.tool("app_save",**{**args,"expected_rev":cf["rev"],"hosts":["example.org","attacker.invalid"]})["isError"])
        self.assertTrue(self.tool("app_save",**{**args,"expected_rev":cf["rev"],"recipients":["codex","agy","claude"]})["isError"])
        # Narrowing access without re-entering secret is permitted.
        args.update(expected_rev=cf["rev"],recipients=["agy"],actions=["file"])
        self.data("app_save",**args)
        self.assertEqual(lv._decrypt_entry(v.V,"shop","agy","file")[2],self.secret)
        args.update(expected_rev=lv.state(v.V)["shop"]["rev"])
        v.sharing.save(v.V, {"printer":{}})
        self.assertEqual(self.data("app_lock")["lock_gen"], 1)
        self.assertEqual(v.sharing.state(v.V),{})
        self.assertTrue(self.tool("app_save",**args)["isError"])
        self.assertFalse(lv.state(v.V)["shop"]["recipients"])
        self.assertTrue(self.data("app_delete",name="shop")["deleted"])
        self.assertEqual(self.data("app_list")["local"], [])
        args.pop("expected_rev")
        args.update(expected_lock_gen=1, secret=self.secret, username="owner")
        self.assertTrue(self.data("app_save",**args)["saved"])
        self.assertTrue(self.tool("app_save",**args)["isError"])

    def test_phone_link_and_worker_options(self):
        self.apps()
        url = "https://demo.test:8443/vault/abc"
        with patch.object(v.transport,"network",return_value=("demo.test:8443","user",[])), patch.object(
                bridge,"_spawn_link", return_value=(url,None)) as spawn:
            inline = self.data("save",name="service")
            result = self.data("app_phone_link",name="service",hosts=["example.org"],actions=["cli"],recipients=["agy"])
            self.assertEqual(result["request_id"],inline["request_id"])
            self.assertEqual(result["url"],url)
            self.assertEqual(self.data("app_status",request_id=result["request_id"])["status"],"pending")
            flag, raw = spawn.call_args.args
            self.assertEqual(flag,"--save-phone")
            with patch.object(v,"phone") as phone:
                bridge.save_worker(raw,99,phone=True)
                self.assertEqual(phone.call_args.args[:3],("save","service","codex"))
                self.assertEqual(phone.call_args.kwargs["recipients"],["agy"])
                self.assertEqual(phone.call_args.kwargs["actions"],["cli"])
            cfg = self.data("save",name="service",mode="phone")
            self.assertEqual(cfg["phone_url"],url)
        with patch.object(v,"phone",return_value=0) as phone:
            self.assertEqual(v.main(["save","service","--phone","--actions","cli,file","--host","example.org"]),0)
            self.assertEqual(phone.call_args.args,("save","service"))
            self.assertEqual(phone.call_args.kwargs["actions"],["cli","file"])

    def test_error_text_and_large_frames(self):
        for tool,args in [("http",{}),("save",{"name":"demo","secret":self.secret}),("request_status",{"request_id":"../bad"})]:
            result=self.tool(tool,**args)
            self.assertEqual(result["content"][0]["text"],"Invalid arguments.")
            self.assertTrue(result["isError"])
        self.assertTrue(self.tool("http",name="missing",url="https://example.org")["isError"])
        payload = dict(jsonrpc="2.0",id=1,method="tools/call",params={"name":"home_vault_http",
                       "arguments":dict(name="demo",url="https://example.org",body="x"*262144)})
        large = json.dumps(payload).encode()+b"\n"
        ping = b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
        self.assertEqual(bridge.LINE_LIMIT,524288)
        with patch.object(sys,"stdin",io.TextIOWrapper(io.BytesIO(large+b"x"*524289+b"\n"+ping))), patch.object(
                sys,"stdout",io.StringIO()) as out, patch.object(lv,"http_call",return_value={"status":403}) as call:
            bridge.serve()
            results = [json.loads(row) for row in out.getvalue().splitlines()]
        self.assertEqual(len(call.call_args.kwargs["body"]),262144)
        self.assertTrue(results[0]["result"]["isError"])
        self.assertIn("error",results[1])
        self.assertEqual(results[2]["result"],{})


if __name__ == "__main__":
    unittest.main()
