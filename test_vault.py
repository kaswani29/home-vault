import contextlib
import http.client
import importlib.util
import io
import secrets
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

spec = importlib.util.spec_from_file_location("vault", Path(__file__).with_name("home-vault.py"))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
who = "home.test:8443", "owner", ["100.64.1.1"]


class Form(unittest.TestCase):
    def setUp(self):
        self.s = v.Local(who, "update", "xfinity")
        self.headers = {"Host": who[0], "Tailscale-User-Login": who[1], "X-Forwarded-For": who[2][0],
                        "Origin": "https://" + who[0], "Content-Type": "application/x-www-form-urlencoded"}
        self.data = ("a+&%é" + secrets.token_hex(12)).encode()
        self.body = urlencode({"nonce":self.s.nonce, "password":self.data})
        self.output = io.StringIO()
        self.context = contextlib.ExitStack()
        self.apply = self.context.enter_context(patch.object(v, "change", return_value="OK"))
        self.net = self.context.enter_context(patch.object(v, "network", return_value=who))
        self.context.enter_context(contextlib.redirect_stdout(self.output))
        self.context.enter_context(contextlib.redirect_stderr(self.output))
        threading.Thread(target=self.s.serve_forever, args=(.01,), daemon=True).start()

    def tearDown(self):
        self.s.shutdown()
        self.s.server_close()
        self.context.close()
        self.assertFalse(self.data.decode() in self.output.getvalue() or self.body in self.output.getvalue())

    def request(self, code, body=None, path=None, **changes):
        conn = http.client.HTTPConnection(*self.s.server_address, timeout=2)
        conn.request("GET" if body is None else "POST", path or self.s.path, body, dict(self.headers, **changes))
        reply = conn.getresponse()
        self.assertEqual(reply.status, code)
        self.assertEqual(reply.getheader("Referrer-Policy"), "same-origin")
        self.assertEqual(reply.getheader("Cache-Control"), "no-store")
        result = reply.read()
        conn.close()
        self.assertFalse(self.data in result)
        return result

    def test_scope(self):
        self.assertIn(b"type=password",self.request(200))
        for change in [{"Host":"evil"}, {"Tailscale-User-Login":"other"}, {"X-Forwarded-For":"100.64.1.1, 100.64.1.2"},
                       {"Origin":"null"}, {"Origin":"https://other"}, {"Content-Type":"text/plain"},
                       {"Transfer-Encoding":"chunked"}]:
            self.request(403,self.body,**change)
        self.request(403,self.body,path="/vault")
        for body in [self.body+"&action=add", self.body+"&password=x", self.body+"%00", self.body+"%xx",
                     self.body.replace(self.s.nonce,"old"), self.body+"x"*256, self.body+"%ff"]:
            self.request(400,body)
        self.apply.assert_not_called()
        self.request(200,self.body)
        self.request(403,self.body)
        self.request(403)
        self.assertTrue(self.apply.call_count==1 and self.apply.call_args.args==("update","xfinity",self.data))

    def test_expiry(self):
        self.s.deadline=0
        self.request(403,self.body)
        self.apply.assert_not_called()

    def test_new_device(self):
        self.net.return_value=(who[0],who[1],["100.64.1.2"])
        self.request(200,self.body)
        self.apply.assert_not_called()

    def test_revoke(self):
        self.s.op="revoke"
        self.assertNotIn(b"type=password",self.request(200))
        self.request(400,self.body)
        self.request(200,urlencode({"nonce":self.s.nonce,"confirm":"revoke"}))
        self.apply.assert_called_once_with("revoke","xfinity",b"")


class Actions(unittest.TestCase):
    def test_allowlist(self):
        with patch.object(v,"run") as run,contextlib.redirect_stdout(io.StringIO()):
            for args in [["use","xfinity","export"],["use","xfinity","https://other"],["use","printer"],
                         ["revoke","xfinity"],["phone","update","../bad"],["phone","add","x","password"]]:
                self.assertEqual(v.main(args),2)
            run.assert_not_called()

    def test_gateway(self):
        with patch.object(v,"original"),patch.object(v,"status",return_value="saved"),patch.object(v,"run") as run:
            run.return_value=subprocess.CompletedProcess([],0,(v.SUCCESS+"\n").encode())
            self.assertTrue(v.check("xfinity")[0])
            run.assert_called_once_with([v.GATEWAY,"check"],b"",38)
            run.return_value.stdout=b"Login rejected. No retry.\n"
            self.assertFalse(v.check("xfinity")[0])
            run.return_value.stdout=secrets.token_bytes(32)
            with self.assertRaises(v.Blocked):
                v.check("xfinity")
            self.assertEqual(run.call_count,3)

    def test_structured_results(self):
        for action,state,reply,expected in [
                ("status","saved",None,"saved"),
                ("status","saved (locked)",None,"locked"),
                ("check","saved (locked)",None,"locked"),
                ("check","absent",None,"absent"),
                ("check","revoked",None,"revoked"),
                ("check","blocked (revocation unconfirmed)",None,"revocation_pending"),
                ("check","saved",v.SUCCESS,"success"),
                ("check","saved","Login rejected. No retry.","rejected"),
                ("check","saved","Keychain entry unavailable.","unavailable"),
                ("check","saved","Connected devices page unconfirmed. No retry.","unconfirmed"),
                ("check","saved","Secure connection failed. No retry.","unavailable"),
                ("check","saved",secrets.token_hex(24),"unavailable")]:
            with self.subTest(action=action, state=state, expected=expected), patch.object(v,"status",return_value=state), patch.object(v,"original"), patch.object(v,"run") as run, contextlib.redirect_stdout(io.StringIO()) as output:
                if reply:
                    run.return_value=subprocess.CompletedProcess([],0,(reply+"\n").encode())
                code=v.main([action,"xfinity","--json"])
                row=v.json.loads(output.getvalue())
                self.assertEqual(code,0 if expected in ("saved","success") else 1)
                self.assertEqual(row["result"],expected)
                self.assertEqual(row["keychain_locked"],"(locked)" in state)
                self.assertIsNone(row["source_time"])
                self.assertIsNone(row["complete"])
                self.assertTrue(row["observed_at"].endswith("Z"))
                self.assertEqual(run.call_count, int(reply is not None))
                if reply:
                    self.assertFalse(reply in output.getvalue())
                    run.assert_called_once_with([v.GATEWAY,"check"], b"",38)

    def test_unavailable_is_not_absent(self):
        for failure in [v.Blocked(v.UNAVAILABLE),FileNotFoundError(),subprocess.TimeoutExpired("helper",1)]:
            with patch.object(v,"status",side_effect=failure),patch.object(v,"gateway") as call,contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(v.main(["check","xfinity","--json"]),1)
                row=v.json.loads(output.getvalue())
                self.assertEqual((row["result"],row["entry"],row["keychain_locked"]),("unavailable","unknown",None))
                call.assert_not_called()

    def test_revocation(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(v,"MARK",Path(tmp)/"state"),patch.object(v,"original"),patch.object(v,"gateway",return_value=(True,"OK")) as gw,patch.object(v,"core",return_value="saved"):
            v.change("revoke","xfinity",b"")
            self.assertEqual(v.status("xfinity"),"revoked")
            with self.assertRaises(v.Blocked):
                v.check("xfinity")
            gw.assert_not_called()
            v.change("add","xfinity",secrets.token_hex(24).encode())
            self.assertEqual(v.status("xfinity"),"saved")
            gw.assert_called_once_with()

    def test_phone_identity_and_ports(self):
        info={"Self":{"DNSName":"home.demo.ts.net.","ID":"mac","UserID":1},"BackendState":"Running",
              "Peer":{"a":{"OS":"iOS","Online":True,"UserID":1,"ID":"phone","TailscaleIPs":["100.64.1.1"]}},
              "User":{"1":{"LoginName":"owner"}}}
        pin={"mac":"mac","owner":1,"phone":"phone"}
        self.assertEqual(v.identity(info,pin)[0],"home.demo.ts.net:8443")
        info["Peer"]["a"]["ID"]="other"
        with self.assertRaises(v.Blocked):
            v.identity(info,pin)
        self.assertTrue(v.busy({"Foreground":{"a":{"TCP":{"8443":{}}}}}))
        self.assertFalse(v.busy({"TCP":{"443":{}}}))


if __name__=="__main__":
    unittest.main()
