"""No real accounts, network destinations, hardware passkeys or vault data."""
from pathlib import Path
import io
import importlib.util
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
import unittest
import http.client
from types import SimpleNamespace
from contextlib import redirect_stdout,redirect_stderr
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("hv",Path(__file__).with_name("private_vault.py"))
v=importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
who=("test.invalid:8443","test",["100.64.1.1"])


A,B="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"


class Independent(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory(dir="/private/tmp")
        self.addCleanup(folder.cleanup)
        root=Path(folder.name)
        for name,value in [("HOME",root),("DB",root/"vault.json"),("SOCK",root/"grant.sock")]:
            mock=patch.object(v,name,value)
            mock.start()
            self.addCleanup(mock.stop)
        for owner,name,value in [(v.transport,"network",who),(v.subprocess,"run",None)]:
            mock=patch.object(owner,name,return_value=value)
            obj=mock.start()
            if name=="run":self.external=obj
            self.addCleanup(mock.stop)
        self.caller=A
        labels=patch.object(v.gate,"KNOWN",{A:"Test A",B:"Test B"})
        labels.start()
        self.addCleanup(labels.stop)
        for attr in ("current","peer"):
            mock=patch.object(v.gate,attr,side_effect=lambda *a:self.caller)
            mock.start()
            self.addCleanup(mock.stop)
        self.audit=io.StringIO()
        for scope in [redirect_stdout(self.audit),redirect_stderr(self.audit)]:
            scope.__enter__()
            self.addCleanup(scope.__exit__,None,None,None)
        self.random=secrets.token_hex(25)
        self.key=secrets.token_bytes(32)
        self.signer=v.ec.generate_private_key(v.ec.SECP256R1())
        self.cred=v.b64(secrets.token_bytes(32))
        with v.Link(who,"setup","") as s:
            v.perform(s,self.proof(s))

    def tearDown(self):
        for b in (self.random.encode(),v.b64(self.key).encode()):
            self.assertFalse(b in self.audit.getvalue().encode())
            for p in v.HOME.iterdir():
                if p.is_file():self.assertFalse(b in p.read_bytes())

    def proof(self,s,origin=None,flags=5,token=None):
        data=v.encode(dict(type="webauthn.get",origin=origin or s.origin,challenge=token or s.config["challenge"]))
        auth=v.hashlib.sha256(s.config["rp"].encode()).digest()+bytes([flags])+bytes(4)
        sig=self.signer.sign(auth+v.hashlib.sha256(data).digest(),v.ec.ECDSA(v.hashes.SHA256()))
        public=self.signer.public_key().public_bytes(v.serialization.Encoding.DER,v.serialization.PublicFormat.SubjectPublicKeyInfo)
        return dict(nonce=s.nonce,id=self.cred,client=v.b64(data),auth=v.b64(auth),signature=v.b64(sig),
                    public=v.b64(public),prf=True,key=v.b64(self.key),password=self.random)

    def op(self,op,name="printer"):
        with v.Link(who,op,name) as s:
            return v.perform(s,self.proof(s))

    def test_no_overwrite(self):
        self.op("add")
        first=v.DB.read_bytes()
        with self.assertRaises(v.Blocked):v.allowed("setup","",v.load())
        with self.assertRaises(v.Blocked):v.allowed("add","printer",v.load())
        with self.assertRaises(v.Blocked):v.allowed("unlock","printer",v.load())
        self.assertTrue(first==v.DB.read_bytes())
        self.assertEqual(v.DB.stat().st_mode & 0o777,0o600)
        self.external.assert_not_called()

    def test_action_and_integrity(self):
        self.op("add")
        db=v.load()
        self.assertTrue(v.unseal(db,"printer",self.key)==self.random.encode())
        with self.assertRaises(v.Blocked):v.unseal(db,"printer",secrets.token_bytes(32))
        db["entries"]["xfinity"]=db["entries"]["printer"]
        with self.assertRaises(v.Blocked):v.unseal(db,"xfinity",self.key)
        b=bytearray(v.raw(db["entries"]["printer"]))
        b[-1]^=1
        db["entries"]["printer"]=v.b64(b)
        with self.assertRaises(v.Blocked):v.unseal(db,"printer",self.key)
        self.external.assert_not_called()

    def test_spoofed_and_replayed_assertions(self):
        with v.Link(who,"add","printer") as s:
            for proof in [self.proof(s,"https://other.invalid"),self.proof(s,flags=1),
                          dict(self.proof(s),id="other"),dict(self.proof(s),signature=v.b64(bytes(64)))]:
                with self.assertRaises(Exception):v.perform(s,proof)
            old=self.proof(s)
        with v.Link(who,"add","printer") as fresh:
            with self.assertRaises(v.Blocked):v.perform(fresh,old)
        self.assertEqual(v.load()["entries"],{})

    def test_post(self):
        with v.Link(who,"add","printer") as s:
            t=threading.Thread(target=s.serve_forever,args=(.02,),daemon=True)
            t.start()
            try:
                def post(proof,**changes):
                    conn=http.client.HTTPConnection(*s.server_address,timeout=3)
                    headers={"Host":who[0],"Tailscale-User-Login":"test","X-Forwarded-For":who[2][0],
                             "Origin":s.origin,"Content-Type":"application/json"}
                    headers.update(changes)
                    conn.request("POST",s.path,v.encode(proof),headers)
                    r=conn.getresponse()
                    self.assertEqual(r.getheader("Cache-Control"),"no-store")
                    self.assertFalse(self.random.encode() in r.read())
                    conn.close()
                    return r.status
                proof=self.proof(s)
                self.assertEqual(post(proof,Origin="null"),403)
                self.assertEqual(post(proof,**{"X-Forwarded-For":"100.64.1.2"}),403)
                self.assertEqual(post(proof,**{"Tailscale-User-Login":"stranger"}),403)
                self.assertEqual(post(dict(proof,nonce="bad")),400)
                self.assertEqual(post(proof),200)
                self.assertEqual(post(proof),403)
            finally:
                s.shutdown()
                t.join()

    def test_phone_expiry(self):
        with v.Link(who,"add","printer") as s:
            s.deadline=0
            self.assertFalse(s.active())

    def test_failed_update_preserves_predecessor(self):
        with patch.object(v,"router") as router:
            self.op("add","xfinity")
            first=v.DB.read_bytes()
            router.side_effect=v.Blocked("Login rejected. No retry.")
            with self.assertRaises(v.Blocked):self.op("update","xfinity")
            self.assertEqual(router.call_count,2)
            self.assertTrue(v.DB.read_bytes()==first)
            with patch.object(v.os,"replace",side_effect=OSError()):
                with self.assertRaises(OSError):self.op("revoke","xfinity")
            self.assertTrue(first==v.DB.read_bytes())
            self.op("revoke","xfinity")
            self.assertNotIn("xfinity",v.load()["entries"])

    def test_cli_and_routing(self):
        for args in [["read","xfinity"],["use","printer"],["use","xfinity","url"],
                     ["phone","update","../unsafe"],["phone","add","thing","text"]]:
            self.assertEqual(v.main(args),2)
        with self.assertRaises(v.Blocked):v.request("https://other.invalid",{})
        self.external.assert_not_called()
        def result(body):
            return SimpleNamespace(returncode=0,stdout=b"HTTP/1.1 200 OK\r\nSet-Cookie: test=value; Secure\r\n\r\n"+body)
        self.external.side_effect=[result(b"XFINITY check.jst"),result(b"ok"),result(b"Connected devices")]
        v.router(self.random.encode())
        calls=self.external.call_args_list
        self.assertEqual(len(calls),3)
        for call in calls:
            args=call.args[0]
            self.assertEqual(args[0],"/usr/bin/curl")
            self.assertFalse(self.random in str(args))
            self.assertIn("myrouter.io:443:10.0.0.1",args)
            self.assertNotIn("--location",args)
            self.assertNotIn("--insecure",args)
        self.assertTrue(b"password=" in calls[1].kwargs["input"])

    def authorize(self,chat=A,mode="hour"):
        with v.Link(who,"permissions","xfinity") as page:
            token=next(t for t,b in page.choices.items() if b.get("chat")==chat and b["mode"]==mode)
            proof=self.proof(page,token=token)
            proof["choice"]=token
            return v.perform(page,proof)

    def test_isolation(self):
        t=self.start_grant(mode="always")
        with patch.object(v,"router") as r:
            self.caller=B
            self.assertEqual(v.local("check"),"denied")
            r.assert_not_called()
            self.caller=A
            self.assertEqual(v.local("check"),"success")
            self.authorize(B,"once")
            self.caller=B
            self.assertEqual(v.local("check"),"success")
            self.assertEqual(v.local("check"),"denied")
            self.authorize(A,"remove")
            t.join(2)
            self.assertEqual(v.local("status"),"locked")
            self.assertEqual(r.call_count,2)
            self.assertIn("xfinity",v.load()["entries"])

    def test_tamper_and_expiry(self):
        with patch.object(v,"router"):self.op("add","xfinity")
        self.authorize()
        db=v.load()
        self.assertIn(A,v.gate.tickets(v,db))
        with patch.object(v.time,"time",return_value=time.time()+3601):
            self.assertFalse(v.gate.tickets(v,db))
        file=v.gate.policy_path(v)
        rec=json.loads(file.read_bytes())
        rec[A]["body"]["mode"]="always"
        file.write_bytes(v.encode(rec))
        with self.assertRaises(Exception):v.gate.tickets(v,db)

    def test_scope_binding(self):
        with patch.object(v,"router"):self.op("add","xfinity")
        with v.Link(who,"permissions","xfinity") as s:
            once,other=list(s.choices)[:2]
            proof=self.proof(s,token=once)
            proof["choice"]=other
            with self.assertRaises(Exception):v.perform(s,proof)
        self.assertFalse(v.gate.tickets(v,v.load()))
        self.authorize(A,"always")
        with patch.object(v,"router"):self.op("update","xfinity")
        self.assertFalse(v.gate.tickets(v,v.load()))

    def start_grant(self,seconds=6,mode="hour"):
        with patch.object(v,"router"):self.op("add","xfinity")
        self.authorize(A,mode)
        version=v.fingerprint(v.load())
        t=threading.Thread(target=v.grant_loop,args=(self.key,version,seconds),daemon=True)
        t.start()
        for _ in range(100):
            if v.local("status")=="active":break
            time.sleep(.01)
        self.assertEqual(v.local("status"),"active")
        return t

    def test_grant_lock_and_restart(self):
        t=self.start_grant()
        with patch.object(v,"router") as router:
            self.assertEqual(v.local("check"),"success")
            self.assertEqual(router.call_count,1)
            self.assertEqual(v.local("lock"),"locked")
            t.join(2)
            self.assertFalse(t.is_alive())
            self.assertEqual(v.local("status"),"locked")
            self.assertTrue(v.unseal(v.load(),"xfinity",self.key)==self.random.encode())

    def test_expiry(self):
        t=self.start_grant(.75)
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertEqual(v.local("check"),"locked")

    def test_revocation_invalidates_session(self):
        t=self.start_grant()
        self.op("revoke","xfinity")
        t.join(2)
        self.assertEqual(v.local("check"),"locked")
        self.external.assert_not_called()

    def test_failure_ends_grant(self):
        t=self.start_grant()
        with patch.object(v,"router",side_effect=v.Blocked("Login rejected. No retry.")) as r:
            self.assertEqual(v.local("check"),"rejected")
            t.join(2)
            self.assertEqual(v.local("check"),"locked")
            self.assertEqual(r.call_count,1)


if __name__=="__main__":
    unittest.main()
