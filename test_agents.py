"""Ephemeral phone, keys, grants, and simulated adapters only."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import threading
import time
import unittest
from unittest.mock import patch,Mock

def module(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

base=module("test_private")
v=base.v
c=v.caps
m=module("assistant_bridge")

class Agents(unittest.TestCase):
    setUp=base.Independent.setUp
    tearDown=base.Independent.tearDown
    op=base.Independent.op
    proof=base.Independent.proof
    authorize=base.Independent.authorize

    def add(self):
        with patch.object(v,"router"):self.op("add","xfinity")

    def issue(self,who="claude",mode="once",name="xfinity"):
        with v.Link(base.who,"agents",name) as s:
            token=next(t for t,b in s.choices.items() if b["who"]==who and b["mode"]==mode)
            proof=self.proof(s,token=token)
            proof["choice"]=token
            v.perform(s,proof)
            return s.agent

    def launch(self,grant):
        t=threading.Thread(target=c.worker,args=(v,*grant),daemon=True)
        t.start()
        for i in range(100):
            if c.contact(v,*grant[:2],"status")=="active":return t
            time.sleep(.01)
        self.fail("worker unavailable")

    def test_once_and_peer(self):
        self.add()
        self.authorize(base.A,"always")
        before=v.gate.policy_path(v).read_bytes()
        g=self.issue()
        t=self.launch(g)
        with patch.object(v,"router") as r,patch.object(c,"peer",return_value="agy") as p:
            self.assertEqual(c.contact(v,*g[:2],"check"),"denied")
            r.assert_not_called()
            p.return_value="claude"
            self.assertEqual(c.contact(v,*g[:2],"check"),"success")
            t.join(2)
            self.assertEqual(c.contact(v,*g[:2],"check"),"locked")
            self.assertFalse(c.tickets(v,v.load(),"xfinity"))
            self.assertEqual(r.call_count,1)
        self.assertEqual(before,v.gate.policy_path(v).read_bytes())
        self.assertIn(base.A,v.gate.tickets(v,v.load()))
        v.main(["activity"])

    def test_app_scope_and_revoke(self):
        self.add()
        with v.Link(base.who,"agents","xfinity",requester="agy") as s:
            self.assertEqual({b["who"] for b in s.choices.values()},{"agy"})
            self.assertEqual({b["mode"] for b in s.choices.values()},{"once","hour"})
            a,b=list(s.choices)
            proof=self.proof(s,token=a)
            proof["choice"]=b
            with self.assertRaises(Exception):v.perform(s,proof)
        g=self.issue("agy","hour")
        t=self.launch(g)
        with patch.object(v,"router") as r,patch.object(c,"peer",return_value="agy"):
            self.assertEqual(c.contact(v,*g[:2],"check"),"success")
            self.assertEqual(c.contact(v,*g[:2],"check"),"cooldown")
            self.assertEqual(r.call_count,1)
        self.issue("agy","remove")
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertIn("xfinity",v.load()["entries"])

    def test_failure(self):
        self.add()
        g=self.issue()
        t=self.launch(g)
        with patch.object(v,"router",side_effect=ValueError(self.random)),patch.object(c,"peer",return_value="claude"):
            self.assertEqual(c.contact(v,*g[:2],"check"),"unavailable")
        t.join(2)
        self.assertFalse(c.tickets(v,v.load(),"xfinity"))

    def test_tamper(self):
        self.add()
        self.issue()
        f=c.path(v,"xfinity")
        obj=json.loads(f.read_bytes())
        obj["agy"]=obj.pop("claude")
        obj["agy"]["body"]["who"]="agy"
        f.write_bytes(v.encode(obj))
        with self.assertRaises(Exception):c.tickets(v,v.load(),"xfinity")

    def test_expiry_and_invalidated_version(self):
        self.add()
        self.issue()
        with patch.object(time,"time",return_value=time.time()+601):
            self.assertFalse(c.tickets(v,v.load(),"xfinity"))
        with patch.object(v,"router"):self.op("update","xfinity")
        self.assertFalse(c.tickets(v,v.load(),"xfinity"))

    def test_lock(self):
        self.add()
        self.authorize(base.A,"always")
        g=self.issue()
        t=self.launch(g)
        v.main(["lock"])
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertTrue(v.gate.tickets(v,v.load()))
        self.assertFalse(c.tickets(v,v.load(),"xfinity"))

    def test_private_pair(self):
        user=secrets.token_hex(16)
        with v.Link(base.who,"add","work") as s:
            p=self.proof(s)
            p.update(kind="login",username=user)
            v.perform(s,p)
        v.main(["list"])
        self.assertNotIn(user,self.audit.getvalue())
        self.assertFalse(user.encode() in v.DB.read_bytes())
        db=v.load()
        self.assertTrue(json.loads(v.unseal(db,"work",self.key))==[user,self.random])
        with self.assertRaises(v.Blocked):v.allowed("agents","work",db)
        db["entries"]["work"]["kind"]="token"
        with self.assertRaises(v.Blocked):v.unseal(db,"work",self.key)
        self.external.assert_not_called()

    def test_github(self):
        user=secrets.token_hex(10)
        response=Mock(status=200)
        response.read.return_value=v.encode({"login":user,"other":self.random})
        with patch.object(c.http.client,"HTTPSConnection") as connect:
            conn=connect.return_value
            conn.getresponse.return_value=response
            with v.Link(base.who,"add","github") as s:
                proof=self.proof(s)
                proof.update(kind="github-token",password="github_pat_"+self.random,username=user)
                v.perform(s,proof)
            self.assertEqual(connect.call_args.args,("api.github.com",))
            self.assertTrue(conn.request.call_args.args==("GET","/user"))
            self.assertNotIn(user,self.audit.getvalue())
            self.assertFalse(user.encode() in v.DB.read_bytes())
            g=self.issue(base.A,"once","github")
            t=self.launch(g)
            with patch.object(c,"peer",return_value=base.A):
                self.assertEqual(c.contact(v,*g[:2],"check"),"success")
            t.join(2)
            before=v.DB.read_bytes()
            response.status=302
            with self.assertRaises(v.Blocked):self.op("check","github")
            self.assertEqual(conn.request.call_count,3)
            self.assertTrue(before==v.DB.read_bytes())

    def test_legacy_label(self):
        db=v.load()
        db["entries"]["github"]=v.seal(db,"github",self.key,self.random.encode())
        v.commit(db)
        self.op("check","github")
        self.assertFalse(c.supported(db,"github"))
        with self.assertRaises(v.Blocked):v.allowed("agents","github",db)

    def test_mcp_request_through_phone_and_worker(self):
        # Replace only the hardware, remote transport, OS parent and actual router.
        # Use the production phone approval, worker, signed grants, CLI entry and MCP handlers.
        self.add()
        def serve(op,name,factory,announce):
            with factory(base.who,op,name) as page:
                announce(page.origin+page.path)
                self.assertEqual([b["who"] for b in page.choices.values()],["agy","agy"])
                token=next(t for t,b in page.choices.items() if b["mode"]=="once")
                proof=self.proof(page,token=token)
                proof["choice"]=token
                v.perform(page,proof)
                page.success=True
                return page
        def local_request(name):
            urls=[]
            thread=threading.Thread(target=v.phone,args=("agents",name,"agy",urls.append),daemon=True)
            thread.start()
            self.worker=thread
            for _ in range(150):
                if c.contact(v,name,"agy","status")=="active":break
                time.sleep(.01)
            self.assertTrue(urls and urls[0].startswith("https://test.invalid:8443/vault/"))
            return "Private link"
        def tool(action):
            msg={"id":1,"jsonrpc":"2.0","method":"tools/call","params":{
                "name":"home_vault_"+action,"arguments":{"service":"xfinity"}}}
            result=m.respond(msg)
            self.assertNotIn(self.random,str(result))
            return result["result"]["content"][0]["text"]
        with patch.object(m,"v",v),patch.object(m,"caps",c),patch.object(c,"app",return_value="agy"),patch.object(
            v.transport,"serve",side_effect=serve),patch.object(m,"request",side_effect=local_request),patch.object(v,"router") as r:
            self.assertIn("No permission",tool("permission"))
            self.assertEqual(tool("request"),"Private link")
            self.assertIn("active",tool("permission"))
            r.assert_not_called()
            self.assertIn("accessible",tool("check"))
            self.worker.join(2)
            self.assertIn("No permission",tool("check"))
            self.assertEqual(r.call_count,1)
            self.assertFalse(self.worker.is_alive())

    def test_protocol(self):
        msg={"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude"}}}
        self.assertIn("result",m.respond(msg))
        msg.update(method="tools/call",params={"name":"home_vault_check","arguments":{"service":"xfinity"}})
        with patch.object(m.caps,"app",return_value=None),patch.object(m.caps,"contact") as send:
            self.assertIn("Unverified",str(m.respond(msg)))
            msg["params"]["arguments"]["url"]=self.random
            result=str(m.respond(msg))
            self.assertNotIn(self.random,result)
            self.assertIn("Invalid",result)
            send.assert_not_called()
        with patch.object(m.caps,"app",return_value="agy"),patch.object(m,"v",v),patch.object(m,"caps",c),patch.object(c,"app",return_value="agy"):
            self.add()
            self.issue("claude")
            self.assertIn("No permission",m.call("home_vault_permission",{"service":"xfinity"}))

if __name__=="__main__":unittest.main()
