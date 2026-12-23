"""Exercise real signatures with disposable credentials. No external services."""
import importlib.util,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("base",Path(__file__).with_name("test_private.py"))
base=importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
v=base.v
s=v.sharing
URL='https://example.invalid/account'

class Sharing(unittest.TestCase):
    setUp=base.Independent.setUp
    tearDown=base.Independent.tearDown
    op=base.Independent.op
    proof=base.Independent.proof
    def share(self,name='printer',who='claude',mode='allow',url=URL,swap=None):
        with v.Link(base.who,'share',name) as link:
            body=[name,link.config['entry'],who,mode,url,link.previous,link.nonce]
            proof=self.proof(link,token=s.challenge(v.V,body))
            proof.update(who=who,mode=mode,url=swap or url)
            return v.perform(link,proof)
    def test_saved_private_and_reusable(self):
        self.op('add')
        self.assertFalse(s.listing(v.V))
        self.share()
        with patch.object(s,'get') as get:
            for _ in range(3):s.run(v.V,'printer','claude')
            self.assertEqual(get.call_count,3)
            self.assertEqual(get.call_args.args[1:],(URL,'Bearer '+self.random))
            with self.assertRaises(v.Blocked):s.run(v.V,'printer','agy')
            self.assertEqual(get.call_count,3)
    def test_exact_target(self):
        self.op('add')
        with self.assertRaises(Exception):self.share(swap=URL+'/other')
        self.assertFalse(s.listing(v.V))
        for url in ['http://example.invalid','https://foo@bar.invalid','https://bar.invalid?token=a','https://foo.invalid/\r\n']:
            with self.assertRaises(Exception):self.share(url=url)
    def test_revoke_preserves_other_grants(self):
        self.op('add')
        self.share()
        self.share(who=base.A)
        self.share(mode='remove',url='')
        self.assertEqual(len(s.listing(v.V)),1)
        self.assertEqual(len(list(v.HOME.glob('share-*.key'))),1)
        v.main(['unshare','printer'])
        self.assertFalse(s.listing(v.V))
        self.assertFalse(list(v.HOME.glob('share-*.key')))
        self.op('check')
    def test_rotation(self):
        self.op('add')
        self.share()
        self.op('update')
        self.assertFalse(s.listing(v.V))
    def test_lock(self):
        self.op('add')
        self.share()
        with patch.object(v.caps,'lock'),patch.object(v,'local',return_value='locked'):
            v.main(['lock'])
        self.assertFalse(s.listing(v.V))
    def test_failure_stops(self):
        self.op('add')
        self.share()
        with patch.object(s,'get',side_effect=OSError) as net:
            with self.assertRaises(OSError):s.run(v.V,'printer','claude')
            with self.assertRaises(v.Blocked):s.run(v.V,'printer','claude')
            self.assertEqual(net.call_count,1)
    def test_automation_separate(self):
        self.op('add')
        self.share()
        with self.assertRaises(v.Blocked):v.main(['automate','printer'])
        self.share(who='local')
        with patch.object(s,'get') as get:
            self.assertEqual(v.main(['automate','printer']),0)
            get.assert_called_once()
    def test_fixed_actions(self):
        with patch.object(v,'router') as router:
            self.op('add','xfinity')
            self.share(name='xfinity',url='')
            with self.assertRaises(v.Blocked):self.share(name='xfinity')
            s.run(v.V,'xfinity','claude')
            self.assertEqual(router.call_count,2)
    def test_legacy_encryption_scope(self):
        self.assertEqual(v.scope('printer'),'storage-only')
        self.assertEqual(v.scope('github'),'storage-only')
        self.assertEqual(v.scope('xfinity'),'router-check')
    def test_typed(self):
        for kind in ['login','token']:
            with v.Link(base.who,'add',kind) as link:
                proof=self.proof(link)
                proof.update(kind=kind,username='owner' if kind=='login' else '')
                v.perform(link,proof)
            self.share(kind)
            with patch.object(s,'get') as get:
                s.run(v.V,kind,'claude')
                self.assertTrue(get.call_args.args[2].startswith('Basic ' if kind=='login' else 'Bearer '))
    def test_no_redirect_or_response(self):
        with patch.object(s.http.client,'HTTPSConnection') as client:
            resp=client.return_value.getresponse.return_value
            resp.status=302
            with self.assertRaises(v.Blocked):s.get(v.V,URL,'Bearer dummy')
            client.return_value.request.assert_called_once()
            resp.read.assert_not_called()
    def batch_share(self,name='printer',targets=('agy','claude','codex'),url=URL,requester=None):
        with v.Link(base.who,'share',name,requester=requester) as link:
            picked=sorted(targets)
            body=['batch-v1',name,link.config['entry'],picked,url,link.previous,link.nonce]
            proof=self.proof(link,token=s.batch_challenge(v.V,body))
            proof.update(targets=picked,url=url)
            if not picked:proof.pop('key',None)
            return v.perform(link,proof),link.config
    def test_batch_share_and_codex_all_chats(self):
        self.op('add')
        msg,cfg=self.batch_share(targets=['codex','claude','agy'])
        self.assertIn('Codex (all chats)',msg)
        self.assertEqual(len(s.listing(v.V)),3)
        self.assertEqual(len(list(v.HOME.glob('share-*.key'))),3)
        with patch.object(s,'get') as get:
            # Any verified Codex chat (A or B) works via the app-wide 'codex' share.
            self.caller=base.A
            self.assertEqual(v.main(['run','printer']),0)
            self.caller=base.B
            self.assertEqual(v.main(['run','printer']),0)
            s.run(v.V,'printer','claude')
            s.run(v.V,'printer','agy')
            self.assertEqual(get.call_count,4)
        # Reopening share from an MCP app pre-fills existing_url and lists all current shares.
        with v.Link(base.who,'share','printer',requester='agy') as link:
            self.assertEqual(link.config['existing_url'],URL)
            self.assertEqual(link.config['requester'],'agy')
        # Batch removal clears all recipients and key files while keeping entry.
        self.batch_share(targets=[],url='')
        self.assertFalse(s.listing(v.V))
        self.assertFalse(list(v.HOME.glob('share-*.key')))
        self.op('check')
    def test_status_and_permissions_show_ongoing_shares(self):
        with patch.object(v,'router'):
            self.op('add','xfinity')
        self.batch_share(name='xfinity',targets=['codex','agy'],url='')
        self.audit.truncate(0); self.audit.seek(0)
        self.assertEqual(v.main(['status','xfinity']),0)
        self.assertIn('xfinity · saved · router-check · shared',self.audit.getvalue())
        self.audit.truncate(0); self.audit.seek(0)
        self.assertEqual(v.main(['permissions']),0)
        out=self.audit.getvalue()
        self.assertIn('Ongoing shares',out)
        self.assertIn('Codex (all chats)',out)
        self.assertIn('Google Antigravity',out)
    def test_codex_all_chats_fixed_service(self):
        with patch.object(v,'router') as router:
            self.op('add','xfinity')
            self.batch_share(name='xfinity',targets=['codex'],url='')
            self.caller=base.B
            self.assertEqual(v.main(['use','xfinity']),0)
            self.assertEqual(router.call_count,2)
    def test_save_and_share_handoff_no_replay(self):
        import http.client, json, threading
        with v.Link(base.who,'add','lamp') as link:
            t=threading.Thread(target=link.serve_forever,args=(.02,),daemon=True)
            t.start()
            try:
                def post(payload):
                    conn=http.client.HTTPConnection(*link.server_address,timeout=3)
                    headers={'Host':base.who[0],'Tailscale-User-Login':'test','X-Forwarded-For':base.who[2][0],
                             'Origin':link.origin,'Content-Type':'application/json'}
                    conn.request('POST',link.path,v.encode(payload),headers)
                    r=conn.getresponse()
                    data=r.read()
                    conn.close()
                    return r.status,data
                add_proof=self.proof(link)
                add_proof['share_after']=True
                code,raw=post(add_proof)
                self.assertEqual(code,200)
                resp=json.loads(raw)
                share_cfg=resp['share']
                self.assertEqual(share_cfg['op'],'share')
                self.assertNotEqual(share_cfg['nonce'],add_proof['nonce'])
                # Replaying the add proof must fail (nonce rotated).
                self.assertEqual(post(add_proof)[0],400)
                # Completing batch share with the new nonce succeeds and closes link.
                picked=['agy','codex']
                body=['batch-v1','lamp',share_cfg['entry'],picked,URL,share_cfg['previous'],share_cfg['nonce']]
                share_proof=self.proof(link,token=s.batch_challenge(v.V,body))
                share_proof.update(nonce=share_cfg['nonce'],targets=picked,url=URL)
                code2,raw2=post(share_proof)
                self.assertEqual(code2,200)
                self.assertIn(b'Google Antigravity',raw2)
                self.assertEqual(len(s.listing(v.V)),2)
                # Further POSTs are blocked once share completes.
                self.assertEqual(post(share_proof)[0],403)
            finally:
                link.shutdown()
                t.join()
if __name__=='__main__':unittest.main()
