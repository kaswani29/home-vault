"""Exercise reusable permissions using temporary signatures and fake transports."""
import importlib.util, unittest
from pathlib import Path
from unittest.mock import patch

def module(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

fixture=module('test_sharing')
v,s,base=fixture.v,fixture.s,fixture.base
bridge=module('assistant_bridge')

class Reuse(unittest.TestCase):
    setUp=fixture.Sharing.setUp
    tearDown=fixture.Sharing.tearDown
    op=fixture.Sharing.op
    proof=fixture.Sharing.proof
    share=fixture.Sharing.share

    def test_preflight(self):
        self.op('add')
        self.share()
        with patch.object(s.http.client,'HTTPSConnection') as factory:
            client=factory.return_value
            client.connect.side_effect=TimeoutError
            with self.assertRaises(v.BeforeSend):s.run(v.V,'printer','claude')
            client.request.assert_not_called()
            client.connect.side_effect=None
            client.getresponse.return_value.status=200
            s.run(v.V,'printer','claude')
            client.request.assert_called_once()
            client.getresponse.side_effect=TimeoutError
            with self.assertRaises(TimeoutError):s.run(v.V,'printer','claude')
            with self.assertRaises(v.Blocked):s.run(v.V,'printer','claude')
            self.assertEqual(client.request.call_count,2)

    def test_desktop(self):
        with patch.object(v,'router'):self.op('add','xfinity')
        self.share('xfinity',base.A,url='')
        with patch.object(v,'local') as legacy,patch.object(v,'request') as request:
            request.return_value=(503,b'')
            with self.assertRaises(v.BeforeSend):v.main(['use','xfinity'])
            request.assert_called_once_with('',{})
            request.side_effect=[(200,b'XFINITY check.jst'),(403,b'')]
            with self.assertRaises(v.Blocked):v.main(['use','xfinity'])
            with self.assertRaises(v.Blocked):v.main(['use','xfinity'])
            self.assertEqual(request.call_count,3)
            legacy.assert_not_called()
            self.caller=base.B
            legacy.return_value='success'
            v.main(['use','xfinity'])
            legacy.assert_called_once_with('check')

    def test_signed_client(self):
        with patch.object(v,'router'):self.op('add','xfinity')
        self.share('xfinity','agy',url='')
        def tool(op):return bridge.call('home_vault_'+op,{'service':'xfinity'})
        with patch.object(bridge,'v',v),patch.object(bridge,'caps',v.caps),patch.object(
            v.caps,'app',return_value='agy'),patch.object(v.caps,'contact') as legacy,patch.object(v,'router') as router:
            self.assertNotIn('No permission',tool('permission'))
            router.assert_not_called()
            for _ in range(2):tool('check')
            self.assertEqual(router.call_count,2)
            router.side_effect=OSError(self.random)
            self.assertNotIn(self.random,tool('check'))
            tool('check')
            self.assertEqual(router.call_count,3)
            legacy.assert_not_called()
