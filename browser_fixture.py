"""Local-only fixture. Never opens Serve, the real vault or the router."""
import importlib.util
import os
import sys
import tempfile
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch
import io,hashlib
s=importlib.util.spec_from_file_location("v",Path(__file__).with_name("private_vault.py"))
v=importlib.util.module_from_spec(s)
s.loader.exec_module(v)
os.umask(0o077)
with tempfile.TemporaryDirectory() as d:
    v.HOME=Path(d)
    v.DB=v.HOME/"vault.json"
    v.SOCK=v.HOME/"grant.sock"
    v.transport.network=lambda:("localhost:8443","demo",["100.64.0.2"])
    v.gate.KNOWN={"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee":"Test chat A","bbbbbbbb-cccc-dddd-eeee-ffffffffffff":"Test chat B"}
    v.gate.current=lambda op:"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    origins=[]
    v.gate.origin=lambda db:origins[-1]
    calls=[]
    def dummy(code):
        calls.append(1)
        if len(code)!=35:
            raise v.Blocked("Login rejected. No retry.")
    v.router=dummy
    v.caps.github=lambda v,secret:None
    with patch.object(v.subprocess,"run",side_effect=AssertionError("Forbidden service")):
        for line in sys.stdin:
            op,name=line.strip().split()
            if op=="setup": name=""
            before=v.DB.read_bytes() if v.DB.exists() else None
            with v.Link(v.transport.network(),op,name) as server:
                server.host="localhost:"+str(server.server_port)
                server.origin="http://"+server.host
                v.transport.network=lambda:(server.host,"demo",["100.64.0.2"])
                print("URL",server.server_port,server.path,flush=True)
                with redirect_stdout(io.StringIO()):
                    while server.active():server.handle_request()
                if op in ("permissions","agents") and server.success and (not origins or op=="agents"):origins.append(server.origin)
                if not server.success:
                    assert (v.DB.read_bytes() if v.DB.exists() else None)==before
                print("END",int(server.success),len(calls),flush=True)
