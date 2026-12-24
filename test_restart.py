"""A real process exit must invalidate a local grant. Uses an isolated copy."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

child = """
import secrets
import private_vault as v
v.prepare()
signer = v.ec.generate_private_key(v.ec.SECP256R1())
pub = signer.public_key().public_bytes(v.serialization.Encoding.DER,v.serialization.PublicFormat.SubjectPublicKeyInfo)
db = dict(version=1,vault=v.b64(secrets.token_bytes(32)),rp='test.invalid',public=v.b64(pub),credential=v.b64(secrets.token_bytes(32)),entries={})
key=secrets.token_bytes(32)
db['entries']['xfinity']=v.seal(db,'xfinity',key,secrets.token_bytes(40))
v.commit(db)
def no_router(*args):
    raise AssertionError()
v.router=no_router
v.gate.tickets=lambda *args: {"test":{"body":{"mode":"always"}}}
v.grant_loop(key,v.fingerprint(db),seconds=20)
"""
if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/private/tmp") as folder:
        root=Path(folder)
        for name in ("home-vault.py","private_vault.py","chat_gate.py","capabilities.py","sharing.py","local_vault.py","ram_session.py"):
            shutil.copy2(Path(__file__).with_name(name),root/name)
        # Only import this test's copied modules in an otherwise empty folder.
        process=subprocess.Popen([sys.executable,"-IB","-c","import sys;sys.path.insert(0,'.')\n"+child],cwd=folder)
        def status():
            return subprocess.check_output([str(root/"home-vault.py"),"private","status","xfinity"],timeout=5,cwd=folder)
        try:
            for _ in range(35):
                if b"active" in status():
                    break
                time.sleep(.02)
            else:
                raise AssertionError("Session did not become ready")
            before=(root/"private/vault.json").read_bytes()
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=3)
        assert b"locked" in status()
        assert (root/"private/vault.json").read_bytes()==before
        print("Process stopped. New process sees locked entry with unchanged ciphertext.")
