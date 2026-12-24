"""Local-only end-to-end status timing. Copies programs, never user records or configuration."""
import hashlib, importlib.util, math, os, random, secrets, shutil, statistics, subprocess, sys
import tempfile, threading, time
from pathlib import Path
from unittest.mock import patch

SOURCE=Path(__file__).resolve().parent
FILES=("home-vault.py","private_vault.py","chat_gate.py","capabilities.py","sharing.py","local_vault.py","ram_session.py")
CHAT="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

def fixture(root,source):
    for name in FILES: shutil.copy2(source/name,root/name)
    shutil.copy2(SOURCE/"SessionCLI",root/"SessionCLI")
    (root/"home-vault").symlink_to(root/"SessionCLI")
    spec=importlib.util.spec_from_file_location("demo",root/"private_vault.py")
    v=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(v)
    v.prepare()
    key=secrets.token_bytes(32)
    signer=v.ec.generate_private_key(v.ec.SECP256R1())
    pub=signer.public_key().public_bytes(v.serialization.Encoding.DER,v.serialization.PublicFormat.SubjectPublicKeyInfo)
    db=dict(version=1,vault=v.b64(secrets.token_bytes(32)),rp="test.invalid",
            public=v.b64(pub),credential=v.b64(secrets.token_bytes(32)),entries={})
    db["entries"]["xfinity"]=v.seal(db,"xfinity",key,secrets.token_bytes(29))
    v.commit(db)
    def save(lifetime=None):
        age=0 if lifetime is None else 600-lifetime
        body=dict(chat=CHAT,entry=v.b64(v.fingerprint(db)),mode="always" if lifetime is None else "once",
                  action="xfinity:router-check",random=secrets.token_hex(24),
                  at=time.time()-age,tick=time.monotonic()-age)
        raw=v.encode(dict(type="webauthn.get",origin=v.gate.origin(db),challenge=v.gate.challenge(v,body)))
        auth=hashlib.sha256(db["rp"].encode()).digest()+bytes([5])+bytes(4)
        sig=signer.sign(auth+hashlib.sha256(raw).digest(),v.ec.ECDSA(v.hashes.SHA256()))
        proof=dict(id=db["credential"],client=v.b64(raw),auth=v.b64(auth),signature=v.b64(sig))
        v.gate.persist(v,{CHAT:dict(body=body,proof=proof)})
    def forbidden(*args):raise AssertionError("Network calls forbidden")
    v.router=v.request=forbidden
    v.reads=0
    load=v.load
    def counted():
        v.reads+=1
        return load()
    v.load=counted
    def start():
        t=threading.Thread(target=v.grant_loop,args=(key,v.fingerprint(db)),daemon=True)
        t.start()
        for i in range(100):
            if v.local("status")=="active":return t
            time.sleep(.01)
        raise AssertionError("test receiver did not start")
    save()
    return v,save,start

def run(root,program,args,ok=True):
    cmd=[str(root/program),'private',*args.split()]
    then=time.perf_counter_ns()
    p=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,timeout=7)
    duration=(time.perf_counter_ns()-then)/1e6
    assert (p.returncode==0)==ok
    return duration,p.stdout

def stop(v,t):
    if t.is_alive():v.local("lock")
    t.join(2)
    assert not t.is_alive()

def exercises(root,source,rounds):
    v,save,start=fixture(root,source)
    legacy=source!=SOURCE
    t=start()
    try:
        if not legacy:
            # Native read-only routes should work even without the Python fallback.
            (root/"private_vault.py").rename(root/"hidden")
            try:
                for args in ("status xfinity","status","list","permissions"):
                    assert b"active" in run(root,"home-vault",args)[1]
            finally:(root/"hidden").rename(root/"private_vault.py")
        rng=random.Random(145)
        for args in ("status xfinity","permissions","status"):
            baseline=run(root,"home-vault.py",args)[1]
            assert b"active" in baseline
            assert run(root,"home-vault",args)[1]==baseline
            if legacy:continue
            times={"home-vault.py":[],"home-vault":[]}
            for i in range(rounds if args=="status xfinity" else max(rounds//2,2)):
                order=list(times)
                rng.shuffle(order)
                for which in order:
                    elapsed,output=run(root,which,args)
                    assert output==baseline
                    times[which].append(elapsed)
                time.sleep(.01)
            old,new=times.values()
            def summary(t):return round(statistics.median(t),3),round(sorted(t)[math.ceil(.95*len(t))-1],3)
            print(args,len(old),'median/p95 ms before',summary(old),'after',summary(new),
                  'speedup',round(statistics.median(old)/statistics.median(new),1),flush=True)
        time.sleep(.1)
        base=v.reads
        time.sleep(3.2)
        count=v.reads-base
        print("idle reads in 3.2s",count,flush=True)
        if not legacy:assert count==0
        begin=time.perf_counter()
        v.gate.persist(v,{})
        t.join(1.5)
        assert not t.is_alive()
        print("revocation to exit ms",round(1000*(time.perf_counter()-begin),3),flush=True)
    finally:stop(v,t)
    assert b"locked" in run(root,"home-vault","status xfinity")[1]
    if legacy:return
    save(.55)
    t=start()
    t.join(1.5)
    assert not t.is_alive()
    save()
    with patch("select.kqueue",side_effect=OSError("unavailable")):
        t=start()
        v.gate.persist(v,{})
        t.join(1.6)
        assert not t.is_alive()
    save()
    t=start()
    try:
        with v.gate.policy_path(v).open("wb") as file:file.write(b"{}")
        t.join(1.5)
        assert not t.is_alive()
    finally:stop(v,t)
    save()
    assert run(root,"home-vault","--help")[1]==run(root,"home-vault.py","--help")[1]
    assert b"locked" in run(root,"home-vault","status xfinity")[1]
    assert b"absent" in run(root,"home-vault","status fixture")[1]
    assert b"approved" not in run(root,"home-vault","permissions")[1]
    assert b"locked" in run(root,"home-vault","permissions")[1]
    assert b"active" not in run(root,"home-vault","use xfinity",ok=False)[1]
    print("PASS idle, replacement, expiry, watch fallback, in-place revocation, locked, missing entry and delegation")

if __name__=="__main__":
    os.umask(0o077)
    for source in ([SOURCE/"before",SOURCE] if (SOURCE/"before").is_dir() else [SOURCE]):
        print("older worker" if source!=SOURCE else "updated worker",flush=True)
        with tempfile.TemporaryDirectory(dir="/private/tmp") as d:
            exercises(Path(d),source,int(sys.argv[1]) if len(sys.argv)>1 else 3)
