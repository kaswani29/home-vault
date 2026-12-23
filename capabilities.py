"""Signed assistant identities and fixed-service approval workers."""
import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import time

APPS={"claude":"Claude Code","agy":"Google Antigravity","codex":"Codex"}
BIN=Path.home()/".local/bin"
BRIDGE=BIN/"home-vault-mcp"
MAX_STORE_BYTES=2*1024*1024
SIGNERS={
    "codex":[
        (Path("/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"),"2DC432GLL2","codex"),
        (BIN/"codex","2DC432GLL2","codex"),
    ],
    "claude":[(BIN/"claude","Q6L2SF6YDW","com.anthropic.claude-code")],
    "agy":[
        (BIN/"agy","EQHXZ8M8AV","cli"),
        (Path("/Applications/Antigravity.app/Contents/Resources/bin/language_server"),"EQHXZ8M8AV","language_server"),
    ],
}
SERVICES={"xfinity":"router-check","github":"github-account-check"}
MODES=("once","hour")
REPLIES={"locked","active","denied","busy","rejected","success","unavailable","cooldown"}

def kind(db,name):
    record=db["entries"].get(name)
    return record["kind"] if isinstance(record,dict) else "password"

def supported(db,name):
    return bool(db and name in db["entries"] and name in SERVICES and
                kind(db,name)=={"xfinity":"password","github":"github-token"}[name])

def pack(v,db,name,proof,op):
    expected=kind(db,name) if op=="update" else ("github-token" if name=="github" else "password")
    typ=proof.get("kind",expected)
    v.demand(typ==expected or (op=="add" and name not in SERVICES and typ in ("login","token")))
    user=proof.get("username","")
    secret=proof["password"]
    v.demand(isinstance(secret,str) and isinstance(user,str))
    v.demand(0<len(secret.encode())<=(256 if name=="xfinity" else 4096) and "\0" not in secret,
             "Invalid secret length. No change.")
    if typ in ("login","github-token"):
        v.demand(user.strip() and len(user.encode())<=512 and not any(c in user for c in "\r\n\0"),
                 "Enter the username on your phone. No change.")
    else:
        v.demand(not user)
    if typ=="github-token":
        v.demand(re.fullmatch("[a-zA-Z0-9-]{1,39}",user) and re.fullmatch("github_pat_[A-Za-z0-9_]{15,255}",secret),
                 "Use a GitHub username and fine-grained personal access token.")
    return typ, secret.encode() if typ=="password" else v.encode([user,secret])

def github(v,payload):
    user,token=json.loads(payload)
    # No environment proxies, redirects, TLS key logging, debug, response forwarding or retries.
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile="/etc/ssl/cert.pem")
    conn=http.client.HTTPSConnection("api.github.com",timeout=10,context=context)
    try:
        v.sharing.connect(v,conn)
        conn.request("GET","/user",headers={"Authorization":"Bearer "+token,"User-Agent":"HomeVault",
                                           "Accept":"application/vnd.github+json"})
        response=conn.getresponse()
        if response.status==401: raise v.Blocked("Login rejected. No retry.")
        v.demand(response.status==200,"GitHub unavailable. No retry.")
        body=response.read(65537)
        v.demand(len(body)<=65536)
        account=json.loads(body,object_pairs_hook=v.unique)
        v.demand(isinstance(account.get("login"),str) and account["login"].lower()==user.lower(),
                 "GitHub account mismatch. No retry.")
    finally:
        conn.close()

def run(v,db,name,key):
    v.demand(supported(db,name))
    payload=v.unseal(db,name,key)
    if name=="xfinity": v.router(payload)
    elif name=="github": github(v,payload)
    else: raise v.Blocked(v.BAD)

def pidpath(pid):
    buf=ctypes.create_string_buffer(4096)
    if ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath(pid,buf,len(buf))<=0:raise ValueError()
    return Path(os.fsdecode(buf.value)).resolve()

def _bridge_args_ok(v,exe,args):
    head,sep,script=args.partition(" -IB ")
    if not sep or not script:return False
    if head!=exe:
        try:
            if Path(head).resolve()!=Path(exe).resolve():return False
        except OSError:return False
    if script in (str(BRIDGE),str(v.ROOT/"assistant_bridge.py")):return True
    try:
        resolved=Path(script).resolve()
        if resolved==(v.ROOT/"assistant_bridge.py").resolve():return True
        if BRIDGE.exists() and resolved==BRIDGE.resolve():return True
    except OSError:return False
    return False

def _verify_signer(v,pid,parent,exe,path,team,identifier):
    req='anchor apple generic and certificate leaf[subject.OU] = "'+team+'" and identifier "'+identifier+'"'
    if subprocess.run(["/usr/bin/codesign","-v","-R="+req,str(path)],env=v.gate.ENV,timeout=6,
                      stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:return False
    return v.gate.proc(pid)==(parent,exe) and pidpath(parent)==path

FALLBACK_SIGNERS=(
    ("codex",("codex",),"2DC432GLL2","codex"),
    ("claude",None,"Q6L2SF6YDW","com.anthropic.claude-code"),
    ("agy",("language_server","language_server_macos_arm","language_server_macos_x64"),"EQHXZ8M8AV","language_server"),
    ("agy",("agy",),"EQHXZ8M8AV","cli"),
)

def app(v,pid):
    """Verify the bridge launch and actual signed parent. Ignore clientInfo, env and request identity."""
    try:
        parent,exe=v.gate.proc(pid)
        if exe!=v.gate.proc(os.getpid())[1]:return None
        if not _bridge_args_ok(v,exe,v.gate.ps(pid,"args=")):return None
        path=pidpath(parent)
        for who,candidates in SIGNERS.items():
            for target,team,identifier in candidates:
                try:resolved=target.resolve()
                except OSError:continue
                if path!=resolved:continue
                return who if _verify_signer(v,pid,parent,exe,path,team,identifier) else None
        for who,basenames,team,identifier in FALLBACK_SIGNERS:
            if basenames is not None and path.name not in basenames:continue
            if _verify_signer(v,pid,parent,exe,path,team,identifier):return who
    except Exception: pass
    return None

def peer(v,conn,name):
    pid=conn.getsockopt(0,2)
    if name=="github" and v.gate.trusted_launch(pid,"github"):
        prefix=v.gate.proc(pid)[1]+" -IB "+str(v.ROOT/"private_vault.py")+" use github --desktop-chat="
        args=v.gate.ps(pid,"args=")
        if args.startswith(prefix) and v.gate.valid(args[len(prefix):]): return args[len(prefix):]
    return app(v,pid)

def label(v,who):
    return APPS.get(who) or v.gate.display(who)

def digest(v,db,name):
    return v.b64(hashlib.sha256(v.aad(db,name)+v.encode(db["entries"][name])).digest())

def signable(v,body):
    return v.b64(hashlib.sha256(v.encode(["home-vault-action-v2",body])).digest())

def save(v,path,obj):
    encoded=v.encode(obj)
    v.demand(len(encoded)<=MAX_STORE_BYTES,"Vault storage size limit reached. No change.")
    with tempfile.NamedTemporaryFile(dir=v.HOME,delete=False) as file:
        tmp=Path(file.name)
        try:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)

def read(v,path,fallback):
    if not path.exists():return fallback
    v.demand(not path.is_symlink() and path.stat().st_size<=MAX_STORE_BYTES,v.CORRUPT)
    return json.loads(path.read_bytes(),object_pairs_hook=v.unique)

def path(v,name): return v.HOME/("agents-"+name+".json")

def tickets(v,db,name):
    if not supported(db,name):return {}
    valid={}
    for who,ticket in read(v,path(v,name),{}).items():
        b=ticket["body"]
        v.demand((who in APPS or (name=="github" and v.gate.valid(who))) and
                 b["who"]==who and b["action"]==SERVICES[name] and b["mode"] in MODES,v.CORRUPT)
        if b["entry"]!=digest(v,db,name) or not v.gate.active(b):continue
        v.verify_assertion(ticket["proof"],db,v.gate.origin(db),signable(v,b))
        valid[who]=ticket
    return valid

def activity(v,name,who,event):
    # Under the DB lock. Only local, bounded, non-sensitive metadata.
    try:
        file=v.HOME/"activity.json"
        items=read(v,file,[])
        save(v,file,items[-99:]+[[int(time.time()),name,who,event]])
    except Exception: pass

def options(v,s,db,caller):
    name=s.name
    grants=tickets(v,db,name)
    s.policy=v.encode(grants)
    if caller in APPS:
        targets=[caller]
    else:
        v.demand(v.gate.valid(caller))
        targets=list(APPS)
        if name=="github":targets=list(dict.fromkeys([caller,*targets,*v.gate.KNOWN,*grants]))
    rows=[]
    s.choices={}
    for who in targets:
        row=dict(label=label(v,who),current=caller==who,app=who in APPS,actions={},
                 permission=grants[who]["body"]["mode"] if who in grants else "none")
        for mode in (*MODES,"remove"):
            if mode=="remove" and who not in grants:continue
            body=dict(who=who,action=SERVICES[name],mode=mode,entry=digest(v,db,name),
                      random=v.secrets.token_hex(24),at=int(time.time()),tick=int(time.monotonic()))
            token=signable(v,body)
            row["actions"][mode]=token
            s.choices[token]=body
        rows.append(row)
    s.config.update(chats=rows,requester=label(v,caller))

def approve(v,s,proof,db):
    token=proof["choice"]
    b=s.choices[token]
    name=s.name
    v.demand(token==signable(v,b))
    v.verify_assertion(proof,db,s.origin,token)
    grants=tickets(v,db,name)
    v.demand(v.encode(grants)==s.policy,"Permissions changed. Request a new link.")
    who=b["who"]
    if b["mode"]=="remove":
        del grants[who]
        save(v,path(v,name),grants)
        activity(v,name,who,"revoked")
        return "Removed permission for "+label(v,who)+". The credential is unchanged."
    v.demand(v.gate.active(b))
    key=v.raw(proof["key"],32)
    v.unseal(db,name,key)
    grants[who]=dict(body=b,proof=v.gate.signature_fields(proof))
    save(v,path(v,name),grants)
    s.agent=(name,who,key,b["entry"],token)
    activity(v,name,who,b["mode"])
    return "Approved "+label(v,who)+". No login attempted."

def stem(name,who):return "a-"+hashlib.sha256((name+":"+who).encode()).hexdigest()[:20]

def socket_path(v,name,who):return v.HOME/(stem(name,who)+".sock")

def contact(v,name,who,cmd):
    v.demand(cmd in ("status","lock","check"))
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
        c.settimeout(52 if cmd=="check" else 4)
        try:c.connect(str(socket_path(v,name,who)))
        except (FileNotFoundError,ConnectionRefusedError):return "locked"
        c.sendall(cmd.encode())
        c.shutdown(socket.SHUT_WR)
        answer=c.makefile("rb").read(32).decode()
        return answer if answer in REPLIES else "unavailable"

def worker(v,name,who,key,version,token):
    """One user-approved action per worker. No key transfer across sockets."""
    def current():
        db=v.load()
        grants=tickets(v,db,name)
        if who not in grants or version!=digest(v,db,name) or signable(v,grants[who]["body"])!=token:
            return None,None
        return db,grants
    location=socket_path(v,name,who)
    with v.exclusive(stem(name,who)), socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        if current()[0] is None:return
        location.unlink(missing_ok=True)
        server.bind(str(location))
        os.chmod(location,0o600)
        try:
            server.listen(4)
            last=None
            def validate():
                return current()[1]
            while True:
                c=v.next_request(server,path(v,name),validate,.6)
                if c is None:break
                with c:
                    c.settimeout(2)
                    try:cmd=c.makefile("rb").read(32)
                    except OSError:continue
                    result="denied"
                    try:
                        if cmd==b"lock":result="locked"
                        elif cmd==b"status":result="active" if validate() else "locked"
                        elif cmd==b"check" and peer(v,c,name)==who:
                            with v.exclusive():
                                db,grants=current()
                                if not db:result="locked"
                                elif last is not None and time.monotonic()-last<15:result="cooldown"
                                else:
                                    if grants[who]["body"]["mode"]=="once":
                                        del grants[who]
                                        save(v,path(v,name),grants)
                                    last=time.monotonic()
                                    activity(v,name,who,"check")
                                    try:
                                        run(v,db,name,key)
                                        result="success"
                                    except v.Blocked as err:
                                        result="rejected" if str(err) in ("Login rejected. No retry.","GitHub account mismatch. No retry.") else "unavailable"
                                    except Exception:result="unavailable"
                                    activity(v,name,who,result)
                    except v.Blocked as err:
                        result="busy" if str(err)=="Another operation is in progress." else "unavailable"
                    except Exception:result="unavailable"
                    try:c.sendall(result.encode())
                    except OSError:pass
                    if result in ("locked","rejected","unavailable"):break
        finally:location.unlink(missing_ok=True)

def start(v,grant):
    name,who,*_=grant
    # The predecessor terminates when its signed ticket changes.
    for _ in range(30):
        if not socket_path(v,name,who).exists():break
        time.sleep(.1)
    worker(v,*grant)

def lock(v):
    # Includes expired or retired workers. Stop before acknowledging.
    for location in v.HOME.glob("a-*.sock"):
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
            c.settimeout(5)
            try:c.connect(str(location))
            except (FileNotFoundError,ConnectionRefusedError):continue
            try:
                c.sendall(b"lock")
                c.shutdown(socket.SHUT_WR)
                reply=c.makefile("rb").read(32)
            except (BrokenPipeError,ConnectionResetError):
                reply=b""
            if reply==b"locked":continue
            # Revocation may wake a worker before it accepts the lock request.
            # Confirm that it released its exclusive lock and removed its socket.
            v.demand(not reply,"Lock unconfirmed.")
            for attempt in range(21):
                try:
                    with v.exclusive(location.stem):
                        if not location.exists():break
                except v.Blocked:pass
                if attempt==20:raise v.Blocked("Lock unconfirmed.")
                time.sleep(.01)
