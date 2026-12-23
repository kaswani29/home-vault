"""Local policy for the one named action. The surrounding macOS account is trusted."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

APP = "/Applications/ChatGPT.app"
HOST = APP+"/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
BASE = str(Path.home()/".local/bin/home-vault")+" private "
CMD = {"agents-xfinity":"phone agents xfinity","agents-github":"phone agents github","github":"use github","use":"use xfinity","identity":"identity","permissions":"phone permissions xfinity",
       "unlock":"phone unlock xfinity","check":"phone check xfinity"}
ENV = {"PATH":"/usr/bin:/bin"}
DENIED = "Unverified chat. Use the direct Home Vault command from Codex."
MODES = ("once","hour","always")


def valid(chat):
    return isinstance(chat,str) and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",chat)


def known_chats(path):
    """Optional display labels only. They never grant access."""
    try:
        if path.is_symlink() or path.stat().st_size > 65536:
            return {}
        rows = json.loads(path.read_bytes())
        if isinstance(rows, dict):
            return {key: label for key, label in rows.items()
                    if valid(key) and isinstance(label, str) and 0 < len(label) <= 120 and label.isprintable()}
    except (OSError, ValueError, RecursionError):
        pass
    return {}


KNOWN = known_chats(Path(__file__).resolve().parent / "private/known_chats.json")


def ps(pid,fields):
    return subprocess.check_output(["/bin/ps","-ww","-p",str(pid),"-o",fields],env=ENV,
                                   timeout=2,stderr=subprocess.DEVNULL,text=True).strip()


def proc(pid):
    parent,program=ps(pid,"ppid=,comm=").split(maxsplit=1)
    return int(parent),program


def trusted_launch(pid,operation):
    """Check actual socket peer and the literal desktop-launched shell, not argv from a request."""
    try:
        shell,exe=proc(pid)
        if exe != proc(os.getpid())[1] or "/Python.framework/" not in exe:
            return False
        host,shellpath=proc(shell)
        if shellpath!="/bin/zsh":
            return False
        raw_args=ps(shell,"args=")
        if re.fullmatch(r"(http|save|inject|exec|browser-login) [a-z][a-z0-9-]{0,39}",operation):
            prefix="/bin/zsh -c "+BASE+operation
            if not (raw_args==prefix+"; exit $?" or (raw_args.startswith(prefix+" ") and raw_args.endswith("; exit $?"))):
                return False
            middle=raw_args[len("/bin/zsh -c "):-len("; exit $?")]
            if any(c in middle for c in ";|&`$\n\r"):
                return False
        else:
            command=operation if re.fullmatch(r"(share|run|delete) [a-z][a-z0-9-]{0,39}",operation) else CMD[operation]
            if raw_args!="/bin/zsh -c "+BASE+command+"; exit $?":
                return False
        parent,hostpath=proc(host)
        if hostpath!=HOST: return False
        app,parentpath=proc(parent)
        if not parentpath.startswith(APP+"/Contents/Frameworks/") or proc(app)[1]!=APP+"/Contents/MacOS/ChatGPT":
            return False
        for path,identifier in [(HOST,"codex"),(APP,"com.openai.codex")]:
            req='anchor apple generic and certificate leaf[subject.OU] = "2DC432GLL2" and identifier "'+identifier+'"'
            if subprocess.run(["/usr/bin/codesign","-v","-R="+req,path],env=ENV,
                              timeout=8,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:
                return False
        return proc(pid)==(shell,exe) and proc(shell)==(host,shellpath)
    except Exception:
        return False


def current(operation):
    chat=os.environ.get("CODEX_THREAD_ID")
    if (valid(chat) and os.environ.get("CODEX_SESSION_ID")==chat and
        trusted_launch(os.getpid(),operation)):
        return chat
    return None


def peer(conn):
    # Darwin LOCAL_PEERPID. Fail closed on unsupported transports.
    try:
        pid=conn.getsockopt(0,2)
        if not trusted_launch(pid,"use"):
            return None
        exe=proc(pid)[1]
        prefix=exe+" -IB "+str(Path(__file__).resolve().with_name("private_vault.py"))+" use xfinity --desktop-chat="
        args=ps(pid,"args=")
        if not args.startswith(prefix):
            return None
        chat=args[len(prefix):]
        return chat if valid(chat) else None
    except (ValueError,OSError):
        return None


def policy_path(v):
    return v.HOME/"permissions.json"


def persist(v,tickets):
    with tempfile.NamedTemporaryFile(dir=v.HOME,delete=False) as tmp:
        name=Path(tmp.name)
        try:
            tmp.write(v.encode(tickets))
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            name.unlink(missing_ok=True)
            raise
    try:
        os.replace(name,policy_path(v))
    finally:
        name.unlink(missing_ok=True)


def challenge(v,body):
    return v.b64(hashlib.sha256(v.encode(["private-grant-v1",body])).digest())


def expires(body):
    return {"once":600,"hour":3600,"always":0}[body["mode"]]


def active(body):
    ttl=expires(body)
    return ttl==0 or (0 <= time.time()-body["at"] < ttl and
                      0 <= time.monotonic()-body["tick"] < ttl)


def signature_fields(proof):
    return {k:proof[k] for k in ("id","client","auth","signature")}


def origin(db):
    return "https://"+db["rp"]+":8443"


def tickets(v,db):
    file=policy_path(v)
    if not file.exists() or not v.fingerprint(db):
        return {}
    v.demand(not file.is_symlink() and file.stat().st_size<524288,v.CORRUPT)
    records=json.loads(file.read_bytes(),object_pairs_hook=v.unique)
    approved={}
    for chat,record in records.items():
        body=record["body"]
        v.demand(valid(chat) and chat==body["chat"] and body["mode"] in MODES and
                 body["action"]=="xfinity:router-check",v.CORRUPT)
        if body["entry"]!=v.b64(v.fingerprint(db)) or not active(body):
            continue
        v.verify_assertion(record["proof"],db,origin(db),challenge(v,body))
        approved[chat]=record
    return approved


def display(chat):
    return KNOWN.get(chat,"Other Codex chat")+" · "+chat[-8:]


def options(v,s,db,caller):
    current_grants=tickets(v,db)
    targets=list(dict.fromkeys([caller,*KNOWN,*current_grants]))
    s.snapshot=hashlib.sha256(v.encode(current_grants)).digest()
    s.choices={}
    ui=[]
    for chat in targets:
        row=dict(id=chat,label=display(chat),current=chat==caller,
                 permission=current_grants[chat]["body"]["mode"] if chat in current_grants else "none",
                 actions={})
        for mode in (*MODES,"remove"):
            if mode=="remove" and chat not in current_grants:continue
            body=dict(chat=chat,entry=v.b64(v.fingerprint(db)),mode=mode,
                      action="xfinity:router-check",random=v.secrets.token_hex(24),
                      at=int(time.time()),tick=int(time.monotonic()))
            token=challenge(v,body)
            s.choices[token]=body
            row["actions"][mode]=token
        ui.append(row)
    s.config["chats"]=ui
    if current_grants:
        body=dict(mode="resume",action="xfinity:router-check",random=v.secrets.token_hex(24),
                  entry=v.b64(v.fingerprint(db)),snapshot=v.b64(s.snapshot))
        token=challenge(v,body)
        s.choices[token]=body
        s.config["resume"]=token


def approve(v,s,proof,db):
    token=proof["choice"]
    body=s.choices[token]
    v.demand(token==challenge(v,body))
    v.verify_assertion(proof,db,s.origin,token)
    grants=tickets(v,db)
    v.demand(hashlib.sha256(v.encode(grants)).digest()==s.snapshot,
             "Permissions changed. Request a fresh link.")
    if body["mode"]=="resume":
        v.demand(grants and body["snapshot"]==v.b64(s.snapshot))
        key=v.raw(proof["key"],32)
        v.unseal(db,v.SERVICE,key)
        s.grant=(key,v.fingerprint(db))
        return "Vault unlocked for existing approved chats only. No router login attempted."
    chat=body["chat"]
    if body["mode"]=="remove":
        grants.pop(chat,None)
        persist(v,grants)
        return "Chat permission revoked. Your saved login is unchanged."
    v.demand(active(body))
    key=v.raw(proof["key"],32)
    v.unseal(db,v.SERVICE,key)
    grants[chat]={"body":body,"proof":signature_fields(proof)}
    persist(v,grants)
    s.grant=(key,v.fingerprint(db))
    return "Permission saved for "+display(chat)+". No router login attempted."


def consume(v,db,chat):
    if not chat:return False
    grants=tickets(v,db)
    ticket=grants.get(chat)
    if ticket is None:return False
    if ticket["body"]["mode"]=="once":
        del grants[chat]
        persist(v,grants)
    return True
