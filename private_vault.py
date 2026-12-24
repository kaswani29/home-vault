#!/opt/homebrew/bin/python3 -IB
"""Independent Home Vault. Never pass credentials through this CLI."""
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("transport", ROOT / "home-vault.py")
transport = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transport)
Blocked = transport.Blocked

class BeforeSend(Blocked):
    """Only for failures known to precede credential transmission."""

spec = importlib.util.spec_from_file_location("chat_gate",ROOT/"chat_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
spec = importlib.util.spec_from_file_location("capabilities",ROOT/"capabilities.py")
caps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(caps)
# Bind policy checks to this engine, including isolated test instances.
spec=importlib.util.spec_from_file_location("sharing",ROOT/"sharing.py")
sharing=importlib.util.module_from_spec(spec)
spec.loader.exec_module(sharing)
spec=importlib.util.spec_from_file_location("local_vault",ROOT/"local_vault.py")
local_vault=importlib.util.module_from_spec(spec)
spec.loader.exec_module(local_vault)
spec=importlib.util.spec_from_file_location("ram_session",ROOT/"ram_session.py")
ram_session=importlib.util.module_from_spec(spec)
spec.loader.exec_module(ram_session)
class Engine:
    def __getattr__(self,name):
        return globals()[name]
V = Engine()
def _default_home(root=ROOT):
    env_dir = os.environ.get("HOME_VAULT_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    local = root / "private"
    if str(root).startswith(("/private/tmp/", "/tmp/")) or local.exists():
        return local
    return Path.home() / "Library/Application Support/HomeVault/private"

HOME = _default_home()
DB = HOME / "vault.json"
SOCK = HOME / "grant.sock"
SERVICE = "xfinity"
HELP = """Independent Home Vault
home-vault private save NAME [--phone] [--host HOST] [--actions browser,http,cli,file] [--kind login|token|password] [--auth bearer|basic|header] [--header NAME] [--reason TEXT]
home-vault private http NAME METHOD URL [--header K:V] [--body TEXT] [--timeout N]
home-vault private inject NAME FILE PLACEHOLDER [--user-placeholder U] [--encoding raw|json|env|url]
home-vault private exec NAME ENV_VAR [--user-env U] [--cwd DIR] [--timeout N] -- CMD [ARGS...]
home-vault private browser-login NAME [--url URL] [--no-submit] [--overwrite-user]
home-vault private seal [--phone] [--no-open] | unlock [--phone] [--no-open] | add-passkey [--phone] [--no-open]
home-vault private status | list | status NAME | shared | share NAME | run NAME | unshare NAME | delete NAME | lock-session | lock"""
BAD = "Invalid or expired approval. No change."
CORRUPT = "Vault integrity check failed. No change."


def demand(ok, message=BAD):
    if not ok:
        raise Blocked(message)


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def raw(value, size=None):
    demand(isinstance(value, str) and len(value) <= 16384 and re.fullmatch("[a-zA-Z0-9_-]+", value))
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    demand(b64(decoded) == value and (size is None or len(decoded) == size))
    return decoded


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def unique(pairs):
    obj = dict(pairs)
    demand(len(obj) == len(pairs))
    return obj


def prepare():
    HOME.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    HOME.mkdir(mode=0o700, exist_ok=True)
    info = HOME.lstat()
    demand(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
           "Private storage permissions need attention.")


@contextmanager
def exclusive(which="db"):
    with os.fdopen(os.open(HOME / (which + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Blocked("Another operation is in progress.")
        yield


def public_key(value):
    key = serialization.load_der_public_key(raw(value))
    demand(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1))
    return key


def load():
    try:
        info = DB.lstat()
    except FileNotFoundError:
        return None
    demand(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
           CORRUPT)
    obj = json.loads(DB.read_bytes(), object_pairs_hook=unique)
    demand(set(obj) == {"version","vault","rp","credential","public","entries"} and obj["version"] == 1, CORRUPT)
    raw(obj["vault"],32)
    raw(obj["credential"])
    public_key(obj["public"])
    demand(isinstance(obj["entries"],dict) and all(transport.NAME.fullmatch(n) for n in obj["entries"]), CORRUPT)
    return obj


def commit(obj):
    # Only public metadata and authenticated ciphertext may reach this boundary.
    with tempfile.NamedTemporaryFile(dir=HOME,delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(encode(obj))
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, DB)
    finally:
        tmp.unlink(missing_ok=True)


def scope(name):
    return "router-check" if name == SERVICE else "storage-only"


def aad(db,name):
    return encode(["home-vault-v1",db["vault"],db["rp"],db["credential"],name,scope(name)])


def seal(db,name,key,password,kind="password"):
    iv = secrets.token_bytes(12)
    if kind=="password":
        return b64(iv + AESGCM(key).encrypt(iv,password,aad(db,name)))
    demand(name!=SERVICE and kind in ("login","token","github-token"))
    tag=encode(["typed-v2",kind,b64(aad(db,name))])
    return {"kind":kind,"blob":b64(iv+AESGCM(key).encrypt(iv,password,tag))}


def unseal(db,name,key):
    try:
        record=db["entries"][name]
        tag=aad(db,name)
        if isinstance(record,dict):
            demand(record["kind"] in ("login","token","github-token") and name!=SERVICE)
            tag=encode(["typed-v2",record["kind"],b64(tag)])
            blob=raw(record["blob"])
        else:blob=raw(record)
        return AESGCM(key).decrypt(blob[:12],blob[12:],tag)
    except Exception:
        raise Blocked(CORRUPT) from None


def fingerprint(db):
    if db and SERVICE in db["entries"]:
        return hashlib.sha256(aad(db,SERVICE)+db["entries"][SERVICE].encode()).digest()


def verify_assertion(proof, db, origin, challenge):
    demand(proof["id"] == db["credential"] and raw(proof["id"]))
    client = raw(proof["client"])
    data = json.loads(client,object_pairs_hook=unique)
    demand(data.get("type") == "webauthn.get" and data.get("origin") == origin
           and data.get("challenge") == challenge and data.get("crossOrigin",False) is False
           and "topOrigin" not in data)
    auth = raw(proof["auth"])
    demand(len(auth) >= 37 and auth[:32] == hashlib.sha256(db["rp"].encode()).digest()
           and auth[32] & 5 == 5)  # User present and locally verified.
    public_key(db["public"]).verify(raw(proof["signature"]),
        auth + hashlib.sha256(client).digest(),ec.ECDSA(hashes.SHA256()))


# Dedicated adapter: no caller-controlled URL, path, cookie, or command.
def request(page,cookies,password=None):
    demand(page in ("","check.jst","connected_devices_computers.jst"))
    demand((password is not None) == (page == "check.jst"))
    base = "https://myrouter.io/"
    args = ["/usr/bin/curl","-q","--silent","--noproxy","*","--proto","=https",
            "--resolve","myrouter.io:443:10.0.0.1","--max-time","10","--max-filesize","4194304",
            "--include","--compressed","--referer",base,"--config","-",base+page]
    config = b""
    if cookies:
        pairs = "; ".join(k+"="+v for k,v in cookies.items())
        config += b'header = "Cookie: '+pairs.encode("ascii")+b'"\n'
    if password is not None:
        quoted = b"".join(b"%%%02X" % i for i in password)
        config += b'data = "username=admin&password='+quoted+b'&locale=false"\n'
    proc = subprocess.run(args,input=config,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          timeout=12,env={"PATH":"/usr/bin:/bin"})
    header,sep,body = proc.stdout.partition(b"\r\n\r\n")
    if proc.returncode or not sep:
        raise Blocked("Gateway unavailable. No retry.")
    status = int(header.splitlines()[0].split()[1])
    for line in header.split(b"\r\n"):
        if line.lower().startswith(b"set-cookie:"):
            pair = line[11:].split(b";",1)[0].strip()
            if re.fullmatch(rb"[A-Za-z0-9_-]+=[A-Za-z0-9._%+/=-]+",pair):
                k,v = pair.decode("ascii").split("=",1)
                cookies[k] = v
    return status,body


def router(password):
    cookies = {}
    try:
        code, home = request("",cookies)
        demand(code==200 and b"XFINITY" in home and b"check.jst" in home)
    except (Blocked,OSError,subprocess.TimeoutExpired):
        raise BeforeSend("Login page unavailable. No password sent.") from None
    code, reply = request("check.jst",cookies,password)
    if code in (401,403) or b"incorrect" in reply.lower() or b"invalid password" in reply.lower():
        raise Blocked("Login rejected. No retry.")
    demand(200 <= code < 400, "Gateway unavailable. No retry.")
    code, devices = request("connected_devices_computers.jst",cookies)
    demand(code==200 and b"connected devices" in devices.lower() and b"gateway > login" not in devices.lower()
           and b"check.jst" not in devices.lower(), "Page access unconfirmed. No retry.")


def allowed(op,name,db):
    if op == "setup":
        demand(db is None,"Already configured. Existing passkey preserved.")
        return
    demand(db is not None,"Set up the independent vault first.")
    demand(op in ("add","update","check","revoke","permissions","agents","share") and transport.NAME.fullmatch(name))
    demand(op!="agents" or caps.supported(db,name),"No approved service action for this entry.")
    demand(op != "permissions" or name==SERVICE,"Only Xfinity has a service action.")
    if op == "add":
        demand(name not in db["entries"],"Already saved. Request an update explicitly.")
    else:
        demand(name in db["entries"],"No independent entry for that label.")


def perform(s,proof):
    if s.op in ("unlock-ram", "seal-ram", "add-passkey-ram"):
        return ram_session.submit_unlock_form(V, s.config, proof)
    if s.op == "save":
        def verify():
            # Called under the local write lock, so enrollment cannot race a save.
            db = load()
            demand(s.before == hashlib.sha256(encode(db)).digest(), "Vault changed. Request a fresh link.")
            if db:
                verify_assertion(proof["assertion"], db, s.origin, s.config["challenge"])
        return local_vault.submit_form(V, s.config, proof, verify=verify)
    with exclusive():
        demand(s.lock_gen == local_vault.lock_gen(V), "Vault locked. Request a fresh link.")
        db = load()
        allowed(s.op,s.name,db)
        demand(s.before == hashlib.sha256(encode(db)).digest(), "Vault changed. Request a fresh link.")
        if s.op == "setup":
            db = {"version":1,"vault":s.config["vault"],"rp":s.config["rp"],
                  "credential":proof["id"],"public":proof["public"],"entries":{}}
        if s.op=="share":
            result=sharing.change(V,s,proof,db)
            sharing.cleanup(V)
            return result
        if s.op=="agents":
            return caps.approve(V,s,proof,db)
        if s.op=="permissions":
            return gate.approve(V,s,proof,db)
        verify_assertion(proof,db,s.origin,s.config["challenge"])
        if s.op == "setup":
            demand(proof.get("prf") is True)
            commit(db)
            return "Passkey registered. The independent vault is empty."
        name = s.name
        key = raw(proof["key"],32)
        password = None
        if s.op != "add":
            password = unseal(db,name,key)
        if s.op == "revoke":
            sharing.forget(V,name)
            sharing.cleanup(V)
            del db["entries"][name]
            commit(db)
            return "Independent entry removed. Other stores and service passwords are unchanged."
        if s.op in ("add","update"):
            kind,password=caps.pack(V,db,name,proof,s.op)
            db["entries"][name] = seal(db,name,key,password,kind)
            if caps.supported(db,name):
                caps.run(V,db,name,key)  # Verify before durable replacement.
            demand(unseal(db,name,key)==password,CORRUPT)
            if s.op=="update":
                sharing.forget(V,name)
                sharing.cleanup(V)
            commit(db)
            return "Saved and verified." if caps.supported(db,name) else "Saved privately. You can share access later."
        if caps.supported(db,name) and name=="github":
            caps.run(V,db,name,key)
            return "GitHub token verified for the saved account."
        if name == SERVICE:
            router(password)
            return "Connected devices page accessible. Device freshness unknown."
        return "Encrypted entry verified. No network action."


class Link(transport.Local):
    def __init__(self,who,op,name,requester=None,**opts):
        super().__init__(who,op,name)
        self.RequestHandlerClass = Page
        self.origin = "https://"+self.host
        self.requester = requester
        self.grant = None
        self.agent = None
        self.success = False
        self.lock_gen = local_vault.lock_gen(V)
        db = load()
        if op not in ("save", "unlock-ram", "seal-ram", "add-passkey-ram"):
            allowed(op,name,db)
        self.before = hashlib.sha256(encode(db)).digest()
        rp = self.host.split(":")[0]
        if db and op not in ("unlock-ram", "seal-ram", "add-passkey-ram"):
            demand(db["rp"]==rp,"The original private hostname is required.")
        if op in ("unlock-ram", "seal-ram", "add-passkey-ram"):
            ram_action = {"unlock-ram": "unlock", "seal-ram": "setup", "add-passkey-ram": "add-device"}[op]
            self.config = ram_session.unlock_config(V, action=ram_action, rp_id=rp, origin=self.origin, phone=True, device_label="iPhone Passkey")
            self.nonce = self.config["nonce"]
            self.request_id = opts.get("request_id")
            return
        if op == "save":
            self.config = local_vault.form_config(V, name, self.nonce, caps.APPS.get(requester, ""), **opts)
            self.config.update(phone=True, rp=rp, id=db["credential"] if db else None,
                               challenge=b64(secrets.token_bytes(32)))
            self.request_id = self.config["request_id"]
            return
        vault = db["vault"] if db else b64(secrets.token_bytes(32))
        self.config = dict(op=op,name=name,vault=vault,rp=rp,
                           id=db["credential"] if db else None,
                           challenge=b64(secrets.token_bytes(32)),
                           nonce=self.nonce,create=b64(secrets.token_bytes(32)),
                           salt=b64(hashlib.sha256(encode(["home-vault-prf-v1",vault,name])).digest()))


        self.config["kind"]=("github-token" if op=="add" and name=="github" else
                             caps.kind(db,name) if db else "password")
        if op=="add":
            self.config["share_recipients"]=[dict(id=x,label=sharing.label(V,x))
                                             for x in (*caps.APPS,"local")]
            self.config["fixed"]=caps.SERVICES.get(name)
        elif op=="share":
            sharing.setup(V,self,db,requester=requester)
        elif op=="agents":
            caller=requester or gate.current("agents-"+name)
            demand(caller,gate.DENIED)
            caps.options(V,self,db,caller)
        elif op=="permissions":
            caller=gate.current(op)
            demand(caller,gate.DENIED)
            gate.options(V,self,db,caller)
        elif name==SERVICE and op=="check":
            caller=gate.current(op)
            demand(caller,gate.DENIED)
            self.config["caller"]=gate.display(caller)


class Page(transport.Page):
    def answer(self,code,body,nonce=""):
        data = body.encode()
        self.send_response(code)
        headers = {"Content-Type":"text/html; charset=utf-8" if nonce else "text/plain; charset=utf-8",
                   "Content-Length":str(len(data)),"Cache-Control":"no-store",
                   "Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff",
                   "Content-Security-Policy":("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                      "form-action 'none'; connect-src 'self'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'")}
        for k,v in headers.items():
            self.send_header(k,v)
        self.end_headers()
        self.wfile.write(data)

    def answer_json(self,code,obj):
        data = encode(obj)
        self.send_response(code)
        for k,v in {"Content-Type":"application/json; charset=utf-8","Content-Length":str(len(data)),
                    "Cache-Control":"no-store","Referrer-Policy":"same-origin",
                    "X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'"}.items():
            self.send_header(k,v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.allowed():
            return self.answer(403,"Private link unavailable.")
        nonce = secrets.token_hex(24)
        if self.server.op == "save":
            template = "local_save.html"
        elif self.server.op in ("unlock-ram", "seal-ram", "add-passkey-ram"):
            template = "unlock.html"
        else:
            template = "private_v2.html"
        page = (ROOT/template).read_text().replace("@NONCE@",nonce)
        config = encode(self.server.config).decode().replace("<",r"\u003c")
        self.answer(200,page.replace("@CONFIG@",config),nonce)

    def do_POST(self):
        s = self.server
        s.success = False
        if (not self.allowed() or self.header("Origin")!=s.origin or
                self.header("Content-Type")!="application/json" or "Transfer-Encoding" in self.headers):
            return self.answer(403,BAD)
        try:
            length=self.header("Content-Length")
            demand(re.fullmatch("[1-9][0-9]{0,4}",length) and int(length)<=32768)
            data=self.rfile.read(int(length))
            demand(len(data)==int(length) and s.active())
            proof=json.loads(data,object_pairs_hook=unique)
            demand(proof["nonce"]==s.nonce)
        except Exception:
            return self.answer(400,BAD)
        s.used = True
        try:
            demand(transport.network()==(s.host,s.login,s.ips),"Phone identity changed. No change.")
            demand(time.time()<s.deadline and time.monotonic()<s.end)
            result = perform(s,proof)
            if s.op=="add" and proof.get("share_after") is True:
                db_after=load()
                s.nonce=secrets.token_hex(32)
                s.op="share"
                s.before=hashlib.sha256(encode(db_after)).digest()
                s.config["op"]="share"
                s.config["nonce"]=s.nonce
                s.config["kind"]=caps.kind(db_after,s.name)
                sharing.setup(V,s,db_after,requester=s.requester or sharing.CODEX)
                s.used=False
                s.success=True
                print(result,flush=True)
                return self.answer_json(200,{"message":result,"share":s.config})
            s.success = True
        except Blocked as err:
            result = str(err)
        except Exception:
            result = "Unable to verify or complete the action. Check status first."
        if s.op == "save" and not s.success:
            local_vault.finish_request(V, s.request_id, "cancelled")
        print(result,flush=True)
        self.answer(200 if s.success else 400,result)
        if s.op == "save" and proof.get("action") == "cancel":
            s.success = False


def local(action):
    demand(action in ("lock","status","check"))
    command=action
    if action=="check":
        chat=gate.current("use")
        demand(chat,gate.DENIED)

    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(55 if action=="check" else 4)
        try:
            sock.connect(str(SOCK))
        except (FileNotFoundError,ConnectionRefusedError):
            return "locked"
        sock.sendall(command.encode())
        sock.shutdown(socket.SHUT_WR)
        response=sock.makefile("rb").read(32)
    known={b"active",b"locked",b"success",b"rejected",b"unavailable",b"busy",b"denied"}
    return response.decode() if response in known else "unavailable"


# Wait for the socket, a change to either watched file, or the next expiry.
# No cached permission decisions. Register watches BEFORE validating the snapshot.
def expiry_delay(grants,deadline=None):
    now,tick=time.time(),time.monotonic()
    remaining=30.0
    if deadline is not None:
        remaining=min(remaining,deadline-now)
    for grant in grants.values():
        body=grant["body"]
        ttl=gate.expires(body)
        if ttl:
            remaining=min(remaining,ttl-(now-body["at"]),ttl-(tick-body["tick"]))
    return max(0.,remaining)


def next_request(listener,policy,validate,interval,deadline=None):
    import select
    from contextlib import ExitStack
    listener.setblocking(False)
    while True:
        with ExitStack() as stack:
            try:
                q=select.kqueue()
                stack.callback(q.close)
                notes=(select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND | select.KQ_NOTE_ATTRIB |
                       select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME | select.KQ_NOTE_REVOKE)
                changes=[select.kevent(listener.fileno(),filter=select.KQ_FILTER_READ,
                                       flags=select.KQ_EV_ADD)]
                for item in (HOME,DB,policy):
                    fd=os.open(item,os.O_EVTONLY | os.O_NOFOLLOW)
                    stack.callback(os.close,fd)
                    changes.append(select.kevent(fd,filter=select.KQ_FILTER_VNODE,
                                   flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,fflags=notes))
                q.control(changes,0,0)
            except (AttributeError,OSError,NotImplementedError):
                q=None
            grants=validate()
            if not grants or (deadline is not None and time.time()>=deadline):
                return None
            delay=expiry_delay(grants,deadline)
            if q is not None:
                try:
                    events=q.control([],4,delay)
                    if any(e.flags & select.KQ_EV_ERROR for e in events):
                        q=None
                    elif not events or any(e.filter!=select.KQ_FILTER_READ for e in events):
                        continue
                except OSError:
                    q=None
            if q is None:
                # A watch can be unavailable after an atomic rename or on older systems.
                if not select.select([listener],[],[],min(delay,interval))[0]:
                    continue
            try:
                return listener.accept()[0]
            except (BlockingIOError,ConnectionAbortedError):
                continue


def entry_lines(db,names,state):
    items=db["entries"]
    if names is None:
        yield "Passkey registered · "+str(len(items))+" entries"
        names=sorted(items)
    for name in names:
        if name not in items:
            yield name+" · absent"
            continue
        action=caps.SERVICES[name] if caps.supported(db,name) else "private"
        active_shares,paused_shares=sharing.summary(V,db,name)
        if name==SERVICE:
            detail=state()
            if detail=="locked" and (active_shares or paused_shares):
                detail="shared" if active_shares else "paused"
        else:
            detail=caps.kind(db,name)
            if active_shares:detail+=" · shared"
            elif paused_shares:detail+=" · paused"
        demand(detail in ("active","locked","shared","paused","busy","unavailable","denied",
                          "password","token","login","github-token",
                          "password · shared","token · shared","login · shared","github-token · shared",
                          "password · paused","token · paused","login · paused","github-token · paused"),CORRUPT)
        yield name+" · saved · "+action+" · "+detail


def chat_lines(permissions,state):
    yield "Xfinity checks · session "+state
    if not permissions:
        yield "No approved chats."
    for chat,entry in permissions.items():
        body=entry["body"]
        ttl=gate.expires(body)
        expiry="until revoked" if not ttl else time.strftime("until %Y-%m-%d %H:%M %Z",time.localtime(body["at"]+ttl))
        yield gate.display(chat)+" · "+body["mode"]+" · "+expiry


def metadata(conn,command,db,grants):
    # Only the local native launcher may receive the same formatted, non-secret CLI output.
    # Never block the key worker on another session's socket.
    try:
        if caps.pidpath(conn.getsockopt(0,2))!=ROOT/"SessionCLI":
            return b"denied"
        if sharing.state(V) or local_vault.state(V):
            return b"denied"
        if command==b"meta-list-v1":
            lines=entry_lines(db,None,lambda:"active")
        elif command==b"meta-permissions-v1":
            if any(caps.tickets(V,db,name) for name in caps.SERVICES):
                return b"denied"
            lines=chat_lines(grants,"active")
        else:return b"denied"
        data=("\n".join(lines)+"\n").encode()
        return data if len(data)<=16384 else b"denied"
    except Exception:
        return b"denied"


def grant_loop(key,version,seconds=None):
    # One RAM-only key for verified, explicitly permitted Xfinity checks.
    deadline=time.time()+seconds if seconds is not None else None
    def live():
        return deadline is None or time.time()<deadline
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
        SOCK.unlink(missing_ok=True)
        listener.bind(str(SOCK))
        os.chmod(SOCK,0o600)
        try:
            listener.listen(4)
            print("Chat permissions active.",flush=True)
            def validate():
                db=load()
                return gate.tickets(V,db) if fingerprint(db)==version else None
            while live():
                conn=next_request(listener,gate.policy_path(V),validate,.75,deadline)
                if conn is None:break
                with conn:
                    conn.settimeout(1)
                    try:
                        command=conn.makefile("rb").read(64)
                    except OSError:
                        continue
                    reply=b"denied"
                    try:
                        if command==b"lock":
                            reply=b"locked"
                        elif live():
                            chat=None
                            if command==b"check":
                                chat=gate.peer(conn)
                                if not chat:
                                    conn.sendall(b"denied")
                                    continue
                            with exclusive():
                                db=load()
                                grants=gate.tickets(V,db) if fingerprint(db)==version else None
                                if not live() or not grants:
                                    reply=b"locked"
                                elif command==b"status":
                                    reply=b"active"
                                elif command in (b"meta-list-v1",b"meta-permissions-v1"):
                                    reply=metadata(conn,command,db,grants)
                                elif chat and gate.consume(V,db,chat):
                                    router(unseal(db,SERVICE,key))
                                    reply=b"success"
                    except Blocked as err:
                        reply={"Login rejected. No retry.":b"rejected",
                               "Another operation is in progress.":b"busy"}.get(str(err),b"unavailable")
                    except Exception:
                        reply=b"unavailable"
                    try:
                        conn.sendall(reply)
                    except OSError:
                        pass
                    if reply in (b"locked",b"rejected",b"unavailable"):
                        break
        finally:
            SOCK.unlink(missing_ok=True)
    print("Private session closed.",flush=True)


def phone(op,name,requester=None,announce=None,**opts):
    if op=="agents" and requester is None:
        demand(gate.current("agents-"+name),gate.DENIED)
    if op=="permissions" or (op=="check" and name==SERVICE):
        demand(gate.current(op),gate.DENIED)
    with exclusive("phone"):
        if op not in ("save", "unlock-ram", "seal-ram", "add-passkey-ram"):
            allowed(op,name,load())
        if requester is not None:
            demand(requester in caps.APPS and op in ("agents","share","add","save","unlock-ram","seal-ram","add-passkey-ram"))
        server=transport.serve(op,name,lambda *args:Link(*args,requester=requester,**opts),announce)
        if op == "save" and not server.used:
            local_vault.finish_request(V, server.request_id, "cancelled" if server.active() else "expired")
        if op in ("unlock-ram", "seal-ram", "add-passkey-ram") and getattr(server, "request_id", None):
            local_vault.finish_request(V, server.request_id, "saved" if server.success else ("cancelled" if server.used else "expired"))
    if server.success and server.agent:
        caps.start(V,server.agent)
    if server.success and server.grant:
        grant=server.grant
        server.grant=None
        if local("status")!="active":
            with exclusive("grant"):
                grant_loop(*grant)
    return 0 if server.success else 1


def _parse_save_flags(rest):
    opts={"phone":False,"no_open":False,"actions":None,"host":"","kind":"token","auth":"","header_name":"","reason":""}
    i=0
    while i<len(rest):
        flag=rest[i]
        if flag=="--phone":opts["phone"]=True;i+=1
        elif flag=="--actions" and i+1<len(rest):opts["actions"]=rest[i+1].split(",");i+=2
        elif flag=="--no-open":opts["no_open"]=True;i+=1
        elif flag in ("--host","--kind","--auth","--header","--reason") and i+1<len(rest):
            key="header_name" if flag=="--header" else flag[2:]
            opts[key]=rest[i+1];i+=2
        else:raise Blocked("Unknown option: "+flag)
    return opts


def _parse_http_flags(rest):
    headers={}
    body=None
    timeout=15
    i=0
    while i<len(rest):
        flag=rest[i]
        if flag=="--header" and i+1<len(rest):
            pair=rest[i+1]
            demand(":" in pair,"Use --header Name:Value.")
            k,val=pair.split(":",1)
            headers[k.strip()]=val.strip()
            i+=2
        elif flag=="--body" and i+1<len(rest):
            body=rest[i+1];i+=2
        elif flag=="--timeout" and i+1<len(rest):
            timeout=int(rest[i+1]);i+=2
        else:raise Blocked("Unknown option: "+flag)
    return headers or None,body,timeout


def lock_vault():
    with exclusive():
        sharing.forget(V)
        sharing.cleanup(V)
        for name in caps.SERVICES:
            if caps.path(V,name).exists(): caps.save(V,caps.path(V,name),{})
        local_vault.clear_access(V)
    ram_session.lock(V)
    caps.lock(V)
    demand(local("lock")=="locked","Lock unconfirmed. Check status.")


def main(args):
    orig=list(args)
    args=[arg.lower() for arg in args]
    if not args or args==["--help"]:
        print(HELP)
        return 0
    prepare()
    if args==["shared"]:
        rows=[*sharing.listing(V),*local_vault.list_entries(V)]
        print("\n".join(rows) or "No ongoing shares.")
        return 0
    if len(orig)>=2 and args[0]=="save":
        name=args[1]
        demand(transport.NAME.fullmatch(name))
        opts=_parse_save_flags(orig[2:])
        if opts["phone"]:
            return phone("save",name,**{k:opts[k] for k in ("kind","auth","host","header_name","reason","actions")})
        srv=local_vault.serve_local_save(
            V,name,kind=opts["kind"],auth=opts["auth"],host=opts["host"],
            header_name=opts["header_name"],reason=opts["reason"],actions=opts["actions"],open_browser=not opts["no_open"])
        return 0 if srv.success else 1
    if len(orig)>=4 and args[0] in ("http","automate-http"):
        name=args[1]
        demand(transport.NAME.fullmatch(name))
        who="local" if args[0]=="automate-http" else gate.current("http "+name)
        demand(who,gate.DENIED)
        headers,body,timeout=_parse_http_flags(orig[4:])
        res=local_vault.http_call(V,name,who,orig[3],method=orig[2],headers=headers,body=body,timeout=timeout)
        print(json.dumps(res,ensure_ascii=True))
        return 0
    if len(orig)>=4 and args[0] in ("inject","automate-inject"):
        name=args[1]
        demand(transport.NAME.fullmatch(name))
        who="local" if args[0]=="automate-inject" else gate.current("inject "+name)
        demand(who,gate.DENIED)
        user_ph=""
        enc="raw"
        rest=orig[4:]
        i=0
        while i<len(rest):
            if rest[i]=="--user-placeholder" and i+1<len(rest):user_ph=rest[i+1];i+=2
            elif rest[i]=="--encoding" and i+1<len(rest):enc=rest[i+1];i+=2
            else:raise Blocked("Unknown option: "+rest[i])
        res=local_vault.inject_file(V,name,who,orig[2],orig[3],username_placeholder=user_ph,encoding=enc)
        print(json.dumps(res,ensure_ascii=True))
        return 0
    if len(orig)>=5 and args[0] in ("exec","automate-exec"):
        name=args[1]
        demand(transport.NAME.fullmatch(name))
        who="local" if args[0]=="automate-exec" else gate.current("exec "+name)
        demand(who,gate.DENIED)
        env_var=orig[2]
        demand("--" in orig[3:],"Use -- before the command to run.")
        sep=orig.index("--",3)
        flags=orig[3:sep]
        cmd=orig[sep+1:]
        user_env=""
        cwd="/private/tmp"
        timeout=30
        i=0
        while i<len(flags):
            if flags[i]=="--user-env" and i+1<len(flags):user_env=flags[i+1];i+=2
            elif flags[i]=="--cwd" and i+1<len(flags):cwd=flags[i+1];i+=2
            elif flags[i]=="--timeout" and i+1<len(flags):timeout=int(flags[i+1]);i+=2
            else:raise Blocked("Unknown option: "+flags[i])
        res=local_vault.exec_command(V,name,who,env_var,cmd,username_env_var=user_env,cwd=cwd,timeout=timeout)
        print(json.dumps(res,ensure_ascii=True))
        return 0 if res["returncode"]==0 else 1
    if len(orig)>=2 and args[0]=="browser-login":
        name=args[1]
        demand(transport.NAME.fullmatch(name))
        who=gate.current("browser-login "+name)
        demand(who,gate.DENIED)
        url=""
        submit=True
        overwrite_user=False
        rest=orig[2:]
        i=0
        while i<len(rest):
            if rest[i]=="--url" and i+1<len(rest):url=rest[i+1];i+=2
            elif rest[i]=="--no-submit":submit=False;i+=1
            elif rest[i]=="--overwrite-user":overwrite_user=True;i+=1
            else:raise Blocked("Unknown option: "+rest[i])
        res=local_vault.browser_login(V,name,who,url=url,submit=submit,overwrite_username=overwrite_user)
        print(json.dumps(res,ensure_ascii=True))
        return 0 if res.get("ok") else 1
    if len(args)==2 and args[0]=="delete":
        name=args[1]
        demand(transport.NAME.fullmatch(name))
        removed=local_vault.delete_secret(V,name)
        print("Local secret removed." if removed else "No local secret for that label.")
        return 0
    if len(args)==2 and args[0] in ("share","run","automate","unshare"):
        op,name=args
        demand(transport.NAME.fullmatch(name))
        if op=="unshare":
            with exclusive():
                sharing.forget(V,name)
                sharing.cleanup(V)
                local_vault.clear_access(V,name)
            print("Ongoing shares removed. Entry preserved.")
            return 0
        who="local" if op=="automate" else gate.current(op+" "+name)
        demand(who,gate.DENIED)
        if op=="share":return phone("share",name)
        print(sharing.run(V,name,who))
        return 0
    if args==["identity"]:
        caller=gate.current("identity")
        demand(caller,gate.DENIED)
        print("Desktop chat:",gate.display(caller))
        return 0
    if args==["activity"]:
        events=caps.read(V,HOME/"activity.json",[])
        print("Recent assistant permissions and checks")
        for at,name,who,event in events[-25:]:
            demand(name in caps.SERVICES and (who in caps.APPS or gate.valid(who)) and event in
                   (*caps.REPLIES,*caps.MODES,"check","revoked"),CORRUPT)
            print(time.strftime("%Y-%m-%d %H:%M %Z",time.localtime(at)),name,caps.label(V,who),event)
        return 0
    if args==["permissions"]:
        db=load()
        permissions=gate.tickets(V,db)
        for line in chat_lines(permissions,local("status")):
            print(line)
        for name in caps.SERVICES:
            for who,grant in caps.tickets(V,db,name).items():
                b=grant["body"]
                end=time.strftime("%H:%M %Z",time.localtime(b["at"]+gate.expires(b)))
                print(name,"·",caps.label(V,who),"·",b["mode"],"until",end,"·",caps.contact(V,name,who,"status"))
        shared_rows=sharing.listing(V) if db else []
        if shared_rows:
            print("Ongoing shares")
            for row in shared_rows:print(row)
        return 0
    if args[0] in ("unlock", "seal", "add-passkey"):
        use_phone = "--phone" in args[1:]
        no_open = "--no-open" in args[1:]
        extra = [a for a in args[1:] if a not in ("--phone", "--no-open")]
        demand(not extra, "Unknown option: " + " ".join(extra))
        if use_phone:
            op_map = {"unlock": "unlock-ram", "seal": "seal-ram", "add-passkey": "add-passkey-ram"}
            return phone(op_map[args[0]], "vault")
        act_map = {"unlock": "unlock", "seal": "setup", "add-passkey": "add-device"}
        ok_flag, msg = ram_session.serve_local_unlock(V, action=act_map[args[0]], open_browser=not no_open)
        print(msg)
        return 0 if ok_flag else 1
    if args==["lock-session"]:
        ram_session.lock(V)
        print("RAM session locked. Master key wiped from memory.")
        return 0
    if args==["lock"]:
        lock_vault()
        print("Independent vault locked.")
        return 0
    if args in (["status"],["list"]) or (len(args)==2 and args[0]=="status" and transport.NAME.fullmatch(args[1])):
        db=load()
        local_rows=local_vault.list_entries(V)
        ram_st=ram_session.status(V)
        if len(args)==1 and ram_st["sealed"]:
            print("RAM-only vault · "+("unlocked" if ram_st["unlocked"] else "locked")+" · "+str(len(ram_st["slots"]))+" unlock method(s)")
        if db is None and not local_rows:
            if not ram_st["sealed"]:
                print("Independent vault not set up. No entries.")
            return 0
        if db is not None:
            names=[args[1]] if len(args)==2 else None
            for line in entry_lines(db,names,lambda:local("status")):
                print(line)
        if len(args)==2:
            for row in local_rows:
                if row.startswith(args[1]+" · "):print(row)
        elif local_rows:
            for row in local_rows:print(row)
        return 0
    if args==["setup"]:
        return phone("setup","")
    if len(args)==3 and args[:2]==["phone","agents"] and args[2] in caps.SERVICES:
        return phone("agents",args[2])
    if args==["phone","permissions",SERVICE]:
        return phone("permissions",SERVICE)
    if args==["phone","unlock",SERVICE]:
        raise Blocked("Account-wide unlock retired. Use the chat permissions page.")
    if len(args)==3 and args[0]=="phone" and args[1] in ("add","update","revoke","check") and transport.NAME.fullmatch(args[2]):
        return phone(args[1],args[2])
    if len(args)==3 and args[:2]==["use","github"] and args[2]=="--desktop-chat="+os.environ.get("CODEX_THREAD_ID",""):
        caller=gate.current("github")
        demand(caller,gate.DENIED)
        if sharing.use_fixed(V,"github",caller):return 0
        result=caps.contact(V,"github",caller,"check")
        demand(result=="success","GitHub account check "+result+". No retry.")
        print("GitHub token matched the saved account.")
        return 0
    if len(args)==3 and args[:2]==["use",SERVICE] and args[2]=="--desktop-chat="+os.environ.get("CODEX_THREAD_ID",""):
        args=args[:2]
    if args==["use",SERVICE]:
        allowed("check",SERVICE,load())
        caller=gate.current("use")
        demand(caller,gate.DENIED)
        if sharing.use_fixed(V,SERVICE,caller):return 0
        result=local("check")
        if result=="success":
            print("Connected devices page accessible. Device freshness unknown.")
            return 0
        raise Blocked({"locked":"Independent vault locked. Request a phone approval.",
                       "denied":"This chat does not have permission. No login attempted.",
                       "busy":"Vault in use. No login attempted.",
                       "rejected":"Login rejected. Session closed. No retry."}.get(result,"Check unavailable. No retry."))
    print(HELP)
    return 2


if __name__=="__main__":
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def stop(*args):
        raise SystemExit(1)
    for sig in (signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,stop)
    try:
        sys.exit(main(sys.argv[1:]))
    except Blocked as err:
        print(err)
    except (KeyboardInterrupt,Exception):
        print("Independent vault unavailable. Verify status before retrying.")
    sys.exit(1)
