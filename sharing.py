"""Owner-authorized named actions. No secret or network response is returned to assistants."""
import base64, hashlib, http.client, json, os, re, secrets, ssl, time
from urllib.parse import urlsplit

CODEX='codex'

def label(v,who):
    if who==CODEX:return 'Codex (all chats)'
    if who=='local':return 'Local Mac automations'
    return v.caps.label(v,who)

def valid_recipient(v,who):
    return who in v.caps.APPS or who in (CODEX,'local') or v.gate.valid(who)

def path(v):
    return v.HOME/'sharing.json'

def state(v):
    return v.caps.read(v,path(v),{})

def save(v,data):
    v.caps.save(v,path(v),data)

def forget(v,name=None):
    data=state(v)
    if name is None:data.clear()
    else:data.pop(name,None)
    save(v,data)

def endpoint(v,url):
    # Only the owner enters this URL on the phone. No request-time overrides.
    v.demand(isinstance(url,str) and len(url)<=320 and re.fullmatch(
        r'https://[a-zA-Z0-9.-]+(?::[1-9][0-9]{0,4})?(?:/[a-zA-Z0-9_./~-]*)?',url),
        'Use an HTTPS address without credentials, parameters, or fragments.')
    u=urlsplit(url)
    v.demand(u.hostname and u.port!=0 and '..' not in url and not u.hostname.endswith('.'))
    return u

def setup(v,s,db,requester=None):
    if requester is None:
        caller=v.gate.current('share '+s.name)
        v.demand(caller,v.gate.DENIED)
    else:
        v.demand(requester in v.caps.APPS or requester==CODEX,v.gate.DENIED)
        caller=requester
    prefs=state(v).get(s.name,{})
    v.demand(all(valid_recipient(v,x) for x in prefs))
    s.previous=hashlib.sha256(v.encode(prefs)).hexdigest()
    ordered=[CODEX,*v.caps.APPS,'local']
    if v.gate.valid(caller):ordered.append(caller)
    ordered.extend(prefs)
    s.recipients=list(dict.fromkeys(ordered))
    fixed=v.caps.SERVICES.get(s.name) if v.caps.supported(db,s.name) else None
    existing_url=''
    if not fixed:
        for t in prefs.values():
            b=t.get('body') if isinstance(t,dict) else None
            if isinstance(b,list) and len(b)>=5 and isinstance(b[4],str) and b[4]:
                existing_url=b[4]
                break
    s.config.update(
        recipients=[dict(id=x,label=label(v,x),enabled=x in prefs,
                         paused=bool(isinstance(prefs.get(x),dict) and prefs[x].get('paused')),
                         chat=bool(v.gate.valid(x)))
                    for x in s.recipients],
        entry=v.caps.digest(v,db,s.name),
        previous=s.previous,
        fixed=fixed,
        requester=requester or CODEX,
        existing_url=existing_url)

def challenge(v,body):
    return v.b64(hashlib.sha256(v.encode(['shared-action-v1',*body])).digest())

def batch_challenge(v,body):
    return v.b64(hashlib.sha256(v.encode(['shared-batch-v1',*body[1:]])).digest())

def _wrap_entry(v,body,payload,proof):
    key=secrets.token_bytes(32)
    nonce=secrets.token_bytes(12)
    wrapped=nonce+v.AESGCM(key).encrypt(nonce,payload,v.encode(body))
    token=secrets.token_hex(16)
    keyfile=v.HOME/('share-'+token+'.key')
    v.caps.save(v,keyfile,v.b64(key))
    return keyfile,dict(body=body,proof=v.gate.signature_fields(proof),token=token,blob=v.b64(wrapped))

def change(v,s,proof,db):
    data=state(v)
    entries=data.setdefault(s.name,{})
    v.demand(s.previous==hashlib.sha256(v.encode(entries)).hexdigest(),'Sharing changed. Reopen the link.')
    kind=v.caps.kind(db,s.name)
    fixed=s.config['fixed']
    if 'targets' in proof:
        targets,url=proof['targets'],proof['url']
        v.demand(isinstance(targets,list) and all(isinstance(w,str) and w in s.recipients for w in targets)
                 and targets==sorted(set(targets)))
        if targets and not fixed:
            endpoint(v,url)
        else:
            v.demand(url=='')
        body=['batch-v1',s.name,s.config['entry'],targets,url,s.previous,s.nonce]
        v.verify_assertion(proof,db,s.origin,batch_challenge(v,body))
        if not targets:
            data.pop(s.name,None)
            save(v,data)
            return 'Access removed. The saved entry is unchanged.'
        payload=v.unseal(db,s.name,v.raw(proof['key'],32))
        if not fixed:header(v,kind,payload)
        created_keys=[]
        updated={}
        try:
            for who in targets:
                kf,rec=_wrap_entry(v,body,payload,proof)
                created_keys.append(kf)
                updated[who]=rec
            data[s.name]=updated
            save(v,data)
        except Exception:
            for kf in created_keys:kf.unlink(missing_ok=True)
            raise
        names=', '.join(label(v,w) for w in targets)
        return 'Shared with '+names+' until you stop access, lock the vault or change this entry.'
    who,mode,url=proof['who'],proof['mode'],proof['url']
    v.demand(who in s.recipients and mode in ('allow','remove'))
    if mode=='allow' and not fixed:
        endpoint(v,url)
    else:v.demand(url=='')
    body=[s.name,s.config['entry'],who,mode,url,s.previous,s.nonce]
    v.verify_assertion(proof,db,s.origin,challenge(v,body))
    if mode=='remove':
        entries.pop(who,None)
        if not entries:data.pop(s.name,None)
        save(v,data)
        return 'Access removed. The saved entry is unchanged.'
    payload=v.unseal(db,s.name,v.raw(proof['key'],32))
    if not fixed:header(v,kind,payload)
    # A separate local wrap per approval. Never persist the passkey-derived key.
    keyfile,rec=_wrap_entry(v,body,payload,proof)
    entries[who]=rec
    try:save(v,data)
    except Exception:
        keyfile.unlink(missing_ok=True)
        raise
    return 'Shared until you stop access, lock the vault or change this entry.'

def cleanup(v):
    keep={t['token'] for rows in state(v).values() for t in rows.values()}
    for p in v.HOME.glob('share-*.key'):
        if re.fullmatch(r'share-[a-f0-9]{32}\.key',p.name) and p.name[6:-4] not in keep:
            p.unlink(missing_ok=True)

def header(v,kind,payload):
    if kind=='login':
        user,password=json.loads(payload)
        v.demand(':' not in user)
        return 'Basic '+base64.b64encode((user+':'+password).encode()).decode()
    token=payload.decode() if kind=='password' else json.loads(payload)[1]
    v.demand(re.fullmatch(r'[!-~]{1,4096}',token),'This value cannot be used as a Bearer token.')
    return 'Bearer '+token

def connect(v,client):
    # Complete TLS before passing any credentials to the HTTP library.
    try:client.connect()
    except OSError:
        raise v.BeforeSend("Connection unavailable. No credentials sent.") from None
    client.auto_open=0

def get(v,url,auth):
    u=endpoint(v,url)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile='/etc/ssl/cert.pem')
    client=http.client.HTTPSConnection(u.hostname,u.port or 443,timeout=10,context=ctx)
    try:
        connect(v,client)
        client.request('GET',u.path or '/',headers={'Authorization':auth})
        code=client.getresponse().status
        v.demand(200<=code<300,'Request failed. Access paused. No retry.')
    finally:client.close()

def check(v,db,name,who,t):
    body=t['body']
    if isinstance(body,list) and len(body)==7 and body[0]=='batch-v1':
        v.demand(body[1]==name and body[2]==v.caps.digest(v,db,name)
                 and isinstance(body[3],list) and who in body[3] and isinstance(body[4],str))
        v.verify_assertion(t['proof'],db,v.gate.origin(db),batch_challenge(v,body))
        v.demand(re.fullmatch('[0-9a-f]{32}',t['token']))
        return body
    v.demand(isinstance(body,list) and len(body)==7 and body[:4]==[name,v.caps.digest(v,db,name),who,'allow'])
    v.verify_assertion(t['proof'],db,v.gate.origin(db),challenge(v,body))
    v.demand(re.fullmatch('[0-9a-f]{32}',t['token']))
    return body

def resolve(v,name,caller):
    entries=state(v).get(name,{})
    if caller in entries:return caller
    if v.gate.valid(caller) and CODEX in entries:return CODEX
    return caller

def use_fixed(v,name,caller):
    who=resolve(v,name,caller)
    if who not in state(v).get(name,{}):return False
    print(run(v,name,who,fixed_only=True))
    return True

def run(v,name,who,*,fixed_only=False):
    with v.exclusive():
        db=v.load()
        v.allowed('check',name,db)
        data=state(v)
        entries=data.get(name,{})
        target=who if who in entries else (CODEX if v.gate.valid(who) and CODEX in entries else who)
        t=entries.get(target)
        v.demand(t and not t.get('paused'),'No active share for this recipient.')
        body=check(v,db,name,target,t)
        fixed=v.caps.supported(db,name)
        v.demand(not fixed_only or fixed)
        if fixed:v.demand(not body[4])
        key=v.raw(v.caps.read(v,v.HOME/('share-'+t['token']+'.key'),None),32)
        blob=v.raw(t['blob'])
        payload=v.AESGCM(key).decrypt(blob[:12],blob[12:],v.encode(body))
        # Latch before sending credentials so a crash or rejection cannot cause a retry loop.
        t['paused']=True
        save(v,data)
        try:
            if fixed:
                if name=='xfinity':v.router(payload)
                elif name=='github':v.caps.github(v,payload)
                else:raise v.Blocked(v.BAD)
            else:get(v,body[4],header(v,v.caps.kind(db,name),payload))
        except v.BeforeSend:
            t.pop('paused')
            save(v,data)
            raise
        t.pop('paused')
        save(v,data)
        return 'Approved request succeeded. Response content withheld.'

def for_recipient(v,db,name,who):
    try:data=state(v)
    except Exception:return 'invalid'
    if not isinstance(data,dict):return 'invalid'
    entries=data.get(name)
    if entries is None:return None
    if not isinstance(entries,dict):return 'invalid'
    target=who if who in entries else (CODEX if v.gate.valid(who) and CODEX in entries else who)
    if target not in entries:return None
    t=entries[target]
    if not isinstance(t,dict):return 'invalid'
    try:check(v,db,name,target,t)
    except Exception:return 'invalid'
    return 'paused' if t.get('paused') else 'shared'

def summary(v,db,name):
    active=paused=0
    try:entries=state(v).get(name,{})
    except Exception:return 0,0
    if not isinstance(entries,dict):return 0,0
    for who,t in entries.items():
        if not isinstance(t,dict):continue
        try:check(v,db,name,who,t)
        except Exception:continue
        if t.get('paused'):paused+=1
        else:active+=1
    return active,paused

def listing(v):
    db=v.load()
    rows=[]
    for name,entries in state(v).items():
        for who,t in entries.items():
            try:
                check(v,db,name,who,t)
                status='paused' if t.get('paused') else 'shared'
            except Exception:status='invalid'
            rows.append(name+' · '+label(v,who)+' · '+status)
    return rows
