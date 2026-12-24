#!/opt/homebrew/bin/python3 -IB
"""Stdio MCP tools for signed Codex, Claude Code and Antigravity clients."""
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import select
import subprocess
import sys

spec=importlib.util.spec_from_file_location("private_vault",Path(__file__).resolve().with_name("private_vault.py"))
v=importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
caps=v.caps
ROOT = Path(__file__).resolve().parent
UI_URI = "ui://home-vault/app.html"
UI_MIME = "text/html;profile=mcp-app"
UI_META = {"ui": {"resourceUri": UI_URI}}
UI_RESOURCE = dict(uri=UI_URI, name="Home Vault", mimeType=UI_MIME, _meta={"ui": {"prefersBorder": False}})
LINE_LIMIT = 524288
VERSIONS=("2025-11-25","2025-06-18","2025-03-26","2024-11-05")
EMPTY={"type":"object","properties":{},"additionalProperties":False}
SERVICE={"type":"object","properties":{"service":{"type":"string","enum":list(caps.SERVICES)}},
         "required":["service"],"additionalProperties":False}
SHARE={"type":"object","properties":{"name":{"type":"string","pattern":"^[a-z][a-z0-9-]{0,39}$"}},"required":["name"],"additionalProperties":False}
SAVE_SCHEMA={
    "type":"object",
    "properties":{
        "name":{"type":"string","pattern":"^[a-z][a-z0-9-]{0,39}$"},
        "kind":{"type":"string","enum":["token","login","password"]},
        "auth":{"type":"string","enum":["bearer","basic","header"]},
        "header_name":{"type":"string","maxLength":64},
        "host":{"type":"string","maxLength":500},
        "reason":{"type":"string","maxLength":160},
        "mode":{"type":"string","enum":["local","phone"]},
    },
    "required":["name"],
    "additionalProperties":False,
}
HTTP_SCHEMA={
    "type":"object",
    "properties":{
        "name":{"type":"string","pattern":"^[a-z][a-z0-9-]{0,39}$"},
        "url":{"type":"string","maxLength":2048},
        "method":{"type":"string","enum":["GET","POST","PUT","PATCH","DELETE","HEAD"]},
        "headers":{"type":"object","additionalProperties":{"type":"string"}},
        "body":{"type":"string","maxLength":262144},
        "timeout":{"type":"integer","minimum":1,"maximum":30},
    },
    "required":["name","url"],
    "additionalProperties":False,
}
INJECT_SCHEMA={
    "type":"object",
    "properties":{
        "name":{"type":"string","pattern":"^[a-z][a-z0-9-]{0,39}$"},
        "path":{"type":"string","maxLength":1024},
        "placeholder":{"type":"string","minLength":6,"maxLength":128},
        "username_placeholder":{"type":"string","minLength":6,"maxLength":128},
        "encoding":{"type":"string","enum":["raw","json","env","url"]},
    },
    "required":["name","path","placeholder"],
    "additionalProperties":False,
}
EXEC_SCHEMA={
    "type":"object",
    "properties":{
        "name":{"type":"string","pattern":"^[a-z][a-z0-9-]{0,39}$"},
        "env_var":{"type":"string","pattern":"^[A-Z][A-Z0-9_]{1,63}$"},
        "username_env_var":{"type":"string","pattern":"^[A-Z][A-Z0-9_]{1,63}$"},
        "command":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":64},
        "cwd":{"type":"string","maxLength":1024},
        "timeout":{"type":"integer","minimum":1,"maximum":120},
    },
    "required":["name","env_var","command"],
    "additionalProperties":False,
}
BROWSER_LOGIN_SCHEMA={
    "type":"object",
    "properties":{
        "name":{"type":"string","pattern":"^[a-z][a-z0-9-]{0,39}$"},
        "url":{"type":"string","maxLength":2048},
        "submit":{"type":"boolean"},
        "username_selector":{"type":"string","maxLength":200},
        "password_selector":{"type":"string","maxLength":200},
        "submit_selector":{"type":"string","maxLength":200},
        "overwrite_username":{"type":"boolean"},
    },
    "required":["name"],
    "additionalProperties":False,
}
ACTIONS = {"type":"array", "items":{"type":"string","enum":["browser","http","cli","file"]}, "uniqueItems":True}
HOSTS = {"type":"array", "items":{"type":"string","maxLength":500}, "maxItems":64}
SAVE_SCHEMA["properties"]["actions"] = ACTIONS
VERSION = {"type":"integer","minimum":0}
REQUEST_ID = {"type":"string","pattern":"^[0-9a-f]{32}$"}


def schema(properties, *required):
    return dict(EMPTY, properties=properties, required=list(required))


def save_fields(*names):
    return {k:SAVE_SCHEMA["properties"][k] for k in names}


STATUS_SCHEMA = schema({"request_id":REQUEST_ID}, "request_id")
UNLOCK_SCHEMA = schema({
    "action":{"type":"string","enum":["auto","unlock","setup","add-device"]},
    "mode":{"type":"string","enum":["local","phone"]},
})
RECIPIENTS = {"type":"array","items":{"type":"string","enum":[*caps.APPS,"local"]}}
APP_SCHEMAS = {
    "home_vault_app_list": EMPTY,
    "home_vault_app_lock": EMPTY,
    "home_vault_app_lock_session": EMPTY,
    "home_vault_app_unlock": UNLOCK_SCHEMA,
    "home_vault_app_delete": SHARE,
    "home_vault_app_status": STATUS_SCHEMA,
    "home_vault_app_phone_link": schema(dict(save_fields("name","kind","actions","reason"),hosts=HOSTS,recipients=RECIPIENTS), "name"),
    "home_vault_app_save": schema(dict(save_fields("name","kind","actions","auth","header_name"),
        hosts=HOSTS, recipients=RECIPIENTS,
        secret={"type":"string","maxLength":8192}, username={"type":"string","maxLength":512},
        note={"type":"string","maxLength":200}, expected_lock_gen=VERSION, expected_rev=VERSION,
        request_id=REQUEST_ID), "name","kind","hosts","actions","recipients"),
}
FIND_SCHEMA = schema(dict(save_fields("host"), query={"type":"string","maxLength":200},action=ACTIONS["items"]))
SERVICE_TOOLS={"home_vault_permission","home_vault_request","home_vault_check"}
READ_ONLY={"readOnlyHint":True,"destructiveHint":False,"idempotentHint":True,"openWorldHint":False}
TOOLS=[
    dict(name="home_vault_unlock",description="Unlock Home Vault in RAM (using Mac Touch ID / Passkey, iPhone Face ID Passkey with mode='phone', or Master Passphrase), enable RAM-only sealed encryption (action='setup'), or enroll another device passkey (action='add-device').",inputSchema=UNLOCK_SCHEMA),
    dict(name="home_vault_save",description="Ask the user to enter and save a password, website login, Wi-Fi password, or API token in Home Vault. Uses the inline app or a local Mac form, or an iPhone link with mode='phone'. Never ask for secrets in chat.",inputSchema=SAVE_SCHEMA,_meta=UI_META),
    dict(name="home_vault_manage",description="Open Home Vault to review and manage saved entries.",inputSchema=EMPTY,annotations=READ_ONLY,
         _meta={**UI_META,"com.google.antigravity/ui":{"entrypoints":[
             {"type":"aux_pane","title":"Home Vault"},{"type":"global","title":"Home Vault"}]}}),
    dict(name="home_vault_find",description="Find usable local credentials shared with this assistant by host, label or action.",inputSchema=FIND_SCHEMA,annotations=READ_ONLY),
    dict(name="home_vault_request_status",description="Check a save request without retrieving its contents.",inputSchema=STATUS_SCHEMA,annotations=READ_ONLY),
    dict(name="home_vault_browser_login",description="Fill and submit a website login form directly in the user's open Chrome browser via DevTools using a saved Home Vault login. Enforces owner-pinned allowed hosts, supports Shadow DOM (e.g. Home Assistant), stops cleanly on CAPTCHA, and never exposes passwords to chat.",inputSchema=BROWSER_LOGIN_SCHEMA),
    dict(name="home_vault_inject",description="Substitute a saved Home Vault secret into a local config or template file (e.g. USB Wi-Fi user-data or .env) by replacing an exact placeholder, without ever exposing the secret in chat.",inputSchema=INJECT_SCHEMA),
    dict(name="home_vault_exec",description="Run a local CLI command (e.g. wrangler, gh, scripts) with a saved Home Vault secret injected into a named environment variable. Scrubs any echoed secret from stdout/stderr.",inputSchema=EXEC_SCHEMA),
    dict(name="home_vault_http",description="Make an authenticated HTTP/HTTPS API request using a saved Home Vault secret. Injects the saved credential locally, enforces allowed hosts, blocks redirects, and returns status + scrubbed response body.",inputSchema=HTTP_SCHEMA),
    dict(name="home_vault_list",description="List saved credential labels (local secrets and passkey vault entries) and whether this app can use them. No secrets or logins.",inputSchema=EMPTY,annotations=READ_ONLY),
    dict(name="home_vault_run",description="Run one previously shared passkey-vault action by label on explicit user request. No credentials or response data. Do not retry failures.",inputSchema=SHARE),
    dict(name="home_vault_share",description="Only on explicit user request, open an iPhone sharing link for one saved passkey-vault label. Show the link only to the user. Never visit it.",inputSchema=SHARE),
    dict(name="home_vault_connection",description="Verify the local assistant connection only. No account or vault data.",inputSchema=EMPTY,annotations=READ_ONLY),
    dict(name="home_vault_permission",description="Show this app's access to one fixed service (xfinity or github). No login or account data.",inputSchema=SERVICE,annotations=READ_ONLY),
    dict(name="home_vault_request",description="Only on explicit user request, open an iPhone sharing link for ongoing access to xfinity or github. Show the link only to the user. Never visit it. No automatic login.",inputSchema=SERVICE),
    dict(name="home_vault_check",description="Only on user request with permission. Check Xfinity gateway page access or GitHub token match once. Returns status only. No device list. Do not retry.",inputSchema=SERVICE)]
APP_TOOLS = [dict(name=name, inputSchema=spec, _meta={"ui":{"visibility":["app"]}})
             for name,spec in APP_SCHEMAS.items()]
children=[]


class ToolText(str):
    """Keep the CLI-compatible text alongside MCP-only result fields."""
    def __new__(cls, text, data=None, *, error=False):
        obj = super().__new__(cls, text)
        obj.data, obj.error = data, error
        return obj


def error(text):
    return ToolText(text, error=True)


def structured(data, text=None):
    return ToolText(text or json.dumps(data, ensure_ascii=True), data)


def broker_result(res):
    failed = res.get("status", 0) >= 400 or res.get("ok") is False or res.get("returncode", 0) != 0
    return ToolText(json.dumps(res, ensure_ascii=True), error=failed)


def valid_fields(spec, args):
    fields = spec["properties"]
    if not isinstance(args, dict) or not set(spec.get("required", ())) <= args.keys() <= fields.keys():
        return False
    def valid(field, value):
        if field["type"] == "array":
            return (isinstance(value, list) and len(value) <= field.get("maxItems", 64)
                    and all(valid(field["items"], x) for x in value)
                    and (not field.get("uniqueItems") or len(set(value)) == len(value)))
        if field["type"] == "integer":
            return type(value) is int and value >= field["minimum"]
        return (isinstance(value, str) and len(value) <= field.get("maxLength", 8192)
                and ("pattern" not in field or re.fullmatch(field["pattern"], value))
                and ("enum" not in field or value in field["enum"]))
    return all(valid(fields[k], value) for k,value in args.items())


def _spawn_link(flag,payload_arg,timeout=32):
    read,write=os.pipe()
    child_env=dict(v.transport.ENV)
    if "HOME_VAULT_DATA_DIR" in os.environ:
        child_env["HOME_VAULT_DATA_DIR"]=os.environ["HOME_VAULT_DATA_DIR"]
    try:
        try:
            worker=subprocess.Popen([sys.executable,"-IB",str(Path(__file__).resolve()),flag,payload_arg,str(write)],
                pass_fds=(write,),env=child_env,cwd="/private/tmp",start_new_session=True,
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            children[:]=[p for p in children if p.poll() is None]+[worker]
        finally:os.close(write)
        if not select.select([read],[],[],timeout)[0]:
            worker.terminate()
            return None,"No link. Vault form timed out."
        url=os.read(read,1024).decode()
        if not url:return None,"No link. Check vault setup, Tailscale (for phone links), or an existing session."
        return url,None
    finally:os.close(read)

def request(name):
    v.demand(v.transport.NAME.fullmatch(name))
    url,err=_spawn_link("--approve",name)
    if err:return error(err)
    v.demand(url.startswith(v.gate.origin(v.load())+"/"))
    return "Private iPhone sharing link. Expires in ten minutes. "+url

def save_prompt(opts, *, inline=False, prompts=None):
    lv = v.local_vault
    opts = dict(opts)
    phone = opts.pop("mode", "local") == "phone"
    if "hosts" in opts:
        opts["host"] = opts.pop("hosts")
    config = lv.save_config(v.V, **opts)
    # Switching an inline save to iPhone keeps both pollers on the same request.
    key = (config["name"], config["lock_gen"], config["rev"])
    pending = (prompts or {}).get(key)
    if pending and lv.request_status(v.V, pending)["status"] != "pending":
        pending = None
    rid = pending or lv.new_request(v.V, config)
    config.update(view="save", request_id=rid, mode="phone" if phone else "local")
    if inline and not phone:
        return structured(config, "Enter the credential in Home Vault. Never paste it in chat.")
    opts.update(request_id=rid, expected_lock_gen=config["lock_gen"], expected_rev=config["rev"])
    try:
        url,err = _spawn_link("--save-phone" if phone else "--save-local",
                              json.dumps(opts,separators=(",",":")), timeout=32 if phone else 12)
        if err:
            if not pending:
                lv.finish_request(v.V, rid, "cancelled")
            return error(err)
        if phone:
            db = v.load()
            origin = v.gate.origin(db) if db else "https://" + v.transport.network()[0]
            v.demand(url.startswith(origin + "/vault/"))
            config["phone_url"] = url
            text = "Private iPhone save link. Expires in ten minutes. " + url
        else:
            v.demand(url.startswith("http://127.0.0.1:"))
            text = "Opened Home Vault on your Mac (expires in 10 minutes). Enter the secret there — never paste it in chat: " + url
    except Exception:
        if not pending:
            lv.finish_request(v.V, rid, "cancelled")
        raise
    config["url"] = url
    return structured(config, text)


def unlock_prompt(opts):
    action = opts.get("action", "auto")
    phone = opts.get("mode", "local") == "phone"
    st = v.ram_session.status(v.V)
    if action == "auto":
        action = "unlock" if st["sealed"] else "setup"
    if action == "unlock" and st["sealed"] and st["unlocked"]:
        return structured({"sealed": True, "unlocked": True, "already_unlocked": True},
                          "Home Vault is already unlocked in RAM.")
    if action == "unlock" and not st["sealed"]:
        return error("RAM-only sealed mode is not enabled yet. Call home_vault_unlock with action='setup' to enable it.")
    if action == "setup" and st["sealed"]:
        return error("RAM-only sealed mode is already enabled.")
    if action == "add-device" and (not st["sealed"] or not st["unlocked"]):
        return error("Unlock the RAM-only vault before adding another passkey device.")
    rid = v.local_vault.new_request(v.V, {"name": "vault", "lock_gen": v.local_vault.lock_gen(v.V), "rev": 0})
    payload = json.dumps({"action": action, "request_id": rid}, separators=(",", ":"))
    url, err = _spawn_link("--unlock-phone" if phone else "--unlock-local", payload, timeout=32 if phone else 12)
    if err:
        v.local_vault.finish_request(v.V, rid, "cancelled")
        return error(err)
    if phone:
        text = f"Private iPhone {action} link (expires in 10 minutes). Open on your iPhone — never visit it from the Mac: {url}"
    else:
        v.demand(url.startswith("http://localhost:"))
        text = f"Opened Home Vault {action} page on your Mac (Touch ID / Passkey or Passphrase): {url}"
    return structured({"action": action, "mode": "phone" if phone else "local", "url": url, "request_id": rid}, text)


def unlock_worker(raw_opts, fd, *, phone):
    opts = json.loads(raw_opts, object_pairs_hook=v.unique)
    action = opts.get("action", "auto")
    rid = opts.get("request_id")
    who = caps.app(v, os.getppid())
    v.demand(who in caps.APPS)
    def announce(url):
        os.write(fd, url.encode())
        os.close(fd)
    v.prepare()
    if phone:
        op_map = {"unlock": "unlock-ram", "setup": "seal-ram", "add-device": "add-passkey-ram"}
        v.phone(op_map[action], "vault", who, announce, request_id=rid)
    else:
        v.ram_session.serve_local_unlock(v.V, action=action, announce=announce, request_id=rid)


def approve(name,fd):
    v.demand(v.transport.NAME.fullmatch(name))
    who=caps.app(v,os.getppid())
    v.demand(who in caps.APPS)
    def announce(url):
        os.write(fd,url.encode())
        os.close(fd)
    v.prepare()
    v.phone("share",name,who,announce)

def save_worker(raw_opts, fd, *, phone):
    opts = json.loads(raw_opts, object_pairs_hook=v.unique)
    name = opts.pop("name")
    v.demand(v.transport.NAME.fullmatch(name))
    who = caps.app(v, os.getppid())
    v.demand(who in caps.APPS)
    def announce(url):
        os.write(fd, url.encode())
        os.close(fd)
    v.prepare()
    if phone:
        v.phone("save", name, who, announce, **opts)
    else:
        v.local_vault.serve_local_save(v.V, name, requester=caps.APPS[who], announce=announce, **opts)


def ok(name):
    return "Gateway page accessible. Device freshness unknown." if name=="xfinity" else "GitHub token matched the saved account."

def ongoing(db,name,who):
    try:data=v.sharing.state(v.V)
    except Exception:return "invalid"
    if not isinstance(data,dict):return "invalid"
    if name not in data:return None
    entries=data[name]
    if not isinstance(entries,dict):return "invalid"
    if who not in entries:return None
    t=entries[who]
    if not isinstance(t,dict):return "invalid"
    try:
        body=v.sharing.check(v.V,db,name,who,t)
        if not caps.supported(db,name) or len(body)<5 or body[4]!="":return "invalid"
    except Exception:return "invalid"
    return "paused" if t.get("paused") else "shared"

def app_entries(session):
    lv = v.local_vault
    with v.exclusive():
        local = [lv.metadata(name, rec) for name,rec in sorted(lv.state(v.V).items())]
        passkey = []
        db = v.load()
        if db:
            shares = v.sharing.state(v.V)
            for name in sorted(db["entries"]):
                active, paused = v.sharing.summary(v.V, db, name)
                passkey.append(dict(name=name, store="passkey", kind=caps.kind(db, name),
                                    action=caps.SERVICES.get(name, "private"),
                                    status="shared" if active else "paused" if paused else "locked",
                                    recipients=sorted(shares.get(name, {}))))
        meta = lv._meta(v.V)
        session.deleted = meta.get("deleted", {})
        return {"local":local, "passkey":passkey, "lock_gen":meta["lock_gen"], "ram":v.ram_session.status(v.V)}


class Session:
    """One signed stdio host per process. Only Apps hosts enforce app visibility."""
    def __init__(self):
        self.apps = False
        self.prompts = {}
        self.deleted = {}

    def initialize(self, params):
        self.__init__()
        ui = params.get("capabilities", {}).get("extensions", {}).get("io.modelcontextprotocol/ui", {})
        self.apps = isinstance(ui, dict) and isinstance(ui.get("mimeTypes"), list) and UI_MIME in ui["mimeTypes"]

    def app_call(self, method, args):
        lv = v.local_vault
        if method == "home_vault_app_list":
            return structured(app_entries(self))
        if method == "home_vault_app_lock":
            v.lock_vault()
            self.prompts.clear()
            self.deleted.clear()
            return structured(dict(locked=True, lock_gen=lv.lock_gen(v.V), ram=v.ram_session.status(v.V)))
        if method == "home_vault_app_lock_session":
            v.ram_session.lock(v.V)
            return structured(dict(locked=True, ram=v.ram_session.status(v.V)))
        if method == "home_vault_app_unlock":
            return unlock_prompt(args)
        if method == "home_vault_app_delete":
            if not lv.delete_secret(v.V, args["name"]):
                return error("No local entry for that label.")
            return structured(dict(deleted=True, name=args["name"]))
        if method == "home_vault_app_phone_link":
            link = save_prompt(dict(args, mode="phone"), prompts=self.prompts)
            if link.error:
                return link
            return structured({k:link.data[k] for k in ("request_id", "url")})
        if method == "home_vault_app_status":
            return structured(lv.request_status(v.V, args["request_id"]))
        v.demand(method == "home_vault_app_save")
        name = args["name"]
        # An omitted revision can only create a new label. For a deleted
        # label use the tombstone at the last list, never the current version.
        gen = args.get("expected_lock_gen", 0)
        rev = args.get("expected_rev", self.deleted.get(name, 0))
        key = (name, gen, rev)
        rid = args.get("request_id", self.prompts.get(key))
        if rid:
            v.demand(self.prompts.get(key) == rid and lv.request_status(v.V, rid)["status"] == "pending",
                     "Expired or cancelled request. Open a fresh form.")
        rec = lv.apply_save(v.V, name, args, expected_lock_gen=gen, expected_rev=rev, allow_widen=False)
        if rid:
            lv.finish_request(v.V, rid, "saved")
            self.prompts.pop(key, None)
        return structured(dict(saved=True, name=name, rev=rec["rev"], lock_gen=gen))


SESSION = Session()


def call(method,args, *, session=None):
    if not isinstance(args,dict):return error("Invalid arguments.")
    if method in APP_SCHEMAS or method in ("home_vault_save", "home_vault_manage",
                                         "home_vault_find", "home_vault_request_status", "home_vault_unlock"):
        if method in APP_SCHEMAS and not (session and session.apps):
            return error("App-only tool. No access.")
        spec = APP_SCHEMAS.get(method) or {
            "home_vault_save": SAVE_SCHEMA, "home_vault_manage": EMPTY,
            "home_vault_find": FIND_SCHEMA, "home_vault_request_status": STATUS_SCHEMA,
            "home_vault_unlock": UNLOCK_SCHEMA}[method]
        if not valid_fields(spec, args):
            return error("Invalid arguments.")
        who = caps.app(v, os.getpid())
        if who not in caps.APPS:
            return error("Unverified client. No access.")
        v.prepare()
        lv = v.local_vault
        if method in APP_SCHEMAS:
            return session.app_call(method, args)
        if method == "home_vault_unlock":
            return unlock_prompt(args)
        if method == "home_vault_find":
            return structured({"entries":lv.find_entries(v.V, who, **args)})
        if method == "home_vault_request_status":
            return structured(lv.request_status(v.V, args["request_id"]))
        if method == "home_vault_manage":
            return structured(dict(view="manage", name="", kind="token", host="", hosts=[], reason="",
                                   actions=["http"], recipients=list(caps.APPS), lock_gen=lv.lock_gen(v.V),
                                   existing=None, rev=0, is_update=False), "Open Home Vault to manage your entries.")
        inline = bool(session and session.apps and args.get("mode") != "phone")
        result = save_prompt(args, inline=inline)
        if inline and not result.error:
            cfg = result.data
            key = (cfg["name"], cfg["lock_gen"], cfg["rev"])
            lv.finish_request(v.V, session.prompts.get(key), "cancelled")
            session.prompts = {k:rid for k,rid in session.prompts.items() if k[0] != cfg["name"]}
            session.prompts[key] = cfg["request_id"]
        return result
    if method=="home_vault_connection":
        if args:return error("Invalid arguments.")
        who=caps.app(v,os.getpid())
        return "Connected to "+caps.APPS[who]+"." if who else error("Unverified client. No access.")
    if method=="home_vault_list":
        if args:return error("Invalid arguments.")
        who=caps.app(v,os.getpid())
        if who not in caps.APPS:return error("Unverified client. No access.")
        v.prepare()
        lines=[]
        local_rows=v.local_vault.list_entries(v.V,caller=who) if hasattr(v,"local_vault") else []
        lines.extend(local_rows)
        db=v.load()
        if db is not None:
            for name in sorted(db.get("entries",{})):
                st=v.sharing.for_recipient(v.V,db,name,who)
                if st is not None:
                    lines.append(name+" · "+st+" · ongoing")
                else:
                    lines.append(name+" · not shared")
        if hasattr(v, "ram_session"):
            ram_st = v.ram_session.status(v.V)
            if ram_st.get("sealed"):
                lines.append("RAM-only vault · " + ("unlocked" if ram_st.get("unlocked") else "locked") +
                             f" · {len(ram_st.get('slots', []))} unlock method(s)")
        return "\n".join(lines) if lines else "No saved entries."
    if method=="home_vault_http":
        allowed_keys={"name","url","method","headers","body","timeout"}
        if "name" not in args or "url" not in args or not set(args).issubset(allowed_keys):return error("Invalid arguments.")
        if not isinstance(args["name"],str) or not v.transport.NAME.fullmatch(args["name"]):return error("Invalid arguments.")
        if not isinstance(args["url"],str):return error("Invalid arguments.")
        who=caps.app(v,os.getpid())
        if who not in caps.APPS:return error("Unverified client. No access.")
        v.prepare()
        try:
            res=v.local_vault.http_call(
                v.V,args["name"],who,args["url"],
                method=args.get("method","GET"),
                headers=args.get("headers"),
                body=args.get("body"),
                timeout=args.get("timeout",15))
            return broker_result(res)
        except v.BeforeSend:
            return error("Connection unavailable. No credentials sent.")
        except v.Blocked as err:
            return error(str(err))
        except Exception:
            return error("Request failed. Check vault status.")
    if method=="home_vault_inject":
        allowed_keys={"name","path","placeholder","username_placeholder","encoding"}
        if not {"name","path","placeholder"}.issubset(args) or not set(args).issubset(allowed_keys):return error("Invalid arguments.")
        if not isinstance(args["name"],str) or not v.transport.NAME.fullmatch(args["name"]):return error("Invalid arguments.")
        for k in ("path","placeholder","username_placeholder","encoding"):
            if k in args and not isinstance(args[k],str):return error("Invalid arguments.")
        who=caps.app(v,os.getpid())
        if who not in caps.APPS:return error("Unverified client. No access.")
        v.prepare()
        try:
            res=v.local_vault.inject_file(
                v.V,args["name"],who,args["path"],args["placeholder"],
                username_placeholder=args.get("username_placeholder",""),
                encoding=args.get("encoding","raw"))
            return broker_result(res)
        except v.Blocked as err:
            return error(str(err))
        except Exception:
            return error("Injection failed. Check file path and placeholder.")
    if method=="home_vault_exec":
        allowed_keys={"name","env_var","username_env_var","command","cwd","timeout"}
        if not {"name","env_var","command"}.issubset(args) or not set(args).issubset(allowed_keys):return error("Invalid arguments.")
        if not isinstance(args["name"],str) or not v.transport.NAME.fullmatch(args["name"]):return error("Invalid arguments.")
        if not isinstance(args["env_var"],str) or not isinstance(args["command"],list):return error("Invalid arguments.")
        who=caps.app(v,os.getpid())
        if who not in caps.APPS:return error("Unverified client. No access.")
        v.prepare()
        try:
            res=v.local_vault.exec_command(
                v.V,args["name"],who,args["env_var"],args["command"],
                username_env_var=args.get("username_env_var",""),
                cwd=args.get("cwd","/private/tmp"),
                timeout=args.get("timeout",30))
            return broker_result(res)
        except v.Blocked as err:
            return error(str(err))
        except Exception:
            return error("Command execution failed.")
    if method=="home_vault_browser_login":
        allowed_keys={"name","url","submit","username_selector","password_selector","submit_selector","overwrite_username"}
        if "name" not in args or not set(args).issubset(allowed_keys):return error("Invalid arguments.")
        if not isinstance(args["name"],str) or not v.transport.NAME.fullmatch(args["name"]):return error("Invalid arguments.")
        for k in ("url","username_selector","password_selector","submit_selector"):
            if k in args and not isinstance(args[k],str):return error("Invalid arguments.")
        for k in ("submit","overwrite_username"):
            if k in args and not isinstance(args[k],bool):return error("Invalid arguments.")
        who=caps.app(v,os.getpid())
        if who not in caps.APPS:return error("Unverified client. No access.")
        v.prepare()
        try:
            res=v.local_vault.browser_login(
                v.V,args["name"],who,
                url=args.get("url",""),
                submit=args.get("submit",True),
                username_selector=args.get("username_selector",""),
                password_selector=args.get("password_selector",""),
                submit_selector=args.get("submit_selector",""),
                overwrite_username=args.get("overwrite_username",False))
            return broker_result(res)
        except v.Blocked as err:
            return error(str(err))
        except Exception:
            return error("Browser login failed. Check that Chrome is running with DevTools enabled.")
    if method in ("home_vault_run","home_vault_share"):
        if set(args)!={"name"} or not isinstance(args["name"],str) or not v.transport.NAME.fullmatch(args["name"]):
            return error("Invalid arguments.")
        who=caps.app(v,os.getpid())
        if who not in caps.APPS:return error("Unverified client. No access.")
        if method=="home_vault_share":
            v.prepare()
            db=v.load()
            if db is None or args["name"] not in db.get("entries",{}):
                return error("No saved entry for that label.")
            return request(args["name"])
        v.prepare()
        try:return v.sharing.run(v.V,args["name"],who)
        except v.BeforeSend:return error("Connection unavailable. No credentials sent. Share remains active.")
        except Exception:return error("No usable share or request failed. Do not retry.")
    if (method not in SERVICE_TOOLS or set(args)!={"service"} or
        not isinstance(args["service"],str) or args["service"] not in caps.SERVICES):
        return error("Invalid arguments.")
    who=caps.app(v,os.getpid())
    if who not in caps.APPS:return error("Unverified client. No access.")
    name=args["service"]
    if method=="home_vault_request":return request(name)
    v.prepare()
    db=v.load()
    shared=ongoing(db,name,who)
    if shared is not None:
        if method=="home_vault_permission":
            return ToolText(caps.APPS[who]+" · "+name+" · "+shared+" · ongoing", error=shared!="shared")
        if shared!="shared":return error("Check "+shared+". No retry.")
        try:v.sharing.run(v.V,name,who,fixed_only=True)
        except v.BeforeSend:return error("Connection unavailable. No credentials sent. Share remains active.")
        except Exception:return error("Check failed. No retry.")
        return ok(name)
    grant=caps.tickets(v,db,name).get(who)
    if not grant:return error("No permission. Ask the user before requesting a phone link.")
    if method=="home_vault_permission":
        state=caps.contact(v,name,who,"status")
        b=grant["body"]
        end=v.time.strftime("%H:%M %Z",v.time.localtime(b["at"]+v.gate.expires(b)))
        return ToolText(caps.APPS[who]+" · "+name+" · "+state+" · "+b["mode"]+" until "+end, error=state!="active")
    answer=caps.contact(v,name,who,"check")
    if answer=="success":return ok(name)
    return error("Check "+answer+". No retry.")

def respond(msg, session=SESSION):
    if not isinstance(msg,dict) or msg.get("jsonrpc")!="2.0":return None
    if "id" not in msg:return None
    rid=msg["id"]
    if type(rid) not in (str,int):return None
    method=msg.get("method")
    params=msg.get("params",{})
    response=dict(jsonrpc="2.0",id=rid)
    try:
        if method=="initialize":
            session.initialize(params)
            requested=params.get("protocolVersion")
            result=dict(protocolVersion=requested if requested in VERSIONS else VERSIONS[0],
                capabilities={"tools":{},"resources":{}},serverInfo={"name":"home-vault","version":"3.2.0"})
        elif method=="ping":result={}
        elif method=="resources/list":
            result={"resources":[UI_RESOURCE]}
        elif method=="resources/read":
            if params.get("uri") != UI_URI or not (ROOT/"mcp_app.html").is_file():
                return dict(response, error=dict(code=-32002, message="Resource unavailable."))
            result={"contents":[dict(UI_RESOURCE, text=(ROOT/"mcp_app.html").read_text(encoding="utf-8"))]}
        elif method=="tools/list":
            result={"tools":TOOLS + (APP_TOOLS if session.apps else [])}
        elif method=="tools/call":
            try:
                answer = call(params["name"], params.get("arguments", {}), session=session)
            except v.Blocked as exc:
                answer = error(str(exc))
            except Exception:
                answer = error("Action unavailable. Do not retry.")
            result={"content":[{"type":"text","text":str(answer)}]}
            if getattr(answer, "error", False):
                result["isError"] = True
            if getattr(answer, "data", None) is not None:
                result["structuredContent"] = answer.data
        else:
            response["error"]=dict(code=-32601,message="Unknown method")
            return response
        response["result"]=result
    except Exception:
        response["error"]=dict(code=-32603,message="Action unavailable. Do not retry.")
    return response

def serve():
    session = Session()
    while True:
        raw=sys.stdin.buffer.readline(LINE_LIMIT + 1)
        if not raw:return
        if len(raw)>LINE_LIMIT:
            while raw and not raw.endswith(b"\n"):
                raw=sys.stdin.buffer.readline(LINE_LIMIT + 1)
            print(json.dumps(dict(jsonrpc="2.0",id=None,error=dict(code=-32600,message="Request too large"))),flush=True)
            continue
        try:reply=respond(json.loads(raw,object_pairs_hook=v.unique), session)
        except Exception:reply=dict(jsonrpc="2.0",id=None,error=dict(code=-32700,message="Invalid request"))
        if reply is not None:print(json.dumps(reply,ensure_ascii=True),flush=True)

if __name__=="__main__":
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:
        if len(sys.argv)==1:serve()
        elif len(sys.argv)==4 and sys.argv[1]=="--approve":approve(sys.argv[2],int(sys.argv[3]))
        elif len(sys.argv)==4 and sys.argv[1]=="--save-phone":save_worker(sys.argv[2],int(sys.argv[3]),phone=True)
        elif len(sys.argv)==4 and sys.argv[1]=="--save-local":save_worker(sys.argv[2],int(sys.argv[3]),phone=False)
        elif len(sys.argv)==4 and sys.argv[1]=="--unlock-phone":unlock_worker(sys.argv[2],int(sys.argv[3]),phone=True)
        elif len(sys.argv)==4 and sys.argv[1]=="--unlock-local":unlock_worker(sys.argv[2],int(sys.argv[3]),phone=False)
    except (Exception,KeyboardInterrupt):sys.exit(1)
