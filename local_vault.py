"""Simple local encrypted secret vault and zero-leak brokers for approved agents.

Supports:
- Local Mac browser form entry (127.0.0.1, no Keychain or iPhone required)
- Authenticated HTTP/HTTPS API requests with host pinning and response scrubbing
- Local config/template file injection (e.g. Wi-Fi USB user-data, .env files)
- Scoped CLI execution with env-var injection and output scrubbing
- Direct Chrome DevTools (CDP) website form login (Shadow-DOM aware, host-pinned, CAPTCHA-safe)

No Apple Keychain dependency. Never returns plaintext secrets to assistants.
"""
import base64
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from urllib.parse import quote, quote_plus, urlsplit

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")
AUTH_MODES = ("bearer", "basic", "header")
ACTIONS = ("browser", "http", "cli", "file")
DEFAULT_ACTION = {"login": "browser", "token": "http", "password": "file"}
KINDS = ("token", "login", "password")
INJECT_ENCODINGS = ("raw", "json", "env", "url")
HEADER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
ENV_VAR_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
FORBIDDEN_CALLER_HEADERS = {"authorization", "host", "content-length", "transfer-encoding", "connection"}
HOST_PATTERN = re.compile(r"^(?:\*\.)?[a-zA-Z0-9.-]+(?::[1-9][0-9]{0,4})?$")
BLOCKED_EXEC_BINS = {
    "env", "printenv", "echo", "printf", "cat", "head", "tail", "tee", "pbcopy",
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "osascript", "awk", "sed",
}
INTERPRETER_BINS = {"python", "python3", "node", "ruby", "perl", "php", "lua"}
INLINE_CODE_FLAGS = {"-c", "-e", "--eval", "-p", "--print", "-r"}
MAX_BODY_OUT = 262144
MAX_BODY_IN = 65536
MAX_EXEC_OUT = 32768
MAX_INJECT_FILE = 2 * 1024 * 1024


def store_path(v):
    return v.HOME / "local_secrets.json"


def state(v):
    data = v.caps.read(v, store_path(v), {})
    for rec in data.values():
        # Older ciphertext uses the same AAD. Never infer extra permissions.
        rec.setdefault("actions", [DEFAULT_ACTION[rec["kind"]]])
        rec.setdefault("rev", 1)
        v.demand(isinstance(rec["actions"], list) and all(a in ACTIONS for a in rec["actions"]), v.CORRUPT)
    return data


def save_state(v, data):
    v.caps.save(v, store_path(v), data)


def _meta(v):
    return v.caps.read(v, v.HOME / "local_meta.json", {"lock_gen": 0, "deleted": {}})


def lock_gen(v):
    return _meta(v)["lock_gen"]


def _version(v, name, rec, expected_lock_gen=None, expected_rev=None):
    # Called under the same exclusive lock as the mutation. Keep tombstones
    # until lock so deleting and recreating a label cannot revive an old form.
    meta = _meta(v)
    gen = meta["lock_gen"]
    rev = rec["rev"] if rec else meta.get("deleted", {}).get(name, 0)
    for expected, actual in ((expected_lock_gen, gen), (expected_rev, rev)):
        v.demand(expected is None or (type(expected) is int and expected == actual),
                 "Vault locked or entry changed. Open a fresh form.")
    return gen, rev


def allowed_actions(v, kind, actions):
    if actions is None:
        return [DEFAULT_ACTION[kind]]
    v.demand(isinstance(actions, list) and all(a in ACTIONS for a in actions), "Invalid allowed actions.")
    return list(dict.fromkeys(actions))


def _recipients(v, recipients):
    v.demand(isinstance(recipients, (list, tuple)) and
             all(isinstance(r, str) and (r in v.caps.APPS or r == "local") for r in recipients),
             "Invalid recipients.")
    return sorted(set(recipients))


def _hosts(v, hosts):
    try:
        return normalize_hosts(hosts)
    except ValueError:
        raise v.Blocked("Invalid host pattern.") from None


def cleanup(v):
    keep = {row["token"] for row in state(v).values() if isinstance(row, dict) and "token" in row}
    for p in v.HOME.glob("local-*.key"):
        if re.fullmatch(r"local-[a-f0-9]{32}\.key", p.name) and p.name[6:-4] not in keep:
            p.unlink(missing_ok=True)


def normalize_hosts(raw_hosts):
    if isinstance(raw_hosts, str):
        parts = [x.strip() for x in re.split(r"[\s,]+", raw_hosts) if x.strip()]
    elif isinstance(raw_hosts, (list, tuple)) and all(isinstance(x, str) for x in raw_hosts):
        parts = [x.strip() for x in raw_hosts if x.strip()]
    else:
        raise ValueError("Invalid hosts")
    cleaned = []
    for item in parts:
        if "://" in item:
            u = urlsplit(item)
            if not u.hostname or u.username is not None or u.scheme not in ("http", "https") or u.port == 0:
                raise ValueError("Invalid host: " + item)
            item = u.hostname + (f":{u.port}" if u.port else "")
        item = item.rstrip("/").lower()
        if not HOST_PATTERN.fullmatch(item) or ".." in item or item.endswith("."):
            raise ValueError("Invalid host pattern: " + item)
        if ":" in item and int(item.rsplit(":", 1)[1]) > 65535:
            raise ValueError("Invalid port")
        if item not in cleaned:
            cleaned.append(item)
    return cleaned


LAN_NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def is_local_host(hostname):
    h = (hostname or "").lower().rstrip(".")
    if h in ("localhost", "::1") or h.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_link_local or any(ip in net for net in LAN_NETWORKS)
    except ValueError:
        return False


def host_matches(hostname, port, scheme, patterns):
    if not patterns:
        return False
    h = (hostname or "").lower()
    default_port = 443 if scheme == "https" else 80
    effective_port = port or default_port
    for pat in patterns:
        if ":" in pat:
            ph, pp = pat.rsplit(":", 1)
            if int(pp) != effective_port:
                continue
        else:
            ph = pat
        if ph.startswith("*."):
            suffix = ph[1:]
            if h.endswith(suffix) and len(h) > len(suffix):
                return True
        elif h == ph:
            return True
    return False


def _aad(name, kind, auth, header_name, hosts):
    return json.dumps(
        ["local-vault-v1", name, kind, auth, header_name, hosts],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()


def _decrypt_entry(v, name, caller, action):
    with v.exclusive():
        data = state(v)
        rec = data.get(name)
        v.demand(isinstance(rec, dict), "No saved secret named '" + name + "'.")
        v.demand(caller_allowed(v, rec, caller), "This assistant does not have access to '" + name + "'.")
        v.demand(not rec.get("paused"), "Access to '" + name + "' is paused after repeated rejections. Re-save to resume.")
        v.demand(action in rec["actions"], "This action is not allowed for '" + name + "'.")
        hosts = rec.get("hosts", [])
        if action in ("http", "browser"):
            v.demand(hosts, "Add allowed hosts before using this secret.")
        blob = v.raw(rec["blob"])
        aad = _aad(name, rec["kind"], rec["auth"], rec.get("header_name", ""), hosts)
        if rec.get("sealed") or v.ram_session.is_sealed(v):
            plain = v.ram_session.unseal_entry(v, name, rec["token"], blob, aad)
        else:
            key = v.raw(v.caps.read(v, v.HOME / ("local-" + rec["token"] + ".key"), None), 32)
            plain = v.AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    if rec["kind"] == "login" or rec["auth"] == "basic":
        user, secret = json.loads(plain)
    else:
        user, secret = "", plain.decode()
    return rec, user, secret


def put_secret(v, name, *, kind, auth, secret, username="", header_name="", hosts=(),
               recipients=(), note="", actions=None, expected_lock_gen=None, expected_rev=None, verify=None):
    v.demand(v.transport.NAME.fullmatch(name), "Use a lowercase label (letters, digits, hyphens).")
    v.demand(kind in KINDS, "Invalid entry type.")
    v.demand(auth in AUTH_MODES, "Invalid auth mode.")
    v.demand(isinstance(secret, str) and 0 < len(secret.encode()) <= 8192 and "\0" not in secret,
             "Enter a valid secret value.")
    v.demand(isinstance(username, str) and len(username.encode()) <= 512 and not any(c in username for c in "\r\n\0"),
             "Invalid username.")
    if kind == "login" or auth == "basic":
        v.demand(bool(username.strip()) and ":" not in username, "Enter a username (without ':').")
    if auth == "header":
        v.demand(isinstance(header_name, str) and HEADER_NAME.fullmatch(header_name)
                 and header_name.lower() not in FORBIDDEN_CALLER_HEADERS,
                 "Enter a valid HTTP header name (e.g. X-API-Key).")
    else:
        header_name = ""
    host_list = _hosts(v, hosts)
    recip_list = _recipients(v, recipients)
    actions = allowed_actions(v, kind, actions)
    v.demand(isinstance(note, str) and len(note) <= 200, "Note too long.")
    payload = v.encode([username, secret]) if (kind == "login" or auth == "basic") else secret.encode()
    # raw() accepts at most 16384 base64url characters, including IV and tag.
    v.demand(len(payload) + 12 + 16 <= 12288, "Encoded entry too large. No change.")
    aad = _aad(name, kind, auth, header_name, host_list)
    token = secrets.token_hex(16)
    sealed = v.ram_session.is_sealed(v)
    if sealed:
        wrapped = v.ram_session.seal_entry(v, name, token, payload, aad)
        key = None
        keyfile = None
    else:
        key = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        wrapped = nonce + v.AESGCM(key).encrypt(nonce, payload, aad)
        keyfile = v.HOME / ("local-" + token + ".key")
    with v.exclusive():
        data = state(v)
        _, rev = _version(v, name, data.get(name), expected_lock_gen, expected_rev)
        if verify:
            verify()
        if not sealed:
            v.caps.save(v, keyfile, v.b64(key))
        row = {
            "kind": kind,
            "actions": actions,
            "rev": rev + 1,
            "auth": auth,
            "header_name": header_name,
            "hosts": host_list,
            "recipients": recip_list,
            "note": note.strip(),
            "token": token,
            "blob": v.b64(wrapped),
            "paused": False,
            "consecutive_401": 0,
            "updated_at": int(time.time()),
        }
        if sealed:
            row["sealed"] = True
        data[name] = row
        try:
            save_state(v, data)
        except Exception:
            if keyfile is not None:
                keyfile.unlink(missing_ok=True)
            raise
        cleanup(v)
    return data[name]


def update_metadata(v, name, *, hosts=None, recipients=None, note=None, unpause=False, actions=None,
                    expected_lock_gen=None, expected_rev=None, verify=None):
    with v.exclusive():
        data = state(v)
        rec = data.get(name)
        v.demand(isinstance(rec, dict), "No local entry for that label.")
        _version(v, name, rec, expected_lock_gen, expected_rev)
        if verify:
            verify()
        new_hosts = _hosts(v, hosts) if hosts is not None else rec["hosts"]
        new_recips = _recipients(v, recipients) if recipients is not None else rec["recipients"]
        if actions is not None:
            rec["actions"] = allowed_actions(v, rec["kind"], actions)
        v.demand(note is None or (isinstance(note, str) and len(note) <= 200), "Note too long.")
        new_note = note.strip() if note is not None else rec.get("note", "")
        rec["rev"] += 1
        if new_hosts != rec["hosts"]:
            old_blob = v.raw(rec["blob"])
            old_aad = _aad(name, rec["kind"], rec["auth"], rec.get("header_name", ""), rec["hosts"])
            new_aad = _aad(name, rec["kind"], rec["auth"], rec.get("header_name", ""), new_hosts)
            if rec.get("sealed") or v.ram_session.is_sealed(v):
                plain = v.ram_session.unseal_entry(v, name, rec["token"], old_blob, old_aad)
                rec["blob"] = v.b64(v.ram_session.seal_entry(v, name, rec["token"], plain, new_aad))
                rec["sealed"] = True
            else:
                old_key = v.raw(v.caps.read(v, v.HOME / ("local-" + rec["token"] + ".key"), None), 32)
                plain = v.AESGCM(old_key).decrypt(old_blob[:12], old_blob[12:], old_aad)
                nonce = secrets.token_bytes(12)
                rec["blob"] = v.b64(nonce + v.AESGCM(old_key).encrypt(nonce, plain, new_aad))
            rec["hosts"] = new_hosts
        rec["recipients"] = new_recips
        rec["note"] = new_note
        if unpause:
            rec["paused"] = False
            rec["consecutive_401"] = 0
        rec["updated_at"] = int(time.time())
        save_state(v, data)
        return rec


def delete_secret(v, name, *, expected_lock_gen=None, expected_rev=None):
    with v.exclusive():
        data = state(v)
        _, rev = _version(v, name, data.get(name), expected_lock_gen, expected_rev)
        if name not in data:
            return False
        del data[name]
        meta = _meta(v)
        meta.setdefault("deleted", {})[name] = rev + 1
        v.demand(len(v.encode(meta)) <= v.caps.MAX_STORE_BYTES, "Lock the vault before deleting more entries.")
        v.caps.save(v, v.HOME / "local_meta.json", meta)
        save_state(v, data)
        cleanup(v)
        return True


def clear_access(v, name=None):
    """Caller holds the database lock for the entire revocation."""
    data = state(v)
    if name is None:
        v.caps.save(v, v.HOME / "local_meta.json", {"lock_gen": lock_gen(v) + 1, "deleted": {}})
    for label, rec in data.items():
        if name is None or name == label:
            rec["recipients"] = []
            rec["rev"] += 1
    save_state(v, data)


def unshare_secret(v, name=None):
    with v.exclusive():
        clear_access(v, name)


def caller_allowed(v, rec, caller):
    recips = rec.get("recipients", [])
    if caller in recips:
        return True
    if v.gate.valid(caller) and v.sharing.CODEX in recips:
        return True
    return False


def scrub(text, secrets_to_hide):
    out = text
    variants = []
    for s in secrets_to_hide:
        if not s or len(s) < 4:
            continue
        variants.append(s)
        variants.append(quote(s, safe=""))
        variants.append(quote_plus(s))
        try:
            raw = s.encode()
            variants.append(base64.b64encode(raw).decode())
            variants.append(raw.hex())
        except Exception:
            pass
    for item in sorted(set(variants), key=len, reverse=True):
        if len(item) >= 4 and item in out:
            out = out.replace(item, "[REDACTED]")
    return out


# ---------------------------------------------------------------------------
# 1. Authenticated HTTP / API requests
# ---------------------------------------------------------------------------
def http_call(v, name, caller, url, method="GET", headers=None, body=None, timeout=15):
    v.demand(v.transport.NAME.fullmatch(name), "Invalid secret label.")
    method = (method or "GET").upper()
    v.demand(method in METHODS, "Unsupported HTTP method.")
    v.demand(isinstance(url, str) and 8 <= len(url) <= 2048 and not any(c in url for c in "\r\n\0"),
             "Invalid URL.")
    u = urlsplit(url)
    v.demand(u.scheme in ("https", "http") and bool(u.hostname) and not u.username and not u.password,
             "Use an http:// (local) or https:// URL without embedded credentials.")
    if u.scheme == "http":
        v.demand(is_local_host(u.hostname), "Plain HTTP is only allowed for local/LAN hosts.")
    timeout = max(1, min(int(timeout or 15), 30))
    req_headers = {}
    if headers is not None:
        v.demand(isinstance(headers, dict) and len(headers) <= 24, "Invalid headers.")
        for k, val in headers.items():
            v.demand(isinstance(k, str) and HEADER_NAME.fullmatch(k), "Invalid header name.")
            v.demand(isinstance(val, str) and len(val) <= 4096 and not any(c in val for c in "\r\n\0"),
                     "Invalid header value.")
            v.demand(k.lower() not in FORBIDDEN_CALLER_HEADERS, "Cannot override restricted header: " + k)
            req_headers[k] = val
    body_bytes = None
    if body is not None:
        v.demand(isinstance(body, str) and len(body.encode()) <= MAX_BODY_OUT, "Request body too large.")
        body_bytes = body.encode()

    rec, user, secret = _decrypt_entry(v, name, caller, "http")
    hosts = rec.get("hosts", [])
    if u.scheme == "http":
        v.demand(bool(hosts) and host_matches(u.hostname, u.port, u.scheme, hosts),
                 "Local HTTP host must be explicitly listed in allowed hosts.")
    else:
        v.demand(host_matches(u.hostname, u.port, u.scheme, hosts),
                 "Host '" + u.hostname + "' is not in allowed hosts for '" + name + "'.")

    auth_mode = rec["auth"]
    secrets_to_hide = []
    if auth_mode == "basic":
        b64_pair = base64.b64encode((user + ":" + secret).encode()).decode()
        auth_header = ("Authorization", "Basic " + b64_pair)
        secrets_to_hide.extend([secret, b64_pair])
    elif auth_mode == "header":
        hname = rec["header_name"]
        for k in list(req_headers):
            v.demand(k.lower() != hname.lower(), "Cannot override secret header.")
        auth_header = (hname, secret)
        secrets_to_hide.append(secret)
    else:
        auth_header = ("Authorization", "Bearer " + secret)
        secrets_to_hide.append(secret)

    req_headers[auth_header[0]] = auth_header[1]
    req_headers.setdefault("User-Agent", "HomeVault/3.0")
    path = u.path or "/"
    if u.query:
        path += "?" + u.query

    if u.scheme == "https":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile="/etc/ssl/cert.pem")
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)

    try:
        try:
            conn.connect()
        except OSError:
            raise v.BeforeSend("Connection unavailable. No credentials sent.") from None
        conn.auto_open = 0
        conn.request(method, path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        status = resp.status
        ctype = resp.getheader("Content-Type") or ""
        loc = resp.getheader("Location") or ""
        raw_body = resp.read(MAX_BODY_IN + 1)
    finally:
        conn.close()

    truncated = len(raw_body) > MAX_BODY_IN
    text_body = raw_body[:MAX_BODY_IN].decode("utf-8", errors="replace")
    text_body = scrub(text_body, secrets_to_hide)
    loc = scrub(loc, secrets_to_hide) if loc else ""

    # Bookkeeping must never mask a completed request or affect a replacement.
    try:
        with v.exclusive():
            data = state(v)
            current = data.get(name)
            if current and current["token"] == rec["token"]:
                count = current.get("consecutive_401", 0)
                if status == 401 or count:
                    current["consecutive_401"] = count + 1 if status == 401 else 0
                    if status == 401 and count >= 1 and not current["paused"]:
                        current["paused"] = True
                        current["rev"] += 1
                    save_state(v, data)
    except (v.Blocked, OSError, ValueError, KeyError, TypeError):
        pass

    result = {"status": status, "content_type": scrub(ctype, secrets_to_hide), "body": text_body}
    if loc:
        result["location"] = loc
    if truncated:
        result["truncated"] = True
    if status == 401:
        result["warning"] = "401 Unauthorized. Verify credentials before retrying."
    return result


# ---------------------------------------------------------------------------
# 2. Local config / template file injection (e.g. Wi-Fi USB user-data, .env)
# ---------------------------------------------------------------------------
def _safe_inject_path(v, file_path):
    v.demand(isinstance(file_path, str) and file_path.startswith("/") and "\0" not in file_path,
             "Provide an absolute path to an existing file.")
    p = Path(file_path)
    v.demand(p.exists() and p.is_file() and not p.is_symlink(),
             "Target must be an existing regular file (not a symlink).")
    resolved = p.resolve()
    home = Path.home().resolve()
    allowed_roots = (home, Path("/Volumes").resolve(), Path("/private/tmp").resolve(), Path("/tmp").resolve())
    v.demand(any(resolved == r or r in resolved.parents for r in allowed_roots),
             "Target path must be inside your home directory, /Volumes, or /private/tmp.")
    blocked_roots = (
        v.ROOT.resolve(),
        v.HOME.resolve(),
        home / ".ssh",
        home / "Library/Keychains",
        home / "Library/LaunchAgents",
        home / ".codex",
        home / ".gemini",
        home / ".claude",
        home / ".aws",
        home / ".gnupg",
    )
    for b in blocked_roots:
        if resolved == b or b in resolved.parents:
            raise v.Blocked("Cannot inject into protected directory: " + str(b))
    v.demand(resolved.stat().st_size <= MAX_INJECT_FILE, "Target file is too large (max 2 MB).")
    return resolved


def _format_injected(value, encoding):
    if encoding == "raw":
        return value
    if encoding == "json":
        return json.dumps(value)[1:-1]
    if encoding == "env":
        return shlex.quote(value)
    if encoding == "url":
        return quote(value, safe="")
    raise ValueError("Unsupported encoding")


def inject_file(v, name, caller, file_path, placeholder, *, username_placeholder="", encoding="raw"):
    v.demand(v.transport.NAME.fullmatch(name), "Invalid secret label.")
    v.demand(isinstance(placeholder, str) and 6 <= len(placeholder) <= 128 and not any(c in placeholder for c in "\r\n\0"),
             "Placeholder must be 6-128 characters (e.g. {{HOME_VAULT:wifi}}).")
    v.demand(encoding in INJECT_ENCODINGS, "Encoding must be one of: raw, json, env, url.")
    if username_placeholder:
        v.demand(isinstance(username_placeholder, str) and 6 <= len(username_placeholder) <= 128
                 and username_placeholder != placeholder, "Invalid username placeholder.")
    target = _safe_inject_path(v, file_path)
    _rec, user, secret = _decrypt_entry(v, name, caller, "file")
    content = target.read_text(encoding="utf-8")
    count = content.count(placeholder)
    v.demand(count > 0, "Placeholder not found in target file.")
    updated = content.replace(placeholder, _format_injected(secret, encoding))
    user_count = 0
    if username_placeholder:
        v.demand(bool(user), "This entry does not have a saved username.")
        user_count = updated.count(username_placeholder)
        v.demand(user_count > 0, "Username placeholder not found in target file.")
        updated = updated.replace(username_placeholder, _format_injected(user, encoding))

    orig_mode = target.stat().st_mode & 0o777
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False, mode="w", encoding="utf-8") as tmp:
        tmp_path = Path(tmp.name)
        try:
            tmp.write(updated)
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
    try:
        try:
            os.chmod(tmp_path, orig_mode if (orig_mode & 0o077) == 0 else 0o600)
        except OSError:
            pass  # FAT32/exFAT volumes (e.g. USB sticks) may ignore chmod.
        os.replace(tmp_path, target)
    finally:
        tmp_path.unlink(missing_ok=True)
    return {
        "ok": True,
        "path": str(target),
        "replacements": count,
        "username_replacements": user_count,
    }


# ---------------------------------------------------------------------------
# 3. Scoped CLI execution with env-var injection + output scrubbing
# ---------------------------------------------------------------------------
def exec_command(v, name, caller, env_var, command, *, username_env_var="", cwd="/private/tmp", timeout=30):
    v.demand(v.transport.NAME.fullmatch(name), "Invalid secret label.")
    v.demand(isinstance(env_var, str) and ENV_VAR_NAME.fullmatch(env_var),
             "Invalid env_var name (use uppercase letters, digits, underscores, e.g. CLOUDFLARE_API_TOKEN).")
    if username_env_var:
        v.demand(isinstance(username_env_var, str) and ENV_VAR_NAME.fullmatch(username_env_var)
                 and username_env_var != env_var, "Invalid username_env_var name.")
    v.demand(isinstance(command, list) and 1 <= len(command) <= 64
             and all(isinstance(a, str) and 0 < len(a) <= 4096 and "\0" not in a for a in command),
             "Command must be a non-empty list of strings.")
    prog = Path(command[0]).name.lower()
    v.demand(prog not in BLOCKED_EXEC_BINS,
             f"Direct invocation of '{prog}' is blocked to prevent secret disclosure.")
    if re.fullmatch(r"(?:python|node|ruby|perl|php|lua)[0-9.]*", prog):
        v.demand(not any(a in INLINE_CODE_FLAGS or a.startswith("-c") or a.startswith("-e") for a in command[1:]),
                 f"Inline code flags are blocked for '{prog}'; pass a script path instead.")
    cwd_path = Path(cwd or "/private/tmp")
    v.demand(cwd_path.is_dir(), "Working directory does not exist.")
    timeout = max(1, min(int(timeout or 30), 120))

    _rec, user, secret = _decrypt_entry(v, name, caller, "cli")
    env = {key: os.environ[key] for key in ("PATH", "HOME", "USER", "LANG", "LC_ALL", "TERM", "TMPDIR")
           if key in os.environ}
    env[env_var] = secret
    secrets_to_hide = [secret]
    if username_env_var:
        v.demand(bool(user), "This entry does not have a saved username.")
        env[username_env_var] = user
        secrets_to_hide.append(user)

    try:
        proc = subprocess.run(
            command,
            cwd=str(cwd_path),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            shell=False,
        )
    except FileNotFoundError:
        raise v.Blocked("Executable not found: " + command[0]) from None
    except subprocess.TimeoutExpired:
        raise v.Blocked(f"Command timed out after {timeout}s.") from None

    stdout = scrub(proc.stdout[:MAX_EXEC_OUT].decode("utf-8", errors="replace"), secrets_to_hide)
    stderr = scrub(proc.stderr[:MAX_EXEC_OUT].decode("utf-8", errors="replace"), secrets_to_hide)
    return {
        "returncode": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "truncated": len(proc.stdout) > MAX_EXEC_OUT or len(proc.stderr) > MAX_EXEC_OUT,
    }


# ---------------------------------------------------------------------------
# 4. Chrome DevTools (CDP) browser form login (Shadow-DOM aware, host-pinned)
# ---------------------------------------------------------------------------
class _CDPClient:
    """Minimal stdlib RFC 6455 WebSocket client for loopback Chrome DevTools Protocol."""

    def __init__(self, host, port, ws_path, timeout=10):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = bytearray()
        self._seq = 0
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        req = (
            f"GET {ws_path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
        self.sock.sendall(req)
        hdr = b""
        while b"\r\n\r\n" not in hdr:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("CDP handshake closed")
            hdr += chunk
        head, _, rest = hdr.partition(b"\r\n\r\n")
        if b" 101 " not in head.splitlines()[0]:
            raise ConnectionError("CDP upgrade rejected")
        self._buf.extend(rest)

    def _read_exact(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("CDP socket closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, text, opcode=1):
        data = text.encode() if isinstance(text, str) else text
        mask = secrets.token_bytes(4)
        header = bytearray([0x80 | opcode])
        n = len(data)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def _recv_frame(self):
        while True:
            b1, b2 = self._read_exact(2)
            opcode = b1 & 0x0F
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if (b2 & 0x80) else None
            payload = self._read_exact(length)
            if mask:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode == 9:  # ping -> pong
                self._send_frame(payload, opcode=10)
                continue
            if opcode == 8:
                raise ConnectionError("CDP connection closed by Chrome")
            if opcode in (1, 2):
                return payload.decode("utf-8", errors="replace")

    def send(self, method, params=None, session_id=None):
        self._seq += 1
        cid = self._seq
        msg = {"id": cid, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self._send_frame(json.dumps(msg))
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            frame = json.loads(self._recv_frame())
            if frame.get("id") == cid:
                if "error" in frame:
                    raise RuntimeError(frame["error"].get("message", "CDP error"))
                return frame.get("result", {})
        raise TimeoutError("CDP command timed out: " + method)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _discover_cdp_endpoint(devtools_port_file=None):
    port_file = Path(devtools_port_file) if devtools_port_file else (
        Path.home() / "Library/Application Support/Google/Chrome/DevToolsActivePort"
    )
    if port_file.exists():
        lines = [ln.strip() for ln in port_file.read_text().splitlines() if ln.strip()]
        if len(lines) >= 2 and lines[0].isdigit() and lines[1].startswith("/"):
            return "127.0.0.1", int(lines[0]), lines[1]
    # Fallback: check standard debugging port 9222 /json/version
    conn = http.client.HTTPConnection("127.0.0.1", 9222, timeout=2)
    try:
        conn.request("GET", "/json/version")
        resp = conn.getresponse()
        if resp.status == 200:
            info = json.loads(resp.read())
            ws = info.get("webSocketDebuggerUrl", "")
            u = urlsplit(ws)
            if u.hostname in ("127.0.0.1", "localhost") and u.port and u.path:
                return "127.0.0.1", u.port, u.path
    finally:
        conn.close()
    raise RuntimeError("Chrome DevTools not reachable. Enable remote debugging in Chrome (chrome://inspect/#remote-debugging).")


_FILL_JS_TEMPLATE = r"""
(async (cfg) => {
  const hostOk = () => {
    const h = location.hostname.toLowerCase();
    const scheme = location.protocol.replace(":", "");
    if (scheme !== "https" && !(scheme === "http" && h === cfg.allowedHttpHost)) return false;
    const defPort = scheme === "https" ? 443 : 80;
    const effPort = location.port ? Number(location.port) : defPort;
    return cfg.hosts.some((pat) => {
      let ph = pat, pp = null;
      if (pat.includes(":")) {
        const idx = pat.lastIndexOf(":");
        ph = pat.slice(0, idx);
        pp = Number(pat.slice(idx + 1));
      }
      if (pp !== null && pp !== effPort) return false;
      if (ph.startsWith("*.")) {
        const suf = ph.slice(1);
        return h.endsWith(suf) && h.length > suf.length;
      }
      return h === ph;
    });
  };
  if (!hostOk()) return {ok: false, error: "Active tab host does not match pinned hosts."};

  function collectDeep(root, out = []) {
    if (!root) return out;
    const nodes = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of nodes) {
      out.push(el);
      if (el.shadowRoot) collectDeep(el.shadowRoot, out);
    }
    return out;
  }
  const all = collectDeep(document);
  const visible = (el) => {
    if (!el || el.disabled || el.hidden) return false;
    const st = getComputedStyle(el);
    if (st.display === "none" || st.visibility === "hidden" || Number(st.opacity) === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 2 && r.height > 2;
  };

  // Detect CAPTCHA / anti-bot gates and stop cleanly without attempting bypass.
  const captchaHit = all.some((el) => {
    const tag = (el.tagName || "").toLowerCase();
    if (tag === "iframe") {
      const src = (el.getAttribute("src") || "").toLowerCase();
      if (src.includes("recaptcha") || src.includes("hcaptcha") || src.includes("challenges.cloudflare.com") || src.includes("captcha")) {
        return visible(el);
      }
    }
    const idcls = ((el.id || "") + " " + (typeof el.className === "string" ? el.className : "")).toLowerCase();
    if ((idcls.includes("g-recaptcha") || idcls.includes("h-captcha") || idcls.includes("cf-turnstile")) && visible(el)) {
      return true;
    }
    return false;
  });
  if (captchaHit) {
    return {ok: false, captcha_detected: true, page_url: location.href, message: "CAPTCHA or anti-bot challenge detected. Complete it directly in Chrome."};
  }

  const setNative = (inp, val) => {
    inp.focus();
    const proto = inp.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, "value");
    if (desc && desc.set) desc.set.call(inp, val);
    else inp.value = val;
    inp.dispatchEvent(new Event("input", {bubbles: true, composed: true}));
    inp.dispatchEvent(new Event("change", {bubbles: true, composed: true}));
  };

  const findBySelector = (sel) => {
    if (!sel) return null;
    for (const el of all) {
      try { if (el.matches && el.matches(sel) && visible(el)) return el; } catch (_) {}
    }
    return null;
  };

  const inputs = all.filter((el) => el.tagName === "INPUT" && visible(el));
  const selPw = findBySelector(cfg.password_selector);
  const pwInput = (selPw && selPw.tagName === "INPUT" && (selPw.type || "").toLowerCase() === "password")
    ? selPw : inputs.find((el) => (el.type || "").toLowerCase() === "password");
  const userInput = findBySelector(cfg.username_selector) || inputs.find((el) => {
    const t = (el.type || "text").toLowerCase();
    if (!["text", "email", "tel", ""].includes(t)) return false;
    const hint = ((el.name || "") + " " + (el.id || "") + " " + (el.autocomplete || "") + " " + (el.placeholder || "") + " " + (el.getAttribute("aria-label") || "")).toLowerCase();
    return /user|email|login|account|phone|id/.test(hint);
  }) || (pwInput ? inputs.find((el) => el !== pwInput && ["text", "email", ""].includes((el.type || "text").toLowerCase())) : null);

  let filledUser = false, filledPw = false;
  if (cfg.username && userInput && (!userInput.value || cfg.overwrite_username)) {
    setNative(userInput, cfg.username);
    filledUser = true;
  }
  if (cfg.password && pwInput) {
    setNative(pwInput, cfg.password);
    filledPw = true;
  }
  if (!filledUser && !filledPw) {
    return {ok: false, filled_username: false, filled_password: false, submitted: false, page_url: location.href,
            message: "No matching visible login inputs found on this tab."};
  }

  let submitted = false;
  if (cfg.submit) {
    const form = (pwInput && pwInput.form) || (userInput && userInput.form);
    let btn = findBySelector(cfg.submit_selector);
    if (!btn) {
      const scope = form ? collectDeep(form) : all;
      btn = scope.find((el) => {
        const tag = (el.tagName || "").toLowerCase();
        if (!visible(el)) return false;
        if (tag === "input" && (el.type || "").toLowerCase() === "submit") return true;
        if (tag === "button" || tag === "ha-button" || tag === "mwc-button" || el.getAttribute("role") === "button") {
          const txt = (el.innerText || el.textContent || el.getAttribute("aria-label") || "").trim().toLowerCase();
          if ((el.type || "").toLowerCase() === "submit") return true;
          return /^(log ?in|sign ?in|next|continue|submit|save|reconfigure|authenticate|unlock)\b/.test(txt);
        }
        return false;
      });
    }
    if (btn) {
      btn.click();
      submitted = true;
    } else if (form && form.requestSubmit) {
      form.requestSubmit();
      submitted = true;
    } else if (pwInput || userInput) {
      (pwInput || userInput).dispatchEvent(new KeyboardEvent("keydown", {key: "Enter", code: "Enter", keyCode: 13, bubbles: true, composed: true}));
      submitted = true;
    }
  }
  return {
    ok: true,
    filled_username: filledUser,
    filled_password: filledPw,
    submitted,
    page_url: location.href,
    message: submitted ? "Credentials filled and submitted locally in Chrome." : "Credentials filled locally in Chrome."
  };
})
"""


def browser_login(
    v,
    name,
    caller,
    *,
    url="",
    submit=True,
    username_selector="",
    password_selector="",
    submit_selector="",
    overwrite_username=False,
    devtools_port_file=None,
):
    v.demand(v.transport.NAME.fullmatch(name), "Invalid secret label.")
    rec, user, secret = _decrypt_entry(v, name, caller, "browser")
    hosts = rec.get("hosts", [])
    if url:
        target = urlsplit(url)
        v.demand(target.scheme in ("http", "https") and target.hostname and target.username is None,
                 "Invalid target URL.")
        if target.scheme == "http":
            v.demand(is_local_host(target.hostname), "Plain HTTP is only allowed for local/LAN hosts.")
        v.demand(host_matches(target.hostname, target.port, target.scheme, hosts),
                 "URL host is not in allowed hosts for '" + name + "'.")
    secrets_to_hide = [secret] + ([user] if user else [])

    try:
        cdp_host, cdp_port, cdp_path = _discover_cdp_endpoint(devtools_port_file)
    except Exception as err:
        raise v.Blocked(str(err)) from None

    with _CDPClient(cdp_host, cdp_port, cdp_path, timeout=12) as cdp:
        targets = cdp.send("Target.getTargets").get("targetInfos", [])
        pages = [t for t in targets if t.get("type") == "page" and t.get("url", "").startswith(("http://", "https://"))]
        chosen = None
        for t in pages:
            u = urlsplit(t["url"])
            if u.username is not None or (u.scheme == "http" and not is_local_host(u.hostname)):
                continue
            if not host_matches(u.hostname, u.port, u.scheme, hosts):
                continue
            if url and (u.hostname != target.hostname or not t["url"].startswith(url)):
                continue
            chosen = t
            break
        if chosen is None and url:
            created = cdp.send("Target.createTarget", {"url": url})
            chosen = {"targetId": created["targetId"], "url": url}
            time.sleep(1.5)
        v.demand(chosen is not None,
                 "No open Chrome tab matches allowed hosts (" + ", ".join(hosts) + "). Open the login page or pass url.")

        cdp.send("Target.activateTarget", {"targetId": chosen["targetId"]})
        sid = cdp.send("Target.attachToTarget", {"targetId": chosen["targetId"], "flatten": True})["sessionId"]
        try:
            target = urlsplit(chosen["url"])
            cfg = {
                "allowedHttpHost": target.hostname if is_local_host(target.hostname) else None,
                "hosts": hosts,
                "username": user,
                "password": secret,
                "submit": bool(submit),
                "username_selector": username_selector or "",
                "password_selector": password_selector or "",
                "submit_selector": submit_selector or "",
                "overwrite_username": bool(overwrite_username),
            }
            expr = f"({_FILL_JS_TEMPLATE})({json.dumps(cfg)})"
            eval_res = cdp.send(
                "Runtime.evaluate",
                {"expression": expr, "awaitPromise": True, "returnByValue": True},
                session_id=sid,
            )
        finally:
            try:
                cdp.send("Target.detachFromTarget", {"sessionId": sid})
            except Exception:
                pass

    if "exceptionDetails" in eval_res:
        raise v.Blocked("Browser login script error on page.")
    val = eval_res.get("result", {}).get("value")
    v.demand(isinstance(val, dict), "Unexpected browser login result.")
    out = {}
    for k, item in val.items():
        out[k] = scrub(item, secrets_to_hide) if isinstance(item, str) else item
    return out


# ---------------------------------------------------------------------------
# Listing & local 127.0.0.1 entry form server
# ---------------------------------------------------------------------------
def list_entries(v, caller=None):
    data = state(v)
    rows = []
    for name in sorted(data):
        rec = data[name]
        if not isinstance(rec, dict):
            continue
        hosts = ", ".join(rec.get("hosts", [])) or "no allowed hosts"
        recips = rec.get("recipients", [])
        if caller is not None:
            if not caller_allowed(v, rec, caller):
                status = "not shared"
            elif rec.get("paused"):
                status = "paused"
            else:
                status = "ready"
            rows.append(f"{name} · {rec.get('kind', 'token')} · {status} · {hosts}")
        else:
            who = ", ".join(v.sharing.label(v, w) for w in recips) if recips else "private"
            st = "paused" if rec.get("paused") else who
            rows.append(f"{name} · local · {rec.get('kind', 'token')} · {hosts} · {st}")
    return rows


def metadata(name, rec):
    return dict(name=name, store="local", **{key: rec[key] for key in (
        "kind", "auth", "header_name", "hosts", "actions", "recipients", "paused", "updated_at", "rev")})


def find_entries(v, caller, host="", query="", action=""):
    v.demand(not action or action in ACTIONS, "Invalid action.")
    target = None
    if host:
        try:
            target = urlsplit(host if "://" in host else "https://" + host)
            v.demand(target.scheme in ("http", "https") and target.hostname and target.username is None
                     and (target.scheme == "https" or is_local_host(target.hostname)), "Invalid host.")
            port = target.port
        except ValueError:
            raise v.Blocked("Invalid host.") from None
    rows = []
    for name, rec in sorted(state(v).items()):
        if not caller_allowed(v, rec, caller) or rec.get("paused"):
            continue
        hosts = rec["hosts"]
        actions = [a for a in rec["actions"] if hosts or a not in ("browser", "http")]
        if not actions or (action and action not in actions):
            continue
        if target and not host_matches(target.hostname, port, target.scheme, hosts):
            continue
        if query.casefold() not in " ".join([name, rec["kind"], *hosts]).casefold():
            continue
        rows.append(dict(name=name, kind=rec["kind"], hosts=hosts, actions=actions))
    return rows


REQUEST_MESSAGES = {"pending": "Waiting for entry.", "saved": "Saved in Home Vault.",
                    "cancelled": "Save cancelled.", "expired": "Save request expired."}


def _request_path(v, request_id):
    v.demand(isinstance(request_id, str) and re.fullmatch("[0-9a-f]{32}", request_id), "Invalid request ID.")
    return v.HOME / ("request-" + request_id + ".json")


def new_request(v, config):
    now = time.time()
    for path in v.HOME.glob("request-*.json"):
        try:
            if re.fullmatch(r"request-[0-9a-f]{32}\.json", path.name) and path.stat().st_mtime < now - 86400:
                path.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
    rid = secrets.token_hex(16)
    v.caps.save(v, _request_path(v, rid), dict(status="pending", expires=now + 600,
                end=time.monotonic() + 600, lock_gen=config["lock_gen"], rev=config["rev"], name=config["name"]))
    return rid


def request_status(v, request_id):
    row = v.caps.read(v, _request_path(v, request_id), {})
    status = row.get("status", "expired")
    if status == "pending":
        if time.time() >= row["expires"] or time.monotonic() >= row["end"]:
            status = "expired"
        elif _version(v, row["name"], state(v).get(row["name"])) != (row["lock_gen"], row["rev"]):
            status = "cancelled"
    return dict(status=status, message=REQUEST_MESSAGES[status])


def finish_request(v, request_id, status):
    if request_id:
        path = _request_path(v, request_id)
        row = v.caps.read(v, path, {})
        if row.get("status") == "pending":
            v.caps.save(v, path, {"status": status})


def save_config(v, name, *, kind="token", auth="", host="", header_name="", reason="", actions=None, recipients=None,
                expected_lock_gen=None, expected_rev=None):
    v.demand(v.transport.NAME.fullmatch(name), "Invalid label.")
    with v.exclusive():
        rec = state(v).get(name)
        gen, rev = _version(v, name, rec, expected_lock_gen, expected_rev)
    v.demand(kind in KINDS and (not auth or auth in AUTH_MODES), "Invalid entry type or authentication.")
    defaults = dict(kind=kind, auth=auth or ("basic" if kind == "login" else "bearer"),
                    header_name=header_name, hosts=_hosts(v, host), actions=allowed_actions(v, kind, actions),
                    recipients=list(v.caps.APPS) if recipients is None else _recipients(v, recipients))
    if rec:
        defaults.update(metadata(name, rec))
    defaults.update(name=name, host=", ".join(defaults["hosts"]), reason=reason, lock_gen=gen, rev=rev,
                    existing=metadata(name, rec) if rec else None, is_update=bool(rec))
    return defaults


def form_config(v, name, nonce, requester="", request_id=None, **opts):
    cfg = save_config(v, name, **opts)
    cfg.update(nonce=nonce, requester=requester, hosts=cfg["host"],
               recipients=[dict(id=r, label=v.sharing.label(v, r), enabled=r in cfg["recipients"])
                           for r in (*v.caps.APPS, "local")])
    cfg["request_id"] = request_id or new_request(v, cfg)
    return cfg


def apply_save(v, name, payload, *, expected_lock_gen, expected_rev, verify=None, allow_widen=True):
    """Single write path for the two browser forms and the inline app."""
    v.demand(type(expected_lock_gen) is int and type(expected_rev) is int, "Open a fresh form.")
    fields = dict(hosts=payload.get("hosts", []), recipients=payload.get("recipients", []),
                  actions=payload.get("actions"), expected_lock_gen=expected_lock_gen,
                  expected_rev=expected_rev, verify=verify)
    if payload.get("secret"):
        return put_secret(v, name, kind=payload.get("kind", "token"), secret=payload["secret"],
                          auth=payload.get("auth") or ("basic" if payload.get("kind") == "login" else "bearer"),
                          username=payload.get("username", ""), header_name=payload.get("header_name", ""),
                          note=payload.get("note", ""), **fields)
    existing = state(v).get(name)
    v.demand(existing and not payload.get("username") and all(payload.get(k, existing[k]) == existing[k]
             for k in ("kind", "auth", "header_name")), "Enter the secret to change credential fields.")
    if not allow_widen:
        try:
            new_hosts = set(normalize_hosts(payload.get("hosts", [])))
        except ValueError as err:
            raise v.Blocked(str(err)) from None
        new_actions = set(payload.get("actions") if payload.get("actions") is not None else existing.get("actions", []))
        new_recips = set(payload.get("recipients", []))
        v.demand(
            new_hosts <= set(existing.get("hosts", []))
            and new_actions <= set(existing.get("actions", []))
            and new_recips <= set(existing.get("recipients", [])),
            "Re-enter the secret to widen allowed hosts, actions, or assistants.",
        )
    return update_metadata(v, name, note=payload.get("note"), **fields)


def submit_form(v, config, payload, *, verify=None):
    name = config["name"]
    rid = config["request_id"]
    action = payload.get("action", "save")
    if action == "cancel":
        finish_request(v, rid, "cancelled")
        return "Save cancelled."
    v.demand(request_status(v, rid)["status"] == "pending", "Request expired or cancelled.")
    versions = {"expected_" + key: config[key] for key in ("lock_gen", "rev")}
    v.demand(all(payload.get(k, val) == val for k, val in versions.items()), "Open a fresh form.")
    if action == "delete" and not config.get("phone"):
        delete_secret(v, name, **versions)
        finish_request(v, rid, "cancelled")
        return f"Deleted '{name}' from Home Vault."
    v.demand(action in ("save", "update_meta") and (action == "update_meta" or payload.get("secret")),
             "Enter the secret.")
    rec = apply_save(v, name, payload, verify=verify, **versions)
    finish_request(v, rid, "saved")
    who = ", ".join(v.sharing.label(v, w) for w in rec["recipients"]) or "no assistants"
    return f"Saved '{name}' in Home Vault. Access granted to {who}."


class LocalSaveServer(HTTPServer):
    def handle_error(self, *args):
        pass

    def __init__(self, v, name, *, requester="", **opts):
        self.v = v
        self.name = name
        self.path = "/vault/" + secrets.token_urlsafe(24)
        self.nonce = secrets.token_hex(32)
        self.config = form_config(v, name, self.nonce, requester, **opts)
        self.request_id = self.config["request_id"]
        super().__init__(("127.0.0.1", 0), LocalSaveHandler)
        self.used = False
        self.success = False
        self.result_message = ""
        self.timeout = 0.5
        self.deadline = time.time() + 600
        self.end = time.monotonic() + 600

    def active(self):
        return not self.used and time.time() < self.deadline and time.monotonic() < self.end

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_port}{self.path}"

    @property
    def origin(self):
        return f"http://127.0.0.1:{self.server_port}"


class LocalSaveHandler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def _hdr(self, key):
        vals = self.headers.get_all(key, [])
        return vals[0] if len(vals) == 1 else ""

    def _allowed(self):
        s = self.server
        return (
            s.active()
            and self.client_address[0] == "127.0.0.1"
            and self.path == s.path
            and self._hdr("Host") == f"127.0.0.1:{s.server_port}"
        )

    def _send(self, code, body, ctype="text/plain; charset=utf-8", nonce=""):
        data = body.encode()
        self.send_response(code)
        csp = (
            f"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; "
            f"connect-src 'self'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'"
            if nonce
            else "default-src 'none'"
        )
        for k, val in {
            "Content-Type": ctype,
            "Content-Length": str(len(data)),
            "Cache-Control": "no-store",
            "Referrer-Policy": "same-origin",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": csp,
        }.items():
            self.send_header(k, val)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._allowed():
            return self._send(403, "Local entry link unavailable or already used.")
        nonce = secrets.token_hex(24)
        page = (self.server.v.ROOT / "local_save.html").read_text().replace("@NONCE@", nonce)
        cfg = self.server.v.encode(self.server.config).decode().replace("<", r"\u003c")
        self._send(200, page.replace("@CONFIG@", cfg), "text/html; charset=utf-8", nonce)

    def do_POST(self):
        s = self.server
        v = s.v
        if (
            not self._allowed()
            or self._hdr("Origin") != s.origin
            or self._hdr("Content-Type") != "application/json"
            or "Transfer-Encoding" in self.headers
        ):
            return self._send(403, "Invalid request.")
        try:
            length = self._hdr("Content-Length")
            v.demand(re.fullmatch(r"[1-9][0-9]{0,4}", length) and int(length) <= 32768)
            raw = self.rfile.read(int(length))
            v.demand(len(raw) == int(length) and s.active())
            payload = json.loads(raw, object_pairs_hook=v.unique)
            v.demand(payload.get("nonce") == s.nonce)
        except Exception:
            return self._send(400, "Invalid or expired form.")
        try:
            msg = submit_form(v, s.config, payload)
            s.used = True
            s.success = payload.get("action") != "cancel"
            s.result_message = msg
            print(msg, flush=True)
            return self._send(200, msg)
        except v.Blocked as err:
            return self._send(400, str(err))
        except Exception:
            return self._send(400, "Could not save secret. Check fields and try again.")


def serve_local_save(v, name, *, requester="", kind="token", auth="", host="", header_name="", reason="", announce=None, open_browser=True, **opts):
    v.demand(v.transport.NAME.fullmatch(name), "Use a lowercase label (letters, digits, hyphens).")
    with LocalSaveServer(
        v, name, requester=requester, kind=kind, auth=auth, host=host, header_name=header_name, reason=reason, **opts
    ) as server:
        url = server.url
        if open_browser:
            try:
                subprocess.Popen(
                    ["/usr/bin/open", url],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                pass
        if announce:
            announce(url)
        else:
            print(url, flush=True)
        while server.active():
            server.handle_request()
        if server.used:
            time.sleep(0.5)
        else:
            finish_request(v, server.request_id, "expired")
    return server
