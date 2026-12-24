#!/opt/homebrew/bin/python3 -IB
"""RAM-only master key management and local Unix-socket session daemon.

When sealed mode is enabled (master_vault.json exists):
- Zero per-entry .key files exist on disk.
- Every local secret is encrypted under a unique per-entry subkey derived from
  a random 32-byte Master Key (MK) via HMAC-SHA256.
- MK is wrapped on disk in one or more key slots:
    * "passphrase": scrypt(N=2^17, r=8, p=1) + AES-256-GCM
    * "passkey-prf": WebAuthn ES256 assertion + WebAuthn PRF (Touch ID / Face ID)
      + HKDF-SHA256 + AES-256-GCM
- When unlocked, MK lives strictly in RAM inside a detached daemon process
  (RLIMIT_CORE=0) listening on v.HOME/session.sock (0o600).
- MK is never exported over the socket; the daemon only performs seal/unseal/
  wrap_slot operations for verified signed clients or Home Vault processes.
"""
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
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
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MASTER_FILE = "master_vault.json"
SESSION_SOCK = "session.sock"
SCRYPT_N = 131072
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 256 * 1024 * 1024
MAX_IPC_BYTES = 65536


def master_path(v):
    return v.HOME / MASTER_FILE


def session_sock_path(v):
    return v.HOME / SESSION_SOCK


def is_sealed(v):
    return master_path(v).exists()


def load_master(v):
    p = master_path(v)
    if not p.exists():
        return None
    obj = v.caps.read(v, p, None)
    v.demand(
        isinstance(obj, dict)
        and obj.get("version") == 1
        and isinstance(obj.get("vault_id"), str)
        and re.fullmatch(r"[a-f0-9]{32}", obj["vault_id"])
        and isinstance(obj.get("slots"), list)
        and len(obj["slots"]) >= 1,
        v.CORRUPT,
    )
    return obj


def save_master(v, obj):
    v.caps.save(v, master_path(v), obj)


def _wipe(buf):
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def _slot_aad(vault_id, slot_id, slot_type):
    return json.dumps(
        ["home-vault-slot-v1", vault_id, slot_id, slot_type],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()


def _entry_key(mk, name, token):
    return hmac.new(bytes(mk), f"home-vault-entry-v1:{name}:{token}".encode(), hashlib.sha256).digest()


def _kdf_passphrase(passphrase, salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P):
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=32)


def _kdf_prf(prf_first, prf_salt, vault_id):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=prf_salt,
        info=("home-vault-mk-v1:" + vault_id).encode("ascii"),
    ).derive(prf_first)


def make_passphrase_slot(v, mk, vault_id, passphrase, label="Master passphrase"):
    v.demand(isinstance(passphrase, str) and 8 <= len(passphrase) <= 256 and "\0" not in passphrase,
             "Master passphrase must be 8-256 characters.")
    slot_id = secrets.token_hex(8)
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    kek = _kdf_passphrase(passphrase, salt)
    ct = AESGCM(kek).encrypt(nonce, bytes(mk), _slot_aad(vault_id, slot_id, "passphrase"))
    return {
        "id": slot_id,
        "type": "passphrase",
        "label": (label or "Master passphrase")[:64],
        "salt": v.b64(salt),
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "nonce": v.b64(nonce),
        "ct": v.b64(ct),
        "created_at": int(time.time()),
    }


def unwrap_passphrase_slot(v, master, passphrase):
    v.demand(isinstance(passphrase, str) and 1 <= len(passphrase) <= 256, "Enter your master passphrase.")
    vault_id = master["vault_id"]
    for slot in master["slots"]:
        if slot.get("type") != "passphrase":
            continue
        try:
            salt = v.raw(slot["salt"], 16)
            nonce = v.raw(slot["nonce"], 12)
            ct = v.raw(slot["ct"])
            kek = _kdf_passphrase(
                passphrase,
                salt,
                n=int(slot.get("n", SCRYPT_N)),
                r=int(slot.get("r", SCRYPT_R)),
                p=int(slot.get("p", SCRYPT_P)),
            )
            mk = AESGCM(kek).decrypt(nonce, ct, _slot_aad(vault_id, slot["id"], "passphrase"))
            if len(mk) == 32:
                return bytearray(mk)
        except Exception:
            continue
    raise v.Blocked("Incorrect passphrase.")


def _verify_webauthn(v, proof, expected_cred_id, expected_pub, rp_id, origin, challenge):
    v.demand(isinstance(proof, dict), "Invalid passkey proof.")
    v.demand(proof.get("id") == expected_cred_id and v.raw(proof["id"]), "Passkey credential mismatch.")
    client = v.raw(proof["client"])
    data = json.loads(client, object_pairs_hook=v.unique)
    v.demand(
        data.get("type") == "webauthn.get"
        and data.get("origin") == origin
        and data.get("challenge") == challenge
        and data.get("crossOrigin", False) is False
        and "topOrigin" not in data,
        "Passkey origin or challenge mismatch.",
    )
    auth = v.raw(proof["auth"])
    v.demand(
        len(auth) >= 37
        and auth[:32] == hashlib.sha256(rp_id.encode("utf-8")).digest()
        and (auth[32] & 5) == 5,
        "Passkey user verification required.",
    )
    pub = v.public_key(expected_pub)
    pub.verify(v.raw(proof["signature"]), auth + hashlib.sha256(client).digest(), v.ec.ECDSA(hashes.SHA256()))


def make_passkey_prf_slot(v, mk, vault_id, rp_id, origin, challenge, proof, prf_salt_b64, label="Passkey"):
    v.demand(isinstance(proof, dict), "Missing passkey enrollment proof.")
    cred_id = proof.get("id", "")
    pub_b64 = proof.get("public", "")
    v.demand(isinstance(cred_id, str) and bool(v.raw(cred_id)), "Invalid passkey credential ID.")
    v.public_key(pub_b64)
    _verify_webauthn(v, proof.get("assertion"), cred_id, pub_b64, rp_id, origin, challenge)
    prf_first = v.raw(proof.get("prf_first", ""), 32)
    prf_salt = v.raw(prf_salt_b64, 32)
    slot_id = secrets.token_hex(8)
    nonce = secrets.token_bytes(12)
    kek = _kdf_prf(prf_first, prf_salt, vault_id)
    ct = AESGCM(kek).encrypt(nonce, bytes(mk), _slot_aad(vault_id, slot_id, "passkey-prf"))
    return {
        "id": slot_id,
        "type": "passkey-prf",
        "label": (label or "Passkey")[:64],
        "rp_id": rp_id,
        "cred_id": cred_id,
        "pub": pub_b64,
        "prf_salt": prf_salt_b64,
        "nonce": v.b64(nonce),
        "ct": v.b64(ct),
        "created_at": int(time.time()),
    }


def unwrap_passkey_prf_slot(v, master, rp_id, origin, challenge, slot_id, assertion, prf_first_b64):
    vault_id = master["vault_id"]
    slot = next((s for s in master["slots"] if s.get("id") == slot_id and s.get("type") == "passkey-prf"), None)
    v.demand(slot is not None and slot.get("rp_id") == rp_id, "No matching passkey slot for this device.")
    _verify_webauthn(v, assertion, slot["cred_id"], slot["pub"], rp_id, origin, challenge)
    prf_first = v.raw(prf_first_b64, 32)
    prf_salt = v.raw(slot["prf_salt"], 32)
    nonce = v.raw(slot["nonce"], 12)
    ct = v.raw(slot["ct"])
    kek = _kdf_prf(prf_first, prf_salt, vault_id)
    try:
        mk = AESGCM(kek).decrypt(nonce, ct, _slot_aad(vault_id, slot["id"], "passkey-prf"))
    except Exception:
        raise v.Blocked("Passkey key unwrap failed.") from None
    v.demand(len(mk) == 32, v.CORRUPT)
    return bytearray(mk)


def _public_slots(master):
    if not master:
        return []
    out = []
    for s in master.get("slots", []):
        row = {"id": s["id"], "type": s["type"], "label": s.get("label", s["type"])}
        if s["type"] == "passkey-prf":
            row["rp_id"] = s["rp_id"]
            row["cred_id"] = s["cred_id"]
            row["prf_salt"] = s["prf_salt"]
        out.append(row)
    return out


# ---------------------------------------------------------------------------
# RAM-only Session Daemon & IPC Client
# ---------------------------------------------------------------------------
def _peer_pid(conn):
    # macOS: SOL_LOCAL = 0, LOCAL_PEERPID = 2
    return conn.getsockopt(0, 2)


def _peer_authorized(v, conn, op):
    try:
        pid = _peer_pid(conn)
    except OSError:
        return False
    if op in ("status", "lock"):
        # Verify peer runs as same UID (socket is already 0o600 inside 0o700 dir).
        return pid > 0
    # Sensitive ops (seal, unseal, wrap_slot) require signed assistant bridge OR
    # a verified Home Vault CLI / unlock helper running under this same installation.
    if v.caps.app(v, pid) in v.caps.APPS:
        return True
    try:
        _parent, exe = v.gate.proc(pid)
        my_exe = v.gate.proc(os.getpid())[1]
        if exe != my_exe and Path(exe).resolve() != Path(my_exe).resolve():
            return False
        args = v.gate.ps(pid, "args=")
        head, sep, rest = args.partition(" -IB ")
        if not sep or not rest:
            return False
        if head != exe and Path(head).resolve() != Path(exe).resolve():
            return False
        allowed_scripts = {
            (v.ROOT / "private_vault.py").resolve(),
            (v.ROOT / "assistant_bridge.py").resolve(),
            (v.ROOT / "ram_session.py").resolve(),
        }
        if v.caps.BRIDGE.exists():
            allowed_scripts.add(v.caps.BRIDGE.resolve())
        for script_path in allowed_scripts:
            s = str(script_path)
            if rest == s or rest.startswith(s + " "):
                return True
        # Also allow symlinked ~/.local/bin/home-vault-mcp or home-vault
        first_tok = rest.split(" ", 1)[0]
        try:
            if Path(first_tok).resolve() in allowed_scripts:
                return True
        except OSError:
            pass
    except Exception:
        return False
    return False


def _ipc(v, payload, timeout=4.0):
    sock_path = session_sock_path(v)
    if not sock_path.exists():
        return None
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect(str(sock_path))
        except (FileNotFoundError, ConnectionRefusedError):
            try:
                sock_path.unlink(missing_ok=True)
            except OSError:
                pass
            return None
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        s.sendall(raw)
        s.shutdown(socket.SHUT_WR)
        chunks = []
        total = 0
        while True:
            part = s.recv(8192)
            if not part:
                break
            total += len(part)
            if total > MAX_IPC_BYTES:
                raise v.Blocked("Session daemon reply too large.")
            chunks.append(part)
    if not chunks:
        return None
    return json.loads(b"".join(chunks).decode("utf-8"))


def status(v):
    master = load_master(v)
    sealed = master is not None
    if not sealed:
        return {"sealed": False, "unlocked": True, "mode": "disk-key", "slots": []}
    reply = _ipc(v, {"op": "status"})
    unlocked = bool(reply and reply.get("ok") and reply.get("unlocked"))
    return {
        "sealed": True,
        "unlocked": unlocked,
        "mode": "ram-only",
        "unlocked_at": reply.get("unlocked_at") if unlocked else None,
        "expires_at": reply.get("expires_at") if unlocked else None,
        "slots": _public_slots(master),
    }


def lock(v):
    reply = _ipc(v, {"op": "lock"})
    sock_path = session_sock_path(v)
    if reply is None and sock_path.exists():
        sock_path.unlink(missing_ok=True)
    return bool(reply and reply.get("ok"))


def seal_entry(v, name, token, plaintext_bytes, aad_bytes):
    reply = _ipc(v, {
        "op": "seal",
        "name": name,
        "token": token,
        "plain": v.b64(plaintext_bytes),
        "aad": v.b64(aad_bytes),
    })
    if reply is None:
        raise v.Blocked("Vault is locked (RAM-only mode). Call home_vault_unlock to unlock with Touch ID, iPhone passkey, or passphrase.")
    if not reply.get("ok"):
        raise v.Blocked(reply.get("error", "Vault session unavailable."))
    return v.raw(reply["wrapped"])


def unseal_entry(v, name, token, wrapped_bytes, aad_bytes):
    reply = _ipc(v, {
        "op": "unseal",
        "name": name,
        "token": token,
        "wrapped": v.b64(wrapped_bytes),
        "aad": v.b64(aad_bytes),
    })
    if reply is None:
        raise v.Blocked("Vault is locked (RAM-only mode). Call home_vault_unlock to unlock with Touch ID, iPhone passkey, or passphrase.")
    if not reply.get("ok"):
        raise v.Blocked(reply.get("error", "Vault session unavailable."))
    return v.raw(reply["plain"])


def wrap_new_slot_via_daemon(v, slot_kind, params):
    reply = _ipc(v, {"op": "wrap_slot", "slot_kind": slot_kind, "params": params})
    if reply is None:
        raise v.Blocked("Vault is locked. Unlock the vault before adding another unlock device.")
    if not reply.get("ok"):
        raise v.Blocked(reply.get("error", "Could not enroll unlock slot."))
    return reply["slot"]


def start_daemon(v, mk, ttl=None):
    """Spawn detached RAM-only daemon receiving MK over an anonymous pipe."""
    v.demand(isinstance(mk, (bytes, bytearray)) and len(mk) == 32, "Invalid master key.")
    lock(v)
    v.prepare()
    r_fd, w_fd = os.pipe()
    cmd = [sys.executable, "-IB", str(v.ROOT / "ram_session.py"), "--serve", str(v.HOME), str(r_fd)]
    if ttl is not None and int(ttl) > 0:
        cmd.append(str(int(ttl)))
    proc = subprocess.Popen(
        cmd,
        pass_fds=(r_fd,),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    os.close(r_fd)
    try:
        os.write(w_fd, bytes(mk))
    finally:
        os.close(w_fd)
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise v.Blocked("RAM session daemon exited unexpectedly.")
        st = _ipc(v, {"op": "status"}, timeout=1.0)
        if st and st.get("ok") and st.get("unlocked"):
            return True
        time.sleep(0.03)
    raise v.Blocked("Timed out starting RAM session daemon.")


def _handle_daemon_request(v, mk, unlocked_at, expires_at, req):
    op = req.get("op")
    if op == "status":
        return {"ok": True, "unlocked": True, "unlocked_at": unlocked_at, "expires_at": expires_at}, False
    if op == "lock":
        return {"ok": True, "locked": True}, True
    if op == "seal":
        name = req["name"]
        token = req["token"]
        v.demand(v.transport.NAME.fullmatch(name) and re.fullmatch(r"[a-f0-9]{32}", token))
        plain = v.raw(req["plain"])
        aad = v.raw(req["aad"])
        key = _entry_key(mk, name, token)
        nonce = secrets.token_bytes(12)
        wrapped = nonce + AESGCM(key).encrypt(nonce, plain, aad)
        return {"ok": True, "wrapped": v.b64(wrapped)}, False
    if op == "unseal":
        name = req["name"]
        token = req["token"]
        v.demand(v.transport.NAME.fullmatch(name) and re.fullmatch(r"[a-f0-9]{32}", token))
        wrapped = v.raw(req["wrapped"])
        aad = v.raw(req["aad"])
        v.demand(len(wrapped) >= 28)
        key = _entry_key(mk, name, token)
        plain = AESGCM(key).decrypt(wrapped[:12], wrapped[12:], aad)
        return {"ok": True, "plain": v.b64(plain)}, False
    if op == "wrap_slot":
        master = load_master(v)
        v.demand(master is not None, "Sealed mode is not configured.")
        kind = req.get("slot_kind")
        p = req.get("params") or {}
        if kind == "passphrase":
            slot = make_passphrase_slot(v, mk, master["vault_id"], p["passphrase"], p.get("label", "Master passphrase"))
        elif kind == "passkey-prf":
            slot = make_passkey_prf_slot(
                v, mk, master["vault_id"], p["rp_id"], p["origin"], p["challenge"],
                p["proof"], p["prf_salt"], p.get("label", "Passkey"),
            )
        else:
            raise v.Blocked("Unsupported slot type.")
        return {"ok": True, "slot": slot}, False
    raise v.Blocked("Unsupported session op.")


def serve_daemon(v, mk, ttl=None):
    """Run the Unix-socket daemon holding MK strictly in RAM."""
    mk_buf = bytearray(mk)
    sock_path = session_sock_path(v)
    unlocked_at = int(time.time())
    expires_at = unlocked_at + int(ttl) if ttl else None
    stop_flag = [False]

    def _stop(*_args):
        stop_flag[0] = True

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGHUP, _stop)

    v.prepare()
    sock_path.unlink(missing_ok=True)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(8)
            srv.settimeout(1.0)
            while not stop_flag[0]:
                if expires_at is not None and time.time() >= expires_at:
                    break
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                should_exit = False
                with conn:
                    conn.settimeout(2.0)
                    try:
                        chunks = []
                        total = 0
                        while True:
                            part = conn.recv(8192)
                            if not part:
                                break
                            total += len(part)
                            if total > MAX_IPC_BYTES:
                                raise ValueError("too large")
                            chunks.append(part)
                        req = json.loads(b"".join(chunks).decode("utf-8"))
                        op = req.get("op", "")
                        if not _peer_authorized(v, conn, op):
                            reply = {"ok": False, "error": "Unverified client. No access."}
                        else:
                            reply, should_exit = _handle_daemon_request(v, mk_buf, unlocked_at, expires_at, req)
                    except v.Blocked as err:
                        reply = {"ok": False, "error": str(err)}
                    except Exception:
                        reply = {"ok": False, "error": "Session request failed."}
                    try:
                        conn.sendall(json.dumps(reply, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
                    except OSError:
                        pass
                if should_exit:
                    break
    finally:
        _wipe(mk_buf)
        sock_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Migration & Setup (Re-encrypt existing local entries & shred .key files)
# ---------------------------------------------------------------------------
def setup_sealed_vault(v, *, passphrase=None, passkey_args=None, ttl=None):
    """Enable RAM-only sealed mode, migrate all existing local entries, delete all local-*.key files."""
    v.demand(bool(passphrase) or bool(passkey_args), "Provide a master passphrase or a Touch ID / iPhone passkey.")
    mk = bytearray(secrets.token_bytes(32))
    try:
        vault_id = secrets.token_hex(16)
        slots = []
        if passphrase:
            slots.append(make_passphrase_slot(v, mk, vault_id, passphrase))
        if passkey_args:
            slots.append(make_passkey_prf_slot(v, mk, vault_id, **passkey_args))
        master = {"version": 1, "vault_id": vault_id, "slots": slots, "created_at": int(time.time())}

        v.prepare()
        with v.exclusive():
            v.demand(not master_path(v).exists(), "RAM-only sealed mode is already enabled. Unlock instead.")
            data = v.local_vault.state(v)
            migrated = 0
            for name, rec in data.items():
                if rec.get("sealed"):
                    continue
                old_key = v.raw(v.caps.read(v, v.HOME / ("local-" + rec["token"] + ".key"), None), 32)
                old_blob = v.raw(rec["blob"])
                aad = v.local_vault._aad(name, rec["kind"], rec["auth"], rec.get("header_name", ""), rec.get("hosts", []))
                plain = AESGCM(old_key).decrypt(old_blob[:12], old_blob[12:], aad)
                new_token = secrets.token_hex(16)
                new_nonce = secrets.token_bytes(12)
                subkey = _entry_key(mk, name, new_token)
                rec["token"] = new_token
                rec["blob"] = v.b64(new_nonce + AESGCM(subkey).encrypt(new_nonce, plain, aad))
                rec["sealed"] = True
                rec["rev"] = int(rec.get("rev", 1)) + 1
                migrated += 1
            save_master(v, master)
            if data:
                v.local_vault.save_state(v, data)
            # Delete EVERY legacy local-*.key file on disk!
            for p in v.HOME.glob("local-*.key"):
                if re.fullmatch(r"local-[a-f0-9]{32}\.key", p.name):
                    p.unlink(missing_ok=True)
        start_daemon(v, mk, ttl=ttl)
        return {"sealed": True, "unlocked": True, "migrated": migrated, "slots": len(slots)}
    finally:
        _wipe(mk)


def add_unlock_slot(v, slot):
    with v.exclusive():
        master = load_master(v)
        v.demand(master is not None, "Enable RAM-only sealed mode first.")
        v.demand(len(master["slots"]) < 16, "Maximum number of unlock devices reached.")
        master["slots"].append(slot)
        save_master(v, master)
        return len(master["slots"])


# ---------------------------------------------------------------------------
# Unlock / Setup Web Flow (Mac localhost Touch ID + iPhone Tailscale Face ID)
# ---------------------------------------------------------------------------
def unlock_config(v, *, action, rp_id, origin, phone=False, device_label=None):
    master = load_master(v)
    sealed = master is not None
    if action == "auto":
        action = "unlock" if sealed else "setup"
    if action == "setup":
        v.demand(not sealed, "RAM-only sealed mode is already enabled.")
    elif action == "unlock":
        v.demand(sealed, "RAM-only sealed mode is not enabled yet.")
    elif action == "add-device":
        v.demand(sealed, "Enable RAM-only sealed mode first.")
        v.demand(status(v)["unlocked"], "Unlock the vault before adding another device.")
    else:
        raise v.Blocked("Invalid unlock action.")

    slots = _public_slots(master) if master else []
    rp_slots = [s for s in slots if s["type"] == "passkey-prf" and s.get("rp_id") == rp_id]
    has_passphrase = any(s["type"] == "passphrase" for s in slots)
    challenge = v.b64(secrets.token_bytes(32))
    prf_salt = v.b64(secrets.token_bytes(32))
    user_id = v.b64(secrets.token_bytes(16))
    return {
        "action": action,
        "rp": rp_id,
        "origin": origin,
        "phone": bool(phone),
        "device_label": device_label or ("iPhone" if phone else "Mac Touch ID"),
        "nonce": secrets.token_hex(32),
        "challenge": challenge,
        "prf_salt": prf_salt,
        "user_id": user_id,
        "rp_slots": rp_slots,
        "has_passphrase": has_passphrase,
        "all_slots_count": len(slots),
    }


def submit_unlock_form(v, cfg, body, *, ttl=None):
    v.demand(isinstance(body, dict) and body.get("nonce") == cfg["nonce"], v.BAD)
    op = body.get("action")
    if op == "cancel":
        return "Cancelled."
    if op == "setup":
        v.demand(cfg["action"] == "setup", v.BAD)
        passphrase = body.get("passphrase") or None
        pk = body.get("passkey")
        pk_args = None
        if pk:
            pk_args = {
                "rp_id": cfg["rp"],
                "origin": cfg["origin"],
                "challenge": cfg["challenge"],
                "proof": pk,
                "prf_salt_b64": cfg["prf_salt"],
                "label": pk.get("label") or cfg["device_label"],
            }
        res = setup_sealed_vault(v, passphrase=passphrase, passkey_args=pk_args, ttl=ttl)
        msg = "RAM-only encrypted mode enabled and unlocked."
        if res["migrated"]:
            msg += f" Migrated {res['migrated']} secret(s) and deleted all disk key files."
        return msg
    if op == "unlock":
        v.demand(cfg["action"] == "unlock", v.BAD)
        master = load_master(v)
        v.demand(master is not None, "RAM-only sealed mode is not enabled.")
        method = body.get("method")
        if method == "passkey-prf":
            mk = unwrap_passkey_prf_slot(
                v,
                master,
                cfg["rp"],
                cfg["origin"],
                cfg["challenge"],
                body.get("slot_id", ""),
                body.get("assertion"),
                body.get("prf_first", ""),
            )
        elif method == "passphrase":
            mk = unwrap_passphrase_slot(v, master, body.get("passphrase", ""))
        else:
            raise v.Blocked("Choose Touch ID / Passkey or Passphrase.")
        try:
            start_daemon(v, mk, ttl=ttl)
        finally:
            _wipe(mk)
        return "Home Vault unlocked in RAM. All approved agents can now use saved secrets until reboot or lock."
    if op == "add-device":
        v.demand(cfg["action"] == "add-device", v.BAD)
        pk = body.get("passkey")
        v.demand(isinstance(pk, dict), "Complete the Touch ID / Face ID passkey prompt.")
        slot = wrap_new_slot_via_daemon(
            v,
            "passkey-prf",
            {
                "rp_id": cfg["rp"],
                "origin": cfg["origin"],
                "challenge": cfg["challenge"],
                "proof": pk,
                "prf_salt": cfg["prf_salt"],
                "label": pk.get("label") or cfg["device_label"],
            },
        )
        total = add_unlock_slot(v, slot)
        return f"Added {slot['label']} unlock passkey ({total} unlock method(s) registered)."
    raise v.Blocked(v.BAD)


def serve_local_unlock(v, action="auto", *, timeout=300, open_browser=True, announce=None, ttl=None, request_id=None):
    """Serve unlock.html on http://localhost:<port>/unlock/<token> (bound to 127.0.0.1)."""
    v.prepare()
    token = secrets.token_hex(24)
    path = "/unlock/" + token
    state_box = {"done": False, "success": False, "message": ""}

    class LocalUnlockServer(HTTPServer):
        allow_reuse_address = True

    srv = LocalUnlockServer(("127.0.0.1", 0), None)
    port = srv.server_address[1]
    origin = f"http://localhost:{port}"
    url = origin + path
    cfg = unlock_config(v, action=action, rp_id="localhost", origin=origin, phone=False, device_label="Mac Touch ID")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def _send(self, code, body, ctype="text/plain; charset=utf-8", nonce=""):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("X-Content-Type-Options", "nosniff")
            if nonce:
                csp = (
                    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                    f"form-action 'none'; connect-src 'self'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'"
                )
                self.send_header("Content-Security-Policy", csp)
            else:
                self.send_header("Content-Security-Policy", "default-src 'none'")
            self.end_headers()
            self.wfile.write(data)

        def _allowed_host(self):
            host = (self.headers.get("Host") or "").strip().lower()
            return host in (f"localhost:{port}", f"127.0.0.1:{port}")

        def do_GET(self):
            if self.path != path or state_box["done"] or not self._allowed_host():
                return self._send(403, "Unlock link expired or invalid.")
            nonce = secrets.token_hex(24)
            html_page = (v.ROOT / "unlock.html").read_text(encoding="utf-8").replace("@NONCE@", nonce)
            cfg_json = json.dumps(cfg, separators=(",", ":"), ensure_ascii=True).replace("<", r"\u003c")
            self._send(200, html_page.replace("@CONFIG@", cfg_json), "text/html; charset=utf-8", nonce=nonce)

        def do_POST(self):
            if (
                self.path != path
                or state_box["done"]
                or not self._allowed_host()
                or (self.headers.get("Origin") or "").strip() != origin
                or (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json"
            ):
                return self._send(403, v.BAD)
            try:
                length = int(self.headers.get("Content-Length") or "0")
                v.demand(0 < length <= 32768)
                body = json.loads(self.rfile.read(length).decode("utf-8"), object_pairs_hook=v.unique)
                msg = submit_unlock_form(v, cfg, body, ttl=ttl)
                state_box["done"] = True
                state_box["success"] = body.get("action") != "cancel"
                state_box["message"] = msg
                self._send(200, msg)
            except v.Blocked as err:
                # Allow retrying wrong passphrase without killing the one-time unlock link.
                self._send(400, str(err))
            except Exception:
                self._send(400, "Unable to unlock vault. Try again.")

    srv.RequestHandlerClass = Handler
    srv.timeout = 0.5
    if announce:
        announce(url)
    else:
        print(f"Open in your Mac browser to unlock Home Vault (valid {timeout // 60} min):\n{url}", flush=True)
    if open_browser:
        try:
            subprocess.Popen(["/usr/bin/open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass
    deadline = time.monotonic() + timeout
    try:
        while not state_box["done"] and time.monotonic() < deadline:
            srv.handle_request()
    finally:
        srv.server_close()
    if request_id:
        v.local_vault.finish_request(
            v, request_id, "saved" if state_box["success"] else ("cancelled" if state_box["done"] else "expired")
        )
    return state_box["success"], state_box["message"] or "Unlock link expired."


def _daemon_main(argv):
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if len(argv) < 3 or argv[0] != "--serve":
        return 2
    home_dir = Path(argv[1]).resolve()
    r_fd = int(argv[2])
    ttl = int(argv[3]) if len(argv) >= 4 else None
    mk = bytearray()
    try:
        with os.fdopen(r_fd, "rb", closefd=True) as pipe:
            raw = pipe.read(64)
        if len(raw) != 32:
            return 1
        mk.extend(raw)
    except Exception:
        return 1
    os.environ["HOME_VAULT_DATA_DIR"] = str(home_dir)
    spec = importlib.util.spec_from_file_location("private_vault", Path(__file__).resolve().with_name("private_vault.py"))
    pv = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pv)
    serve_daemon(pv.V, mk, ttl=ttl)
    return 0


if __name__ == "__main__":
    raise SystemExit(_daemon_main(sys.argv[1:]))
