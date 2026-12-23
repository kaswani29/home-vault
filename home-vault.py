#!/usr/bin/python3 -IB
"""Home Vault for this Mac. Only fixed actions and sanitized results cross the CLI."""
import fcntl
import hashlib
import html
import json
import os
import re
import resource
import secrets
import signal
import subprocess
import sys
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parent
GATEWAY = ROOT.parent / "HomeGateway" / "GatewayCheck"
DIGEST = "2fca1ef29c3bfb35482eab7db873c9530b8e933111f8cbc10393cbd82cc93f56"
TS = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
NAME = re.compile("[a-z][a-z0-9-]{0,39}")
ENV = {"HOME": str(Path.home()), "PATH": "/usr/bin:/bin"}
MARK = ROOT / "xfinity.state"
HELP = """home-vault list | status NAME | check NAME | use xfinity [check]
home-vault status xfinity --json | check xfinity --json
home-vault phone add|update|revoke NAME
home-vault private --help   (separate passkey vault)
Use a non-sensitive label, e.g. office-printer. Only Xfinity supports network access."""
LOCKED = "Login Keychain locked. Try again after a normal Mac login."
UNAVAILABLE = "Keychain unavailable. Check status before trying again."


class Blocked(Exception):
    pass


def run(args, data=b"", timeout=7):
    return subprocess.run(args, input=data, capture_output=True, timeout=timeout, env=ENV)


def core(action, name, data=b""):
    p = run([ROOT / "VaultCore", action, name], data)
    if p.returncode:
        raise Blocked(LOCKED if p.stdout == b"locked\n" else UNAVAILABLE)
    if action == "list":
        names = p.stdout.decode("ascii").splitlines()
        if all(NAME.fullmatch(n) for n in names):
            return sorted(names)
    elif p.stdout in (b"saved (locked)\n", b"absent (locked)\n", b"saved\n", b"absent\n", b"readable\n", b"revoked\n"):
        return p.stdout.decode().strip()
    raise Blocked(UNAVAILABLE)


def status(name):
    result = core("status", name)
    if name == "xfinity" and MARK.exists():
        if MARK.read_bytes() == b"pending":
            return "blocked (revocation unconfirmed)" + (" (locked)" if "(locked)" in result else "")
        if result.startswith("saved"):
            return result.replace("saved", "revoked")
    return result


def original():
    if hashlib.sha256(GATEWAY.read_bytes()).hexdigest() != DIGEST:
        raise Blocked("Original gateway helper changed. Stopped.")


SUCCESS = "Connected devices page accessible. Device freshness still needs testing."
OUTCOMES = {SUCCESS, "Gateway login unavailable. No password sent.",
            "Login rejected. No retry.", "Connected devices page unconfirmed. No retry.",
            "Secure connection failed. No retry.", "Keychain entry unavailable."}


def gateway(enroll=None):
    original()
    action = "check" if enroll is None else "phone"
    p = run([GATEWAY, action], enroll or b"", 38)
    prefix = "" if enroll is None else "Saved. "
    for result in OUTCOMES:
        if p.returncode == 0 and p.stdout == (prefix + result + "\n").encode():
            return result == SUCCESS, prefix + result
    raise Blocked("Gateway check incomplete. Verify status before trying again.")


def check(name):
    state = status(name)
    if "(locked)" in state:
        raise Blocked(LOCKED)
    if state != "saved":
        raise Blocked(name + " is " + state + ".")
    if name == "xfinity":
        return gateway()
    return core("check", name) == "readable", "Readable in Keychain. Storage only."


def require(op, name):
    state = status(name)
    if "(locked)" in state:
        raise Blocked(LOCKED)
    valid = {"add": ("absent", "revoked"), "update": ("saved",),
             "revoke": ("saved", "blocked (revocation unconfirmed)")}
    if state not in valid[op]:
        raise Blocked(name + " is " + state + ". No change.")
    if name == "xfinity" and op != "revoke":
        original()
    return state


def change(op, name, data):
    state = require(op, name)
    if name != "xfinity":
        core(op, name, data)
        return "Removed from Keychain." if op == "revoke" else "Saved and verified in Keychain."
    if op == "revoke":
        MARK.write_bytes(b"pending")
        core("revoke", name)
        MARK.write_bytes(b"revoked")
        return "Xfinity access revoked. The router password has not changed."
    if state == "absent":
        return gateway(data)[1]
    core("update", name, data)
    MARK.unlink(missing_ok=True)
    return "Saved. " + gateway()[1]


def ts(*args):
    p = subprocess.run([TS, *args, "--json"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
    if p.returncode:
        raise Blocked("Tailscale is unavailable.")
    return json.loads(p.stdout)


def identity(info, pin):
    me = info["Self"]
    phones = [v for v in info["Peer"].values()
              if v["OS"] == "iOS" and v["UserID"] == me["UserID"] and v["Online"]
              and v["ID"] == pin["phone"]]
    if (info["BackendState"] != "Running" or me["ID"] != pin["mac"]
            or me["UserID"] != pin["owner"] or len(phones) != 1):
        raise Blocked("Connect the registered iPhone to Tailscale.")
    dns = me["DNSName"].rstrip(".")
    if not re.fullmatch(r"[a-z0-9-]+\.[a-z0-9-]+\.ts\.net", dns):
        raise Blocked("Unexpected Tailscale hostname.")
    return dns + ":8443", info["User"][str(me["UserID"])]["LoginName"], phones[0]["TailscaleIPs"]


def network():
    return identity(ts("status"), json.loads((ROOT / "device.json").read_text()))


class Local(HTTPServer):
    def handle_error(self, *args):
        pass  # Never log requests, fields or exceptions.

    def __init__(self, who, op, name):
        super().__init__(("127.0.0.1", 0), Page)
        self.host, self.login, self.ips = who
        self.path = "/vault/" + secrets.token_urlsafe(24)
        self.nonce = secrets.token_hex(32)
        self.op, self.name = op, name
        self.used = False
        self.timeout = 0.5
        self.deadline = time.time() + 600
        self.end = time.monotonic() + 600

    def active(self):
        return not self.used and time.time() < self.deadline and time.monotonic() < self.end


class Page(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def header(self, key):
        values = self.headers.get_all(key, [])
        return values[0] if len(values) == 1 else ""

    def allowed(self):
        s = self.server
        return (s.active() and self.path == s.path and self.header("Host") == s.host
                and self.header("Tailscale-User-Login") == s.login
                and self.header("X-Forwarded-For").split(",")[-1].strip() in s.ips)

    def show(self, body, code=200):
        page = """<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Home Vault</title><style>
body{background:#eff4f3;color:#163238;font:17px/1.5 system-ui;margin:7vh auto;padding:20px;max-width:420px}
main{padding:24px;background:white;border-radius:22px}small{letter-spacing:.12em;font-weight:650;color:#17665f}
h1{font-size:26px;line-height:1.2;overflow-wrap:anywhere}input,button{width:100%;box-sizing:border-box;
border:1px solid #789994;border-radius:12px;font:inherit;padding:13px;margin-top:8px}
button{font-weight:650;color:white;background:#145955;margin-top:18px}button.danger{background:#973523}
p{font-size:16px}</style><main><small>HOME VAULT</small>""" + body + "</main></html>"
        data = page.encode()
        self.send_response(code)
        for k, v in {"Content-Type":"text/html; charset=utf-8", "Cache-Control":"no-store",
                     "Referrer-Policy":"same-origin", "X-Content-Type-Options":"nosniff",
                     "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
                     "Content-Length":str(len(data))}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.allowed():
            return self.show("Private link unavailable.", 403)
        s = self.server
        x = s.name == "xfinity"
        title = "Xfinity gateway" if x else html.escape(s.name)
        form = f'<form method=post autocomplete=off><input type=hidden name=nonce value="{s.nonce}">'
        if s.op == "revoke":
            detail = "Remove the saved password from this Mac. This cannot be undone. The service password stays the same."
            form += '<button class=danger name=confirm value=revoke>Revoke access</button>'
        else:
            detail = ("Local admin · 10.0.0.1. Save in the Mac login Keychain and check the router once. A failed check leaves the new value saved."
                      if x else "Save in the Mac login Keychain. No service can use this entry yet.")
            if s.op == "update":
                detail += " This replaces the saved password."
            form += f'<label>Password<input required type=password autocomplete=off name=password maxlength="{256 if x else 4096}"></label>'
            form += "<button>" + ("Save and check" if x else "Save password") + "</button>"
        self.show(f"<h1>{s.op.capitalize()} {title}</h1><p>{detail}</p>{form}</form><p>One submission only. Close this tab to leave without making changes.</p>")

    def do_POST(self):
        s = self.server
        if (not self.allowed() or self.header("Origin") != "https://" + s.host
                or self.header("Content-Type").lower() != "application/x-www-form-urlencoded"
                or "Transfer-Encoding" in self.headers):
            return self.show("Request blocked. Open the link in Safari.", 403)
        try:
            length = self.header("Content-Length")
            if not re.fullmatch("[0-9]{1,5}", length) or not 1 <= int(length) <= 13000:
                raise ValueError
            raw = self.rfile.read(int(length))
            if len(raw) != int(length) or re.search(b"%(?![a-fA-F0-9]{2})", raw):
                raise ValueError
            fields = parse_qs(raw.decode("ascii"), strict_parsing=True, keep_blank_values=True,
                              max_num_fields=2, errors="strict")
            if fields.pop("nonce") != [s.nonce]:
                raise ValueError
            data = b""
            if s.op == "revoke":
                if fields != {"confirm":["revoke"]}:
                    raise ValueError
            else:
                data = fields["password"][0].encode()
                if not 0 < len(data) <= (256 if s.name == "xfinity" else 4096) or b"\0" in data:
                    raise ValueError
        except (ValueError, KeyError):
            return self.show("Invalid form or expired link.", 400)
        if not s.active():
            return self.show("Link expired.", 403)
        s.used = True
        try:
            if network() != (s.host, s.login, s.ips):
                raise Blocked("Phone identity changed. No change.")
            message = change(s.op, s.name, data)
        except Blocked as err:
            message = str(err)
        except Exception:
            message = "Operation incomplete. Check status before trying again."
        print(message, flush=True)
        self.show("<p>" + html.escape(message) + "</p><p>This link is closed.</p>")


def busy(config):
    return any(k == "8443" or k.endswith(":8443") or busy(v)
               for k, v in config.items()) if isinstance(config, dict) else False


def serve(op, name, factory=Local, announce=None):
    who = network()
    if busy(ts("serve", "status")):
        raise Blocked("Tailscale port 8443 is already in use.")
    with factory(who, op, name) as server:
        target = "http://127.0.0.1:" + str(server.server_port)
        proxy = subprocess.Popen([TS, "serve", "--https=8443", target],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        try:
            for _ in range(15):
                time.sleep(.3)
                if proxy.poll() is not None:
                    raise Blocked("Tailscale Serve unavailable.")
                cfg = ts("serve", "status")
                if busy(cfg) and ('"' + target + '"') in json.dumps(cfg):
                    break
            else:
                raise Blocked("Private link unavailable.")
            url="https://" + server.host + server.path
            if announce: announce(url)
            else: print(url,flush=True)
            while server.active() and proxy.poll() is None:
                server.handle_request()
            if server.used:
                time.sleep(2)
        finally:
            if proxy.poll() is None:
                proxy.terminate()
                try:
                    proxy.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proxy.kill()
                    proxy.wait()
    return server


def report_json(operation, fallback=None):
    """One metadata read. Only an explicit check can make a login attempt."""
    result = fallback or "unavailable"
    entry = "unknown"
    locked = None
    if fallback is None:
        try:
            state = status("xfinity")
            locked = state.endswith(" (locked)")
            label = state.removesuffix(" (locked)")
            if label in ("saved", "revoked", "absent"):
                entry = label
            elif label == "blocked (revocation unconfirmed)":
                entry = "revocation_pending"
            if locked:
                result = "locked"
            elif entry != "saved":
                result = entry if entry != "unknown" else "unavailable"
            elif operation == "status":
                result = "saved"
            else:
                ok, message = gateway()
                if ok and message == SUCCESS:
                    result = "success"
                elif message == "Login rejected. No retry.":
                    result = "rejected"
                elif message == "Connected devices page unconfirmed. No retry.":
                    result = "unconfirmed"
        except Blocked as error:
            if str(error) == LOCKED:
                result, locked = "locked", True
        except (OSError, subprocess.SubprocessError, UnicodeError):
            pass
    # This timestamp is local. The legacy helper never returns a device sample.
    print(json.dumps({"service": "xfinity", "operation": operation, "entry": entry,
                      "keychain_locked": locked, "result": result,
                      "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "source_time": None, "complete": None}, sort_keys=True))
    return 0 if result in ("saved", "success") else 1


def json_operation(args):
    if len(args) == 3 and args[0] in ("status", "check") and args[1:] == ["xfinity", "--json"]:
        return args[0]
    return None


def main(args):
    if args == ["list"]:
        x = status("xfinity")
        print("xfinity · " + x + " · gateway check")
        for name in core("list", "all"):
            print(name + " · saved" + (" (locked)" if "(locked)" in x else "") + " · storage only")
        return 0
    args = [a.lower() for a in args]
    if json_operation(args):
        return report_json(args[0])
    if args in (["use", "xfinity"], ["use", "xfinity", "check"]):
        args = ["check", "xfinity"]
    if len(args) == 2 and NAME.fullmatch(args[1]):
        if args[0] == "status":
            print(args[1] + " · " + status(args[1]))
            return 0
        if args[0] == "check":
            ok, message = check(args[1])
            print(message)
            return 0 if ok else 1
    if (len(args) == 3 and args[0] == "phone" and args[1] in ("add", "update", "revoke")
            and NAME.fullmatch(args[2])):
        require(args[1], args[2])
        serve(args[1], args[2])
        return 0
    print(HELP)
    return 0 if args in ([], ["--help"]) else 2


if __name__ == "__main__":
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    def stop(*args):
        raise SystemExit(1)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    if sys.argv[1:2] == ["private"]:
        interpreter = "/opt/homebrew/bin/python3"
        try:
            # Attach public routing metadata to the real process for kernel peer checks.
            # The socket never accepts a caller-supplied chat identifier.
            args = sys.argv[2:]
            if args in (["use","xfinity"],["use","github"]):
                chat = os.environ.get("CODEX_THREAD_ID","")
                if re.fullmatch(r"[a-f0-9-]{36}",chat) and os.environ.get("CODEX_SESSION_ID")==chat:
                    args = [*args, "--desktop-chat="+chat]
            os.execv(interpreter, [interpreter, "-IB", str(ROOT / "private_vault.py"), *args])
        except OSError:
            sys.exit("Independent vault unavailable.")
    operation = json_operation([a.lower() for a in sys.argv[1:]])
    try:
        with (ROOT / ".lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if operation:
                    sys.exit(report_json(operation, "busy"))
                raise Blocked("A Home Vault operation is already active.")
            sys.exit(main(sys.argv[1:]))
    except Blocked as err:
        print(err)
    except KeyboardInterrupt:
        pass
    except Exception:
        if operation:
            sys.exit(report_json(operation, "unavailable"))
        print("Home Vault unavailable. Check status before trying again.")
    sys.exit(1)
