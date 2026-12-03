"""Admin web UI for vpnctl.

Security model
  * Binds to 127.0.0.1 only. It is published to the admin's own devices with
    `tailscale serve` (HTTPS with a valid certificate, reachable only inside the tailnet).
  * Every request must carry the `Tailscale-User-Login` header that `tailscale serve`
    adds, and it must match `ui.allowed_logins` in the vpnctl config.
  * State-changing actions are POST-only with a per-process CSRF token.
  * One action at a time (global lock) so the state file is never written concurrently.
"""
from __future__ import annotations

import datetime as dt
import html
import json
import secrets
import sys
import threading
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import dashboard, ops, profiles, remote, render
from .state import State, StateError

E = html.escape
LOCK = threading.Lock()
CSRF = secrets.token_urlsafe(24)

CSS = """
:root{color-scheme:light dark;--b:#1a73e8;--g:#0b8043;--r:#c5221f;--o:#e37400;--m:#8888}
*{box-sizing:border-box}body{font-family:-apple-system,system-ui,sans-serif;margin:0;padding:12px;max-width:860px;margin:auto}
h1{font-size:22px}h2{font-size:18px;margin-top:28px}a{color:var(--b)}
.card{border:1px solid var(--m);border-radius:12px;padding:12px;margin:10px 0}
.row{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.b{color:#fff;padding:2px 8px;border-radius:9px;font-size:12px}
button,.btn{font:inherit;border:0;border-radius:10px;padding:10px 14px;background:var(--b);color:#fff;text-decoration:none;display:inline-block}
button.red{background:var(--r)}button.grey,.btn.grey{background:#666}button.green{background:var(--g)}
input{font:inherit;padding:10px;border-radius:10px;border:1px solid var(--m);width:100%}
textarea{width:100%;font:13px ui-monospace,monospace;border-radius:10px;padding:8px;min-height:90px}
.muted{color:#888;font-size:13px}.msg{padding:10px;border-radius:10px;background:#0b804322;margin:10px 0}
.err{background:#c5221f22}svg{max-width:260px;height:auto;background:#fff;padding:6px;border-radius:8px}
nav a{margin-right:14px}form{display:inline}
"""


def _badge(v: str) -> str:
    col = {"OK": "#0b8043", "GOOD": "#0b8043", "WARN": "#e37400", "FAIR": "#e37400", "active": "#0b8043",
           "FAIL": "#c5221f", "POOR": "#c5221f", "FAILED": "#c5221f", "revoked": "#666"}.get(v, "#666")
    return f'<span class=b style="background:{col}">{E(v)}</span>'


def _page(title: str, body: str, flash: str = "", error: bool = False) -> bytes:
    f = f'<div class="msg{" err" if error else ""}">{E(flash)}</div>' if flash else ""
    return (f"<!doctype html><html><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{E(title)}</title><style>{CSS}</style></head><body>"
            f"<nav><a href='/'>Home</a><a href='/report'>Full report</a></nav>"
            f"<h1>{E(title)}</h1>{f}{body}</body></html>").encode()


def _csrf() -> str:
    return f"<input type=hidden name=csrf value='{CSRF}'>"


class Cache:
    exports: dict = {}
    errors: dict = {}
    at: str | None = None


def _collect(st: State, refresh: bool) -> None:
    exports, errors = {}, {}
    for n, s in st.servers.items():
        if not s.get("bootstrapped"):
            exports[n], errors[n] = None, "not deployed yet"
            continue
        try:
            exports[n] = remote.run_check(st, n) if refresh else remote.export(st, n)
        except Exception as e:
            exports[n], errors[n] = None, str(e).splitlines()[0][:200]
    Cache.exports, Cache.errors = exports, errors
    Cache.at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# ------------------------------------------------------------------ views
def view_home(st: State) -> str:
    if Cache.at is None:
        _collect(st, refresh=False)
    out = ["<h2>Servers</h2>"]
    for name, srv in sorted(st.servers.items()):
        status = (Cache.exports.get(name) or {}).get("status")
        ov = status["overall"] if status else "UNREACHABLE"
        failed = [c["id"] for c in (status or {}).get("checks", []) if not c["ok"]]
        out.append(f"<div class=card><div class=row><b>{E(name)}</b>{_badge(ov)}</div>"
                   f"<div class=muted>{E(srv['host'])} · {E(srv.get('provider', ''))} {E(srv.get('location', ''))} · "
                   f"EUR {srv.get('monthly_cost_eur', 0):.2f}/mo</div>"
                   + (f"<div class=muted>Failing: {E(', '.join(failed))}</div>" if failed else "")
                   + (f"<div class=muted>{E(Cache.errors[name])}</div>" if name in Cache.errors else "")
                   + "</div>")
    out.append(f"<div class=row><span class=muted>Data from {E(Cache.at or '-')} · "
               f"recurring EUR {ops.monthly_cost(st):.2f}/mo</span>"
               f"<form method=post action='/refresh'>{_csrf()}<button class=grey>Run checks now</button></form></div>")

    reps = sorted((r for ex in Cache.exports.values() if ex for r in ex.get("reports", [])),
                  key=lambda r: r.get("received_at", ""), reverse=True)[:8]
    out.append("<h2>Latest field tests (real phones)</h2>")
    if not reps:
        out.append("<p class=muted>None yet.</p>")
    for r in reps:
        net = r.get("client_network") or {}
        out.append(f"<div class=card><div class=row><b>{E(r['user'])}</b>{_badge(r.get('verdict', '?'))}</div>"
                   f"<div class=muted>{E(r['received_at'][:16].replace('T', ' '))} UTC · {E(r['server'])}/{E(r['transport'])}"
                   f" · {E(net.get('name') or 'operator unknown')}"
                   f"{' AS' + str(net['asn']) if net.get('asn') else ''} {E(net.get('cc', ''))}"
                   f" · user said: {E(r.get('network_type_user', ''))}</div>"
                   f"<div>{_fmt(r['latency_ms'].get('median'), 'ms')} · ↓ {_fmt(r.get('download_mbps'), 'Mbit/s')}"
                   f" · ↑ {_fmt(r.get('upload_mbps'), 'Mbit/s')} · loss {_fmt(r['stability'].get('loss_pct'), '%')}</div></div>")

    out.append("<h2>Users</h2>"
               f"<form method=post action='/users' class=card>{_csrf()}"
               "<div class=muted>Short label, no personal data (a-z, 0-9, -). Example: mom, u07</div>"
               "<div class=row style='margin-top:8px'><input name=name required pattern='[a-z0-9][a-z0-9-]{0,30}' "
               "placeholder='new user label' style='flex:1'><button class=green>Add user</button></div></form>")
    for u in sorted(st.users.values(), key=lambda u: (u["status"] != "active", u["name"])):
        seen = []
        for n in sorted(st.servers):
            act = ((Cache.exports.get(n) or {}).get("activity") or {}).get(u["name"], {})
            for proto, v in sorted(act.items()):
                if v.get("last_seen"):
                    seen.append(f"{n}/{proto} {v['last_seen'][:16].replace('T', ' ')}")
        link = f"<a class=btn href='/user/{E(u['name'])}'>Onboarding</a>" if u["status"] == "active" else ""
        out.append(f"<div class=card><div class=row><b>{E(u['name'])}</b>{_badge(u['status'])}</div>"
                   f"<div class=muted>last seen: {E('; '.join(seen) or 'never')}</div>"
                   f"<div style='margin-top:8px'>{link}</div></div>")
    return "".join(out)


def _fmt(v, unit):
    return "—" if v is None else f"{v:.0f} {unit}" if unit in ("ms", "%") else f"{v:.1f} {unit}"


def view_user(st: State, name: str) -> str:
    u = st.user(name)
    if u["status"] != "active":
        raise StateError(f"{name} is {u['status']}")
    d = profiles.build(st, name)
    msgs = [("1. Instructions (iPhone, Persian)", (d / "1-instructions-ios-fa.txt").read_text(), "rtl"),
            ("1. Instructions (Android, Persian)", (d / "1-instructions-android-fa.txt").read_text(), "rtl"),
            ("2. Configuration — send exactly as-is", (d / "2-config-import.txt").read_text(), "ltr"),
            ("3. Test link", (d / "3-test-link-fa.txt").read_text(), "rtl")]
    out = ["<p class=muted>Send these in order through a private chat. Each box: tap <b>Share</b> to send "
           "directly (e.g. WhatsApp/Telegram) or <b>Copy</b>.</p>"]
    for i, (title, text, direction) in enumerate(msgs):
        out.append(f"<div class=card><b>{E(title)}</b>"
                   f"<textarea id=m{i} dir={direction} readonly>{E(text)}</textarea>"
                   f"<div class=row><button onclick=\"cp('m{i}')\">Copy</button>"
                   f"<button class=green onclick=\"sh('m{i}')\">Share…</button></div></div>")
    svg = profiles.qr_svg((d / "2-config-import.txt").read_text())
    if svg:
        out.append(f"<div class=card><b>QR (for in-person setup: Hiddify → + → Scan QR)</b><br>{svg}</div>")
    awg = "".join(f"<a class='btn grey' href='/user/{E(name)}/awg/{srv['index']}'>awg-S{srv['index']}.conf</a> "
                  for srv in sorted(st.servers.values(), key=lambda s: s["index"]))
    out.append(f"<div class=card><b>Fallback: AmneziaWG files</b><div class=muted>Only if REALITY is blocked. "
               f"Send the file; user opens it with Hiddify.</div><div style='margin-top:8px'>{awg}</div></div>")
    out.append(f"<h2>Danger zone</h2><div class=card><div class=row>"
               f"<form method=post action='/user/{E(name)}/rotate' onsubmit=\"return confirm('Issue new credentials? "
               f"The old config stops working immediately; you must re-send message 2.')\">{_csrf()}"
               f"<button class=grey>Rotate credentials</button></form>"
               f"<form method=post action='/user/{E(name)}/revoke' onsubmit=\"return confirm('Revoke {E(name)}? "
               f"Their access stops immediately.')\">{_csrf()}<button class=red>Revoke</button></form></div></div>")
    out.append("""<script>
function cp(id){const t=document.getElementById(id);t.select();t.setSelectionRange(0,1e6);
 (navigator.clipboard?navigator.clipboard.writeText(t.value):Promise.reject()).then(()=>alert('Copied'),
 ()=>{document.execCommand('copy');alert('Copied')});}
function sh(id){const v=document.getElementById(id).value;
 if(navigator.share){navigator.share({text:v}).catch(()=>{});}else{cp(id);}}
</script>""")
    return "".join(out)


# ------------------------------------------------------------------ handler
class Handler(BaseHTTPRequestHandler):
    server_version = "vpnctl-ui"
    sys_version = ""
    allowed: list[str] = []

    def log_message(self, fmt, *args):
        sys.stderr.write("ui: " + (fmt % args) + "\n")

    def _send(self, code: int, body: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, to: str, flash: str = "", error=False):
        q = "?" + urllib.parse.urlencode({"m": flash, "e": "1" if error else ""}) if flash else ""
        self._send(303, b"", extra={"Location": to + q})

    def _authorized(self) -> bool:
        login = (self.headers.get("Tailscale-User-Login") or "").lower()
        if not self.allowed:
            return False
        return login in self.allowed

    def _deny(self):
        self._send(403, _page("Forbidden", "<p>This admin UI is only available to the configured Tailscale "
                                           "login via <code>tailscale serve</code>.</p>"), )

    def do_GET(self):
        if not self._authorized():
            return self._deny()
        url = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(url.query)
        flash, err = q.get("m", [""])[0], bool(q.get("e", [""])[0])
        try:
            st = State.load()
            parts = [p for p in url.path.split("/") if p]
            if not parts:
                with LOCK:
                    body = view_home(st)
                return self._send(200, _page("resilient-connect", body, flash, err))
            if parts == ["report"]:
                with LOCK:
                    if Cache.at is None:
                        _collect(st, refresh=False)
                    return self._send(200, dashboard.render(st, Cache.exports, Cache.errors).encode())
            if len(parts) == 2 and parts[0] == "user":
                with LOCK:
                    body = view_user(st, parts[1])
                return self._send(200, _page(f"Onboarding: {parts[1]}", body, flash, err))
            if len(parts) == 4 and parts[0] == "user" and parts[2] == "awg":
                srv = next(s for s in st.servers.values() if str(s["index"]) == parts[3])
                conf = render.awg_client_conf(st, parts[1], srv["name"]).encode()
                return self._send(200, conf, "application/octet-stream",
                                  {"Content-Disposition": f'attachment; filename="awg-S{srv["index"]}.conf"'})
            return self._send(404, _page("Not found", ""))
        except (StateError, StopIteration, KeyError) as e:
            return self._send(400, _page("Error", f"<p>{E(str(e))}</p>"))
        except Exception:
            traceback.print_exc()
            return self._send(500, _page("Error", "<p>Internal error (see journal).</p>"))

    def do_POST(self):
        if not self._authorized():
            return self._deny()
        length = int(self.headers.get("Content-Length") or 0)
        if length > 4096:
            return self._send(413, b"too large", "text/plain")
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        if not secrets.compare_digest(form.get("csrf", [""])[0], CSRF):
            return self._send(403, _page("Forbidden", "<p>Stale form. Reload the page.</p>"))
        parts = [p for p in urllib.parse.urlparse(self.path).path.split("/") if p]
        try:
            with LOCK:
                st = State.load()
                if parts == ["users"]:
                    name = form.get("name", [""])[0].strip().lower()
                    ops.add_user(st, name)
                    remote.push_all(st)
                    _collect(st, refresh=False)
                    return self._redirect(f"/user/{name}", f"User {name} created and applied on all servers.")
                if parts == ["refresh"]:
                    _collect(st, refresh=True)
                    return self._redirect("/", "Checks completed.")
                if len(parts) == 3 and parts[0] == "user" and parts[2] in ("revoke", "rotate"):
                    name = parts[1]
                    if parts[2] == "revoke":
                        ops.revoke_user(st, name)
                        remote.push_all(st)
                        return self._redirect("/", f"{name} revoked on all servers.")
                    ops.rotate_user(st, name)
                    remote.push_all(st)
                    return self._redirect(f"/user/{name}", "New credentials issued. Re-send message 2 (and 3).")
            return self._send(404, _page("Not found", ""))
        except StateError as e:
            return self._redirect("/", str(e), error=True)
        except Exception as e:
            traceback.print_exc()
            return self._redirect("/", f"Failed: {str(e).splitlines()[0][:200]}", error=True)


def serve(host: str = "127.0.0.1", port: int = 8787) -> None:
    st = State.load()
    allowed = [x.lower() for x in st.config.get("ui", {}).get("allowed_logins", []) if x]
    if not allowed:
        raise StateError("Set your Tailscale login first: vpnctl config set ui.allowed_logins you@example.com")
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise StateError("The UI only binds to localhost; publish it with `tailscale serve`.")
    Handler.allowed = allowed
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    print(f"vpnctl UI on http://{host}:{port} (allowed: {', '.join(allowed)})", flush=True)
    httpd.serve_forever()
