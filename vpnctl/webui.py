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

import time

from . import dashboard, ops, profiles, remote, render, usage_view
from .state import State, StateError

E = html.escape
LOCK = threading.Lock()
CSRF = secrets.token_urlsafe(24)  # replaced at startup by a persistent token (see serve())


def _persistent_csrf(st: State) -> str:
    """Survives UI restarts, so an open page doesn't break after an update."""
    import os
    f = st.root / "ui_csrf"
    if not f.exists():
        f.write_text(secrets.token_urlsafe(24))
        os.chmod(f, 0o600)
    return f.read_text().strip()

CSS = """
:root{
  --ink:#1f2a44;--paper:#f3f5f8;--sheet:#ffffff;--line:#dfe4ec;--soft:#5d6a85;
  --lapis:#2449b8;--turq:#1e8c82;--saffron:#c98a10;--pome:#b5303a;
  --r-lg:18px;--r-sm:10px;
}
@media (prefers-color-scheme:dark){:root{
  --ink:#e8ecf5;--paper:#131a2b;--sheet:#1b2338;--line:#2b3550;--soft:#9aa6c1;
  --lapis:#7f9cff;--turq:#3cc4b6;--saffron:#f0b43c;--pome:#ff6b74}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);
  font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
  padding:env(safe-area-inset-top) 0 calc(96px + env(safe-area-inset-bottom))}
main{max-width:640px;margin:0 auto;padding:0 18px}
h1,h2,.title{font-family:ui-rounded,"SF Pro Rounded",-apple-system,system-ui,sans-serif}
h1{font-size:30px;line-height:1.15;margin:22px 0 4px;font-weight:700;letter-spacing:-.01em}
h2{font-size:19px;margin:30px 0 10px;font-weight:650}
p{margin:0}
a{color:var(--lapis)}
.sub{color:var(--soft);font-size:15px}
.top{display:flex;justify-content:space-between;align-items:center;padding-top:14px}
.top a{text-decoration:none;font-weight:600}
.toast{margin:14px 0 0;padding:12px 14px;border-radius:var(--r-sm);background:color-mix(in srgb,var(--turq) 16%,var(--sheet));}
.toast.err{background:color-mix(in srgb,var(--pome) 16%,var(--sheet))}
/* signal tape: the one expressive element */
.server{margin:18px 0 0}
.server .name{display:flex;justify-content:space-between;align-items:baseline;gap:10px}
.server .name b{font-size:17px}
.tape{display:flex;gap:2px;height:34px;align-items:flex-end;margin:8px 0 6px}
.tape i{flex:1;border-radius:2px;background:var(--turq);height:100%;opacity:.85}
.tape i.w{background:var(--saffron);height:70%}
.tape i.f{background:var(--pome);height:35%}
.tape i.n{background:var(--line);height:20%}
.tape i:last-child{opacity:1;outline:2px solid color-mix(in srgb,var(--ink) 25%,transparent);outline-offset:1px}
.legend{display:flex;justify-content:space-between;color:var(--soft);font-size:13px}
.state{font-weight:650}
.ok{color:var(--turq)}.warn{color:var(--saffron)}.bad{color:var(--pome)}
/* lists */
.list{background:var(--sheet);border-radius:var(--r-lg);border:1px solid var(--line);overflow:hidden}
.item{display:flex;align-items:center;gap:14px;padding:14px 16px;text-decoration:none;color:inherit;border-top:1px solid var(--line)}
.item:first-child{border-top:0}
.dot{width:12px;height:12px;border-radius:50%;flex:none;background:var(--line)}
.dot.on{background:var(--turq);box-shadow:0 0 0 4px color-mix(in srgb,var(--turq) 22%,transparent)}
.dot.recent{background:var(--saffron)}
.item .grow{flex:1;min-width:0}
.item .t{font-weight:600}
.item .chev{color:var(--soft);font-size:22px}
.item.off{opacity:.55}
.test{padding:14px 16px;border-top:1px solid var(--line);border-left:5px solid var(--turq)}
.test:first-child{border-top:0}
.test.FAIR{border-left-color:var(--saffron)}.test.POOR,.test.FAILED{border-left-color:var(--pome)}
.test .nums{display:flex;gap:18px;flex-wrap:wrap;margin-top:4px;font-variant-numeric:tabular-nums}
.test .nums b{font-size:18px}
.empty{padding:18px 16px;color:var(--soft)}
/* buttons */
button,.btn{font:inherit;font-weight:600;border:0;border-radius:14px;padding:14px 18px;
  background:var(--lapis);color:#fff;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:8px;cursor:pointer}
button:focus-visible,.btn:focus-visible,input:focus-visible,summary:focus-visible{outline:3px solid color-mix(in srgb,var(--lapis) 55%,transparent);outline-offset:2px}
button.quiet,.btn.quiet{background:transparent;color:var(--lapis);border:1.5px solid var(--line)}
button.danger{background:transparent;color:var(--pome);border:1.5px solid color-mix(in srgb,var(--pome) 40%,var(--line))}
button[disabled]{opacity:.6}
.dock{position:fixed;left:0;right:0;bottom:0;padding:12px 18px calc(12px + env(safe-area-inset-bottom));
  background:color-mix(in srgb,var(--paper) 88%,transparent);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border-top:1px solid var(--line)}
.dock .in{max-width:640px;margin:0 auto;display:flex;gap:10px}
.dock button,.dock .btn{flex:1}
/* add sheet */
dialog{border:0;border-radius:var(--r-lg) var(--r-lg) 0 0;padding:22px 18px calc(22px + env(safe-area-inset-bottom));
  width:100%;max-width:640px;margin:auto auto 0;background:var(--sheet);color:var(--ink)}
dialog::backdrop{background:rgba(10,15,30,.45)}
dialog[open]{animation:up .22s ease-out}
@keyframes up{from{transform:translateY(40px);opacity:0}}
@media (prefers-reduced-motion:reduce){dialog[open]{animation:none}}
label{display:block;font-weight:600;margin-bottom:6px}
input{font:inherit;font-size:18px;padding:14px;border-radius:12px;border:1.5px solid var(--line);width:100%;background:var(--paper);color:var(--ink)}
.row{display:flex;gap:10px;margin-top:14px}.row>*{flex:1}
/* person page: real sequence of messages */
.step{background:var(--sheet);border:1px solid var(--line);border-radius:var(--r-lg);padding:16px;margin:12px 0;display:grid;grid-template-columns:36px 1fr;gap:4px 12px}
.step .n{grid-row:span 3;width:32px;height:32px;border-radius:50%;background:var(--lapis);color:#fff;display:grid;place-items:center;font-weight:700}
.step.done .n{background:var(--turq)}
.step .n::after{content:attr(data-n)}.step.done .n::after{content:"\\2713"}
.step .preview{color:var(--soft);font-size:14px}
.step .acts{display:flex;gap:8px;margin-top:8px}
.step textarea{position:absolute;left:-9999px}
details{background:var(--sheet);border:1px solid var(--line);border-radius:var(--r-lg);margin:12px 0;padding:0 16px}
summary{padding:14px 0;font-weight:600;cursor:pointer}
details[open]{padding-bottom:16px}
.qr svg{width:100%;max-width:280px;height:auto;background:#fff;padding:10px;border-radius:12px}
.seg{display:inline-flex;border:1.5px solid var(--line);border-radius:12px;overflow:hidden;margin-top:6px}
.seg button{border-radius:0;background:transparent;color:var(--ink);padding:8px 14px;font-weight:600}
.seg button[aria-pressed=true]{background:var(--ink);color:var(--paper)}
.danger-zone{margin-top:34px;padding-top:16px;border-top:1px dashed var(--line)}
.danger-zone .row{margin-top:10px}
"""


def _rel(ts: str | None) -> str:
    if not ts:
        return "never"
    try:
        d = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(ts)
    except ValueError:
        return ts
    s = int(d.total_seconds())
    if s < 120:
        return "just now"
    if s < 3600:
        return f"{s // 60} min ago"
    if s < 86400:
        return f"{s // 3600} h ago"
    return f"{s // 86400} days ago"


def _page(title: str, body: str, flash: str = "", error: bool = False, dock: str = "", back: bool = False) -> bytes:
    f = f'<div class="toast{" err" if error else ""}" role="status">{E(flash)}</div>' if flash else ""
    nav = ("<div class=top><a href='/'>&larr; Home</a><span><a href='/usage'>Usage</a> &nbsp; <a href='/report'>Full report</a></span></div>" if back
           else "<div class=top><span class=sub>resilient-connect</span><span><a href='/usage'>Usage</a> &nbsp; <a href='/report'>Full report</a></span></div>")
    d = f"<div class=dock><div class=in>{dock}</div></div>" if dock else ""
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1,viewport-fit=cover'>"
            f"<meta name=theme-color content='#1f2a44'><title>{E(title)}</title><style>{CSS}{usage_view.CSS}</style></head><body>"
            f"<main>{nav}{f}{body}</main>{d}"
            "<script>document.addEventListener('submit',e=>{const b=e.target.querySelector('button[type=submit],button:not([type])');"
            "if(b){b.disabled=true;b.dataset.l=b.textContent;b.textContent=b.dataset.busy||'Working…';}});</script>"
            f"</body></html>").encode()


def _csrf() -> str:
    return f"<input type=hidden name=csrf value='{CSRF}'>"


class Cache:
    exports: dict = {}
    errors: dict = {}
    at: str | None = None
    live: dict = {}
    live_at: float = 0.0


def _live(st: State) -> dict:
    """Live speed + load from every server, at most once per 10 s (one tiny ssh command each)."""
    if time.time() - Cache.live_at > 10:
        lives = {}
        for n, s in st.servers.items():
            if not s.get("bootstrapped"):
                continue
            try:
                r = remote.ssh(st, s, "python3 /opt/vpn-agent/vpn_agent.py live", timeout=15, check=False)
                lives[n] = json.loads(r.stdout or "{}") if r.returncode == 0 else {}
            except Exception:
                lives[n] = {}
        Cache.live, Cache.live_at = lives, time.time()
    return Cache.live


def _usage_merged() -> dict:
    return usage_view.merge(Cache.exports)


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
    Cache.at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _last_seen(st: State, user: str) -> str | None:
    best = None
    for n in st.servers:
        act = ((Cache.exports.get(n) or {}).get("activity") or {}).get(user, {})
        for v in act.values():
            if v.get("last_seen") and (best is None or v["last_seen"] > best):
                best = v["last_seen"]
    return best


def _server_line(name: str) -> str:
    u = (Cache.exports.get(name) or {}).get("usage") or {}
    sy = ((u.get("live") or {}).get("system")) or {}
    if not sy:
        return ""
    t = (u.get("live") or {}).get("total") or {}
    return (f"<p class=sub>CPU {sy.get('cpu_pct', '—')}% · memory {sy.get('mem_used_pct', '—')}% · "
            f"now &darr; {usage_view.fbps(t.get('down_bps'))} &uarr; {usage_view.fbps(t.get('up_bps'))} · "
            f"<a href='/usage'>usage</a></p>")


def _fmt(v, unit):
    if v is None:
        return "—"
    return f"{v:.0f}<small> {unit}</small>" if unit in ("ms", "%") else f"{v:.1f}<small> {unit}</small>"


# ------------------------------------------------------------------ views
def view_home(st: State) -> tuple[str, str]:
    if Cache.at is None:
        _collect(st, refresh=False)
    servers = sorted(st.servers.items())
    states = [((Cache.exports.get(n) or {}).get("status") or {}).get("overall", "UNREACHABLE") for n, _ in servers]
    working = [s in ("OK", "WARN") for s in states]  # WARN = users can connect, a non-critical check failed
    if servers and all(s == "OK" for s in states):
        head, cls = "The line is open", "ok"
    elif servers and all(working):
        head, cls = "The line is open (with warnings)", "warn"
    elif any(working):
        head, cls = "Partly open", "warn"
    elif servers:
        head, cls = "The line is down", "bad"
    else:
        head, cls = "No servers yet", "warn"
    active = st.active_users()
    online = sum(1 for u in active if (ls := _last_seen(st, u["name"])) and
                 (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(ls)).total_seconds() < 900)
    out = [f"<h1 class='{cls}'>{head}</h1>",
           f"<p class=sub>{online} of {len(active)} people connected in the last 15 minutes · "
           f"checked {_rel(Cache.at)}</p>"]

    for (name, srv), state in zip(servers, states):
        hist = ((Cache.exports.get(name) or {}).get("history") or [])[:288][::-1]
        cells = "".join("<i class='{}' title='{} {}'></i>".format(
            {"OK": "", "WARN": "w", "FAIL": "f"}.get(h["overall"], "n"), E(h["at"][:16]), E(h["overall"]))
            for h in hist[-96:]) or "<i class=n></i>" * 48
        word = {"OK": "Working", "WARN": "Working, with warnings", "FAIL": "Not working"}.get(state, "Unreachable")
        wcls = {"OK": "ok", "WARN": "warn"}.get(state, "bad")
        failed = [c["id"].replace("_", " ") for c in ((Cache.exports.get(name) or {}).get("status") or {}).get("checks", [])
                  if not c["ok"]]
        out.append(f"<section class=server><div class=name><b>{E(srv.get('location') or name)}</b>"
                   f"<span class='state {wcls}'>{word}</span></div>"
                   f"<div class=tape aria-label='last 8 hours of checks'>{cells}</div>"
                   f"<div class=legend><span>8 hours ago</span><span>{E(name)} · {E(srv.get('provider', ''))} · "
                   f"€{srv.get('monthly_cost_eur', 0):.2f}/mo</span><span>now</span></div>"
                   + _server_line(name)
                   + (f"<p class='sub bad'>Failing: {E(', '.join(failed))}</p>" if failed else "")
                   + (f"<p class='sub bad'>{E(Cache.errors[name])}</p>" if name in Cache.errors else "")
                   + "</section>")

    mu = _usage_merged()
    out.append("<h2>Family</h2><div class=list>")
    users = sorted(st.users.values(), key=lambda u: (u["status"] != "active", u["name"]))
    if not users:
        out.append("<div class=empty>Nobody yet. Add the first person with the button below.</div>")
    for u in users:
        ls = _last_seen(st, u["name"])
        age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(ls)).total_seconds() if ls else None
        dot = "on" if age is not None and age < 900 else "recent" if age is not None and age < 86400 else ""
        if u["status"] != "active":
            out.append(f"<div class='item off'><span class=dot></span><div class=grow><div class=t>{E(u['name'])}</div>"
                       f"<div class=sub>access removed</div></div></div>")
            continue
        lim = int(u.get("max_devices") or 0)
        dev = next((((Cache.exports.get(n) or {}).get("devices") or {}).get(u["name"]) for n in st.servers
                    if ((Cache.exports.get(n) or {}).get("devices") or {}).get(u["name"])), None)
        devtxt = (f" · {dev['connected']}/{lim} devices" + (f", {dev['refused']} refused" if dev.get("refused") else "")
                  if dev else (f" · up to {lim} devices" if lim else ""))
        tday = sum((mu["periods"].get("today") or {"users": {}})["users"].get(u["name"], [0, 0]))
        if tday:
            devtxt += f" · {usage_view.fbytes(tday)} today"
        out.append(f"<a class=item href='/user/{E(u['name'])}'><span class='dot {dot}'></span><div class=grow>"
                   f"<div class=t>{E(u['name'])}</div><div class=sub>{'last connected ' + _rel(ls) if ls else 'not connected yet'}{E(devtxt)}</div></div>"
                   f"<span class=chev>&rsaquo;</span></a>")
    out.append("</div>")

    reps = sorted((r for ex in Cache.exports.values() if ex for r in ex.get("reports", [])),
                  key=lambda r: r.get("received_at", ""), reverse=True)[:6]
    out.append("<h2>Tests from phones</h2><div class=list>")
    if not reps:
        out.append("<div class=empty>No tests yet. Send someone their test link after they connect.</div>")
    for r in reps:
        net = r.get("client_network") or {}
        opname = net.get("name") or "operator unknown"
        out.append(f"<div class='test {E(r.get('verdict', ''))}'><div><b>{E(r['user'])}</b> "
                   f"<span class=sub>{_rel(r['received_at'])} · {E(opname)}"
                   f"{' (AS' + str(net['asn']) + ')' if net.get('asn') else ''} · {E(r['transport'])}</span></div>"
                   f"<div class=nums><span><b>{_fmt(r['latency_ms'].get('median'), 'ms')}</b></span>"
                   f"<span>&darr; <b>{_fmt(r.get('download_mbps'), 'Mbit/s')}</b></span>"
                   f"<span>&uarr; <b>{_fmt(r.get('upload_mbps'), 'Mbit/s')}</b></span>"
                   f"<span><b>{_fmt(r['stability'].get('loss_pct'), '%')}</b> loss</span></div></div>")
    out.append("</div>")

    out.append(f"""<dialog id=add><form method=post action='/users'>{_csrf()}
<label for=nm>Add a family member</label>
<input id=nm name=name required autocomplete=off autocapitalize=none pattern='[a-z0-9][a-z0-9\\-]{{0,30}}' placeholder='e.g. mom'>
<p class=sub style='margin-top:8px'>A short nickname in small letters. Don't use full names.</p>
<div class=row><button type=button class=quiet onclick="this.closest('dialog').close()">Cancel</button>
<button data-busy='Adding…'>Add</button></div></form></dialog>""")
    dock = (f"<form method=post action='/refresh' style='flex:1;display:flex'>{_csrf()}"
            f"<button class=quiet style='flex:1' data-busy='Checking…'>Check now</button></form>"
            "<button onclick=\"document.getElementById('add').showModal();document.getElementById('nm').focus()\">"
            "Add person</button>")
    return "".join(out), dock


def view_user(st: State, name: str) -> str:
    u = st.user(name)
    if u["status"] != "active":
        raise StateError(f"{name} no longer has access")
    d = profiles.build(st, name)
    ios = (d / "1-instructions-ios-fa.txt").read_text()
    android = (d / "1-instructions-android-fa.txt").read_text()
    cfg = (d / "2-config-import.txt").read_text()
    test = (d / "3-test-link-fa.txt").read_text()
    ls = _last_seen(st, name)
    out = [f"<h1>{E(name)}</h1><p class=sub>{'Last connected ' + _rel(ls) if ls else 'Not connected yet'}</p>"]
    sub = render.subscription_url(st, name)
    if sub:
        out.append("<h2>Send this one message</h2><p class=sub>A short Persian note with their personal link. "
                   "The link opens a page with big buttons: install Hiddify (App Store / Google Play), add, test. "
                   "Settings update by themselves after that. Keep the link private.</p>")
        for i, (title, hint, text) in enumerate([
                ("Their message", "Note + personal link, iPhone and Android", profiles.message_sub_fa(sub))], 1):
            out.append(f"""<div class=step id=k{i}><span class=n data-n={i}></span><b>{title}</b>
<div class=preview dir=auto>{E(hint)}</div>
<div class=acts><button onclick="sh('k{i}')">Share</button><button class=quiet onclick="cp('k{i}')">Copy</button></div>
<textarea id=t-k{i} readonly>{E(text)}</textarea></div>""")
        out.append("<details><summary>Older way: copy and paste</summary>")
    out += ["<h2>Send these three messages, in order</h2>",
            "<p class=sub>Tap Share and pick WhatsApp or Telegram. Each message is marked done after you share it.</p>"]
    steps = [
        ("How to set up", "Persian instructions", None),
        ("The connection", "Send exactly as-is. They copy it into Hiddify.", cfg),
        ("The test link", "They tap it once while connected.", test),
    ]
    out.append(f"""<div class=step id=s1><span class=n data-n=1></span><b>{steps[0][0]}</b>
<div><div class=seg role=group aria-label='Phone type'>
<button type=button aria-pressed=true onclick="pick(this,'ios')">iPhone</button>
<button type=button aria-pressed=false onclick="pick(this,'android')">Android</button></div></div>
<div class=acts><button onclick="sh('s1')">Share</button><button class=quiet onclick="cp('s1')">Copy</button></div>
<textarea id=t-ios readonly>{E(ios)}</textarea><textarea id=t-android readonly>{E(android)}</textarea></div>""")
    for i, (title, hint, text) in enumerate(steps[1:], start=2):
        out.append(f"""<div class=step id=s{i}><span class=n data-n={i}></span><b>{title}</b>
<div class=preview dir=auto>{E(hint)}</div>
<div class=acts><button onclick="sh('s{i}')">Share</button><button class=quiet onclick="cp('s{i}')">Copy</button></div>
<textarea id=t-s{i} readonly>{E(text)}</textarea></div>""")
    if sub:
        out.append("</details>")
    svg = profiles.qr_svg(sub or cfg)
    if svg:
        out.append(f"<details><summary>Show QR code (setting up in person)</summary><div class=qr>"
                   f"<p class=sub>In Hiddify: + &rarr; Scan QR code.</p>{svg}</div></details>")
    awg = "".join(f"<a class='btn quiet' href='/user/{E(name)}/awg/{srv['index']}'>Backup file {srv['index']}</a> "
                  for srv in sorted(st.servers.values(), key=lambda s: s["index"]))
    out.append(f"<details><summary>If the connection stops working</summary><p class=sub>Send the backup file "
               f"(AmneziaWG). They open it and choose Hiddify.</p><div class=row>{awg}</div></details>")
    mu = _usage_merged()
    cells = "".join(f"<div><span class=k>{lbl}</span><b>{usage_view.fbytes(sum((mu['periods'].get(k) or {'users': {}})['users'].get(name, [0, 0])))}</b></div>"
                    for k, lbl in (("today", "Today"), ("this_week", "This week"), ("this_month", "This month")))
    days = sorted((mu["daily_user"].get(name) or {}).items())[-31:]
    out.append(f"<details><summary>Usage</summary><div class=tot>{cells}</div>"
               + usage_view._bars([(d, v[0], v[1]) for d, v in days]) + "</details>")
    lim = int(u.get("max_devices") or 0)
    dev = {}
    for n in st.servers:
        d = ((Cache.exports.get(n) or {}).get("devices") or {}).get(name)
        if d:
            dev = d
    now_txt = (f"{dev.get('connected', 0)} connected now" + (f", {dev['refused']} refused" if dev.get("refused") else "")) \
        if dev else "no data yet"
    opts = "".join(f"<option value={i}{' selected' if i == lim else ''}>{'No limit' if i == 0 else i}</option>"
                   for i in range(0, 11))
    out.append(f"""<details{' open' if lim else ''}><summary>Devices: {'no limit' if not lim else f'up to {lim}'}</summary>
<p class=sub>How many phones or computers may use {E(name)}'s connection at the same time ({E(now_txt)}).
Extra devices are refused until one disconnects. Phones on the same Wi-Fi count as one device.</p>
<form method=post action='/user/{E(name)}/limit'>{_csrf()}<div class=row>
<select name=devices style='font:inherit;padding:12px;border-radius:12px;border:1.5px solid var(--line);background:var(--paper);color:var(--ink)'>{opts}</select>
<button data-busy='Saving…'>Save</button></div></form></details>""")
    out.append(f"""<div class=danger-zone><b>Access</b>
<p class=sub>New link: use if their phone was lost or the message was forwarded. The old link stops working.</p>
<div class=row>
<form method=post action='/user/{E(name)}/rotate' onsubmit="return confirm('Make a new link for {E(name)}? The old one stops working right away.')">{_csrf()}<button class=quiet style='width:100%' data-busy='Making…'>Make new link</button></form>
<form method=post action='/user/{E(name)}/revoke' onsubmit="return confirm('Remove access for {E(name)}? Their connection stops right away.')">{_csrf()}<button class=danger style='width:100%' data-busy='Removing…'>Remove access</button></form>
</div></div>""")
    out.append("""<script>
let os='ios';
function pick(b,v){os=v;b.parentNode.querySelectorAll('button').forEach(x=>x.setAttribute('aria-pressed',x===b));}
function txt(id){return id==='s1'?document.getElementById('t-'+os).value:document.getElementById('t-'+id).value;}
function done(id){document.getElementById(id).classList.add('done');}
function cp(id){const v=txt(id);
 const ok=()=>{done(id);};
 if(navigator.clipboard){navigator.clipboard.writeText(v).then(ok,()=>{});}
 else{const t=document.createElement('textarea');t.value=v;document.body.appendChild(t);t.select();document.execCommand('copy');t.remove();ok();}}
function sh(id){const v=txt(id);
 if(navigator.share){navigator.share({text:v}).then(()=>done(id)).catch(()=>{});}else{cp(id);}}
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
                    body, dock = view_home(st)
                return self._send(200, _page("resilient-connect", body, flash, err, dock=dock))
            if parts == ["usage"]:
                with LOCK:
                    if Cache.at is None:
                        _collect(st, refresh=False)
                    reps = [r for ex in Cache.exports.values() if ex for r in ex.get("reports", [])]
                    body = usage_view.view(st, Cache.exports, Cache.errors, ops.monthly_cost(st), reps)
                return self._send(200, _page("Usage", body, flash, err, back=True))
            if parts == ["api", "live"]:
                payload = usage_view.live_payload(st, _live(st))
                return self._send(200, json.dumps(payload).encode(), "application/json",
                                  {"Cache-Control": "no-store"})
            if parts == ["report"]:
                with LOCK:
                    if Cache.at is None:
                        _collect(st, refresh=False)
                    return self._send(200, dashboard.render(st, Cache.exports, Cache.errors).encode())
            if len(parts) == 2 and parts[0] == "user":
                with LOCK:
                    body = view_user(st, parts[1])
                return self._send(200, _page(parts[1], body, flash, err, back=True))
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
            return self._redirect("/", "The page was out of date. Please try again.", error=True)
        parts = [p for p in urllib.parse.urlparse(self.path).path.split("/") if p]
        try:
            with LOCK:
                st = State.load()
                if parts == ["users"]:
                    name = form.get("name", [""])[0].strip().lower()
                    ops.add_user(st, name)
                    remote.push_all(st)
                    _collect(st, refresh=False)
                    return self._redirect(f"/user/{name}", f"{name} added. Now send the three messages.")
                if parts == ["refresh"]:
                    _collect(st, refresh=True)
                    return self._redirect("/", "Checked just now.")
                if len(parts) == 3 and parts[0] == "user" and parts[2] == "limit":
                    n = int(form.get("devices", ["0"])[0] or 0)
                    ops.set_device_limit(st, parts[1], n)
                    remote.push_all(st)
                    return self._redirect(f"/user/{parts[1]}",
                                          f"{parts[1]}: " + (f"up to {n} device(s) at once." if n else "no device limit."))
                if len(parts) == 3 and parts[0] == "user" and parts[2] in ("revoke", "rotate"):
                    name = parts[1]
                    if parts[2] == "revoke":
                        ops.revoke_user(st, name)
                        remote.push_all(st)
                        return self._redirect("/", f"Access removed for {name}.")
                    ops.rotate_user(st, name)
                    remote.push_all(st)
                    return self._redirect(f"/user/{name}", "New link made. Send messages 2 and 3 again.")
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
    global CSRF
    CSRF = _persistent_csrf(st)
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    print(f"vpnctl UI on http://{host}:{port} (allowed: {', '.join(allowed)})", flush=True)
    httpd.serve_forever()
