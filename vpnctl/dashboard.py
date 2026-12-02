"""Administrator dashboard: one self-contained HTML file, generated locally from data pulled
over SSH. No management web interface is exposed on any server."""
from __future__ import annotations

import datetime as dt
import html
import json
from pathlib import Path
from zoneinfo import ZoneInfo

from .ops import monthly_cost
from .state import State

E = html.escape


def _local(ts: str | None, tz: str) -> str:
    if not ts:
        return "never"
    try:
        return dt.datetime.fromisoformat(ts).astimezone(ZoneInfo(tz)).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return E(ts)


def _ago(ts: str | None) -> str:
    if not ts:
        return "never"
    try:
        d = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(ts)
    except ValueError:
        return "?"
    s = int(d.total_seconds())
    return f"{s // 60} min ago" if s < 3600 else f"{s // 3600} h ago" if s < 86400 else f"{s // 86400} d ago"


def _badge(v: str) -> str:
    col = {"OK": "#0b8043", "GOOD": "#0b8043", "WARN": "#e37400", "FAIR": "#e37400",
           "FAIL": "#c5221f", "POOR": "#c5221f", "FAILED": "#c5221f"}.get(v, "#666")
    return f'<span class=b style="background:{col}">{E(v)}</span>'


def _fmt(v, nd=1, unit=""):
    return "—" if v is None else f"{v:.{nd}f}{unit}" if isinstance(v, (int, float)) else E(str(v))


def render(st: State, exports: dict[str, dict | None], errors: dict[str, str]) -> str:
    tz = st.config["defaults"].get("timezone_reports", "Europe/Stockholm")
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    out = [f"<h1>resilient-connect</h1><p class=m>Generated {_local(now, tz)} ({E(tz)}) · "
           f"{len(st.servers)} servers · {len(st.active_users())} active users · "
           f"recurring cost <b>EUR {monthly_cost(st):.2f}/month</b></p>"]

    # ---------------- field tests (real devices) first: they are what matters
    reports = []
    for name, ex in exports.items():
        for r in (ex or {}).get("reports", []):
            reports.append(r)
    reports.sort(key=lambda r: r.get("received_at", ""), reverse=True)
    out.append("<h2>Field tests from real client devices</h2>"
               "<p class=m>Measured on the user's phone, through the tunnel. Operator (ASN) is looked up from the "
               "client's IP at submission time; the IP itself is not stored. These are the ONLY results that "
               "say anything about the target mobile network.</p>")
    if reports:
        out.append("<table><tr><th>Time</th><th>User</th><th>Server / method</th><th>Network (ASN)</th>"
                   "<th>User said</th><th>Latency</th><th>Down</th><th>Up</th><th>Loss</th><th>Device</th>"
                   "<th>Verdict</th></tr>")
        for r in reports[:100]:
            net = r.get("client_network") or {}
            netstr = f"{E(net.get('name', ''))} AS{net.get('asn')} {E(net.get('cc', ''))}" if net else "unknown"
            lat = r.get("latency_ms", {})
            out.append(
                f"<tr><td>{_local(r.get('received_at'), tz)}</td><td>{E(r.get('user', ''))}</td>"
                f"<td>{E(r.get('server', ''))} / {E(r.get('transport', ''))}</td><td>{netstr}</td>"
                f"<td>{E(r.get('network_type_user', ''))}</td>"
                f"<td>{_fmt(lat.get('median'), 0, ' ms')} (p95 {_fmt(lat.get('p95'), 0)})</td>"
                f"<td>{_fmt(r.get('download_mbps'), 1, ' Mb/s')}</td><td>{_fmt(r.get('upload_mbps'), 1, ' Mb/s')}</td>"
                f"<td>{_fmt(r.get('stability', {}).get('loss_pct'), 0, '%')}</td>"
                f"<td>{E(r.get('client', {}).get('os', ''))} {E(r.get('client', {}).get('browser', ''))}</td>"
                f"<td>{_badge(r.get('verdict', '?'))}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class=empty>No field reports yet. Real-world validation on the target network has "
                   "<b>not</b> happened until a report appears here.</p>")

    # ---------------- users
    out.append("<h2>Users</h2><table><tr><th>User</th><th>Status</th><th>Created</th>")
    names = sorted(st.servers)
    out += [f"<th>{E(n)} last seen</th>" for n in names]
    out.append("<th>Last field test</th></tr>")
    for u in sorted(st.users.values(), key=lambda u: (u["status"] != "active", u["name"])):
        out.append(f"<tr><td>{E(u['name'])}</td><td>{E(u['status'])}</td><td>{_local(u['created'], tz)}</td>")
        for n in names:
            act = ((exports.get(n) or {}).get("activity") or {}).get(u["name"], {})
            cells = [f"{p}: {_ago(v.get('last_seen'))}" for p, v in sorted(act.items())]
            out.append(f"<td>{'<br>'.join(cells) or 'never'}</td>")
        last = next((r for r in reports if r.get("user") == u["name"]), None)
        out.append(f"<td>{_badge(last['verdict']) + ' ' + _local(last['received_at'], tz) if last else '—'}</td></tr>")
    out.append("</table>")

    # ---------------- servers
    out.append("<h2>Servers (checks run in Europe)</h2>")
    for name in names:
        srv = st.servers[name]
        ex = exports.get(name)
        status = (ex or {}).get("status")
        head = (f"<h3>{E(name)} · {E(srv['host'])} · {E(srv.get('provider', ''))} {E(srv.get('location', ''))} · "
                f"EUR {srv.get('monthly_cost_eur', 0):.2f}/mo · "
                f"{_badge(status['overall']) if status else _badge('UNREACHABLE')}</h3>")
        out.append(head)
        if name in errors:
            out.append(f"<p class=err>Could not reach server: {E(errors[name])}</p>")
        if not status:
            continue
        hist = (ex.get("history") or [])[:288][::-1]
        ok_pct = round(100 * sum(h["overall"] != "FAIL" for h in hist) / len(hist), 1) if hist else None
        bars = "".join(f'<i style="background:{"#0b8043" if h["overall"] == "OK" else "#e37400" if h["overall"] == "WARN" else "#c5221f"}" '
                       f'title="{E(h["at"])} {E(h["overall"])}"></i>' for h in hist)
        out.append(f"<p class=m>Last check {_local(status['generated_at'], tz)} · availability (last 24 h): "
                   f"{_fmt(ok_pct, 1, '%')}</p><div class=spark>{bars}</div>")
        out.append("<table><tr><th>Check</th><th>Result</th><th>Detail</th><th>Scope</th></tr>")
        for c in status["checks"]:
            out.append(f"<tr><td>{E(c['id'])}</td><td>{_badge('OK' if c['ok'] else ('FAIL' if c['severity'] == 'critical' else 'WARN'))}</td>"
                       f"<td>{E(str(c.get('detail', '')))}</td><td>{E(c.get('scope', ''))}</td></tr>")
        out.append("</table>")

    css = ("body{font-family:system-ui;margin:1.5em auto;max-width:1200px;padding:0 1em;color:#222}"
           "table{border-collapse:collapse;width:100%;font-size:13px;margin-bottom:1em}"
           "td,th{border-bottom:1px solid #ddd;padding:5px;text-align:left;vertical-align:top}"
           ".b{color:#fff;padding:2px 7px;border-radius:9px;font-size:12px}.m{color:#666}"
           ".empty{background:#fff4e5;padding:1em;border-radius:8px}.err{color:#c5221f}"
           ".spark{display:flex;gap:1px;height:18px;margin-bottom:8px}.spark i{flex:1}")
    return f"<!doctype html><meta charset=utf-8><title>resilient-connect dashboard</title><style>{css}</style>" + "".join(out)


def write(st: State, exports: dict, errors: dict) -> Path:
    d = st.out_dir("dashboard")
    for name, ex in exports.items():
        if ex is not None:
            (d / f"{name}.json").write_text(json.dumps(ex))
    p = d / "index.html"
    p.write_text(render(st, exports, errors), encoding="utf-8")
    p.chmod(0o600)
    return p
