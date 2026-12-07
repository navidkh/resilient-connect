"""Usage page for the admin UI: live speed, server load, traffic per person and in total.

Only byte counts are shown (per person per day, totals per hour). Nothing about what people visit.
"""
from __future__ import annotations

import html
import json
import statistics

E = html.escape

PROTO_NAMES = {"reality-tcp": "Main", "reality-xhttp": "Backup", "hy2": "H2 (calls)",
               "cdn-xhttp": "CDN", "awg": "AmneziaWG"}
PERIODS = [("today", "Today"), ("this_week", "This week"), ("this_month", "This month"), ("last_30d", "30 days")]


def fbytes(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1000
    return ""


def fbps(n) -> str:
    n = float(n or 0)
    if n < 1000:
        return f"{n:.0f} bit/s"
    if n < 1_000_000:
        return f"{n / 1000:.0f} kbit/s"
    return f"{n / 1_000_000:.1f} Mbit/s"


def merge(exports: dict) -> dict:
    """Combine the usage blocks of all servers into one view."""
    out = {"periods": {}, "daily": {}, "daily_user": {}, "protocols": {}, "live_user": {}, "live_total": [0, 0],
           "servers": {}, "availability_7d": [], "availability_30d": [], "timezone": None}
    for name, ex in (exports or {}).items():
        u = (ex or {}).get("usage") or {}
        if not u or "periods" not in u:
            continue
        out["timezone"] = out["timezone"] or u.get("timezone")
        for p, v in u["periods"].items():
            dst = out["periods"].setdefault(p, {"users": {}, "total": [0, 0], "from": v["from"], "to": v["to"]})
            for user, b in v["users"].items():
                x = dst["users"].setdefault(user, [0, 0])
                x[0] += b["up"]
                x[1] += b["down"]
            dst["total"][0] += v["total"]["up"]
            dst["total"][1] += v["total"]["down"]
        for d in u.get("daily", []):
            x = out["daily"].setdefault(d["day"], [0, 0])
            x[0] += d["up"]
            x[1] += d["down"]
        for user, rows in (u.get("daily_user") or {}).items():
            for d in rows:
                x = out["daily_user"].setdefault(user, {}).setdefault(d["day"], [0, 0])
                x[0] += d["up"]
                x[1] += d["down"]
        for k, v in (u.get("protocols_30d") or {}).items():
            x = out["protocols"].setdefault(k, [0, 0])
            x[0] += v["up"]
            x[1] += v["down"]
        live = u.get("live") or {}
        for user, v in (live.get("user") or {}).items():
            x = out["live_user"].setdefault(user, [0, 0])
            x[0] += v["up_bps"]
            x[1] += v["down_bps"]
        t = live.get("total") or {}
        out["live_total"][0] += t.get("up_bps", 0)
        out["live_total"][1] += t.get("down_bps", 0)
        out["servers"][name] = {"system": live.get("system") or {}, "at": live.get("at"),
                                "system_24h": u.get("system_24h") or [], "peak_7d": u.get("peak_7d") or {}}
        for k in ("availability_7d", "availability_30d"):
            if u.get(k) is not None:
                out[k].append(u[k])
    return out


def _spark(points: list[float], h: int = 44, w: int = 300, cls: str = "s1") -> str:
    if len(points) < 2:
        return "<div class=empty>Collecting data… (fills in over the next hours)</div>"
    top = max(points) or 1
    step = w / (len(points) - 1)
    pts = " ".join(f"{i * step:.1f},{h - (v / top) * (h - 4) - 2:.1f}" for i, v in enumerate(points))
    return (f"<svg class='spark {cls}' viewBox='0 0 {w} {h}' preserveAspectRatio=none aria-hidden=true>"
            f"<polyline points='{pts}' fill=none stroke-width=2 vector-effect=non-scaling-stroke /></svg>")


def _bars(days: list[tuple[str, int, int]]) -> str:
    if not days:
        return "<div class=empty>No traffic recorded yet. Numbers appear after people use the connection.</div>"
    top = max(u + d for _, u, d in days) or 1
    w, h, gap = 300, 120, 2
    bw = (w - gap * (len(days) - 1)) / len(days)
    parts = []
    for i, (day, up, down) in enumerate(days):
        x = i * (bw + gap)
        hd, hu = down / top * (h - 6), up / top * (h - 6)
        parts.append(f"<g><title>{E(day)}: down {fbytes(down)}, up {fbytes(up)}</title>"
                     f"<rect class=bd x='{x:.1f}' y='{h - hd:.1f}' width='{bw:.1f}' height='{hd:.1f}' rx=1.5 />"
                     f"<rect class=bu x='{x:.1f}' y='{h - hd - hu:.1f}' width='{bw:.1f}' height='{hu:.1f}' rx=1.5 /></g>")
    return (f"<svg class=bars viewBox='0 0 {w} {h}' preserveAspectRatio=none role=img "
            f"aria-label='traffic per day, last {len(days)} days'>{''.join(parts)}</svg>"
            f"<div class=legend><span>{E(days[0][0][5:])}</span><span><i class=kd></i>download <i class=ku></i>upload</span>"
            f"<span>{E(days[-1][0][5:])}</span></div>")


def view(st, exports: dict, errors: dict, monthly_cost: float, reports: list) -> str:
    m = merge(exports)
    active = [u["name"] for u in st.active_users()]
    out = ["<h1>Usage</h1>",
           f"<p class=sub>Bytes only — nothing about what people open. Days start at midnight "
           f"{E(m['timezone'] or '')}.</p>"]
    for n, e in (errors or {}).items():
        out.append(f"<p class='sub bad'>{E(n)}: {E(e)}</p>")

    # ---- right now
    online = sum(1 for u in active if sum(m["live_user"].get(u, [0, 0])) > 2000)
    out.append(f"""<h2>Right now</h2><div class=now>
<div><span class=k>Download</span><b data-live=down>{fbps(m['live_total'][1])}</b></div>
<div><span class=k>Upload</span><b data-live=up>{fbps(m['live_total'][0])}</b></div>
<div><span class=k>Using it</span><b data-live=online>{online}</b><small> of {len(active)}</small></div></div>
<p class=sub data-live=at>Average of the last 15 seconds · updates while this page is open</p>""")

    # ---- servers
    for name, s in sorted(m["servers"].items()):
        sy = s["system"]
        srv = st.servers.get(name, {})
        up = sy.get("uptime_s")
        uptxt = f"{up // 86400} d {up % 86400 // 3600} h" if up else "—"
        cpu24 = [p["cpu"] for p in s["system_24h"]]
        net24 = [p["rx"] + p["tx"] for p in s["system_24h"]]
        peak = s["peak_7d"]
        out.append(f"""<section class=sheet><div class=name><b>{E(srv.get('location') or name)}</b>
<span class=sub>{E(name)} · {sy.get('cpus', '?')} CPU · {sy.get('mem_total_mb', '?')} MB RAM</span></div>
<div class=meters>
<div><span class=k>CPU</span><b data-sys='{E(name)}:cpu_pct'>{sy.get('cpu_pct', '—')}</b><small>%</small>{_meter(sy.get('cpu_pct'))}</div>
<div><span class=k>Memory</span><b data-sys='{E(name)}:mem_used_pct'>{sy.get('mem_used_pct', '—')}</b><small>%</small>{_meter(sy.get('mem_used_pct'))}</div>
<div><span class=k>Disk</span><b>{sy.get('disk_used_pct', '—')}</b><small>%</small>{_meter(sy.get('disk_used_pct'))}</div>
</div>
<p class=sub>Network now: in <b data-sys='{E(name)}:nic_rx_bps' data-f=bps>{fbps(sy.get('nic_rx_bps'))}</b> ·
out <b data-sys='{E(name)}:nic_tx_bps' data-f=bps>{fbps(sy.get('nic_tx_bps'))}</b> · load {', '.join(str(x) for x in sy.get('load', [])) or '—'} · up {uptxt}</p>
<div class=pair><div><span class=k>CPU, last 24 h</span>{_spark(cpu24, cls='s1')}</div>
<div><span class=k>Bandwidth, last 24 h</span>{_spark(net24, cls='s2')}</div></div>
<p class=sub>Busiest moment in 7 days: {fbps(max(peak.get('rx_bps') or 0, peak.get('tx_bps') or 0))}, CPU {peak.get('cpu_pct') or '—'}%.
{_headroom(peak, sy)}</p></section>""")

    # ---- totals by period
    seg = "".join(f"<button type=button aria-pressed={'true' if i == 2 else 'false'} onclick=\"per(this,'{k}')\">{lbl}</button>"
                  for i, (k, lbl) in enumerate(PERIODS))
    out.append(f"<h2>Traffic</h2><div class=seg role=group aria-label=Period>{seg}</div>")
    for i, (k, lbl) in enumerate(PERIODS):
        p = m["periods"].get(k) or {"users": {}, "total": [0, 0], "from": "", "to": ""}
        tot = sum(p["total"]) or 1
        rows = sorted(((u, v) for u, v in p["users"].items()), key=lambda kv: -sum(kv[1]))
        body = "".join(
            f"<div class=urow><a href='/user/{E(u)}'>{E(u)}</a><span class=bar><i style='width:{100 * sum(v) / tot:.1f}%'></i></span>"
            f"<span class=num>&darr; {fbytes(v[1])}</span><span class=num>&uarr; {fbytes(v[0])}</span>"
            f"<span class='num live' data-user='{E(u)}'>{fbps(sum(m['live_user'].get(u, [0, 0])))}</span></div>"
            for u, v in rows) or "<div class=empty>No traffic in this period.</div>"
        out.append(f"""<div class='period sheet' data-p='{k}'{'' if i == 2 else ' hidden'}>
<div class=tot><div><span class=k>Total {lbl.lower()}</span><b>{fbytes(sum(p['total']))}</b></div>
<div><span class=k>Download</span><b>{fbytes(p['total'][1])}</b></div><div><span class=k>Upload</span><b>{fbytes(p['total'][0])}</b></div></div>
<p class=sub>{E(p['from'])} – {E(p['to'])} · right column: speed now</p>{body}</div>""")

    days = sorted(m["daily"].items())[-31:]
    out.append("<h2>Every day, last 31 days</h2><div class=sheet>"
               + _bars([(d, v[0], v[1]) for d, v in days]) + "</div>")

    # ---- which connections are used
    ptot = sum(sum(v) for v in m["protocols"].values()) or 1
    prow = "".join(f"<div class=urow><span>{E(PROTO_NAMES.get(k, k))}</span><span class=bar><i style='width:{100 * sum(v) / ptot:.1f}%'></i></span>"
                   f"<span class=num>{100 * sum(v) / ptot:.0f}%</span><span class=num>{fbytes(sum(v))}</span></div>"
                   for k, v in sorted(m["protocols"].items(), key=lambda kv: -sum(kv[1]))) \
        or "<div class=empty>No data yet.</div>"
    out.append("<h2>Which connections carry the traffic (30 days)</h2>"
               "<p class=sub>If one suddenly drops to zero while others grow, it is probably being blocked.</p>"
               f"<div class=sheet>{prow}</div>")

    # ---- KPIs
    month = (m["periods"].get("this_month") or {"total": [0, 0], "users": {}})
    month_gb = sum(month["total"]) / 1e9
    users_month = len([u for u, v in month["users"].items() if sum(v) > 0])
    av7 = min(m["availability_7d"]) if m["availability_7d"] else None
    av30 = min(m["availability_30d"]) if m["availability_30d"] else None
    lat = [r["latency_ms"].get("median") for r in reports if (r.get("latency_ms") or {}).get("median")]
    loss = [r["stability"].get("loss_pct") for r in reports if (r.get("stability") or {}).get("loss_pct") is not None]
    kpis = [
        ("Working, 7 days", f"{av7:.1f}%" if av7 is not None else "—", "share of 5-minute checks OK"),
        ("Working, 30 days", f"{av30:.1f}%" if av30 is not None else "—", ""),
        ("Active people this month", f"{users_month} of {len(active)}", ""),
        ("Cost per month", f"€{monthly_cost:.2f}", f"€{monthly_cost / max(len(active), 1):.2f} per person"),
        ("Traffic this month", fbytes(sum(month["total"])), f"€{monthly_cost / month_gb:.2f} per GB" if month_gb >= 1 else ""),
        ("Phone tests, median delay", f"{statistics.median(lat):.0f} ms" if lat else "—", f"{len(lat)} tests"),
        ("Phone tests, median loss", f"{statistics.median(loss):.0f}%" if loss else "—", "under 3% is good for calls"),
    ]
    out.append("<h2>Key numbers</h2><div class=kpis>" + "".join(
        f"<div><span class=k>{E(a)}</span><b>{E(b)}</b><small>{E(c)}</small></div>" for a, b, c in kpis) + "</div>")

    out.append("""<script>
function per(b,k){b.parentNode.querySelectorAll('button').forEach(x=>x.setAttribute('aria-pressed',x===b));
 document.querySelectorAll('.period').forEach(p=>p.hidden=p.dataset.p!==k);}
function bps(n){n=+n||0;return n<1e3?n.toFixed(0)+' bit/s':n<1e6?(n/1e3).toFixed(0)+' kbit/s':(n/1e6).toFixed(1)+' Mbit/s';}
async function tick(){if(document.hidden)return;try{const r=await fetch('/api/live',{cache:'no-store'});if(!r.ok)return;
 const j=await r.json();const q=(s)=>document.querySelector(s);
 q('[data-live=down]').textContent=bps(j.total[1]);q('[data-live=up]').textContent=bps(j.total[0]);
 q('[data-live=online]').textContent=j.online;
 document.querySelectorAll('[data-user]').forEach(e=>{const v=j.user[e.dataset.user]||[0,0];e.textContent=bps(v[0]+v[1]);});
 document.querySelectorAll('[data-sys]').forEach(e=>{const [s,k]=e.dataset.sys.split(':');const v=((j.servers[s]||{})[k]);
  if(v!==undefined)e.textContent=e.dataset.f==='bps'?bps(v):v;});
 q('[data-live=at]').textContent='Updated '+new Date().toLocaleTimeString()+' · average of the last 15 seconds';}catch(e){}}
setInterval(tick,15000);
</script>""")
    return "".join(out)


def _meter(v) -> str:
    v = float(v or 0)
    cls = "hi" if v >= 85 else "mid" if v >= 60 else ""
    return f"<span class='m {cls}'><i style='width:{min(v, 100):.0f}%'></i></span>"


def _headroom(peak: dict, sy: dict) -> str:
    cpu = peak.get("cpu_pct") or sy.get("cpu_pct")
    if cpu is None:
        return ""
    if cpu >= 85:
        return "<b class=bad>The server is near its limit at busy times.</b>"
    if cpu >= 60:
        return "<span class=warn>Busy at peak times; fine for now.</span>"
    return "<span class=ok>Plenty of room.</span>"


def live_payload(st, lives: dict) -> dict:
    """Small JSON for the page's 15-second refresh."""
    user, total, servers = {}, [0, 0], {}
    for name, lv in lives.items():
        for u, v in (lv.get("user") or {}).items():
            x = user.setdefault(u, [0, 0])
            x[0] += v.get("up_bps", 0)
            x[1] += v.get("down_bps", 0)
        t = lv.get("total") or {}
        total[0] += t.get("up_bps", 0)
        total[1] += t.get("down_bps", 0)
        servers[name] = lv.get("system") or {}
    online = sum(1 for u in st.active_users() if sum(user.get(u["name"], [0, 0])) > 2000)
    return {"user": user, "total": total, "online": online, "servers": servers}


CSS = """
.now,.tot,.kpis,.meters,.pair{display:grid;gap:10px}
.now{grid-template-columns:repeat(3,1fr)}
.now>div,.kpis>div{background:var(--sheet);border:1px solid var(--line);border-radius:var(--r-lg);padding:14px}
.now b{font-size:22px;display:block;font-variant-numeric:tabular-nums;font-family:ui-rounded,-apple-system,system-ui,sans-serif}
.k{display:block;color:var(--soft);font-size:13px}
.sheet{background:var(--sheet);border:1px solid var(--line);border-radius:var(--r-lg);padding:16px;margin:12px 0}
.sheet .name{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.meters{grid-template-columns:repeat(3,1fr);margin-bottom:8px}
.meters b{font-size:20px;font-variant-numeric:tabular-nums}
.m{display:block;height:6px;border-radius:3px;background:var(--line);margin-top:6px;overflow:hidden}
.m i{display:block;height:100%;background:var(--turq)}.m.mid i{background:var(--saffron)}.m.hi i{background:var(--pome)}
.pair{grid-template-columns:1fr 1fr;margin:10px 0 6px}
.spark{width:100%;height:44px;display:block}.spark.s1 polyline{stroke:var(--lapis)}.spark.s2 polyline{stroke:var(--turq)}
.tot{grid-template-columns:1.4fr 1fr 1fr;margin-bottom:6px}.tot b{font-size:20px;font-variant-numeric:tabular-nums}
.urow{display:grid;grid-template-columns:minmax(70px,1fr) 1.2fr auto auto auto;gap:10px;align-items:center;padding:10px 0;border-top:1px solid var(--line);font-size:15px}
.urow a{font-weight:600;text-decoration:none}
.num{font-variant-numeric:tabular-nums;white-space:nowrap;color:var(--soft)}.num.live{color:var(--turq);min-width:72px;text-align:right}
.bar{height:8px;border-radius:4px;background:var(--line);overflow:hidden}.bar i{display:block;height:100%;background:var(--lapis)}
.bars{width:100%;height:120px;display:block}.bars .bd{fill:var(--lapis)}.bars .bu{fill:var(--turq)}
.legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin:0 3px 0 8px;vertical-align:baseline}
.legend .kd{background:var(--lapis)}.legend .ku{background:var(--turq)}
.kpis{grid-template-columns:1fr 1fr}.kpis b{display:block;font-size:20px;font-variant-numeric:tabular-nums}
.kpis small{color:var(--soft);font-size:13px}
@media (max-width:420px){.urow{grid-template-columns:minmax(60px,1fr) auto auto auto}.urow .bar{display:none}
 .meters{grid-template-columns:1fr 1fr 1fr}.pair{grid-template-columns:1fr}}
"""
