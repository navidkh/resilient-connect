"""vpnctl - administrator CLI for resilient-connect.

All secrets live in the state directory ($VPNCTL_HOME, default ~/.vpnctl), never in git.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import backup, dashboard, ops, profiles, remote, render
from .state import State, StateError

REALITY_CANDIDATES = ["www.microsoft.com", "www.apple.com", "dl.google.com", "www.samsung.com",
                      "www.nvidia.com", "www.amd.com", "www.cisco.com", "www.oracle.com",
                      "www.speedtest.net", "aws.amazon.com"]


def _set_path(d: dict, dotted: str, value):
    keys = dotted.split(".")
    for k in keys[:-1]:
        if k not in d or not isinstance(d[k], dict):
            raise StateError(f"unknown config key {dotted}")
        d = d[k]
    if keys[-1] not in d:
        raise StateError(f"unknown config key {dotted}")
    old = d[keys[-1]]
    if isinstance(old, bool):
        value = value.lower() in ("1", "true", "yes", "on")
    elif isinstance(old, int):
        value = int(value)
    elif isinstance(old, float):
        value = float(value)
    elif isinstance(old, list):
        value = [v.strip() for v in value.split(",") if v.strip()]
    d[keys[-1]] = value


def _push(st: State, args) -> None:
    if getattr(args, "no_push", False):
        print("Not pushed (--no-push). Run: vpnctl push")
        return
    done = remote.push_all(st)
    print(f"Applied on: {', '.join(done) or '(no bootstrapped servers)'}")


def cmd_init(args):
    st = State.init()
    print(f"Initialised state at {st.root} (mode 0700). Next:\n"
          f"  vpnctl config set admin.age_recipient age1...   # public key for encrypted backups\n"
          f"  vpnctl config set alerts.backend telegram ...   # optional alerts\n"
          f"  vpnctl server add s1 --host <IP> --provider ... --location ... --cost 4.5")


def cmd_config(args):
    st = State.load()
    if args.action == "show":
        redacted = json.loads(json.dumps(st.config))
        for k in ("telegram_bot_token", "webhook_url", "ntfy_url"):
            if redacted["alerts"].get(k):
                redacted["alerts"][k] = "***"
        print(json.dumps(redacted, indent=2))
    else:
        _set_path(st.config, args.key, args.value)
        st.save()
        print(f"{args.key} updated. Run `vpnctl push` to apply on servers.")


def cmd_server(args):
    st = State.load()
    if args.action == "add":
        s = ops.add_server(st, args.name, args.host, provider=args.provider, location=args.location,
                           monthly_cost_eur=args.cost, ssh_port=args.ssh_port, sni=args.sni,
                           ssh_user=args.ssh_user)
        print(f"Added server {s['name']} ({s['host']}), AWG udp/{s['awg']['port']}, REALITY sni={s['xray']['reality']['sni']}.\n"
              f"Deploy with: vpnctl deploy {s['name']}")
    elif args.action == "list":
        for s in sorted(st.servers.values(), key=lambda s: s["index"]):
            print(f"{s['name']:8} {s['host']:16} {s['provider']:10} {s['location']:12} "
                  f"EUR {s['monthly_cost_eur']:.2f}  bootstrapped={s['bootstrapped']}  ssh={s['ssh_user']}")
        print(f"Total recurring: EUR {ops.monthly_cost(st):.2f}/month")
    elif args.action == "replace":
        ops.set_server_host(st, args.name, args.host)
        print(f"{args.name} now points to {args.host}. Run: vpnctl deploy {args.name}; then re-send profiles "
              f"(vpnctl user profile <name>) - the IP is part of every client config.")
    elif args.action == "rotate-keys":
        ops.rotate_server_keys(st, args.name)
        print("Keys rotated. Run `vpnctl push`, then re-send all user profiles.")
    elif args.action == "remove":
        ops.remove_server(st, args.name)
        print(f"Removed {args.name} from state (the VPS itself is untouched - cancel it at the provider).")
    elif args.action == "set-sni":
        cmd_set_sni(args)
    elif args.action == "set-cdn":
        host = None if args.hostname in ("off", "none") else args.hostname
        srv = ops.set_cdn(st, args.name, host, args.port)
        if host:
            print(f"CDN route for {args.name}: {host} -> {srv['host']}:{args.port}\n"
                  f"In Cloudflare: DNS record A {host} -> {srv['host']} (Proxied, orange cloud); "
                  f"SSL/TLS mode 'Full'.\nThen: vpnctl push, and re-send message 2 to users (adds S{srv['index']}-CDN).")
        else:
            print("CDN route disabled. Run: vpnctl push")
    elif args.action == "set-hy2-domain":
        dom = None if args.domain in ("off", "none") else args.domain
        ops.set_hy2_domain(st, args.name, dom)
        if dom:
            print(f"Hysteria2 for {args.name} will use a Let's Encrypt certificate for {dom}.\n"
                  "No DNS record is needed for this name. Needs a Cloudflare API token on the server in "
                  "/etc/vpn-acme/cloudflare.token (see docs/CDN.md). Then: vpnctl push; in Hiddify tap refresh.")
        else:
            print("Hysteria2 back to its self-signed certificate. Run: vpnctl push")
    elif args.action == "render":
        d = st.out_dir("servers", args.name)
        for fname, data in remote.generated_files(st, args.name).items():
            (d / fname).write_bytes(data)
            (d / fname).chmod(0o600)
        print(f"Rendered to {d}")


def cmd_deploy(args):
    st = State.load()
    names = [args.name] if args.name != "all" else sorted(st.servers)
    for n in names:
        remote.deploy(st, n, args.step)


def cmd_push(args):
    _push(State.load(), args)


def cmd_user(args):
    st = State.load()
    if args.action == "add":
        u = ops.add_user(st, args.name, args.note or "")
        _push(st, args)
        d = profiles.build(st, u["name"])
        print(f"User {u['name']} created. Onboarding package: {d}\n  open {d / 'onboarding.html'}")
    elif args.action == "revoke":
        ops.revoke_user(st, args.name)
        _push(st, args)
        print(f"User {args.name} revoked on all applied servers. Their configs no longer work.")
    elif args.action == "rotate":
        ops.rotate_user(st, args.name)
        _push(st, args)
        d = profiles.build(st, args.name)
        print(f"New credentials issued; old ones are dead. Re-send: {d / 'onboarding.html'}")
    elif args.action == "profile":
        d = profiles.build(st, args.name)
        print(f"Onboarding package: {d}")
    elif args.action == "limit":
        ops.set_device_limit(st, args.name, args.devices)
        _push(st, args)
        print(f"{args.name}: " + (f"at most {args.devices} device(s) at the same time" if args.devices else "unlimited devices"))
    elif args.action == "beta":
        u = st.user(args.name)
        u["beta"] = args.state == "on"
        st.save()
        _push(st, args)
        print(f"{args.name}: test configs {'on' if u['beta'] else 'off'}"
              + (" (Hiddify: tap the refresh button on the profile)" if u["beta"] else ""))
    elif args.action == "list":
        for u in sorted(st.users.values(), key=lambda u: u["created"]):
            lim = u.get("max_devices") or 0
            print(f"{u['name']:12} {u['status']:8} devices={'unlimited' if not lim else lim:<9} created {u['created']}  {u.get('note', '')}")
    elif args.action == "links":
        for remark, link in render.vless_links(st, args.name):
            print(link)


def _collect(st: State, refresh: bool):
    exports, errors = {}, {}
    for n, s in st.servers.items():
        if not s.get("bootstrapped"):
            exports[n] = None
            errors[n] = "not deployed yet"
            continue
        try:
            exports[n] = remote.run_check(st, n) if refresh else remote.export(st, n)
        except Exception as e:  # keep going if one server is down
            exports[n] = None
            errors[n] = str(e).splitlines()[0][:200]
    return exports, errors


def cmd_status(args):
    st = State.load()
    exports, errors = _collect(st, args.refresh)
    for n, ex in exports.items():
        status = (ex or {}).get("status")
        if not status:
            print(f"{n}: UNREACHABLE {errors.get(n, '')}")
            continue
        failed = [c["id"] for c in status["checks"] if not c["ok"]]
        print(f"{n}: {status['overall']} at {status['generated_at']}" + (f"  failed: {', '.join(failed)}" if failed else ""))
    reps = sorted((r for ex in exports.values() if ex for r in ex.get("reports", [])),
                  key=lambda r: r["received_at"], reverse=True)[:5]
    print("Latest field tests (real devices):" if reps else "No field tests from real devices yet.")
    for r in reps:
        net = r.get("client_network") or {}
        print(f"  {r['received_at']} {r['user']} {r['server']}/{r['transport']} {r['verdict']} "
              f"lat={r['latency_ms'].get('median')} down={r.get('download_mbps')} net=AS{net.get('asn', '?')} {net.get('name', '')}")
    if args.json:
        print(json.dumps(exports))
    return 1 if any(((ex or {}).get("status") or {}).get("overall") != "OK" for ex in exports.values()) else 0


def cmd_dashboard(args):
    st = State.load()
    exports, errors = _collect(st, args.refresh)
    p = dashboard.write(st, exports, errors)
    print(f"Dashboard: {p}")


def cmd_backup(args):
    st = State.load()
    if args.action == "create":
        p = backup.create(st, Path(args.dest))
        print(f"Encrypted backup: {p}")
    elif args.action == "verify":
        names = backup.verify(Path(args.file), Path(args.identity))
        print(f"OK: {len(names)} entries")


def cmd_restore(args):
    p = backup.restore(Path(args.file), Path(args.identity), force=args.force)
    print(f"Restored state into {p}. Re-deploy servers with: vpnctl deploy all")


def cmd_reality_scan(args):
    st = State.load()
    res = remote.reality_scan(st, args.name, args.domains or REALITY_CANDIDATES)
    res.sort(key=lambda r: (not r["ok"], r["elapsed_ms"] or 99999))
    for r in res:
        print(f"{'OK ' if r['ok'] else 'NO '} {r['domain']:24} {r['elapsed_ms']} ms  tls1.3={r['tls13']} x25519={r['x25519']}")
    print("Pick a fast OK domain; set it with: vpnctl server set-sni <name> <domain>")


def cmd_set_sni(args):
    st = State.load()
    srv = st.server(args.name)
    srv["xray"]["reality"]["sni"] = args.domain
    srv["xray"]["reality"]["target"] = f"{args.domain}:443"
    st.save()
    print("Updated. Run `vpnctl push` and re-send user profiles (SNI is part of the client config).")


def cmd_ui(args):
    from . import webui
    webui.serve(port=args.port)


def cmd_cost(args):
    st = State.load()
    for s in sorted(st.servers.values(), key=lambda s: s["index"]):
        print(f"{s['name']:8} {s['provider']:12} {s['location']:14} EUR {s['monthly_cost_eur']:.2f}")
    total = ops.monthly_cost(st)
    print(f"TOTAL recurring: EUR {total:.2f}/month (budget EUR 20.00) {'OK' if total <= 20 else 'OVER BUDGET'}")
    return 0 if total <= 20 else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="vpnctl", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)

    c = sub.add_parser("config")
    csub = c.add_subparsers(dest="action", required=True)
    csub.add_parser("show")
    cs = csub.add_parser("set")
    cs.add_argument("key")
    cs.add_argument("value")
    c.set_defaults(fn=cmd_config)

    s = sub.add_parser("server")
    ssub = s.add_subparsers(dest="action", required=True)
    sa = ssub.add_parser("add")
    sa.add_argument("name")
    sa.add_argument("--host", required=True)
    sa.add_argument("--provider", default="")
    sa.add_argument("--location", default="")
    sa.add_argument("--cost", type=float, default=0.0, help="monthly EUR incl. VAT")
    sa.add_argument("--ssh-port", type=int, default=22)
    sa.add_argument("--ssh-user", default="root",
                    help="initial login user from the provider (root, or e.g. 'ubuntu' with sudo)")
    sa.add_argument("--sni", default=None)
    ssub.add_parser("list")
    for a in ("rotate-keys", "remove", "render"):
        x = ssub.add_parser(a)
        x.add_argument("name")
    sr = ssub.add_parser("replace")
    sr.add_argument("name")
    sr.add_argument("--host", required=True)
    sc = ssub.add_parser("set-cdn", help="route through Cloudflare (keeps working if the IP is blocked)")
    sc.add_argument("name")
    sc.add_argument("hostname", help="Cloudflare-proxied hostname, or 'off'")
    sc.add_argument("--port", type=int, default=2053)
    sh = ssub.add_parser("set-hy2-domain", help="real certificate for Hysteria2 (removes the 'insecure' label)")
    sh.add_argument("name")
    sh.add_argument("domain", help="e.g. h2.example.com, or 'off'")
    sn = ssub.add_parser("set-sni")
    sn.add_argument("name")
    sn.add_argument("domain")
    s.set_defaults(fn=cmd_server)

    d = sub.add_parser("deploy")
    d.add_argument("name", help="server name or 'all'")
    d.add_argument("--step", choices=["all", "bootstrap", "xray", "awg", "firewall", "agent", "apply", "selftest"])
    d.set_defaults(fn=cmd_deploy)
    sub.add_parser("push").set_defaults(fn=cmd_push)

    u = sub.add_parser("user")
    usub = u.add_subparsers(dest="action", required=True)
    ua = usub.add_parser("add")
    ua.add_argument("name")
    ua.add_argument("--note", default="")
    ua.add_argument("--no-push", action="store_true")
    for a in ("revoke", "rotate"):
        x = usub.add_parser(a)
        x.add_argument("name")
        x.add_argument("--no-push", action="store_true")
    for a in ("profile", "links"):
        usub.add_parser(a).add_argument("name")
    ul = usub.add_parser("limit", help="max devices at the same time (0 = unlimited)")
    ul.add_argument("name")
    ul.add_argument("devices", type=int)
    ul.add_argument("--no-push", action="store_true")
    ub = usub.add_parser("beta", help="extra experimental configs for this person only (e.g. your own phone)")
    ub.add_argument("name")
    ub.add_argument("state", choices=["on", "off"])
    ub.add_argument("--no-push", action="store_true")
    usub.add_parser("list")
    u.set_defaults(fn=cmd_user)

    st = sub.add_parser("status")
    st.add_argument("--refresh", action="store_true", help="run checks now instead of reading the last result")
    st.add_argument("--json", action="store_true")
    st.set_defaults(fn=cmd_status)
    db = sub.add_parser("dashboard")
    db.add_argument("--refresh", action="store_true")
    db.set_defaults(fn=cmd_dashboard)

    b = sub.add_parser("backup")
    bsub = b.add_subparsers(dest="action", required=True)
    bc = bsub.add_parser("create")
    bc.add_argument("--dest", default="~/vpn-backups")
    bv = bsub.add_parser("verify")
    bv.add_argument("file")
    bv.add_argument("--identity", required=True)
    b.set_defaults(fn=cmd_backup)
    r = sub.add_parser("restore")
    r.add_argument("file")
    r.add_argument("--identity", required=True)
    r.add_argument("--force", action="store_true")
    r.set_defaults(fn=cmd_restore)

    rs = sub.add_parser("reality-scan")
    rs.add_argument("name")
    rs.add_argument("domains", nargs="*")
    rs.set_defaults(fn=cmd_reality_scan)
    sub.add_parser("cost").set_defaults(fn=cmd_cost)
    ui = sub.add_parser("ui", help="admin web UI on 127.0.0.1 (publish with tailscale serve)")
    ui.add_argument("--port", type=int, default=8787)
    ui.set_defaults(fn=cmd_ui)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args) or 0
    except StateError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
