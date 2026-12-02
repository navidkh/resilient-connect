"""SSH transport to the servers. Uses the system OpenSSH client; host keys are pinned
trust-on-first-use in <state>/known_hosts."""
from __future__ import annotations

import io
import json
import shlex
import subprocess
import tarfile
from pathlib import Path

from . import render
from .state import State, StateError

REPO_SERVER_DIR = Path(__file__).resolve().parent.parent / "server"
REMOTE_DIR = "/opt/vpn-deploy"


def _ssh_base(st: State, srv: dict) -> list[str]:
    key = Path(st.config["admin"]["ssh_private_key_file"]).expanduser()
    return ["ssh", "-i", str(key), "-p", str(srv["ssh_port"]),
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={st.root / 'known_hosts'}",
            "-o", "ServerAliveInterval=15",
            f"{srv['ssh_user']}@{srv['host']}"]


def ssh(st: State, srv: dict, command: str, *, stdin: bytes | None = None, check=True,
        timeout: int = 1800, capture=True) -> subprocess.CompletedProcess:
    sudo = "" if srv["ssh_user"] == "root" else "sudo -n "
    cmd = _ssh_base(st, srv) + [sudo + command]
    r = subprocess.run(cmd, input=stdin, capture_output=capture, timeout=timeout)
    if check and r.returncode != 0:
        err = (r.stderr or b"").decode(errors="replace")[-2000:] if capture else ""
        raise StateError(f"[{srv['name']}] remote command failed (rc={r.returncode}): {command}\n{err}")
    return r


def generated_files(st: State, server: str) -> dict[str, bytes]:
    pub = Path(st.config["admin"]["ssh_public_key_file"]).expanduser()
    if not pub.exists():
        raise StateError(f"SSH public key not found: {pub}")
    files = {
        "xray.json": json.dumps(render.xray_server_config(st, server), indent=2).encode(),
        "awg0.conf": render.awg_server_conf(st, server).encode(),
        "agent.json": json.dumps(render.agent_config(st, server), indent=2).encode(),
        "server.env": render.server_env(st, server).encode(),
        "authorized_keys": pub.read_bytes(),
    }
    rcpt = st.config["admin"].get("age_recipient", "").strip()
    if rcpt:
        files["backup_recipient"] = (rcpt + "\n").encode()
    return files


def build_bundle(st: State, server: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for p in sorted(REPO_SERVER_DIR.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                tar.add(p, arcname=str(p.relative_to(REPO_SERVER_DIR)))
        for name, data in generated_files(st, server).items():
            ti = tarfile.TarInfo(f"generated/{name}")
            ti.size = len(data)
            ti.mode = 0o600
            tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def upload_bundle(st: State, srv: dict) -> None:
    bundle = build_bundle(st, srv["name"])
    script = (f"rm -rf {REMOTE_DIR}.new && install -d -m 700 {REMOTE_DIR}.new && "
              f"tar xzf - -C {REMOTE_DIR}.new && rm -rf {REMOTE_DIR}.old && "
              f"( [ ! -d {REMOTE_DIR} ] || mv {REMOTE_DIR} {REMOTE_DIR}.old ) && "
              f"mv {REMOTE_DIR}.new {REMOTE_DIR} && rm -rf {REMOTE_DIR}.old")
    ssh(st, srv, "bash -c " + shlex.quote(script), stdin=bundle)


def deploy(st: State, name: str, step: str | None = None) -> None:
    srv = st.server(name)
    upload_bundle(st, srv)
    action = step or ("apply" if srv.get("bootstrapped") else "all")
    print(f"[{name}] running install.sh {action} on {srv['host']} (as {srv['ssh_user']}) ...", flush=True)
    ssh(st, srv, f"{REMOTE_DIR}/install.sh {action}", capture=False)
    if action == "all":
        srv["bootstrapped"] = True
        srv["ssh_user"] = st.config["admin"]["admin_user"]  # root login is now disabled
        st.save()


def push_all(st: State) -> list[str]:
    """Re-render and apply config on every bootstrapped server (after user changes)."""
    done = []
    for name, srv in st.servers.items():
        if not srv.get("bootstrapped"):
            print(f"[{name}] not bootstrapped yet - skipped (run: vpnctl deploy {name})")
            continue
        deploy(st, name, "apply")
        done.append(name)
    return done


def export(st: State, name: str) -> dict:
    srv = st.server(name)
    r = ssh(st, srv, "python3 /opt/vpn-agent/vpn_agent.py export", timeout=120)
    return json.loads(r.stdout)


def run_check(st: State, name: str) -> dict:
    srv = st.server(name)
    ssh(st, srv, "python3 /opt/vpn-agent/vpn_agent.py check", check=False, timeout=300)
    return export(st, name)


def reality_scan(st: State, name: str, candidates: list[str]) -> list[dict]:
    """Ask the server which REALITY camouflage targets are fast + TLS1.3/h2 capable from there."""
    srv = st.server(name)
    results = []
    for dom in candidates:
        inner = (f"s=$(date +%s%N); timeout 12 /usr/local/bin/xray tls ping {shlex.quote(dom)} 2>&1 | head -40; "
                 f"echo ELAPSED_MS=$(( ($(date +%s%N)-s)/1000000 ))")
        r = ssh(st, srv, "bash -c " + shlex.quote(inner), check=False, timeout=60)
        out = (r.stdout or b"").decode(errors="replace")
        with_sni = out.split("Pinging with SNI", 1)[-1] if "Pinging with SNI" in out else ""
        ms = next((int(l.split("=")[1]) for l in out.splitlines() if l.startswith("ELAPSED_MS=")), None)
        results.append({
            "domain": dom,
            "ok": "Handshake succeeded" in with_sni and "TLS 1.3" in with_sni,
            "tls13": "TLS 1.3" in with_sni,
            "x25519": "X25519" in with_sni,
            "elapsed_ms": ms,
        })
    return results
