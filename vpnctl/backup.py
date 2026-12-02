"""Encrypted backup and restore of the administrator state (the only irreplaceable data).

Backups are tar.gz streams encrypted with `age` to one or more recipients (public keys).
The matching identity (private key) must be kept OFFLINE (password manager / USB stick),
never on the servers and never in git.
"""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

from .state import State, StateError, home


def _age() -> str:
    a = shutil.which("age")
    if not a:
        raise StateError("`age` is not installed (apt install age / brew install age)")
    return a


def create(st: State, dest_dir: Path, extra_recipients: list[str] | None = None, keep: int = 30) -> Path:
    rcpts = [r for r in [st.config["admin"].get("age_recipient", "").strip(), *(extra_recipients or [])] if r]
    if not rcpts:
        raise StateError("No backup recipient. Set one: vpnctl config set admin.age_recipient age1...")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for p in sorted(st.root.rglob("*")):
            rel = p.relative_to(st.root)
            if rel.parts and rel.parts[0] == "out" and len(rel.parts) > 1 and rel.parts[1] == "dashboard":
                continue  # regenerable
            tar.add(p, arcname=str(rel), recursive=False)
    dest_dir = Path(dest_dir).expanduser()
    dest_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    out = dest_dir / f"vpnctl-state-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.tar.gz.age"
    cmd = [_age()]
    for r in rcpts:
        cmd += ["-r", r]
    cmd += ["-o", str(out)]
    subprocess.run(cmd, input=buf.getvalue(), check=True)
    os.chmod(out, 0o600)
    old = sorted(dest_dir.glob("vpnctl-state-*.tar.gz.age"))[:-keep]
    for p in old:
        p.unlink()
    return out


def verify(path: Path, identity: Path) -> list[str]:
    r = subprocess.run([_age(), "-d", "-i", str(identity), str(path)], capture_output=True, check=True)
    with tarfile.open(fileobj=io.BytesIO(r.stdout), mode="r:gz") as tar:
        names = tar.getnames()
    for must in ("config.json", "servers.json", "users.json"):
        if must not in names:
            raise StateError(f"backup is missing {must}")
    return names


def restore(path: Path, identity: Path, target: Path | None = None, force: bool = False) -> Path:
    target = Path(target or home()).expanduser()
    if (target / "config.json").exists() and not force:
        raise StateError(f"{target} already has state; use --force (a copy is kept as {target}.pre-restore)")
    verify(path, identity)
    r = subprocess.run([_age(), "-d", "-i", str(identity), str(path)], capture_output=True, check=True)
    if target.exists() and force:
        bak = target.with_name(target.name + ".pre-restore")
        if bak.exists():
            shutil.rmtree(bak)
        target.rename(bak)
    target.mkdir(parents=True, mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(r.stdout), mode="r:gz") as tar:
        tar.extractall(target, filter="data")
    for p in [target, *target.rglob("*")]:
        os.chmod(p, 0o700 if p.is_dir() else 0o600)
    return target
