"""Administrator-side state: the single source of truth for servers and users.

Lives OUTSIDE the git repository (default ~/.vpnctl, override with VPNCTL_HOME).
Every file is written atomically with mode 0600 inside a 0700 directory.
Nothing here may ever be committed: it contains private keys and credentials.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
DIAG_IP = "203.0.113.10"  # TEST-NET-3: never routed on the internet; captured inside the tunnel


class StateError(Exception):
    pass


def now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def home() -> Path:
    return Path(os.environ.get("VPNCTL_HOME", Path.home() / ".vpnctl")).expanduser()


def _atomic_write(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


DEFAULT_CONFIG = {
    "version": 1,
    "admin": {
        "ssh_public_key_file": "~/.ssh/id_ed25519.pub",
        "ssh_private_key_file": "~/.ssh/id_ed25519",
        "admin_user": "ops",
        # age recipient (public key) used for encrypted backups; identity stays offline.
        "age_recipient": "",
    },
    "defaults": {
        "xray_version": "v26.11.9",
        "reality_sni": "www.microsoft.com",
        "awg_port": 0,           # 0 = random high UDP port per server
        "awg_mtu": 1280,
        "client_dns": ["1.1.1.1", "9.9.9.9"],
        "timezone_reports": "Europe/Stockholm",
    },
    "alerts": {
        # one of: none | telegram | ntfy | webhook
        "backend": "none",
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "ntfy_url": "",
        "webhook_url": "",
        "daily_report_hour_utc": 6,
    },
    "ui": {
        # Tailscale login(s) allowed to use the admin web UI (`vpnctl ui`), e.g. "you@example.com"
        "allowed_logins": [],
        # days in usage summaries and reports start at midnight in this time zone
        "timezone": "Europe/Stockholm",
    },
    "privacy": {
        # Look up the network operator (ASN) of a client's IP when it submits a diagnostic
        # report over AmneziaWG. Only ASN number/name are stored; the IP is discarded.
        "asn_lookup": True,
    },
}


def _merge_defaults(cfg: dict, defaults: dict) -> None:
    for k, v in defaults.items():
        if k not in cfg:
            cfg[k] = json.loads(json.dumps(v))
        elif isinstance(v, dict) and isinstance(cfg[k], dict):
            _merge_defaults(cfg[k], v)


@dataclass
class State:
    root: Path
    config: dict = field(default_factory=dict)
    servers: dict = field(default_factory=dict)  # name -> server dict
    users: dict = field(default_factory=dict)    # name -> user dict

    # ---------- persistence ----------
    @classmethod
    def load(cls, root: Path | None = None) -> "State":
        root = root or home()
        if not (root / "config.json").exists():
            raise StateError(f"No state at {root}. Run: vpnctl init")
        st = cls(root=root)
        st.config = json.loads((root / "config.json").read_text())
        _merge_defaults(st.config, DEFAULT_CONFIG)  # new settings appear in older state files
        st.servers = json.loads((root / "servers.json").read_text()) if (root / "servers.json").exists() else {}
        st.users = json.loads((root / "users.json").read_text()) if (root / "users.json").exists() else {}
        if st._migrate():
            st.save()
        return st

    def _migrate(self) -> bool:
        """Add secrets introduced by newer versions (Hysteria2, subscription links)."""
        from . import keys
        changed = False
        for srv in self.servers.values():
            if "hy2" not in srv:
                srv["hy2"] = {"port": 443, "obfs": keys.token(16)}
                changed = True
        for u in self.users.values():
            for k in ("hy2_auth", "sub_token"):
                if k not in u:
                    u[k] = keys.token(18)
                    changed = True
        return changed

    @classmethod
    def init(cls, root: Path | None = None) -> "State":
        root = root or home()
        if (root / "config.json").exists():
            raise StateError(f"State already exists at {root}")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(root, 0o700)
        st = cls(root=root, config=json.loads(json.dumps(DEFAULT_CONFIG)))
        st.save()
        return st

    def save(self) -> None:
        _atomic_write(self.root / "config.json", json.dumps(self.config, indent=2) + "\n")
        _atomic_write(self.root / "servers.json", json.dumps(self.servers, indent=2) + "\n")
        _atomic_write(self.root / "users.json", json.dumps(self.users, indent=2) + "\n")
        self._audit_permissions()

    def _audit_permissions(self) -> None:
        for p in [self.root, *self.root.glob("*.json")]:
            mode = p.stat().st_mode & 0o777
            want = 0o700 if p.is_dir() else 0o600
            if mode != want:
                os.chmod(p, want)

    def out_dir(self, *parts: str) -> Path:
        p = self.root.joinpath("out", *parts)
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
        q = p
        while q != self.root:
            os.chmod(q, 0o700)
            q = q.parent
        return p

    # ---------- helpers ----------
    def active_users(self) -> list[dict]:
        return [u for u in self.users.values() if u.get("status") == "active"]

    def server(self, name: str) -> dict:
        if name not in self.servers:
            raise StateError(f"Unknown server '{name}'. Known: {', '.join(self.servers) or '(none)'}")
        return self.servers[name]

    def user(self, name: str) -> dict:
        if name not in self.users:
            raise StateError(f"Unknown user '{name}'")
        return self.users[name]


def check_name(name: str) -> str:
    if not NAME_RE.match(name):
        raise StateError("Names must be lowercase letters, digits or '-', max 31 chars (no personal data, e.g. 'mom', 'u07')")
    return name
