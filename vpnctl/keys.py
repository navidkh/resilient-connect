"""Key and secret generation. All secrets come from the OS CSPRNG."""
from __future__ import annotations

import base64
import secrets
import uuid

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def _x25519_pair() -> tuple[bytes, bytes]:
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return priv_raw, priv.public_key().public_bytes(**_RAW)


def reality_keypair() -> dict:
    """Xray REALITY keys: raw X25519, base64url without padding."""
    priv, pub = _x25519_pair()
    enc = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    return {"private_key": enc(priv), "public_key": enc(pub)}


def reality_public_from_private(private_key: str) -> str:
    pad = "=" * (-len(private_key) % 4)
    raw = base64.urlsafe_b64decode(private_key + pad)
    pub = X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes(**_RAW)
    return base64.urlsafe_b64encode(pub).decode().rstrip("=")


def wg_keypair() -> dict:
    """WireGuard/AmneziaWG keys: raw X25519, standard base64."""
    priv, pub = _x25519_pair()
    return {"private_key": base64.b64encode(priv).decode(), "public_key": base64.b64encode(pub).decode()}


def wg_public_from_private(private_key: str) -> str:
    raw = base64.b64decode(private_key)
    return base64.b64encode(X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes(**_RAW)).decode()


def wg_psk() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def new_uuid() -> str:
    return str(uuid.uuid4())


def short_id(nbytes: int = 4) -> str:
    return secrets.token_hex(nbytes)


def token(nbytes: int = 12) -> str:
    """URL-safe random token (diagnostic links etc.)."""
    return secrets.token_urlsafe(nbytes)


def xhttp_path() -> str:
    return "/" + secrets.token_hex(6)


def awg_obfuscation_params() -> dict:
    """AmneziaWG 2.0 obfuscation parameters (shared by server and its clients).

    Constraints (amneziawg-go v0.2.x / AWG 2.0):
      * S1 + 56 != S2  (init and response must not end up the same length)
      * H1..H4 are non-overlapping ranges, none may contain 1..4 (stock WG types)
      * Jc/Jmin/Jmax may differ between peers; we use a mobile-friendly profile.
    """
    r = secrets.SystemRandom()
    s1 = r.randint(15, 120)
    s2 = r.randint(15, 120)
    while s1 + 56 == s2 or s2 + 56 == s1:
        s2 = r.randint(15, 120)
    # four non-overlapping header ranges inside a large 32-bit space
    base = r.randint(100_000_000, 400_000_000)
    hs = []
    for i in range(4):
        start = base + i * 500_000_000 + r.randint(0, 100_000_000)
        hs.append(f"{start}-{start + r.randint(1_000, 50_000)}")
    jmin = r.randint(40, 64)
    return {
        "Jc": r.randint(3, 5),
        "Jmin": jmin,
        "Jmax": jmin + r.randint(40, 100),
        "S1": s1,
        "S2": s2,
        "S3": r.randint(8, 40),
        "S4": r.randint(4, 16),
        "H1": hs[0],
        "H2": hs[1],
        "H3": hs[2],
        "H4": hs[3],
        # CPS "signature" packet sent before the handshake: random-looking bytes.
        "I1": f"<r {r.randint(48, 128)}>",
    }
