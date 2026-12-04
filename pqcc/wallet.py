"""Billetera PQ: clave secreta ML-DSA y direccion asociada."""

import json
from pathlib import Path

from .crypto import address_from_pubkey, keygen, pubkey_from_address_ok


def new_wallet(path: str = "wallet.json"):
    public_key, secret_key = keygen()
    wallet = {
        "address": address_from_pubkey(public_key),
        "public_key": public_key.hex(),
        "secret_key": secret_key.hex(),
    }
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(wallet, indent=2))
    return wallet


def load_wallet(path: str = "wallet.json") -> dict:
    wallet = json.loads(Path(path).read_text())
    if address_from_pubkey(bytes.fromhex(wallet["public_key"])) != wallet["address"]:
        raise ValueError("la wallet esta corrupta: la direccion no coincide con la pubkey")
    return wallet


def ensure_wallet(path: str = "wallet.json") -> dict:
    p = Path(path)
    if p.exists():
        return load_wallet(path)
    return new_wallet(path)
