"""Criptografia poscuantica para pqcc.

Solo se usa cripto poscuantica donde el tamano importa en cadena:
firmas (ML-DSA, FIPS 204). Las direcciones usan SHA3-256 (FIPS 202,
resistente a Grover ~128 bits); PoW/txid/merkle siguen en SHA-256
doble porque son compromisos de hash, no de claves (ver README).
"""

import hashlib
import os

from pqcrypto.sign import ml_dsa_44, ml_dsa_65, ml_dsa_87

# Registro de algoritmos. El default es ML-DSA-65: el parametro mas
# pequeno de FIPS 204 que alcanza NIST Category 3 (~AES-256 cuantico).
# Se puede cambiar con la variable de entorno PQCC_ALGO.
ALGORITHMS = {
    "ml_dsa_44": ml_dsa_44,   # NIST Cat 2 - pk 1312 B, sig 2420 B
    "ml_dsa_65": ml_dsa_65,   # NIST Cat 3 - pk 1952 B, sig 3309 B (default)
    "ml_dsa_87": ml_dsa_87,   # NIST Cat 5 - pk 2592 B, sig 4627 B
}

ALGO_NAME = os.environ.get("PQCC_ALGO", "ml_dsa_65")
if ALGO_NAME not in ALGORITHMS:
    raise ValueError(f"PQCC_ALGO invalido: {ALGO_NAME}. Opciones: {list(ALGORITHMS)}")
ALGO = ALGORITHMS[ALGO_NAME]

ADDRESS_PREFIX = "pq"
# 32 bytes = 256 bits. Con truncamiento a 160 bits, Grover reduce la
# preimage a ~2^80; con 256 bits queda ~2^128, a la par de ML-DSA-65.
# Coste: +12 bytes por output, despreciable frente a ~5 KB de firma.
ADDRESS_HASH_BYTES = 32


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def keygen():
    """Devuelve (public_key, secret_key) en bytes."""
    return ALGO.keygen()


def sign(secret_key: bytes, digest: bytes) -> bytes:
    """Firma un digest de 32 bytes (sighash). Devuelve la firma en bytes."""
    return ALGO.sign(secret_key, digest)


def verify(public_key: bytes, digest: bytes, signature: bytes) -> bool:
    try:
        ALGO.verify(public_key, digest, signature)
        return True
    except Exception:
        return False


def address_from_pubkey(public_key: bytes) -> str:
    """Direccion = prefijo + SHA3-256(pubkey) completo (32 bytes).

    La pubkey NO va on-chain hasta que se gasta el output (igual que
    Bitcoin): on-chain solo vive el hash de 32 bytes por UTXO.
    """
    h = hashlib.sha3_256(public_key).digest()
    return ADDRESS_PREFIX + h.hex()


def pubkey_from_address_ok(address: str) -> bool:
    return (
        isinstance(address, str)
        and address.startswith(ADDRESS_PREFIX)
        and len(address) == len(ADDRESS_PREFIX) + ADDRESS_HASH_BYTES * 2
    )
