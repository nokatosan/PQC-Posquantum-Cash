"""Codec binario canonico: el UNICO formato de consenso de pqcc.

Regla de oro: txid, sighash, merkle_root, block_hash y PoW se calculan
EXCLUSIVAMENTE sobre los bytes producidos por este modulo. El JSON
solo existe como volcado de depuracion opcional (`node.py dump`),
nunca como formato de consenso.

Formato (todo little/big-endian fijo, sin ambiguedad):

  varint: Bitcoin CompactSize (<=0xFC: 1 byte; 0xFD+u16; 0xFE+u32; 0xFF+u64)

  TX = txbody || witness
    txbody =
      vin_count varint
      vin * { prev_txid[32] | vout u32 }
      vout_count varint
      vout * { address[32] | value u64 }
      data_len varint | data bytes
    witness (una entrada por vin, en el mismo orden):
      pk_len u16 | pubkey bytes | sig_len u32 | sig bytes
    (coinbase: pk_len=sig_len=0)

  txid   = SHA256d(txbody)          # el witness NO entra al txid (como segwit)
  sighash= SHA256(txbody)           # todas las inputs firman este digest

  BLOCK =
    header: index u32 | timestamp u64 | prev_hash[32] | merkle_root[32]
            | nonce u64 | bits u32                      (88 bytes)
    tx_count varint | tx * TX

  `bits` es el "compact" estilo Bitcoin (nBits):
    target = mantissa * 256^(size-3)   (size = bits >> 24)
  PoW valido sii  SHA256d(header) interpretado BE <= target.

  block_hash = SHA256d(header)

Persistencia (chain.bin / mempool.bin): cada registro es
  u32 length | payload   (payload = serialize_block / serialize_tx)
append-only: cargar = leer secuencialmente y parsear.
"""

import struct

from .crypto import sha256d

# ---------- varint (CompactSize) ----------

def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def decode_varint(buf: bytes, pos: int):
    b = buf[pos]
    if b < 0xFD:
        return b, pos + 1
    if b == 0xFD:
        return struct.unpack_from("<H", buf, pos + 1)[0], pos + 3
    if b == 0xFE:
        return struct.unpack_from("<I", buf, pos + 1)[0], pos + 5
    return struct.unpack_from("<Q", buf, pos + 1)[0], pos + 9


# ---------- helpers ----------

def _addr_bytes(address: str) -> bytes:
    return bytes.fromhex(address[2:])  # sin prefijo "pq"


def _addr_str(raw: bytes) -> str:
    return "pq" + raw.hex()


# ---------- TX ----------

def tx_body(tx: dict) -> bytes:
    """Serializacion canonica SIN witness. Es lo que se hashea."""
    b = bytearray()
    b += encode_varint(len(tx["inputs"]))
    for i in tx["inputs"]:
        b += bytes.fromhex(i["txid"]) + struct.pack(">I", i["vout"])
    b += encode_varint(len(tx["outputs"]))
    for o in tx["outputs"]:
        b += _addr_bytes(o["address"]) + struct.pack(">Q", o["value"])
    data = tx.get("data", "").encode()
    b += encode_varint(len(data)) + data
    return bytes(b)


def tx_witness(tx: dict) -> bytes:
    b = bytearray()
    for i in tx["inputs"]:
        pk = bytes.fromhex(i.get("pubkey") or "")
        sig = bytes.fromhex(i.get("signature") or "")
        b += struct.pack("<H", len(pk)) + pk
        b += struct.pack("<I", len(sig)) + sig
    return bytes(b)


def serialize_tx(tx: dict) -> bytes:
    return tx_body(tx) + tx_witness(tx)


def parse_tx(buf: bytes, pos: int = 0):
    """Parsea una TX desde buf[pos:]. Devuelve (tx_dict, new_pos)."""
    start = pos
    vin_count, pos = decode_varint(buf, pos)
    inputs = []
    for _ in range(vin_count):
        prev = buf[pos:pos + 32].hex()
        vout = struct.unpack_from(">I", buf, pos + 32)[0]
        pos += 36
        inputs.append({"txid": prev, "vout": vout, "pubkey": "", "signature": ""})
    vout_count, pos = decode_varint(buf, pos)
    outputs = []
    for _ in range(vout_count):
        addr = _addr_str(buf[pos:pos + 32])
        value = struct.unpack_from(">Q", buf, pos + 32)[0]
        pos += 40
        outputs.append({"address": addr, "value": value})
    data_len, pos = decode_varint(buf, pos)
    data = buf[pos:pos + data_len].decode()
    pos += data_len
    # witness: una entrada por input
    for i in inputs:
        pk_len = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        i["pubkey"] = buf[pos:pos + pk_len].hex()
        pos += pk_len
        sig_len = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        i["signature"] = buf[pos:pos + sig_len].hex()
        pos += sig_len
    tx = {"inputs": inputs, "outputs": outputs}
    if data:
        tx["data"] = data
    return tx, pos


def tx_id(tx: dict) -> str:
    return sha256d(tx_body(tx)).hex()


def sighash(tx: dict) -> bytes:
    import hashlib
    return hashlib.sha256(tx_body(tx)).digest()


def merkle_root(txids) -> bytes:
    if not txids:
        return b"\x00" * 32
    layer = [bytes.fromhex(t) if isinstance(t, str) else t for t in txids]
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [
            sha256d(layer[i] + layer[i + 1])
            for i in range(0, len(layer), 2)
        ]
    return layer[0]


# ---------- BLOCK ----------

def serialize_header(block: dict) -> bytes:
    return (
        struct.pack(">I", block["index"])
        + struct.pack(">Q", block["timestamp"])
        + bytes.fromhex(block["prev_hash"])
        + bytes.fromhex(block["merkle_root"])
        + struct.pack(">Q", block["nonce"])
        + struct.pack(">I", block["bits"])
    )


def serialize_block(block: dict) -> bytes:
    b = bytearray(serialize_header(block))
    b += encode_varint(len(block["transactions"]))
    for tx in block["transactions"]:
        b += serialize_tx(tx)
    return bytes(b)


def parse_block(buf: bytes, pos: int = 0):
    start = pos
    index = struct.unpack_from(">I", buf, pos)[0]
    timestamp = struct.unpack_from(">Q", buf, pos + 4)[0]
    prev_hash = buf[pos + 12:pos + 44].hex()
    merkle_root = buf[pos + 44:pos + 76].hex()
    nonce = struct.unpack_from(">Q", buf, pos + 76)[0]
    bits = struct.unpack_from(">I", buf, pos + 84)[0]
    pos += 88
    tx_count, pos = decode_varint(buf, pos)
    txs = []
    for _ in range(tx_count):
        tx, pos = parse_tx(buf, pos)
        txs.append(tx)
    block = {
        "index": index,
        "timestamp": timestamp,
        "prev_hash": prev_hash,
        "merkle_root": merkle_root,
        "nonce": nonce,
        "bits": bits,
        "transactions": txs,
    }
    return block, pos


def block_hash(block: dict) -> str:
    return sha256d(serialize_header(block)).hex()


# ---------- PoW por target (estilo Bitcoin nBits) ----------

U256_MAX = (1 << 256) - 1


def target_from_bits(bits: int) -> int:
    """`bits` compacto -> target entero (0..2^256-1). Size>34 -> 0."""
    size = bits >> 24
    word = bits & 0x007FFFFF
    if size <= 3:
        return word >> (8 * (3 - size))
    if size > 34:
        return 0
    return word << (8 * (size - 3))


def bits_from_target(target: int) -> int:
    """Target entero -> `bits` compacto. Misma regla que Rust."""
    if target <= 0:
        return 0
    target = min(target, U256_MAX)
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        word = target << (8 * (3 - size))
    else:
        word = target >> (8 * (size - 3))
        if word & 0x00800000:
            word >>= 8
            size += 1
    return (size << 24) | (word & 0x007FFFFF)


def pow_ok(block: dict) -> bool:
    """PoW valido sii hash(header) <= target_from_bits(block['bits'])."""
    h = int(block_hash(block), 16)
    return h <= target_from_bits(block["bits"])


def bits_canonical(bits: int) -> bool:
    """True sii `bits` es la codificacion compacta canonica de su target
    y el target es > 0. Se exige sobre todo en el genesis, cuyos bits son
    autodeclarados (no hay regla DAA externa que los fije)."""
    t = target_from_bits(bits)
    return t > 0 and bits_from_target(t) == bits


# ---------- grants (allocations ancladas al genesis) ----------
#
# Los grants NO son consenso por si mismos: su compromiso
#   grants_commitment = SHA3-256(encode_grants(grants))
# se incrusta en el campo `data` del coinbase del bloque genesis, de modo
# que queda cubierto por el txid -> merkle_root -> block_hash. Cualquier
# alteracion del archivo de grants invalida el commitment y la cadena
# debe rechazarse. Registro canonico por grant (80 bytes, igual que
# pqcc_grants.bin):
#   txid[32] | address[32] | value u64 BE | lock_until u64 BE

def encode_grants(grants: list) -> bytes:
    out = bytearray()
    for g in sorted(grants, key=lambda g: g["id"]):
        out += bytes.fromhex(g["txid"])
        out += bytes.fromhex(g["address"][2:])  # sin prefijo "pq"
        out += g["value"].to_bytes(8, "big")
        out += g["lock_until"].to_bytes(8, "big")
    return bytes(out)


def grants_commitment(grants: list) -> str:
    import hashlib
    return hashlib.sha3_256(encode_grants(grants)).hexdigest()


# ---------- persistencia append-only ----------

def append_record(path, payload: bytes):
    with open(path, "ab") as f:
        f.write(struct.pack("<I", len(payload)))
        f.write(payload)


def iter_records(path):
    with open(path, "rb") as f:
        while True:
            hdr = f.read(4)
            if len(hdr) < 4:
                return
            (length,) = struct.unpack("<I", hdr)
            payload = f.read(length)
            if len(payload) < length:
                raise ValueError(f"registro truncado en {path}")
            yield payload


def read_all(path) -> list:
    return list(iter_records(path))
