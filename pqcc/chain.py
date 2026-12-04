"""Cadena de bloques, transacciones UTXO, PoW y emision estilo Bitcoin.

Modelo:
- UTXO: cada output es {address, value, height, coinbase, lock_until}.
- Consenso: TODOS los hashes (txid, sighash, merkle, block) se calculan
  sobre bytes canonicos de `codec.py`. JSON no forma parte del consenso.
- Emision (como Bitcoin): subsidy por bloque que se reduce a la mitad
  cada HALVING_INTERVAL bloques, con tope MAX_MONEY. Las comisiones se
  reciclan (no son emision nueva).
- Madurez: un output coinbase no es gastable hasta COINBASE_MATURITY
  bloques despues (evita doble gasto por reorgs, como BTC).
- Grants: asignaciones premine con `lock_until` (timestamp); no gastables
  antes del cliff. En Bitcoin real serian una tx de genesis; aqui se
  modelan como UTXOs sinteticos (ver README, limitacion MVP).
"""

import hashlib
import json
import os
import time
from pathlib import Path

from . import codec
from .crypto import (
    ALGO_NAME,
    address_from_pubkey,
    pubkey_from_address_ok,
    sign,
    verify,
)

# ---------- parametros de emision (override por env para pruebas) ----------

def _env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))

MAX_MONEY = _env_int("PQCC_MAX_MONEY", 31_000_000)
INITIAL_SUBSIDY = _env_int("PQCC_SUBSIDY", 100)
# 157.680 bloques = 3 anos a 600 s/bloque (3*365*24*3600/600)
HALVING_INTERVAL = _env_int("PQCC_HALVING_INTERVAL", 157_680)
COINBASE_MATURITY = _env_int("PQCC_MATURITY", 100)
# Duracion del bloqueo de grants por defecto: 2 años
LOCK_SECONDS = _env_int("PQCC_LOCK_SECONDS", 2 * 365 * 24 * 3600)

# ---------- PoW / DAA ----------
# Tiempo objetivo por bloque: 600 s (10 min), igual que Bitcoin.
TARGET_BLOCK_TIME = _env_int("PQCC_BLOCK_TIME", 600)
# El DAA re-ajusta la dificultad cada RETARGET_INTERVAL bloques.
# Con 144 bloques * 600 s = 86.400 s = 1 dia por ventana.
RETARGET_INTERVAL = _env_int("PQCC_RETARGET", 144)
TARGET_TIMESPAN = RETARGET_INTERVAL * TARGET_BLOCK_TIME
# Trabajo esperado del genesis (~2^GENESIS_WORK hashes por nonce).
# SOLO afecta a la dificultad de MINAR el primer bloque: los bits del
# genesis son autodeclarados y cualquier validador los acepta si son
# canonicos y tienen PoW valido (la cadena los compromete via prev_hash
# y el DAA propaga desde ellos). No es un parametro de consenso.
GENESIS_WORK = _env_int("PQCC_GENESIS_WORK", 20)
# Modo test EXPLICITO: desactiva el DAA (la dificultad queda fija en la
# del genesis). Nunca se activa por defecto ni de forma silenciosa.
TESTNET = os.environ.get("PQCC_TESTNET", "").lower() in ("1", "true", "yes")
# Genesis oficial de mainnet: FIJADO en consenso. En modo mainnet el
# bloque 0 debe ser exactamente este; cualquier otro se rechaza.
MAINNET_GENESIS_HASH = (
    "00000b53c8efe6bfd37ad5874cd7e5b58b068c87d87292e85a7715094f1a4dd2"
)
MAINNET_GENESIS_GRANTS_COMMITMENT = (
    "622e20a07efb49113ede6d8b05a8caec928a62c5a200f4e2aeba4662d8aec864"
)
# Camino explicito para cadenas de desarrollo/test: con TESTNET o
# PQCC_DEV_GENESIS=1 el genesis vuelve a ser autodeclarado (minable
# localmente y aceptado por red entre nodos dev).
DEV_GENESIS = TESTNET or os.environ.get(
    "PQCC_DEV_GENESIS", ""
).lower() in ("1", "true", "yes")
# Mensaje opcional dentro del data del coinbase del genesis (marca de
# tiempo historica verificable on-chain). Solo afecta al genesis que se
# MINA localmente en modo desarrollo; en mainnet el genesis esta fijado.
# Se sanea: sin ';' ni saltos de linea, max 120 chars.
GENESIS_MSG = "".join(
    c for c in os.environ.get("PQCC_GENESIS_MSG", "")
    if c not in ";\r\n"
).strip()[:120]

U256_MAX = (1 << 256) - 1
GENESIS_TARGET = U256_MAX >> GENESIS_WORK
GENESIS_BITS = codec.bits_from_target(GENESIS_TARGET)

GENESIS_PREV = "00" * 32
NULL_PREVOUT = 0xFFFFFFFF


def is_coinbase(tx: dict) -> bool:
    return (
        len(tx["inputs"]) == 1
        and tx["inputs"][0]["txid"] == GENESIS_PREV
        and tx["inputs"][0]["vout"] == NULL_PREVOUT
    )


def coinbase_tx(height: int, miner_address: str, reward: int,
                extra: str = "") -> dict:
    data = f"height:{height}"
    if extra:
        data += f";{extra}"
    return {
        "inputs": [{"txid": GENESIS_PREV, "vout": NULL_PREVOUT,
                    "pubkey": "", "signature": ""}],
        "outputs": [{"address": miner_address, "value": reward}],
        # la altura en `data` hace unico el txid de cada coinbase;
        # en el genesis se anexa `grants:<sha3-256 commitment>`
        "data": data,
    }


def build_tx(inputs, outputs) -> dict:
    return {
        "inputs": [
            {"txid": i["txid"], "vout": i["vout"], "pubkey": "", "signature": ""}
            for i in inputs
        ],
        "outputs": [{"address": o["address"], "value": o["value"]} for o in outputs],
    }


def sign_tx(tx: dict, secret_key: bytes, public_key: bytes) -> dict:
    """Una firma ML-DSA por input, todas sobre el mismo sighash."""
    digest = codec.sighash(tx)
    sig = sign(secret_key, digest)
    for i in tx["inputs"]:
        i["pubkey"] = public_key.hex()
        i["signature"] = sig.hex()
    return tx


def add_grant_pregenesis(datadir, address: str, value: int,
                         lock_seconds: int) -> dict:
    """Anade un grant a pqcc_grants.json SIN crear la cadena.

    Solo tiene sentido antes del genesis: el commitment SHA3-256 de la
    lista completa de grants se incrusta en el coinbase del bloque 0.
    Una vez minado el genesis, la lista queda sellada por consenso.
    """
    if not pubkey_from_address_ok(address):
        raise ValueError("direccion invalida")
    if value <= 0:
        raise ValueError("valor debe ser positivo")
    if lock_seconds <= 0:
        raise ValueError("lock_seconds debe ser positivo")

    d = Path(datadir)
    d.mkdir(parents=True, exist_ok=True)
    grants_file = d / "pqcc_grants.json"
    grants = json.loads(grants_file.read_text()) if grants_file.exists() else []

    total = sum(g["value"] for g in grants) + value
    # los grants + el subsidy del genesis no pueden pasar de MAX_MONEY
    if total + INITIAL_SUBSIDY > MAX_MONEY:
        raise ValueError(
            f"grants + subsidy inicial superarian MAX_MONEY "
            f"({total} + {INITIAL_SUBSIDY} > {MAX_MONEY})"
        )

    grant_id = len(grants) + 1
    lock_until = int(time.time()) + lock_seconds
    # txid determinista ligado al contenido del grant
    txid = hashlib.sha3_256(
        f"pqcc-grant:{grant_id}:{address}:{value}:{lock_until}".encode()
    ).hexdigest()
    g = {
        "id": grant_id,
        "txid": txid,
        "vout": 0,
        "address": address,
        "value": value,
        "lock_until": lock_until,
    }
    grants.append(g)
    grants_file.write_text(json.dumps(grants, indent=2))
    return g


class Blockchain:
    def __init__(self, datadir: str = ".", create_genesis: bool = True):
        self.datadir = Path(datadir)
        self.datadir.mkdir(parents=True, exist_ok=True)
        self.chain_file = self.datadir / "pqcc_chain.bin"
        self.mempool_file = self.datadir / "pqcc_mempool.bin"
        self.grants_file = self.datadir / "pqcc_grants.json"
        self.chain = []
        self.utxo = {}          # (txid, vout) -> utxo entry
        self.mempool = []
        self.grants = []        # lista de grants (config node-local)
        self._spent_inputs = set()  # outpoints gastados (para no revivir grants)
        self._load()
        # create_genesis=False: nodo que sincroniza desde la red — el
        # bloque 0 llega por P2P. En modo desarrollo tambien puede
        # crearse un genesis local (los genesis autodeclarados de dos
        # nodos dev serian distintos entre si, no contra mainnet).
        if not self.chain and create_genesis:
            self._create_genesis()

    # ---------- persistencia ----------

    def _load(self):
        if self.chain_file.exists():
            for payload in codec.read_all(self.chain_file):
                block, _ = codec.parse_block(payload)
                self.chain.append(block)
                self._apply_block(block)
        if self.grants_file.exists():
            self.grants = json.loads(self.grants_file.read_text())
        self._apply_grants()
        if self.mempool_file.exists():
            for payload in codec.read_all(self.mempool_file):
                tx, _ = codec.parse_tx(payload)
                self.mempool.append(tx)
        self._check_grants_commitment()
        self._check_mainnet_genesis()

    def _apply_grants(self):
        for g in self.grants:
            outpoint = (g["txid"], g["vout"])
            if outpoint in self._spent_inputs:
                continue  # el grant ya fue gastado on-chain: no revivirlo
            self.utxo[outpoint] = {
                "address": g["address"],
                "value": g["value"],
                "height": 0,
                "coinbase": False,
                "lock_until": g["lock_until"],
                "grant": g["id"],
            }

    def grant_outpoint_spent(self, txid: str, vout: int) -> bool:
        return (txid, vout) in self._spent_inputs

    def _save_grants(self):
        self.grants_file.write_text(json.dumps(self.grants, indent=2))

    # ---------- grants: compromiso anclado al genesis ----------

    def grants_commitment(self) -> str:
        """SHA3-256 de la codificacion canonica de los grants."""
        return codec.grants_commitment(self.grants)

    def _check_grants_commitment(self):
        """El genesis debe llevar `grants:<commitment>` en el data del
        coinbase. Si los grants locales no coinciden, la cadena se
        rechaza: nadie puede editar pqcc_grants.json a mano."""
        if not self.chain:
            return
        data = self.chain[0]["transactions"][0].get("data", "")
        expected = None
        for field in data.split(";"):
            if field.startswith("grants:"):
                expected = field.split(":", 1)[1]
        actual = self.grants_commitment()
        if expected != actual:
            raise ValueError(
                "commitment de grants no coincide con el genesis "
                f"(chain={expected} local={actual}): "
                "pqcc_grants.json fue alterado o no existe"
            )

    def _check_mainnet_genesis(self):
        """En mainnet el bloque 0 debe ser el oficial fijado en codigo;
        en modo desarrollo (PQCC_TESTNET/PQCC_DEV_GENESIS) cualquier
        genesis autodeclarado es valido."""
        if DEV_GENESIS or not self.chain:
            return
        if codec.block_hash(self.chain[0]) != MAINNET_GENESIS_HASH:
            raise ValueError(
                "genesis no oficial: block_hash != MAINNET_GENESIS_HASH "
                "(usa PQCC_DEV_GENESIS=1 o PQCC_TESTNET=1 para una "
                "cadena de desarrollo)"
            )

    def _save(self):
        # chain.bin y mempool.bin son append-only: en el MVP se reescriben
        # completos (los bloques ya minados no cambian; un append real es
        # optimizacion futura). Los grants son JSON (config, no consenso).
        with open(self.chain_file, "wb") as f:
            for b in self.chain:
                payload = codec.serialize_block(b)
                f.write(len(payload).to_bytes(4, "little"))
                f.write(payload)
        with open(self.mempool_file, "wb") as f:
            for t in self.mempool:
                payload = codec.serialize_tx(t)
                f.write(len(payload).to_bytes(4, "little"))
                f.write(payload)
        self._save_grants()

    # ---------- emision ----------

    def supply(self) -> int:
        """Oferta circulante = suma del UTXO (incluye grants)."""
        return sum(u["value"] for u in self.utxo.values())

    def subsidy_for_height(self, height: int) -> int:
        halvings = height // HALVING_INTERVAL
        scheduled = INITIAL_SUBSIDY >> halvings if halvings < 63 else 0
        remaining = MAX_MONEY - self.supply()
        return max(0, min(scheduled, remaining))

    def next_halving(self) -> int:
        return ((len(self.chain) - 1) // HALVING_INTERVAL + 1) * HALVING_INTERVAL

    # ---------- genesis ----------

    def _create_genesis(self):
        if not DEV_GENESIS:
            raise ValueError(
                "mainnet: el bloque genesis esta fijado en codigo "
                f"({MAINNET_GENESIS_HASH}). Este datadir esta vacio: "
                "sincroniza desde un seed (`sync --connect` / "
                "`node --connect`) o usa PQCC_DEV_GENESIS=1 / "
                "PQCC_TESTNET=1 para una cadena de desarrollo."
            )
        burn_addr = "pq" + hashlib.sha3_256(b"pqcc-genesis").hexdigest()
        # El commitment de grants queda dentro del txid del coinbase ->
        # cubierto por merkle_root y block_hash: es consenso, no config.
        extra = f"grants:{self.grants_commitment()}"
        if GENESIS_MSG:
            extra += f";msg:{GENESIS_MSG}"
        cb = coinbase_tx(
            0, burn_addr, self.subsidy_for_height(0),
            extra=extra,
        )
        block = {
            "index": 0,
            "timestamp": int(time.time()),
            "prev_hash": GENESIS_PREV,
            "nonce": 0,
            "bits": GENESIS_BITS,
            "transactions": [cb],
        }
        block["merkle_root"] = codec.merkle_root(
            [codec.tx_id(t) for t in block["transactions"]]
        ).hex()
        self._mine_nonce(block)
        self.chain.append(block)
        self._apply_block(block)
        self._save()

    # ---------- PoW / DAA ----------

    @staticmethod
    def _mine_nonce(block: dict) -> int:
        nonce = block.get("nonce", 0)
        while True:
            block["nonce"] = nonce
            if codec.pow_ok(block):
                return nonce
            nonce += 1

    @staticmethod
    def daa_bits(prev_bits: int, t_old: int, t_new: int) -> int:
        """Retarget estilo Bitcoin: nuevo_target = old_target *
        timespan_clamped / TARGET_TIMESPAN, con timespan acotado a
        [target/4, target*4] (factor de dificultad maximo x4 por ventana).
        """
        old_target = codec.target_from_bits(prev_bits)
        actual = t_new - t_old
        lo, hi = TARGET_TIMESPAN // 4, TARGET_TIMESPAN * 4
        actual = max(lo, min(hi, actual))
        new_target = old_target * actual // TARGET_TIMESPAN
        new_target = min(new_target, U256_MAX)
        return codec.bits_from_target(new_target)

    def required_bits(self, height: int) -> int:
        """Bits exigidos por consenso para el bloque en `height`.

        - height 0 (genesis): GENESIS_BITS. Solo se usa al MINAR el
          genesis; la validacion acepta los bits autodeclarados del
          bloque siempre que sean canonicos y tengan PoW valido.
        - height % RETARGET_INTERVAL == 0: retarget DAA usando los
          timestamps del primer bloque de la ventana anterior
          (height-INTERVAL) y del ultimo bloque (height-1).
        - resto: mismos bits que el bloque anterior.
        - TESTNET (PQCC_TESTNET=1, explicito): DAA desactivado, bits
          constantes = los del bloque anterior.
        """
        if height == 0:
            return GENESIS_BITS
        prev = self.chain[height - 1]
        if TESTNET or height % RETARGET_INTERVAL != 0:
            return prev["bits"]
        t_old = self.chain[height - RETARGET_INTERVAL]["timestamp"]
        return self.daa_bits(prev["bits"], t_old, prev["timestamp"])

    # ---------- validacion ----------

    def _check_tx(self, tx: dict, utxo_view: dict, height: int, now: int) -> int:
        """Valida tx contra una vista UTXO. Devuelve fees. Lanza ValueError."""
        is_cb = is_coinbase(tx)
        total_in = 0
        spent = set()
        for inp in tx["inputs"]:
            if is_cb:
                continue
            outpoint = (inp["txid"], inp["vout"])
            if outpoint in spent:
                raise ValueError("doble gasto dentro de la transaccion")
            spent.add(outpoint)
            utxo = utxo_view.get(outpoint)
            if utxo is None:
                raise ValueError(f"input inexistente: {inp['txid']}:{inp['vout']}")
            if utxo.get("lock_until", 0) > now:
                raise ValueError(
                    f"output bloqueado hasta {utxo['lock_until']} "
                    f"(ahora {now})"
                )
            if utxo.get("coinbase") and height - utxo["height"] < COINBASE_MATURITY:
                raise ValueError("coinbase inmaduro (< %d bloques)" % COINBASE_MATURITY)
            total_in += utxo["value"]
            pk = bytes.fromhex(inp["pubkey"])
            if address_from_pubkey(pk) != utxo["address"]:
                raise ValueError("la pubkey no corresponde a la direccion del output")
            if not verify(pk, codec.sighash(tx), bytes.fromhex(inp["signature"])):
                raise ValueError("firma invalida")

        total_out = sum(o["value"] for o in tx["outputs"])
        for o in tx["outputs"]:
            if o["value"] < 0:
                raise ValueError("output negativo")
            if not pubkey_from_address_ok(o["address"]):
                raise ValueError(f"direccion invalida: {o['address']}")
        if is_cb:
            return 0
        if total_out > total_in:
            raise ValueError("outputs exceden inputs")
        return total_in - total_out

    def validate_block(self, block: dict) -> int:
        """Valida un bloque completo. Devuelve las fees totales."""
        if block["index"] != len(self.chain):
            raise ValueError("indice de bloque incorrecto")
        expected_prev = (
            codec.block_hash(self.chain[-1]) if self.chain else GENESIS_PREV
        )
        if block["prev_hash"] != expected_prev:
            raise ValueError("prev_hash incorrecto")
        if block["index"] == 0:
            # genesis autodeclarado: bits canonicos (sin regla DAA
            # externa) + PoW + commitment de grants en el coinbase.
            if not codec.bits_canonical(block["bits"]):
                raise ValueError("genesis: bits no canonico")
        else:
            expected_bits = self.required_bits(block["index"])
            if block["bits"] != expected_bits:
                raise ValueError(
                    f"dificultad invalida: bits={block['bits']} "
                    f"requerido={expected_bits}"
                )
        if not codec.pow_ok(block):
            raise ValueError("proof-of-work insuficiente")
        txs = block["transactions"]
        if not txs or not is_coinbase(txs[0]):
            raise ValueError("el bloque debe empezar con coinbase")
        if any(is_coinbase(t) for t in txs[1:]):
            raise ValueError("mas de un coinbase en el bloque")
        if codec.merkle_root([codec.tx_id(t) for t in txs]).hex() != block["merkle_root"]:
            raise ValueError("merkle root incorrecto")
        if block["index"] == 0:
            # genesis: en mainnet debe ser EXACTAMENTE el bloque 0
            # oficial fijado en codigo; en modo desarrollo basta con
            # bits canonicos + PoW + commitment de grants.
            if not DEV_GENESIS:
                if codec.block_hash(block) != MAINNET_GENESIS_HASH:
                    raise ValueError(
                        "genesis rechazado: block_hash != "
                        "MAINNET_GENESIS_HASH"
                    )
                fields = txs[0].get("data", "").split(";")
                if (
                    f"grants:{MAINNET_GENESIS_GRANTS_COMMITMENT}"
                    not in fields
                ):
                    raise ValueError(
                        "genesis rechazado: grants commitment != "
                        "MAINNET_GENESIS_GRANTS_COMMITMENT"
                    )
            # el genesis recibido por red debe comprometer los grants
            # locales: grants:<sha3-256> en el data del coinbase.
            fields = txs[0].get("data", "").split(";")
            if f"grants:{self.grants_commitment()}" not in fields:
                raise ValueError(
                    "genesis: grants commitment no coincide con "
                    "pqcc_grants.json local"
                )

        utxo_view = dict(self.utxo)
        spent_global = set()
        total_fees = 0
        height = block["index"]
        now = block["timestamp"]  # los locks se evalúan al timestamp del bloque
        for tx in txs:
            for inp in tx["inputs"]:
                if is_coinbase(tx):
                    continue
                outpoint = (inp["txid"], inp["vout"])
                if outpoint in spent_global:
                    raise ValueError("doble gasto en el bloque")
                spent_global.add(outpoint)
            fees = self._check_tx(tx, utxo_view, height, now)
            total_fees += fees
            txid = codec.tx_id(tx)
            for vout, o in enumerate(tx["outputs"]):
                utxo_view[(txid, vout)] = {
                    "address": o["address"],
                    "value": o["value"],
                    "height": height,
                    "coinbase": is_coinbase(tx),
                    "lock_until": 0,
                }

        cb_out = sum(o["value"] for o in txs[0]["outputs"])
        # self.utxo aun es el estado pre-bloque -> subsidy_for_height da
        # el maximo permitido (schedule + cap MAX_MONEY).
        expected_subsidy = self.subsidy_for_height(height)
        if cb_out > expected_subsidy + total_fees:
            raise ValueError("coinbase reclama mas que subsidy + fees")
        return total_fees

    def accept_block(self, block: dict) -> bool:
        """Incorpora un bloque recibido por red (sync P2P).

        Validacion completa e identica a `mine`/`validate_block`.
        Devuelve True si el bloque es nuevo; False si ya lo teniamos.
        Lanza ValueError si el bloque es invalido o divergente.
        """
        if self.chain and block["index"] < len(self.chain):
            if codec.block_hash(block) == codec.block_hash(
                self.chain[block["index"]]
            ):
                return False
            raise ValueError(
                "bloque divergente en altura ya conocida "
                "(reorgs no soportados en el MVP)"
            )
        if block["index"] > len(self.chain):
            raise ValueError("bloque fuera de orden: falta historial")
        self.validate_block(block)
        self.chain.append(block)
        self._apply_block(block)
        # purgar del mempool txs que gasten outpoints ya consumidos
        if self.mempool:
            spent = set(self._spent_inputs)
            self.mempool = [
                t for t in self.mempool
                if not any(
                    (i["txid"], i["vout"]) in spent for i in t["inputs"]
                )
            ]
        self._save()
        return True

    def _apply_block(self, block: dict):
        height = block["index"]
        for tx in block["transactions"]:
            txid = codec.tx_id(tx)
            if not is_coinbase(tx):
                for inp in tx["inputs"]:
                    self._spent_inputs.add((inp["txid"], inp["vout"]))
                    self.utxo.pop((inp["txid"], inp["vout"]), None)
            for vout, o in enumerate(tx["outputs"]):
                self.utxo[(txid, vout)] = {
                    "address": o["address"],
                    "value": o["value"],
                    "height": height,
                    "coinbase": is_coinbase(tx),
                    "lock_until": 0,
                }

    # ---------- mining / mempool ----------

    def mine(self, reward_address: str,
             max_txs: int = 100) -> dict:
        height = len(self.chain)
        txs = []
        total_fees = 0
        utxo_sim = dict(self.utxo)
        spent = set()
        now = int(time.time())
        for tx in list(self.mempool):
            try:
                fees = self._check_tx(tx, utxo_sim, height, now)
            except ValueError:
                self.mempool.remove(tx)
                continue
            ok = True
            for inp in tx["inputs"]:
                op = (inp["txid"], inp["vout"])
                if op in spent or op not in utxo_sim:
                    ok = False
                    break
                spent.add(op)
                utxo_sim.pop(op, None)
            if not ok:
                continue
            txid = codec.tx_id(tx)
            for vout, o in enumerate(tx["outputs"]):
                utxo_sim[(txid, vout)] = {
                    "address": o["address"], "value": o["value"],
                    "height": height, "coinbase": False, "lock_until": 0,
                }
            total_fees += fees
            txs.append(tx)
            if len(txs) >= max_txs:
                break

        reward = self.subsidy_for_height(height) + total_fees
        cb = coinbase_tx(height, reward_address, reward)
        block_txs = [cb] + txs
        included_ids = {codec.tx_id(t) for t in txs}
        self.mempool = [t for t in self.mempool if codec.tx_id(t) not in included_ids]

        block = {
            "index": height,
            "timestamp": int(time.time()),
            "prev_hash": codec.block_hash(self.chain[-1]),
            "nonce": 0,
            "bits": self.required_bits(height),
            "transactions": block_txs,
        }
        block["merkle_root"] = codec.merkle_root(
            [codec.tx_id(t) for t in block_txs]
        ).hex()
        self._mine_nonce(block)
        self.validate_block(block)
        self.chain.append(block)
        self._apply_block(block)
        self._save()
        return block

    def add_to_mempool(self, tx: dict):
        height = len(self.chain)
        now = int(time.time())
        self._check_tx(tx, self.utxo, height, now)
        # rechazar conflictos con txs ya en mempool (doble gasto)
        mempool_spent = {
            (i["txid"], i["vout"])
            for m in self.mempool if not is_coinbase(m)
            for i in m["inputs"]
        }
        for i in tx["inputs"]:
            if (i["txid"], i["vout"]) in mempool_spent:
                raise ValueError("la tx entra en conflicto con otra del mempool")
        self.mempool.append(tx)
        self._save()

    # ---------- grants (premine con bloqueo, anclados al genesis) ----------

    def add_grant(self, address: str, value: int, lock_seconds: int = LOCK_SECONDS):
        """Solo valido ANTES del genesis: el commitment ya quedo fijado.
        Para grants posteriores habria que definir un nuevo mecanismo de
        asignacion consensuada (fuera del MVP)."""
        if self.chain:
            raise ValueError(
                "los grants solo pueden definirse antes del bloque "
                "genesis; el commitment ya esta anclado"
            )
        g = add_grant_pregenesis(self.datadir, address, value, lock_seconds)
        self.grants = json.loads(self.grants_file.read_text())
        self._apply_grants()
        return g

    # ---------- consultas ----------

    def spendable_utxos(self, address: str, now: int | None = None) -> list:
        now = int(time.time()) if now is None else now
        height = len(self.chain)
        out = []
        for k, v in self.utxo.items():
            if v["address"] != address:
                continue
            if v.get("lock_until", 0) > now:
                continue
            if v.get("coinbase") and height - v["height"] < COINBASE_MATURITY:
                continue
            out.append({"txid": k[0], "vout": k[1], **v})
        return out

    def balance(self, address: str, now: int | None = None) -> tuple:
        """Devuelve (disponible, no_disponible). 'Disponible' exige
        lock_until vencido Y coinbase maduro; el resto es no disponible."""
        now = int(time.time()) if now is None else now
        spendable = sum(u["value"] for u in self.spendable_utxos(address, now))
        total = sum(v["value"] for v in self.utxo.values() if v["address"] == address)
        return spendable, total - spendable

    def utxos_for(self, address: str) -> list:
        return [
            {"txid": k[0], "vout": k[1], **v}
            for k, v in self.utxo.items()
            if v["address"] == address
        ]

    def info(self) -> dict:
        height = len(self.chain) - 1
        return {
            "height": height,
            "utxos": len(self.utxo),
            "mempool": len(self.mempool),
            "algo": ALGO_NAME,
            "bits": self.chain[-1]["bits"],
            "target_block_time": TARGET_BLOCK_TIME,
            "retarget_interval": RETARGET_INTERVAL,
            "target_timespan": TARGET_TIMESPAN,
            "testnet": TESTNET,
            "supply": self.supply(),
            "max_money": MAX_MONEY,
            "subsidy_now": self.subsidy_for_height(len(self.chain)),
            "next_halving": self.next_halving(),
            "halving_interval": HALVING_INTERVAL,
            "coinbase_maturity": COINBASE_MATURITY,
            "grants": len(self.grants),
            "grants_commitment": self.grants_commitment(),
        }
