"""Test de integracion P2P: dos nodos independientes sincronizan.

Nodo A (seed): datadir propio, mina bloques y crea txs firmadas.
Nodo B (peer): datadir vacio, descarga la cadena DESDE EL BLOQUE 0
(el genesis es autodeclarado: B no crea el suyo, lo recibe por red)
y valida todo con accept_block. Al final se corre pqcc-check (Rust).

Requiere los mismos PQCC_* que el resto de la suite (ver
 test_consensus.py). Los grants se comparten copiando
pqcc_grants.json ANTES de que B cree su Blockchain.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("PQCC_GENESIS_WORK", "4")
os.environ.setdefault("PQCC_MATURITY", "2")
os.environ.pop("PQCC_TESTNET", None)
os.environ["PQCC_DEV_GENESIS"] = "1"  # genesis autodeclarado (dev)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqcc import codec  # noqa: E402
from pqcc.chain import (  # noqa: E402
    Blockchain,
    COINBASE_MATURITY,
    GENESIS_WORK,
    HALVING_INTERVAL,
    INITIAL_SUBSIDY,
    MAX_MONEY,
    RETARGET_INTERVAL,
    TARGET_BLOCK_TIME,
    add_grant_pregenesis,
    build_tx,
    sign_tx,
)
from pqcc.net import NetNode  # noqa: E402
from pqcc.wallet import new_wallet  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RUST_BIN = ROOT / "rust" / "target" / "release" / (
    "pqcc-check.exe" if sys.platform == "win32" else "pqcc-check"
)


def grant_file_of(src: Path) -> Path:
    return src / "pqcc_grants.json"


class TestP2PSync(unittest.TestCase):
    def setUp(self):
        self.dirA = Path(tempfile.mkdtemp(prefix="pqcc_p2p_a_"))
        self.dirB = Path(tempfile.mkdtemp(prefix="pqcc_p2p_b_"))

    def tearDown(self):
        shutil.rmtree(self.dirA, ignore_errors=True)
        shutil.rmtree(self.dirB, ignore_errors=True)

    def _tip_hash(self, bc):
        return codec.block_hash(bc.chain[-1]) if bc.chain else "00" * 32

    def test_sync_desde_cero_y_verificacion_rust(self):
        # --- Nodo A: wallet + grant pre-genesis + genesis minado ---
        wa = new_wallet(str(self.dirA / "w.json"))
        add_grant_pregenesis(str(self.dirA), wa["address"], 5000, 3600)
        bcA = Blockchain(str(self.dirA))
        self.assertEqual(len(bcA.chain), 1)  # genesis creado

        # --- Nodo B: MISMO grants.json (commitment identico), sin genesis ---
        shutil.copy(grant_file_of(self.dirA), self.dirB / "pqcc_grants.json")
        bcB = Blockchain(str(self.dirB), create_genesis=False)
        self.assertEqual(bcB.chain, [])     # vacio: espera al seed

        # --- A escucha, B sincroniza desde el bloque 0 ---
        netA = NetNode(bcA)
        portA = netA.listen("127.0.0.1", 0)
        netB = NetNode(bcB)
        got = netB.sync_from("127.0.0.1", portA, timeout=30)
        self.assertEqual(got, 1)
        self.assertEqual(self._tip_hash(bcA), self._tip_hash(bcB))
        self.assertEqual(bcB.supply(), bcA.supply())

        # --- A mina bloques y una tx firmada; B los recibe por red ---
        for _ in range(4):
            bcA.mine(wa["address"])
        # tx firmada: gastar un coinbase maduro (maturity=2)
        spendable = bcA.spendable_utxos(wa["address"])
        self.assertTrue(spendable)
        u = spendable[0]
        wb = new_wallet(str(self.dirB / "w2.json"))
        tx = build_tx(
            [{"txid": u["txid"], "vout": u["vout"]}],
            [{"address": wb["address"], "value": u["value"] - 1}],
        )
        sign_tx(tx, bytes.fromhex(wa["secret_key"]),
                bytes.fromhex(wa["public_key"]))
        bcA.add_to_mempool(tx)
        bcA.mine(wa["address"])
        n_blocks_A = len(bcA.chain)
        n_txs_A = sum(len(b["transactions"]) for b in bcA.chain)

        got = netB.sync_from("127.0.0.1", portA, timeout=30)
        self.assertEqual(got, n_blocks_A - 1)
        self.assertEqual(len(bcB.chain), n_blocks_A)
        self.assertEqual(self._tip_hash(bcA), self._tip_hash(bcB))
        self.assertEqual(
            sum(len(b["transactions"]) for b in bcB.chain), n_txs_A
        )
        # mismo UTXO set => mismos balances
        self.assertEqual(bcB.balance(wb["address"]), bcA.balance(wb["address"]))

        # --- verificacion independiente: pqcc-check (Rust) sobre B ---
        grants_bin = self.dirB / "pqcc_grants.bin"
        grants_bin.write_bytes(codec.encode_grants(bcB.grants))
        proc = subprocess.run(
            [str(RUST_BIN), str(self.dirB / "pqcc_chain.bin"),
             str(grants_bin),
             "--subsidy", str(INITIAL_SUBSIDY),
             "--halving", str(HALVING_INTERVAL),
             "--max-money", str(MAX_MONEY),
             "--maturity", str(COINBASE_MATURITY),
             "--retarget", str(RETARGET_INTERVAL),
             "--block-time", str(TARGET_BLOCK_TIME),
             "--genesis-work", str(GENESIS_WORK),
             "--algo", "mldsa65",
             "--dev-genesis"],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("OK:", proc.stdout)

        # --- tx del mempool se propaga por broadcast ---
        netB.connect_seed("127.0.0.1", portA)
        spendable_b = bcB.spendable_utxos(wa["address"])
        self.assertTrue(spendable_b)
        u2 = spendable_b[0]
        tx_ok = build_tx(
            [{"txid": u2["txid"], "vout": u2["vout"]}],
            [{"address": wb["address"], "value": u2["value"] - 1}],
        )
        sign_tx(tx_ok, bytes.fromhex(wa["secret_key"]),
                bytes.fromhex(wa["public_key"]))
        bcB.add_to_mempool(tx_ok)
        netB.broadcast_tx(tx_ok)
        deadline = time.time() + 5
        while time.time() < deadline:
            if any(codec.tx_id(tx_ok) == codec.tx_id(m) for m in bcA.mempool):
                break
            time.sleep(0.1)
        self.assertTrue(
            any(codec.tx_id(tx_ok) == codec.tx_id(m) for m in bcA.mempool)
        )

        netA.stop()
        netB.stop()

    def test_sync_rechaza_grants_distintos(self):
        """Un peer con pqcc_grants.json diferente NO puede aceptar el
        genesis del seed: el commitment no coincide."""
        wa = new_wallet(str(self.dirA / "w.json"))
        add_grant_pregenesis(str(self.dirA), wa["address"], 1000, 60)
        bcA = Blockchain(str(self.dirA))
        netA = NetNode(bcA)
        portA = netA.listen("127.0.0.1", 0)

        # B con OTRO grant (mismo formato, distinto contenido)
        wb = new_wallet(str(self.dirB / "w.json"))
        add_grant_pregenesis(str(self.dirB), wb["address"], 2000, 60)
        bcB = Blockchain(str(self.dirB), create_genesis=False)
        netB = NetNode(bcB)
        with self.assertRaises(ValueError):
            netB.sync_from("127.0.0.1", portA, timeout=30)
        self.assertEqual(bcB.chain, [])
        netA.stop()
        netB.stop()


if __name__ == "__main__":
    unittest.main()
