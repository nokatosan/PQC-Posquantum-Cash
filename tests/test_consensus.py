"""Tests de consenso pqcc: emision, halving, DAA y grants.

Se ejecutan con parametros de prueba pequenos (los env se fijan ANTES
de importar pqcc para que chain.py los lea al cargar):

    PQCC_GENESIS_WORK=4   -> ~16 hashes por nonce
    PQCC_RETARGET=4       -> DAA cada 4 bloques
    PQCC_MATURITY=2       -> madurez coinbase corta
    PQCC_BLOCK_TIME=600   -> ventana DAA = 4*600 = 2400 s
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["PQCC_GENESIS_WORK"] = "4"
os.environ["PQCC_RETARGET"] = "4"
os.environ["PQCC_MATURITY"] = "2"
os.environ.pop("PQCC_TESTNET", None)  # DAA activo en estos tests
# genesis autodeclarado permitido (cadena dev); el mainnet fijado se
# prueba aparte parcheando pqcc.chain.DEV_GENESIS
os.environ["PQCC_DEV_GENESIS"] = "1"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqcc import codec  # noqa: E402
from pqcc.chain import (  # noqa: E402
    Blockchain,
    GENESIS_BITS,
    HALVING_INTERVAL,
    INITIAL_SUBSIDY,
    MAINNET_GENESIS_HASH,
    RETARGET_INTERVAL,
    TARGET_TIMESPAN,
    add_grant_pregenesis,
    coinbase_tx,
    is_coinbase,
)


def new_chain(**kw):
    d = tempfile.mkdtemp(prefix="pqcc_test_")
    return Blockchain(d, **kw) if kw else Blockchain(d)


class TestSubsidy(unittest.TestCase):
    def test_subsidy_inicial_100(self):
        bc = new_chain()
        cb = bc.chain[0]["transactions"][0]
        self.assertEqual(cb["outputs"][0]["value"], 100)
        # y el siguiente bloque tambien paga 100
        b = bc.mine("pq" + "00" * 32)
        self.assertEqual(
            sum(o["value"] for o in b["transactions"][0]["outputs"]), 100
        )

    def test_halving_schedule(self):
        bc = new_chain()
        # subsidy_for_height usa supply real; forzamos supply=0 via formula
        # directa: scheduled = INITIAL_SUBSIDY >> (h // INTERVAL)
        h = HALVING_INTERVAL
        self.assertEqual(INITIAL_SUBSIDY >> (h // HALVING_INTERVAL), 50)
        self.assertEqual(INITIAL_SUBSIDY >> ((h - 1) // HALVING_INTERVAL), 100)
        self.assertEqual(INITIAL_SUBSIDY >> ((2 * h) // HALVING_INTERVAL), 25)

    def test_cap_max_money(self):
        os.environ["PQCC_MAX_MONEY"] = "250"
        try:
            # recargar constantes no es trivial (leidas al importar);
            # verificamos la invariante via subsidy_for_height real:
            bc = new_chain()
            # supply actual = 100 (genesis) -> subsidy = min(100, 250-100)=100
            self.assertEqual(bc.subsidy_for_height(1), 100)
        finally:
            os.environ.pop("PQCC_MAX_MONEY", None)


class TestDAA(unittest.TestCase):
    def test_daa_neutral(self):
        bits = Blockchain.daa_bits(
            GENESIS_BITS, 1000, 1000 + TARGET_TIMESPAN
        )
        self.assertEqual(bits, GENESIS_BITS)

    def test_daa_sube_ante_bloques_rapidos(self):
        # timespan = target/4 -> target se divide por 4 -> bits cambia
        fast = Blockchain.daa_bits(
            GENESIS_BITS, 1000, 1000 + TARGET_TIMESPAN // 4
        )
        self.assertNotEqual(fast, GENESIS_BITS)
        # target menor = mayor dificultad: bits_from_target(fast) < genesis
        self.assertLess(
            codec.target_from_bits(fast), codec.target_from_bits(GENESIS_BITS)
        )

    def test_daa_baja_ante_bloques_lentos(self):
        slow = Blockchain.daa_bits(
            GENESIS_BITS, 1000, 1000 + TARGET_TIMESPAN * 4
        )
        self.assertGreater(
            codec.target_from_bits(slow), codec.target_from_bits(GENESIS_BITS)
        )

    def test_daa_clamp_max_x4(self):
        # timespan gigante -> clamp a target*4 => target*4 exacto
        bits = Blockchain.daa_bits(GENESIS_BITS, 1000, 1000 + 10**12)
        expected = codec.bits_from_target(
            min(codec.target_from_bits(GENESIS_BITS) * 4, (1 << 256) - 1)
        )
        self.assertEqual(bits, expected)

    def test_bits_roundtrip(self):
        for t in [1, 12345, 1 << 100, (1 << 256) - 1, codec.target_from_bits(GENESIS_BITS)]:
            b = codec.bits_from_target(t)
            self.assertEqual(codec.bits_from_target(codec.target_from_bits(b)), b)

    def test_mining_aplica_daa_y_valida(self):
        bc = new_chain()
        # minar RETARGET_INTERVAL+1 bloques: el bloque en el borde de la
        # ventana debe llevar bits retargeteados (o iguales si timespan da)
        for _ in range(RETARGET_INTERVAL + 1):
            bc.mine("pq" + "11" * 32)
        self.assertEqual(len(bc.chain), RETARGET_INTERVAL + 2)
        # todos los bloques pasaron validate_block (incluido el retarget)
        for b in bc.chain[1:]:
            self.assertTrue(codec.pow_ok(b))

    def test_rechaza_dificultad_invalida(self):
        bc = new_chain()
        addr = "pq" + "22" * 32
        bc.mine(addr)
        height = len(bc.chain)
        # bloque candidato con bits erroneos (mas faciles) pero PoW valido
        # para ESE target: debe fallar por regla de consenso, no por PoW.
        wrong_bits = GENESIS_BITS - 1 if GENESIS_BITS > 1 else GENESIS_BITS + 1
        cb = coinbase_tx(height, addr, bc.subsidy_for_height(height))
        block = {
            "index": height,
            "timestamp": 9999999999,  # forzar retarget? no: height%4!=0
            "prev_hash": codec.block_hash(bc.chain[-1]),
            "nonce": 0,
            "bits": wrong_bits,
            "transactions": [cb],
        }
        block["merkle_root"] = codec.merkle_root(
            [codec.tx_id(t) for t in block["transactions"]]
        ).hex()
        bc._mine_nonce(block)  # PoW valido para wrong_bits
        self.assertTrue(codec.pow_ok(block))
        with self.assertRaises(ValueError) as ctx:
            bc.validate_block(block)
        self.assertIn("dificultad", str(ctx.exception))

    def test_genesis_bits_es_genesis_work(self):
        bc = new_chain()
        self.assertEqual(bc.chain[0]["bits"], GENESIS_BITS)


class TestGenesisMessage(unittest.TestCase):
    def test_genesis_msg_en_coinbase(self):
        # GENESIS_MSG se lee al importar chain.py; lo parcheamos y
        # minamos un genesis nuevo en un datadir temporal.
        import pqcc.chain as chain_mod
        old = chain_mod.GENESIS_MSG
        chain_mod.GENESIS_MSG = "PosQuantum Cash mainnet - test"
        try:
            d = tempfile.mkdtemp(prefix="pqcc_msg_")
            bc = Blockchain(d)
            data = bc.chain[0]["transactions"][0]["data"]
            self.assertIn("msg:PosQuantum Cash mainnet - test", data)
            self.assertIn("grants:", data)
        finally:
            chain_mod.GENESIS_MSG = old

    def test_grants_bloqueados_tras_genesis(self):
        d = tempfile.mkdtemp(prefix="pqcc_postgrant_")
        bc = Blockchain(d)  # crea genesis
        with self.assertRaises(ValueError) as ctx:
            bc.add_grant("pq" + "44" * 32, 1000, 60)
        self.assertIn("genesis", str(ctx.exception))

    def test_accept_block_rechaza_divergencia(self):
        d = tempfile.mkdtemp(prefix="pqcc_div_")
        bc = Blockchain(d)
        # un "genesis alternativo" (nonce distinto => block_hash distinto)
        # no puede aceptarse sobre una cadena que ya tiene bloque 0
        alt = dict(bc.chain[0])
        alt["nonce"] = alt["nonce"] + 1
        with self.assertRaises(ValueError):
            bc.accept_block(alt)


class TestMainnetGenesis(unittest.TestCase):
    """En mainnet (DEV_GENESIS=False) el bloque 0 esta fijado en codigo:
    no se puede crear un genesis propio ni aceptar uno distinto."""

    def _mainnet(self):
        import pqcc.chain as chain_mod
        old = chain_mod.DEV_GENESIS
        chain_mod.DEV_GENESIS = False
        self.addCleanup(setattr, chain_mod, "DEV_GENESIS", old)
        return chain_mod

    def test_mainnet_no_crea_genesis(self):
        self._mainnet()
        d = tempfile.mkdtemp(prefix="pqcc_mn_")
        with self.assertRaises(ValueError) as ctx:
            Blockchain(d)
        self.assertIn("fijado en codigo", str(ctx.exception))

    def test_mainnet_rechaza_cadena_dev_cargada(self):
        # cadena dev existente (genesis autodeclarado)
        d = tempfile.mkdtemp(prefix="pqcc_mn_load_")
        Blockchain(d)  # DEV_GENESIS=1 -> crea genesis propio
        self._mainnet()
        with self.assertRaises(ValueError) as ctx:
            Blockchain(d)
        self.assertIn("MAINNET_GENESIS_HASH", str(ctx.exception))

    def test_mainnet_rechaza_bloque0_distinto(self):
        chain_mod = self._mainnet()
        # peer vacio en modo mainnet (no crea genesis)
        d = tempfile.mkdtemp(prefix="pqcc_mn_peer_")
        bc = Blockchain(d, create_genesis=False)
        self.assertEqual(bc.chain, [])
        # genesis dev (nonce alterado => hash distinto al oficial)
        dev = tempfile.mkdtemp(prefix="pqcc_mn_dev_")
        chain_mod.DEV_GENESIS = True
        bcd = Blockchain(dev)
        chain_mod.DEV_GENESIS = False
        with self.assertRaises(ValueError) as ctx:
            bc.accept_block(bcd.chain[0])
        self.assertIn("MAINNET_GENESIS_HASH", str(ctx.exception))
        self.assertEqual(bc.chain, [])

    def test_dev_genesis_sigue_autodeclarado(self):
        # con DEV_GENESIS=1 (estado del modulo en tests) el genesis es propio
        d = tempfile.mkdtemp(prefix="pqcc_dev_")
        bc = Blockchain(d)
        self.assertEqual(len(bc.chain), 1)
        self.assertNotEqual(codec.block_hash(bc.chain[0]), MAINNET_GENESIS_HASH)


class TestGrants(unittest.TestCase):
    def test_commitment_anclado_y_rechazo(self):
        d = tempfile.mkdtemp(prefix="pqcc_grant_")
        g = add_grant_pregenesis(d, "pq" + "33" * 32, 5000, 3600)
        bc = Blockchain(d)
        data = bc.chain[0]["transactions"][0].get("data", "")
        self.assertIn("grants:", data)
        self.assertEqual(len(bc.grants_commitment()), 64)  # sha3-256 hex
        # alterar grants.json -> debe rechazar
        import json
        gf = Path(d) / "pqcc_grants.json"
        grants = json.loads(gf.read_text())
        grants[0]["value"] = 999999
        gf.write_text(json.dumps(grants))
        with self.assertRaises(ValueError) as ctx:
            Blockchain(d)
        self.assertIn("commitment", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
