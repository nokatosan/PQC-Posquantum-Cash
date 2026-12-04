# PQC poscuantia cash (pqcc)

Cadena de bloques estilo Bitcoin — **"poscuantia cash"** — con todas las
firmas y claves en **ML-DSA (FIPS 204, poscuántica)**, direcciones
SHA3-256, consenso binario canónico, emisión por minería con halving,
grants premine anclados al génesis y validación completa en Rust
(`pqcc-check`).

> Nombre del proyecto: **PQC poscuantia cash**.
> Identificador técnico (rutas/CLI): `pqcc` / `pqcc-check`.

Guía de ejecución: **[PRUEBAS.md](PRUEBAS.md)**.

## Arquitectura

```
pqcc/
  crypto.py   # ML-DSA (PQCC_ALGO), direcciones SHA3-256, SHA256d
  codec.py    # ÚNICO formato de consenso (binario canónico)
  chain.py    # bloques, UTXO, PoW, emision, madurez, grants
  wallet.py   # keygen / carga de wallets
  node.py     # CLI (python -m pqcc ...)
rust/
  src/main.rs # pqcc-check: validación completa (PoW+merkle+firmas+emision+grants)
```

## Grants: asignaciones ancladas al génesis

Los grants (premine con `lock_until`) **no** son un JSON editable a
mano: su compromiso criptográfico

```
grants_commitment = SHA3-256( encode_grants(grants) )
```

se incrusta en el campo `data` del coinbase del **bloque génesis**
(`height:0;grants:<hex>`), quedando cubierto por `txid → merkle_root →
block_hash`. Reglas:

- Los grants solo pueden definirse **antes** del genesis
  (`grant` falla si `pqcc_chain.bin` ya existe).
- Python y Rust **rechazan la cadena** si `pqcc_grants.json` no
  reproduce el commitment del genesis.
- Un grant no es gastable mientras `block.timestamp < lock_until`
  (validado on-chain por ambos validadores).
- `grants_total + subsidy_inicial <= MAX_MONEY` (31M).

## Auditoría de seguridad (estado actual)

- **Doble gasto**: rechazado intra-tx, intra-bloque y contra mempool.
- **Conservación**: `outputs <= inputs` por tx; coinbase `<= subsidy+fees`.
- **Madurez**: coinbase inmaduro (<100 bloques) no gastable.
- **Firmas**: cada input verifica ML-DSA sobre `SHA256(txbody)` y la
  pubkey debe hashear (SHA3-256) a la dirección del UTXO.
- **Canonicalidad**: txid/sighash/merkle/block_hash solo sobre bytes de
  `codec.py`; JSON nunca es consenso.
- **Aislamiento**: todo el estado vive en `--datadir`; no hay rutas
  hardcodeadas. `.gitignore` excluye wallets, `pqcc_*.bin`,
  `pqcc_grants.json`, `rust/target/`.

## Cripto poscuántica: tamaño por input

| Algoritmo | Pubkey | Firma | Total | Nivel NIST |
|---|---|---|---|---|
| ML-DSA-44 | 1312 B | 2420 B | ~3.7 KB | Cat 2 |
| **ML-DSA-65** (default) | 1952 B | 3309 B | ~5.3 KB | **Cat 3** |
| ML-DSA-87 | 2592 B | 4627 B | ~7.2 KB | Cat 5 |

`PQCC_ALGO=ml_dsa_44|ml_dsa_65|ml_dsa_87` (el validador Rust acepta
`--algo mldsa44|mldsa65|mldsa87`).

## Emisión (réplica del modelo Bitcoin)

| Parámetro | Default | Bitcoin |
|---|---|---|
| Subsidio inicial | 150 | 50 BTC |
| Halving | cada 105.120 bloques (~2 años) | cada 210.000 (~4 años) |
| Tope | 31.000.000 | 21.000.000 |
| Madurez coinbase | 100 bloques | 100 bloques |

`subsidy(h) = min(150 >> (h/105120), 31M - supply)`. Las fees se
reciclan. Overrides de prueba: `PQCC_SUBSIDY`, `PQCC_HALVING_INTERVAL`,
`PQCC_MAX_MONEY`, `PQCC_MATURITY`, `PQCC_LOCK_SECONDS`, `PQCC_DIFFICULTY`.

## Limitaciones del MVP

- Sin red P2P, sin reorgs, sin wallets HD.
- Los grants son UTXOs sintéticos definidos solo en genesis (nada de
  asignaciones posteriores consensuadas todavía).
- `chain.bin`/`mempool.bin` se reescriben completos al guardar.
- PoW en SHA256d (compromiso de hash, no de claves).
