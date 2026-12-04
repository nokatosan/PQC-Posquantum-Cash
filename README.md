# PosQuantum Cash (PQC)

Cadena de bloques estilo Bitcoin — **PosQuantum Cash**, siglas **PQC** —
con todas las firmas y claves en **ML-DSA (FIPS 204, criptografía
post-cuántica)**, direcciones SHA3-256, consenso binario canónico,
emisión por minería con halving, **DAA de dificultad** (target compacto
estilo nBits), grants premine anclados al génesis y validación completa
en Rust (`pqcc-check`).

> **Nombre público: PosQuantum Cash — siglas: PQC.**
> Identificador técnico interno (paquete/rutas/CLI): `pqcc` /
> `pqcc-check`. Las siglas PQC coinciden con el prefijo técnico por
> convención; el código no cambia.

Guía de ejecución paso a paso: **[PRUEBAS.md](PRUEBAS.md)**.
Especificación del bloque génesis: **[docs/GENESIS.md](docs/GENESIS.md)**.

## Arquitectura

```
pqcc/                  # nodo y cadena (Python)
  crypto.py            # ML-DSA (FIPS 204), direcciones, hashes
  codec.py             # UNICO formato de consenso (binario canonico)
  chain.py             # bloques, UTXO, PoW/DAA, emision, madurez, grants
  wallet.py            # keygen / carga de wallets
  node.py              # CLI: python -m pqcc <cmd>
  __main__.py          # entrypoint
rust/
  src/main.rs          # pqcc-check: verificador independiente en Rust
tests/
  test_consensus.py    # tests de consenso (emision, halving, DAA, grants)
docs/
  GENESIS.md           # especificacion y reproduccion del bloque genesis
```

### Separacion codigo / datos

Todo el estado del nodo vive en `--datadir` (por defecto `.`), **fuera
del repositorio** en despliegues reales:

| Archivo | Contenido |
|---|---|
| `pqcc_chain.bin` | registros `{u32le len | payload}` append-only; payload = `serialize_block` |
| `pqcc_mempool.bin` | idem para transacciones pendientes |
| `pqcc_grants.json` | grants pre-genesis (su hash vive en el genesis) |
| `pqcc_grants.bin` | export binario de 80 B/grant para `pqcc-check` (regenerado por `verify`) |
| `wallet.json` | clave ML-DSA + direccion (**secreto**) |
| `chain_dump.json` | solo `dump` — depuracion, NO consenso |

`.gitignore` excluye `*.json`, `pqcc_chain.bin`, `pqcc_mempool.bin`,
`pqcc_grants.bin`, `rust/target/`, `__pycache__/` y carpetas de datos
habituales (`data*/`, `demo*/`, `node*/`).

## Criptografia poscuantica

Todos los spends llevan `pubkey + firma` ML-DSA en el witness de cada
input; `txid` y `sighash` cubren solo el txbody (el witness queda fuera,
como segwit en Bitcoin).

| Algoritmo | Pubkey | Firma | Total/input | Nivel NIST |
|---|---|---|---|---|
| ML-DSA-44 | 1312 B | 2420 B | ~3.7 KB | Cat 2 |
| **ML-DSA-65** (default) | 1952 B | 3309 B | ~5.3 KB | **Cat 3** |
| ML-DSA-87 | 2592 B | 4627 B | ~7.2 KB | Cat 5 |

- Algoritmo configurable: `PQCC_ALGO=ml_dsa_44|ml_dsa_65|ml_dsa_87`;
  `pqcc-check --algo mldsa44|mldsa65|mldsa87`.
- **Direcciones**: `"pq"` + `SHA3-256(pubkey)` = 32 bytes (256 bits).
  Justificacion frente a Grover: preimage clasica 2^256; con Grover
  ~2^128, a la par de la seguridad de ML-DSA-65. La pubkey NO vive
  on-chain: se revela solo al gastar (hash-only, como Bitcoin).
- Hashes de consenso (txid, sighash, merkle, block_hash, PoW): SHA-256 /
  SHA-256d. Son compromiso de hash, no de claves; Grover aplica igual
  que en Bitcoin.
- ML-DSA-65 elegido como el mas pequeno de FIPS 204 que alcanza NIST
  Category 3 (~AES-256 cuantico). Falcon-512 (~1.5 KB/input) queda como
  mejora futura documentada (riesgo de implementacion por aritmetica
  de punto flotante).

## Formato de consenso (binario canonico)

`codec.py` es el unico formato de consenso. JSON nunca participa en
consenso; solo existe como volcado de depuracion (`dump`).

- **Varint**: CompactSize estilo Bitcoin (`<=0xFC` 1 B; `0xFD`+u16;
  `0xFE`+u32; `0xFF`+u64).
- **TX** = `txbody || witness`:
  - txbody: `vin*{prev_txid[32]|vout u32} vout*{address[32]|value u64BE} data`.
  - witness: por input `pk_len u16|pubkey|sig_len u32|sig` (coinbase: 0/0).
  - `txid = SHA256d(txbody)`; `sighash = SHA256(txbody)`.
- **BLOCK** = header (88 B) + `tx_count varint` + txs:
  `index u32BE | timestamp u64BE | prev_hash[32] | merkle_root[32] |
   nonce u64BE | bits u32BE` — 4+8+32+32+8+4 = **88 bytes**.
- `block_hash = SHA256d(header)`; `merkle_root` = SHA256d por pares con
  duplicado del ultimo si impar.
- Persistencia: registros `u32le len | payload` append-only.

## Reglas de consenso

### Prueba de trabajo (PoW por target compacto)

- Cada header lleva `bits: u32` — el "compact" o nBits de Bitcoin:
  `target_from_bits(bits)` expande a entero de 256 bits
  (`mantissa * 256^(size-3)`, `size = bits >> 24`; `size>34` → 0).
- PoW valido **sii** `SHA256d(header)` (interpretado big-endian) `<= target`.
- `bits_from_target` produce la codificacion canonica; `bits_canonical`
  exige round-trip exacto + target > 0.

### Bloque genesis (autodeclarado)

El bloque 0 **no tiene regla DAA externa**: sus `bits` son los que el
minero eligio. Cualquier validador (Python o Rust) los acepta siempre
que:

1. `bits` sea canonico (`bits_canonical`: round-trip + target > 0).
2. `pow_ok(block)`: `SHA256d(header) <= target_from_bits(bits)`.
3. El resto del consenso del bloque sea valido (coinbase, grants
   commitment, merkle, subsidy, UTXOs sinteticos de grants).

`PQCC_GENESIS_WORK` (default 20 → ~2^20 hashes esperados) controla
**solo la dificultad de minar** el genesis. No es parametro de consenso:
`verify` pasa igual con work=14, 20 o sin la variable. La cadena
compromete los bits del genesis criptograficamente via `prev_hash` del
bloque 1 y el DAA propaga desde ellos. Especificacion completa y
reproduccion: **[docs/GENESIS.md](docs/GENESIS.md)**.

### DAA — ajuste dinamico de dificultad

Regla identica en `chain.py` (`daa_bits`/`required_bits`) y
`rust/src/main.rs` (`daa_bits`/`required_bits`):

- Ventana: `RETARGET_INTERVAL = 144` bloques; `TARGET_BLOCK_TIME =
  600 s/bloque` → `TARGET_TIMESPAN = 86.400 s` (**1 dia** por ventana).
- En alturas `h` multiples de 144:
  `new_target = old_target * clamp(actual, span/4, span*4) / span`,
  con `actual = timestamp[h-1] - timestamp[h-144]` (timestamps de los
  bloques `h-144` y `h-1` de la ventana anterior).
- **Limite de ajuste: x4 por ventana** (en cualquier direccion).
- Fuera de ventana, `bits` debe ser identico al del bloque anterior.
- `PQCC_TESTNET=1` / `pqcc-check --testnet`: desactiva el DAA de forma
  **explicita** (nunca silenciosa) — `bits` queda constante. Util para
  tests; `verify` propaga el flag automaticamente.
- Un bloque con PoW valido pero `bits` incorrectos es **rechazado**.

### Emision (modelo Bitcoin)

| Parametro | Default | Bitcoin |
|---|---|---|
| Subsidio inicial | 100 | 50 BTC |
| Halving | cada 157.680 bloques (**3 anos**) | cada 210.000 (~4 anos) |
| Tope `MAX_MONEY` | 31.000.000 | 21.000.000 |
| Madurez coinbase | 100 bloques | 100 bloques |
| Tiempo objetivo/bloque | 600 s (10 min) | 600 s |

- `subsidy(h) = min(100 >> (h / 157680), MAX_MONEY - supply)`.
  157.680 x 600 s = 94.608.000 s ≈ **3 anos** por periodo de halving.
- Fees: `outputs <= inputs` por tx; el coinbase reclama
  `subsidy + fees` y se valida `cb_out <= subsidy + fees`.
- La emision se detiene exactamente en el tope (verificado en tests).

### Grants (premine con bloqueo, anclado al genesis)

Los grants no son un JSON editable a mano: su compromiso

```
grants_commitment = SHA3-256( encode_grants(grants) )
```

se incrusta en el campo `data` del coinbase del bloque 0
(`height:0;grants:<hex>`), quedando cubierto por `txid -> merkle_root ->
block_hash`.

- Solo definibles **antes** del genesis (`grant` falla si
  `pqcc_chain.bin` ya existe).
- Python y Rust **rechazan la cadena** si `pqcc_grants.json` no
  reproduce el commitment del genesis.
- Un grant no es gastable mientras `block.timestamp < lock_until`
  (validado on-chain por ambos validadores).
- `grants_total + subsidy_inicial <= MAX_MONEY` (31M).
- Registro canonico por grant (80 B): `txid[32] | address[32] |
  value u64BE | lock_until u64BE`.

### Otras reglas validadas

- Doble gasto: rechazado intra-tx, intra-bloque y contra mempool.
- Madurez: coinbase inmaduro (`height - h_cb < 100`) no gastable.
- Cada input: `pubkey` hashea (SHA3-256) a la direccion del UTXO y la
  firma ML-DSA verifica sobre `SHA256(txbody)`.
- Canonicalidad: txid/sighash/merkle/block_hash solo sobre bytes de
  `codec.py`.

## Verificador Rust (`pqcc-check`)

Re-verifica la cadena completa desde cero: PoW/target, prev_hash,
merkle, txid/sighash canonicos, **firmas ML-DSA**, direcciones,
madurez, locks de grants, subsidy+fees con tope, DAA y grants
commitment.

### Compilar

```bash
cd rust
# Linux/macOS:
cargo build --release
# Windows (requiere MSVC Build Tools): usar el wrapper que carga vcvars64
.\build.bat        # o: cmd /c build.bat
```

Binario: `rust/target/release/pqcc-check(.exe)`.

### Uso

`node.py verify` lo invoca solo y le pasa todos los parametros de
consenso (`--subsidy`, `--halving`, `--max-money`, `--maturity`,
`--retarget`, `--block-time`, `--genesis-work`, `--algo`, `--testnet`).

Uso directo:

```bash
pqcc-check <chain.bin> <grants.bin> [--subsidy N] [--halving N] \
    [--max-money N] [--maturity N] [--retarget N] [--block-time N] \
    [--genesis-work N] [--algo mldsa44|mldsa65|mldsa87] [--testnet]
```

Salida: `OK: N bloques, M txs, K firmas verificadas, supply=S` o error
con exit 1.

## CLI del nodo

```
python -m pqcc --datadir <DIR> <cmd>

  keygen   --wallet <w.json>           genera wallet ML-DSA
  address  --wallet <w.json>           muestra la direccion pq...
  balance  --wallet <w.json>           saldo disponible/bloqueado
  utxos    --wallet <w.json>           lista UTXOs propios
  send     --wallet <w.json> --to <addr> --amount N [--fee N]
  mine     --blocks N [--reward <addr>] [--max-txs N] [--wallet <w.json>]
  grant    --to <addr> --amount N --lock-seconds N   (solo pre-genesis)
  info                               estado de la cadena
  dump    [--out chain_dump.json]      volcado JSON (no consenso)
  verify  [--rust <ruta>]              validacion completa via Rust
```

## Variables de entorno

| Variable | Default | Efecto |
|---|---|---|
| `PQCC_ALGO` | `ml_dsa_65` | Algoritmo ML-DSA |
| `PQCC_MAX_MONEY` | `31000000` | Tope de suministro |
| `PQCC_SUBSIDY` | `100` | Subsidio inicial |
| `PQCC_HALVING_INTERVAL` | `157680` | Bloques por halving |
| `PQCC_MATURITY` | `100` | Madurez coinbase |
| `PQCC_LOCK_SECONDS` | `63072000` | Bloqueo por defecto de grants (2 anos) |
| `PQCC_BLOCK_TIME` | `600` | Tiempo objetivo por bloque (s) |
| `PQCC_RETARGET` | `144` | Bloques por ventana DAA |
| `PQCC_GENESIS_WORK` | `20` | Dificultad de MINAR el genesis (no consenso) |
| `PQCC_TESTNET` | — | `1`/`true`/`yes` desactiva el DAA |

Las variables `PQCC_*` de emision/consenso deben ser identicas en todos
los nodos; `verify` las recibe como argumentos desde `node.py`. Solo
`PQCC_GENESIS_WORK` es local a la mineria del bloque 0.

## Pruebas

```bash
pip install -r requirements.txt     # pqcrypto (ML-DSA)
python -m unittest tests.test_consensus -v   # 12 tests de consenso
cd rust && cargo build --release    # o .\build.bat en Windows
```

Los tests cubren: subsidy inicial 100, calendario de halving, tope
MAX_MONEY, DAA neutral/subida/bajada/clamp x4, roundtrip bits<->target,
mineria con retarget + validacion, rechazo de `bits` incorrectos con
PoW valido, y rechazo de grants alterados por commitment.

Guia de ejecucion completa (wallet + grants + verify):
**[PRUEBAS.md](PRUEBAS.md)**.

## Limitaciones del MVP

- Sin red P2P, sin reorgs, sin wallets HD.
- Los grants son UTXOs sinteticos definidos solo en genesis.
- `chain.bin`/`mempool.bin` se reescriben completos al guardar.
- PoW en SHA256d (compromiso de hash, no de claves).
- El genesis es autodeclarado: en una red real el parametro de genesis
  deberia fijarse por version de software, no por entorno del miner.
