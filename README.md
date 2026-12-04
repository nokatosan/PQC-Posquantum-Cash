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

Whitepaper técnico: **[WHITEPAPER.md](WHITEPAPER.md)**.
Guía de ejecución paso a paso: **[PRUEBAS.md](PRUEBAS.md)**.
Especificación del bloque génesis: **[docs/GENESIS.md](docs/GENESIS.md)**.

## Arquitectura

```
pqcc/                  # nodo y cadena (Python)
  crypto.py            # ML-DSA (FIPS 204), direcciones, hashes
  codec.py             # UNICO formato de consenso (binario canonico)
  chain.py             # bloques, UTXO, PoW/DAA, emision, madurez, grants
  net.py               # capa P2P minima (TCP): handshake, sync, relay
  wallet.py            # keygen / carga de wallets
  node.py              # CLI: python -m pqcc <cmd>
  __main__.py          # entrypoint
rust/
  src/main.rs          # pqcc-check: verificador independiente en Rust
tests/
  test_consensus.py    # tests de consenso (emision, halving, DAA, grants, genesis)
  test_p2p.py          # integracion P2P real entre dos nodos TCP
docs/
  GENESIS.md           # especificacion y reproduccion del bloque genesis
WHITEPAPER.md          # documento tecnico del proyecto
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

### Bloque genesis (fijado en mainnet)

En **mainnet el bloque 0 esta FIJADO en codigo** — no es autodeclarado:

```
MAINNET_GENESIS_HASH =
  00000b53c8efe6bfd37ad5874cd7e5b58b068c87d87292e85a7715094f1a4dd2
MAINNET_GENESIS_GRANTS_COMMITMENT =
  622e20a07efb49113ede6d8b05a8caec928a62c5a200f4e2aeba4662d8aec864
```

(definidos en `pqcc/chain.py` y `rust/src/main.rs`). Cualquier bloque
0 con `block_hash` distinto es **rechazado** al cargar la cadena
(`Blockchain`), al minar/`accept_block` (P2P) y por `pqcc-check`.

`PQCC_GENESIS_WORK` (default 20 → ~2^20 hashes esperados) ya **no
interviene en mainnet**: solo controla la dificultad de MINAR un
genesis en modo desarrollo. La cadena compromete los bits del genesis
via `prev_hash` del bloque 1 y el DAA propaga desde ellos.
Especificacion completa: **[docs/GENESIS.md](docs/GENESIS.md)**.

El genesis se crea automaticamente la primera vez que se instancia
`Blockchain` sobre un datadir vacio **solo en modo desarrollo**
(`PQCC_DEV_GENESIS=1` o `PQCC_TESTNET=1`). En mainnet un datadir vacio
**no crea genesis**: falla con un error que indica sincronizar desde un
seed (`sync --connect` / `node --connect`). Por eso `mine --blocks 1`
en un datadir dev nuevo produce **génesis + bloque 1** (height=1);
el bloque 0 nunca se mina "a mano" en mainnet.
`PQCC_GENESIS_MSG` (opcional, max 120 chars, sin `;`) se incrusta como
`;msg:<texto>` en el `data` del coinbase — solo aplica al genesis
minado en modo desarrollo.

**Implicacion para la red**: en mainnet el bloque 0 es unico y esta en
el codigo — dos nodos ya no pueden divergir en el genesis. Un nodo que
se une **no crea genesis propio**: lo descarga del seed
(`create_genesis=False` en `Blockchain`, usado por `node --connect` y
`sync`). El nodo que une debe tener el mismo `pqcc_grants.json` que el
seed — el commitment del genesis se verifica on-chain y un archivo
distinto hace rechazar el bloque 0. En modo desarrollo
(`PQCC_DEV_GENESIS=1`) el genesis vuelve a ser autodeclarado y cada
nodo dev crea el suyo.

## Red P2P

Capa minima en `pqcc/net.py` (TCP, tramas `u32le len | u8 cmd |
payload`):

| cmd | direccion | proposito |
|---|---|---|
| `VER` | ambos | handshake: height + tip hash |
| `GETBLOCKS` | peer -> seed | pedir bloques desde una altura |
| `BLOCK` | seed -> peer | un bloque (`serialize_block`) |
| `DONE` | seed -> peer | fin de la lista de bloques |
| `TX` | broadcast | tx de mempool (`serialize_tx`) |

- **Sincronizacion**: el peer envia `GETBLOCKS` con su altura; el seed
  responde con todos los bloques hasta la punta y `DONE`. Cada bloque
  recibido pasa por `Blockchain.accept_block` → `validate_block`
  completo (PoW, DAA, merkle, firmas, grants, emision). El genesis
  tambien se valida (bits canonicos + commitment de grants).
- **Mempool**: las txs se emiten como `TX` a todos los peers conectados
  (broadcast simple, sin inv/getdata ni relay multinivel en el MVP).
- **Sin autenticacion ni cifrado** (MVP): la seguridad la da el
  consenso — datos invalidos se rechazan, un peer malicioso solo
  desperdicia ancho de banda.
- **Reload periodico**: el daemon `node` recarga `pqcc_chain.bin`
  desde disco en cada ciclo de sincronizacion, asi que bloques minados
  con `mine` en otro proceso se sirven a los peers en el siguiente
  `--sync-interval` (modelo pull; no hay push de nuevos tips).
- No hay reorgs: `accept_block` rechaza bloques en alturas ya
  conocidas con hash distinto.

### Conectar un nodo a un seed

```powershell
# sincronizacion puntual (una pasada) desde un seed publico:
python -m pqcc --datadir mi_nodo sync --connect SEED_IP:PUERTO

# nodo persistente: escucha peers y sincroniza con seeds cada 30 s:
python -m pqcc --datadir mi_nodo node --listen 0.0.0.0:8333 --connect SEED_IP:PUERTO
# mas seeds: repetir --connect SEED2:PUERTO --connect SEED3:PUERTO
```

> **Importante**: si el datadir esta vacio y usas `--connect`, NO se
> crea genesis local — el bloque 0 (con el commitment de grants de la
> red) llega del seed. Copia el `pqcc_grants.json` publico de la red a
> tu datadir **antes** del primer `sync`/`node`, o el genesis se
> rechazara por commitment.

Prueba automatica de sincronizacion real entre dos nodos:
`python -m unittest tests.test_p2p -v` (levanta dos nodos TCP en
127.0.0.1, sincroniza desde el bloque 0 y verifica con `pqcc-check`).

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
    [--genesis-work N] [--algo mldsa44|mldsa65|mldsa87] [--testnet] \
    [--dev-genesis]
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
  sync    --connect HOST:PUERTO        sincroniza una vez desde un seed
  node    [--listen H:P] [--connect H:P ...] [--sync-interval S]
                                      nodo P2P persistente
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
| `PQCC_GENESIS_WORK` | `20` | Dificultad de MINAR un genesis en modo dev (no consenso, no mainnet) |
| `PQCC_GENESIS_MSG` | — | Mensaje opcional en el `data` del coinbase del genesis dev (max 120 chars, sin `;`) |
| `PQCC_DEV_GENESIS` | — | `1`/`true`/`yes` permite genesis autodeclarado (cadenas dev; implica `PQCC_TESTNET` a efectos de genesis) |
| `PQCC_TESTNET` | — | `1`/`true`/`yes` desactiva el DAA y permite genesis dev |

Las variables `PQCC_*` de emision/consenso deben ser identicas en todos
los nodos; `verify` las recibe como argumentos desde `node.py`. Solo
`PQCC_GENESIS_WORK` es local a la mineria del bloque 0.

## Pruebas

```bash
pip install -r requirements.txt     # pqcrypto (ML-DSA)
python -m unittest discover tests -v   # 17 tests
cd rust && cargo build --release    # o .\build.bat en Windows
```

Los tests cubren: subsidy inicial 100, calendario de halving, tope
MAX_MONEY, DAA neutral/subida/bajada/clamp x4, roundtrip bits<->target,
mineria con retarget + validacion, rechazo de `bits` incorrectos con
PoW valido, genesis con `PQCC_GENESIS_MSG` (modo dev), grants
bloqueados tras genesis, divergencia de bloque 0, **genesis de mainnet
fijado** (no se crea en datadir vacio, se rechaza una cadena dev
cargada y un bloque 0 con hash distinto), grants alterados por
commitment, y **sincronizacion P2P real** entre dos nodos (descarga
desde el bloque 0, verificacion con `pqcc-check --dev-genesis`,
rechazo de grants distintos).

Guia de ejecucion completa (wallet + grants + verify):
**[PRUEBAS.md](PRUEBAS.md)**.

## Checklist release v0.1.0

- [x] Codigo Python (`pqcc/`) + verificador Rust (`pqcc-check`) con el
      mismo consenso; suite `tests/` (consenso + P2P) en verde.
- [x] Datos fuera del repo: `*.json`, `pqcc_chain.bin`,
      `pqcc_mempool.bin`, `pqcc_grants.bin` y datadirs ignorados por
      `.gitignore` (verificado con `git check-ignore`).
- [x] Grants anclados al genesis por commitment SHA3-256; solo
      definibles pre-genesis.
- [x] Genesis con mensaje verificable on-chain: `PQCC_GENESIS_MSG`
      (max 120 chars, sin `;`) se incrusta como `;msg:<texto>` en el
      `data` del coinbase — definirlo ANTES del primer minado de
      mainnet junto con los grants.
- [x] Genesis de mainnet creado con los 2 grants (10.000 PQC x1 ano,
      1.000.000 PQC x3 anos) y mensaje `PQCC_GENESIS_MSG` — commitment
      `grants:622e20a0...` en el `data` del coinbase, verificado con
      `pqcc-check`. **Inmutable: no regenerar.**
- [x] Genesis de mainnet **fijado en codigo** (`MAINNET_GENESIS_HASH` +
      `MAINNET_GENESIS_GRANTS_COMMITMENT` en Python y Rust): en modo
      mainnet no se crea ni se acepta ningun otro bloque 0; el
      autodeclarado queda solo para `PQCC_DEV_GENESIS=1`/`PQCC_TESTNET=1`.
- [ ] Publicar: seed `node --listen` con el datadir de mainnet, el
      `pqcc_grants.json` publico para los peers, y la IP:PUERTO del seed.
- [ ] Release binaria: `cargo build --release` en `rust/` produce
      `pqcc-check`; el resto es Python puro (`requirements.txt`:
      `pqcrypto`).

## Limitaciones del MVP

- Sin reorgs, sin wallets HD, sin inv/getdata ni relay multinivel.
- P2P sin autenticacion ni cifrado (MVP); la validez la da el consenso.
- Los grants son UTXOs sinteticos definidos solo en genesis.
- `chain.bin`/`mempool.bin` se reescriben completos al guardar.
- PoW en SHA256d (compromiso de hash, no de claves).
- El genesis de mainnet esta fijado en codigo; el autodeclarado solo
  existe en modo desarrollo (`PQCC_DEV_GENESIS`/`PQCC_TESTNET`).
