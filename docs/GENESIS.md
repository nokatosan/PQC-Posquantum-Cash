# Bloque génesis de PosQuantum Cash (PQC)

Especificación del bloque 0 y reglas de validación. El código de
referencia está en `pqcc/chain.py` (`_create_genesis`,
`_check_grants_commitment`) y `rust/src/main.rs` (verificación del
genesis y del commitment de grants).

## Estructura del bloque génesis

| Campo | Valor |
|---|---|
| `index` | `0` |
| `prev_hash` | `"00" * 32` (32 bytes cero) |
| `timestamp` | `int(time.time())` al momento de crearlo (**no determinista**) |
| `nonce` | buscado por PoW sobre el header de 88 B |
| `bits` | `bits_from_target((2^256 - 1) >> PQCC_GENESIS_WORK)` — **autodeclarado** (ver abajo) |
| `merkle_root` | merkle de un solo txid: el del coinbase |
| transacciones | exactamente 1: el coinbase del génesis |

Si `PQCC_GENESIS_MSG` esta definida al minar, el `data` del coinbase
queda `height:0;grants:<hex>;msg:<texto>` — mensaje verificable
on-chain (marca de tiempo historica), max 120 chars, sin `;`. Los
validadores no lo exigen: es parte del genesis autodeclarado que la red
descarga, no un parametro de consenso.

### Coinbase del génesis

- `inputs`: un único input centinela `{txid: "00"*32, vout: 0xFFFFFFFF,
  pubkey: "", signature: ""}` (como `is_coinbase`).
- `outputs`: una salida a la **dirección de quema**
  `burn_addr = "pq" + SHA3-256(b"pqcc-genesis")` por `100` tokens
  (el subsidy del bloque 0; el coinbase del génesis no es gastable de
  forma práctica al ir a una dirección sin clave conocida).
- `data`: `"height:0;grants:<grants_commitment>"` donde
  `grants_commitment = SHA3-256(encode_grants(grants))` en hex.
  Sin grants, la lista vacía produce el commitment de 0 bytes
  (`SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a`).

### Grants anclados

Cada grant pre-génesis aporta un UTXO sintético
`{txid, vout:0, address, value, lock_until}` que se materializa en el
estado UTXO con `height=0`, `coinbase=false`. El commitment que los
resume vive en el `data` del coinbase → cubierto por `txid →
merkle_root → block_hash`. Alterar `pqcc_grants.json` invalida el
commitment y ambos validadores rechazan la cadena.

## Qué es determinista y qué no

| Elemento | ¿Determinista? | Motivo |
|---|---|---|
| `txid` del coinbase | **Sí** (dados los mismos grants) | `tx_body` no incluye timestamp ni nonce |
| `grants_commitment` | **Sí** | función pura de `encode_grants` |
| `merkle_root` | **Sí** | solo depende del txid del coinbase |
| `timestamp` | **No** | `time.time()` al crear el bloque |
| `nonce` | **No** | depende del timestamp y de `bits` |
| `bits` | **Configurable** | depende de `PQCC_GENESIS_WORK` al minar |
| `block_hash` | **No** | cubre timestamp+nonce+bits |

Consecuencia: dos datadirs con los mismos grants producen el **mismo
txid de coinbase y el mismo commitment**, pero **block_hash
diferentes** (timestamp/nonce/bits distintos). La validez de la cadena
no depende de reproducir el block_hash del génesis.

## Reglas de validación del génesis

### En Python (`Blockchain`)

- `_create_genesis()` construye el bloque descrito arriba y lo mina con
  `_mine_nonce` hasta `pow_ok`.
- `_load()` → `_check_grants_commitment()`: el campo
  `data` del coinbase debe contener `grants:<hex>` igual a
  `SHA3-256(encode_grants(grants locales))`; si no, `ValueError`.
- Los grants se materializan como UTXOs con `lock_until`; el gasto se
  rechaza mientras `block.timestamp < lock_until`.
- `subsidy_for_height(0) = min(100, MAX_MONEY - grants_total)` — el
  genesis nunca puede emitir más del tope.

### En Rust (`pqcc-check`)

1. El genesis debe existir y su `data` debe contener
   `grants:<sha3-256(pqcc_grants.bin)>` — si falta o difiere, exit 1.
2. `bits` debe ser **canónico** (`bits_canonical`: round-trip
   `bits_from_target(target_from_bits(bits)) == bits` y target > 0).
3. `pow_ok(header, bits)`: `SHA256d(header) <= target`.
4. `prev_hash == 0`, coinbase primero, subsidy <= 100 + fees,
   grant locks respetados (`lock_until <= block.timestamp`).

### Genesis "autodeclarado"

Los `bits` del bloque 0 **no se comparan con un valor fijo de
consenso**: el protocolo no fija un `GENESIS_BITS` externo. El genesis
declara su propia dificultad; los validadores solo exigen canonicalidad
+ PoW válido, y el DAA propaga la dificultad desde ese valor vía el
`prev_hash` del bloque 1. `PQCC_GENESIS_WORK` es un parámetro de
**minería local** (qué tan costoso es encontrar el nonce), no de
consenso: `verify` no depende de él.

Fórmula del `bits` de genesis al minar:

```
target  = (2^256 - 1) >> PQCC_GENESIS_WORK      # default work=20
bits    = bits_from_target(target)             # compact u32
```

Valores de referencia (`PQCC_GENESIS_WORK` → `bits`):

| work | bits (hex) | ~hashes esperados |
|---|---|---|
| 20 (default) | `0x1e0fffff` | ~1.048.576 |
| 14 | `0x1f03ffff` | ~16.384 |
| 10 | `0x1f3fffff` | ~1.024 |
| 8 | `0x2000ffff` | ~256 |
| 4 | `0x200fffff` | ~16 |

## Cómo reproducir un génesis desde cero

En un datadir nuevo, con los mismos grants se reproduce el mismo
coinbase/commitment (el `block_hash` varía por timestamp):

```powershell
# 1) datadir limpio + wallet
python -m pqcc --datadir <dir> keygen --wallet <dir>\wallet.json
$ADDR = (Get-Content <dir>\wallet.json | ConvertFrom-Json).address

# 2) grants ANTES del genesis (orden da igual: encode_grants ordena por id)
python -m pqcc --datadir <dir> grant --to $ADDR --amount 10000 --lock-seconds 31536000
python -m pqcc --datadir <dir> grant --to $ADDR --amount 1000000 --lock-seconds 126144000

# 3) primer bloque -> crea y mina el genesis
$env:PQCC_GENESIS_WORK=14     # opcional: mas rapido; no afecta a verify
python -m pqcc --datadir <dir> mine --blocks 1 --wallet <dir>\wallet.json
Remove-Item Env:PQCC_GENESIS_WORK

# 4) verificar
python -m pqcc --datadir <dir> info
python -m pqcc --datadir <dir> verify          # Rust: OK ...
```

### Verificación manual del commitment (sin minar)

```python
python - <<'PY'
import json, hashlib, sys
sys.path.insert(0, ".")
from pqcc import codec
grants = json.load(open("<dir>/pqcc_grants.json"))
print(codec.grants_commitment(grants))   # == campo grants:<hex> del genesis
PY
```

El valor impreso debe coincidir con el sufijo `grants:` del campo
`data` del coinbase del bloque 0 (`python -m pqcc --datadir <dir>
dump` permite inspeccionarlo en JSON de depuración).

## Genesis y sincronización P2P

Un nodo que se une a una red existente **no debe crear su propio
genesis**: `Blockchain(datadir, create_genesis=False)` deja la cadena
vacía y el bloque 0 llega por P2P (`sync`/`node --connect` en
`node.py`). El bloque recibido se valida igual que cualquier otro
(`accept_block` → `validate_block`): bits canónicos, PoW, coinbase,
merkle y —critico— el campo `grants:<commitment>` del `data` debe
coincidir con el `pqcc_grants.json` local. Por eso todo nodo de la red
comparte el mismo archivo de grants público.

## Notas

- `lock_until` de cada grant = `time.time() + lock_seconds` al momento
  de ejecutar `grant` — dos reproducciones en momentos distintos dan
  `lock_until` (y por tanto `txid`/commitment) **diferentes**. Para
  reproducir el commitment exacto hay que usar los mismos
  `pqcc_grants.json` (o los mismos timestamps).
- El subsidy del genesis (100) se suma a `supply` pero va a la
  dirección de quema; las cifras de `supply` en `info`/`verify`
  incluyen grants + subsidy emitido.
