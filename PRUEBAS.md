# PRUEBAS — PosQuantum Cash (PQC) / `pqcc`

Guía paso a paso. Modelo de emisión: **liberación por minería +
halving cada 3 años**, subsidy inicial **100**, tope **31.000.000**,
**DAA de dificultad** cada 144 bloques (target compacto estilo nBits),
grants premine **anclados al genesis** por commitment SHA3-256.
Especificación del bloque génesis: [docs/GENESIS.md](docs/GENESIS.md).

## 0. Requisitos

```powershell
pip install -r requirements.txt     # pqcrypto (ML-DSA)
# Rust (solo para `verify`): https://rustup.rs -> cargo
# Windows: hace falta MSVC Build Tools; usar rust/build.bat:
cd rust; .\build.bat                 # cargo build --release con vcvars
# Linux/macOS: cd rust && cargo build --release
```

El binario queda en `rust/target/release/pqcc-check(.exe)`; `verify`
lo encuentra solo y recibe los parámetros de consenso automáticamente
(subsidy, halving, retarget, genesis-work, testnet).

> **Dificultad**: ya no hay flag `--difficulty`. `PQCC_GENESIS_WORK`
> (default 20 ≈ 2²⁰ hashes) controla solo qué tan difícil es **minar** el
> bloque 0: los `bits` del genesis son autodeclarados y cualquier
> validador los acepta si son canónicos y tienen PoW válido (el DAA
> propaga desde ellos). Por eso `verify` pasa igual minaras con work=14
> o work=20 — ya no hace falta mantener el env var al verificar.
> Para demos rápidas usa `$env:PQCC_GENESIS_WORK=10` (o menor).
> `$env:PQCC_TESTNET=1` desactiva el DAA y mantiene `bits` fijo.

## 1. Arranque inicial: wallet + grants (PowerShell)

Los grants **solo pueden definirse antes del genesis**. Secuencia:

```powershell
# 1) datadir limpio y wallet nueva
python -m pqcc --datadir pqccdata keygen --wallet pqccdata\wallet.json

# 2) anota la direccion pq... que imprime y usala en los grants:
$ADDR = "pq<PEGA_AQUI_TU_DIRECCION>"

# 3) grant A: 10.000 tokens bloqueados 1 año (365 dias = 31.536.000 s)
python -m pqcc --datadir pqccdata grant --to $ADDR --amount 10000 --lock-seconds 31536000

# 4) grant B: 1.000.000 tokens bloqueados 3 años (= 157.680 bloques,
#    el primer halving; 3*365 = 94.608.000 s)
python -m pqcc --datadir pqccdata grant --to $ADDR --amount 1000000 --lock-seconds 94608000

# 5) primer bloque -> crea el genesis y ANCLA el commitment de grants
$env:PQCC_GENESIS_WORK=14        # ~16k hashes, segundos por bloque
python -m pqcc --datadir pqccdata mine --blocks 1 --wallet pqccdata\wallet.json
Remove-Item Env:PQCC_GENESIS_WORK

# 6) verificar saldo, estado y cadena completa
python -m pqcc --datadir pqccdata balance --wallet pqccdata\wallet.json
python -m pqcc --datadir pqccdata info
python -m pqcc --datadir pqccdata verify
```

`balance` mostrará `disponible: 0   bloqueado: 1010000` (los grants)
más lo que minés. `info` muestra `grants_commitment`, `bits`,
`retarget_interval`, `testnet` y `supply`.

> Alternativa: si `$ADDR` ya la tienes en `pqccdata\wallet.json`,
> PowerShell puede leerla:
> `$ADDR = (Get-Content pqccdata\wallet.json | ConvertFrom-Json).address`

## 2. Probar que el grant esta bloqueado y luego liberado

```powershell
# intentar gastar antes del cliff -> error "output bloqueado"
python -m pqcc --datadir pqccdata send --wallet pqccdata\wallet.json --to $ADDR --amount 100

# para la demo, define grants con lock corto en un datadir aparte:
$env:PQCC_GENESIS_WORK=10; $env:PQCC_TESTNET=1; $env:PQCC_MATURITY=2
python -m pqcc --datadir demo keygen --wallet demo\w.json
$D = (Get-Content demo\w.json | ConvertFrom-Json).address
python -m pqcc --datadir demo grant --to $D --amount 5000 --lock-seconds 5
python -m pqcc --datadir demo mine --blocks 1 --wallet demo\w.json
Start-Sleep -Seconds 6
python -m pqcc --datadir demo send --wallet demo\w.json --to $D --amount 100   # ya funciona
python -m pqcc --datadir demo mine --blocks 1 --wallet demo\w.json
python -m pqcc --datadir demo verify          # pqcc-check --testnet auto
python -m pqcc --datadir demo info            # bits fijo, testnet: True
```

## 3. Probar el halving (sin esperar 157k bloques)

```powershell
$env:PQCC_HALVING_INTERVAL=5    # halving cada 5 bloques
$env:PQCC_MATURITY=2            # madurez corta para la demo
$env:PQCC_GENESIS_WORK=10; $env:PQCC_TESTNET=1

python -m pqcc --datadir half mine --blocks 12 --wallet pqccdata\wallet.json
python -m pqcc --datadir half info    # subsidy_now baja a 50 tras el bloque 5
```

Regla: `subsidy(h) = 100 >> (h // HALVING_INTERVAL)`:
0-4→100, 5-9→50, 10-14→25, 15-19→12, ... El `reward=` de `mine` lo
muestra por bloque. En mainnet real: 157.680 bloques × 600 s =
94.608.000 s ≈ **3 años** por periodo de halving.

## 4. Probar el tope de 31M

```powershell
$env:PQCC_MAX_MONEY=1000
$env:PQCC_MATURITY=100
$env:PQCC_GENESIS_WORK=10; $env:PQCC_TESTNET=1

python -m pqcc --datadir cap mine --blocks 10 --wallet pqccdata\wallet.json
python -m pqcc --datadir cap info    # supply se detiene en 1000
```

## 5. Probar el DAA (sin testnet)

```powershell
# DAA activo (sin PQCC_TESTNET), retarget cada 4 bloques para la demo:
$env:PQCC_GENESIS_WORK=6; $env:PQCC_RETARGET=4; $env:PQCC_BLOCK_TIME=600; $env:PQCC_MATURITY=2

python -m pqcc --datadir daa mine --blocks 12 --wallet pqccdata\wallet.json
python -m pqcc --datadir daa info    # bits cambia en alturas 4, 8, 12...
python -m pqcc --datadir daa verify  # Rust aplica el mismo retarget
```

Regla de consenso (idéntica en Python y Rust): en alturas múltiplo de
`RETARGET_INTERVAL`, `new_target = old_target * clamp(actual, span/4,
span*4) / span` con `span = INTERVAL * BLOCK_TIME` (=86.400 s con los
defaults: 144 bloques × 600 s = 1 día). Máximo cambio: **×4** por
ventana. En `mine` verás `bits=` distinto tras cada retarget; `verify`
recalcula y exige los mismos bits — un bloque con PoW válido pero bits
incorrectos es rechazado.

Rechazo de dificultad inválida también cubierto por tests:

```powershell
python -m unittest tests.test_consensus -v
```

## 6. Probar el anclaje de grants

```powershell
# 6a) borrar/alterar pqccdata\pqcc_grants.json -> la cadena se RECHAZA
#     (Python lanza "commitment de grants no coincide" al cargar)
# 6b) pqcc-check tambien lo detecta:
python -m pqcc --datadir pqccdata verify   # "commitment de grants no coincide"
```

## 7. Flujo normal de uso

```powershell
python -m pqcc --datadir pqccdata keygen --wallet pqccdata\wallet2.json
$B = (Get-Content pqccdata\wallet2.json | ConvertFrom-Json).address
python -m pqcc --datadir pqccdata send --wallet pqccdata\wallet.json --to $B --amount 25 --fee 1
python -m pqcc --datadir pqccdata mine --blocks 1 --wallet pqccdata\wallet.json
python -m pqcc --datadir pqccdata balance --wallet pqccdata\wallet2.json
```

## 8. Archivos de datos (`--datadir`)

| Archivo | Contenido |
|---|---|
| `pqcc_chain.bin` | bloques en formato binario canónico (consenso) |
| `pqcc_mempool.bin` | txs pendientes firmadas |
| `pqcc_grants.json` | grants pre-génesis (su hash vive en el genesis) |
| `pqcc_grants.bin` | export temporal para `verify` (regenerado) |
| `wallet.json` | clave ML-DSA + dirección (**secreto, no subir**) |
| `chain_dump.json` | solo `dump` — depuración, NO consenso |

Todos ignorados por `.gitignore`.

## 9. Tests automáticos

```powershell
python -m unittest tests.test_consensus -v
```

Cubren: subsidy inicial 100, calendario de halving, tope MAX_MONEY,
DAA neutral/subida/bajada/clamp ×4, roundtrip bits↔target, minería con
retarget + validación, rechazo de `bits` incorrecto con PoW válido, y
rechazo de grants alterados por commitment.

## 10. Notas

- **Consenso = binario** (`pqcc/codec.py`). txid, sighash, merkle_root,
  block_hash y PoW solo sobre bytes fijos. Header = 88 B e incluye
  `bits` u32 (bytes 84..87).
- **Direcciones**: `pq` + SHA3-256(pubkey) = 32 bytes (256 bits;
  Grover ~2^128, a la par de ML-DSA-65).
- **Firmas ML-DSA ~5.3 KB por input**. Falcon-512 (~1.5 KB) es mejora
  futura.
- P2P minima (TCP): `node`/`sync` para unir nodos a un seed; sin
  reorgs, sin wallets HD, sin inv/getdata ni relay multinivel.
- Prueba de red automatizada: `python -m unittest tests.test_p2p -v`.
- **Ojo**: el formato binario cambió (header con `bits`). Los
  `pqcc_chain.bin` de versiones anteriores son incompatibles — usa un
  datadir nuevo.
