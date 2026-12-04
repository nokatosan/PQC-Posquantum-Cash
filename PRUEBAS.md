# PRUEBAS — PQC poscuantia cash (pqcc)

Guía paso a paso. Modelo de emisión: **liberación por minería +
halving**, tope **31.000.000**, grants premine **anclados al genesis**
por commitment SHA3-256.

## 0. Requisitos

```powershell
pip install -r requirements.txt     # pqcrypto (ML-DSA)
# Rust (solo para `verify`): https://rustup.rs -> cargo
# Windows: hace falta MSVC Build Tools; usar rust/build.bat:
cd rust; .\build.bat                 # cargo build --release con vcvars
# Linux/macOS: cd rust && cargo build --release
```

El binario queda en `rust/target/release/pqcc-check(.exe)`; `verify`
lo encuentra solo.

## 1. Arranque inicial: wallet + grants (PowerShell)

Los grants **solo pueden definirse antes del genesis**. Secuencia:

```powershell
# 1) datadir limpio y wallet nueva
python -m pqcc --datadir pqccdata keygen --wallet pqccdata\wallet.json

# 2) anota la direccion pq... que imprime y usala en los grants:
$ADDR = "pq<PEGA_AQUI_TU_DIRECCION>"

# 3) grant A: 10.000 tokens bloqueados 1 año (365 dias = 31.536.000 s)
python -m pqcc --datadir pqccdata grant --to $ADDR --amount 10000 --lock-seconds 31536000

# 4) grant B: 1.000.000 tokens bloqueados 4 años (4*365 = 126.144.000 s)
python -m pqcc --datadir pqccdata grant --to $ADDR --amount 1000000 --lock-seconds 126144000

# 5) primer bloque -> crea el genesis y ANCLA el commitment de grants
python -m pqcc --datadir pqccdata mine --blocks 1 --wallet pqccdata\wallet.json --difficulty 18

# 6) verificar saldo, estado y cadena completa
python -m pqcc --datadir pqccdata balance --wallet pqccdata\wallet.json
python -m pqcc --datadir pqccdata info
python -m pqcc --datadir pqccdata verify
```

`balance` mostrará `disponible: 0   bloqueado: 1010000` (los grants)
más lo que minés. `info` muestra `grants_commitment` y `supply`.

> Alternativa: si `$ADDR` ya la tienes en `pqccdata\wallet.json`,
> PowerShell puede leerla:
> `$ADDR = (Get-Content pqccdata\wallet.json | ConvertFrom-Json).address`

## 2. Probar que el grant esta bloqueado y luego liberado

```powershell
# intentar gastar antes del cliff -> error "output bloqueado"
python -m pqcc --datadir pqccdata send --wallet pqccdata\wallet.json --to $ADDR --amount 100

# para la demo, define grants con lock corto en un datadir aparte:
python -m pqcc --datadir demo keygen --wallet demo\w.json
$D = (Get-Content demo\w.json | ConvertFrom-Json).address
python -m pqcc --datadir demo grant --to $D --amount 5000 --lock-seconds 5
python -m pqcc --datadir demo mine --blocks 1 --wallet demo\w.json --difficulty 10
Start-Sleep -Seconds 6
python -m pqcc --datadir demo send --wallet demo\w.json --to $D --amount 100   # ya funciona
python -m pqcc --datadir demo mine --blocks 1 --wallet demo\w.json --difficulty 10
python -m pqcc --datadir demo verify
```

## 3. Probar el halving (sin esperar 105k bloques)

```powershell
$env:PQCC_HALVING_INTERVAL=5    # halving cada 5 bloques
$env:PQCC_MATURITY=2            # madurez corta para la demo
$env:PQCC_DIFFICULTY=10

python -m pqcc --datadir half mine --blocks 12 --wallet pqccdata\wallet.json --difficulty 10
python -m pqcc --datadir half info    # subsidy_now baja a 75 tras el bloque 5
```

Regla: `subsidy(h) = 150 >> (h // HALVING_INTERVAL)`:
0-4→150, 5-9→75, 10-14→37, 15-19→18, ... El `reward=` de `mine` lo
muestra por bloque.

## 4. Probar el tope de 31M

```powershell
$env:PQCC_MAX_MONEY=1000
$env:PQCC_MATURITY=100
$env:PQCC_DIFFICULTY=10

python -m pqcc --datadir cap mine --blocks 10 --wallet pqccdata\wallet.json --difficulty 10
python -m pqcc --datadir cap info    # supply se detiene en 1000
```

## 5. Probar el anclaje de grants

```powershell
# 5a) borrar/alterar pqccdata\pqcc_grants.json -> la cadena se RECHAZA
#     (Python lanza "commitment de grants no coincide" al cargar)
# 5b) pqcc-check tambien lo detecta:
python -m pqcc --datadir pqccdata verify   # "commitment de grants no coincide"
```

## 6. Flujo normal de uso

```powershell
python -m pqcc --datadir pqccdata keygen --wallet pqccdata\wallet2.json
$B = (Get-Content pqccdata\wallet2.json | ConvertFrom-Json).address
python -m pqcc --datadir pqccdata send --wallet pqccdata\wallet.json --to $B --amount 25 --fee 1
python -m pqcc --datadir pqccdata mine --blocks 1 --wallet pqccdata\wallet.json --difficulty 18
python -m pqcc --datadir pqccdata balance --wallet pqccdata\wallet2.json
```

## 7. Archivos de datos (`--datadir`)

| Archivo | Contenido |
|---|---|
| `pqcc_chain.bin` | bloques en formato binario canónico (consenso) |
| `pqcc_mempool.bin` | txs pendientes firmadas |
| `pqcc_grants.json` | grants pre-génesis (su hash vive en el genesis) |
| `pqcc_grants.bin` | export temporal para `verify` (regenerado) |
| `wallet.json` | clave ML-DSA + dirección (**secreto, no subir**) |
| `chain_dump.json` | solo `dump` — depuración, NO consenso |

Todos ignorados por `.gitignore`.

## 8. Notas

- **Consenso = binario** (`pqcc/codec.py`). txid, sighash, merkle_root,
  block_hash y PoW solo sobre bytes fijos.
- **Direcciones**: `pq` + SHA3-256(pubkey) = 32 bytes (256 bits;
  Grover ~2^128, a la par de ML-DSA-65).
- **Firmas ML-DSA ~5.3 KB por input**. Falcon-512 (~1.5 KB) es mejora
  futura.
- Sin red P2P, sin reorgs, sin wallets HD.
