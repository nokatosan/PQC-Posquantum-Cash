# PosQuantum Cash

**PQC — Una cadena de bloques UTXO poscuántica**

*Whitepaper técnico — PosQuantum Cash (PQC)*

---

## Resumen

Este documento describe PosQuantum Cash (PQC), una cadena de bloques
UTXO de propósito general construida sobre primitivas criptográficas
resistentes a computación cuántica. El diseño conserva el modelo de
consenso probado de Bitcoin — prueba de trabajo, ajuste de dificultad,
emisión por subsidio con halving y validación por nodos completos — y
sustituye las firmas de curva elíptica por firmas digitales
post-cuánticas estandarizadas (ML-DSA, FIPS 204). La implementación de
referencia consta de un nodo en Python y un verificador de consenso
independiente en Rust que re-valida la cadena completa desde cero.

## 1. El problema

Las cadenas de bloques actuales firman cada gasto con criptografía de
curva elíptica (ECDSA en Bitcoin; Schnorr en Lightning y en propuestas
modernas). La seguridad de estos esquemas descansa en la dificultad de
resolver el problema del logaritmo discreto sobre curvas finitas, un
problema que un computador cuántico de escala suficiente resolvería de
forma eficiente mediante el algoritmo de Shor.

Cuando exista un computador cuántico capaz de ejecutar Shor a la escala
requerida, cualquier clave pública expuesta en la cadena — y toda
transacción firmada después de esa exposición — quedará comprometida.
Una cadena que no migre sus firmas a esquemas post-cuánticos antes de
ese evento heredará una vulnerabilidad sistémica: los fondos en
addresses ya revelados podrán ser robados por cualquiera con la
capacidad cuántica.

La respuesta no es alejarse del modelo UTXO — que ha demostrado más de
una década de seguridad práctica — sino reemplazar únicamente el
primitivo criptográfico vulnerable, minimizando el resto de los
cambios de protocolo.

## 2. La solución: PosQuantum Cash

PQC es una cadena UTXO minimalista con tres decisiones de diseño
centrales:

1. **Firmas ML-DSA-65 (FIPS 204)** en todos los spends. ML-DSA es el
   estándar del NIST para firmas digitales seguras frente a ataques
   cuánticos, derivado del esquema CRYSTALS-Dilithium, con análisis de
   seguridad público y años de escrutinio. La variante 65 ofrece
   seguridad equivalente a NIST Category 3 (~AES-256 cuántico) y es el
   compromiso tamaño/seguridad más eficiente de la familia.
2. **Modelo UTXO sin cambios estructurales**: cada transacción consume
   outputs previos, crea nuevos outputs y puede adjuntar una comisión.
   No hay cuentas, ni estado distinto del conjunto UTXO.
3. **Verificación dual**: el nodo de referencia está escrito en Python
   (minería, mempool, wallet) y un verificador de consenso independiente
   en Rust (`pqcc-check`) re-verifica cada bloque, cada firma ML-DSA,
   la emisión y los grants desde cero. Dos implementaciones del mismo
   consenso permiten la auditoría cruzada.

Las direcciones son `SHA3-256(pubkey)` (32 bytes): el hash de la clave
pública, nunca la clave en sí. La clave pública solo se revela al
gastar, igual que en Bitcoin, de modo que los fondos permanecen
ocultos hasta el momento del spend.

## 3. Trade-offs de ingeniería

Las firmas post-cuánticas son inherentemente más grandes que las de
curva elíptica. Los números reales de este diseño:

| Componente | Tamaño |
|---|---|
| Clave pública ML-DSA-65 | 1952 bytes |
| Firma ML-DSA-65 | 3309 bytes |
| Total por input (witness) | ~5.3 KB |

Una transacción con una entrada ocupa ~5.5 KB en disco — frente a
~250–500 bytes de una equivalente ECDSA. Este es el precio real de la
seguridad cuántica y se acepta conscientemente a cambio de un
protocolo más simple:

- **Sin segwit ni scripts**: el witness viaja pegado a cada input; el
  `txid` cubre solo el txbody, lo que mantiene los identificadores de
  transacción compactos y la lógica de verificación lineal.
- **Direcciones de 32 bytes** (256 bits): justificado frente a Grover,
  que reduce la búsqueda de preimagen a ~2^128 operaciones cuánticas —
  a la par de la seguridad de ML-DSA-65. Recortar a 20 bytes (160 bits)
  habría dejado un margen de solo ~2^80.
- **ML-DSA-65 como default**: es el algoritmo FIPS 204 más pequeño que
  alcanza NIST Category 3. ML-DSA-44 (Cat. 2) y ML-DSA-87 (Cat. 5) son
  configurables por parámetro de consenso local, no por transacción.
- **PoW en SHA-256d**: el compromiso de hash no se ve afectado por
  Shor de la misma forma que las firmas de curva; Grover aplica la
  misma reducción cuadrática que en Bitcoin. Cambiar el PoW no es
  parte de este diseño.
- **Persistencia binaria canónica**: el JSON se reserva para
  depuración; el consenso usa un codec binario de tamaño fijo
  (CompactSize + big-endian) que elimina ambigüedad de serialización.

## 4. Consenso y emisión

### Cabecera de bloque

Cada bloque lleva una cabecera de **88 bytes** de campos fijos:

```
index u32 | timestamp u64 | prev_hash[32] | merkle_root[32] |
nonce u64 | bits u32
```

`bits` codifica el target de PoW en formato compacto (nBits de
Bitcoin). La prueba de trabajo es válida si y solo si
`SHA256d(header) <= target_from_bits(bits)`. La codificación es
canónica: `bits_from_target(target_from_bits(bits)) == bits` y
target > 0.

### Ajuste de dificultad (DAA)

El DAA sigue la regla de Bitcoin con ventana propia:

- Ventana de **144 bloques**. Con tiempo objetivo de **600 s/bloque**
  (10 minutos), cada ventana equivale a **86.400 s = 1 día**.
- En cada altura múltiplo de 144 se recalcula:
  `new_target = old_target * clamp(actual_timespan, span/4, span*4) / span`
  usando los timestamps de los bloques `h-144` y `h-1`.
- **Límite de ajuste: x4 por ventana** en cualquier dirección, lo que
  impide oscilaciones extremas de dificultad.
- Fuera de ventana, `bits` debe ser idéntico al del bloque anterior.
- Un bloque con PoW válido pero `bits` incorrectos es rechazado.

### Bloque génesis autodeclarado

El bloque 0 no tiene una dificultad prefijada por el protocolo:
declara sus propios `bits` y los validadores solo exigen canonicalidad
y PoW válido. La cadena lo compromete criptográficamente a través del
`prev_hash` del bloque 1 y el DAA propaga desde ese valor. Esto permite
que el parámetro de trabajo del génesis sea una decisión de despliegue
(`PQCC_GENESIS_WORK`, solo minería local) y no una constante de
consenso que deba coincidir en todos los nodos. El `data` del coinbase
del génesis incluye el **commitment de grants**
(`grants:<SHA3-256>`), que ancla on-chain las asignaciones premine.

### Emisión

| Parámetro | Valor |
|---|---|
| Subsidio inicial por bloque | **100 PQC** |
| Halving | cada **157.680 bloques** |
| Tiempo objetivo/bloque | 600 s (10 min) |
| Duración del periodo de halving | **~3 años** (157.680 x 600 s = 94.608.000 s) |
| Suministro máximo | **31.000.000 PQC** |
| Madurez de coinbase | 100 bloques |

`subsidy(h) = min(100 >> (h / 157.680), MAX_MONEY - supply)`.
Las comisiones se reciclan íntegramente al coinbase del bloque. La
emisión se detiene exactamente en el tope de 31 millones.

### Grants con timelock en el génesis

El protocolo incluye dos asignaciones personales del creador,
comprometidas criptográficamente en el bloque génesis e inmutables en
consenso. Ningún grant es gastable ni transferible hasta cumplido su
`lock_until` (timestamp), regla validada on-chain por ambos
validadores:

1. **10.000 PQC** (~0,032 % del suministro total) bloqueados por
   **1 año** (31.536.000 s ≈ 52.560 bloques a 600 s/bloque) para uso
   personal del creador una vez cumplido el plazo.
2. **1.000.000 PQC** (~3,22 % del suministro total) bloqueados por
   **3 años** (94.608.000 s = 157.680 bloques, equivalente al primer
   periodo de halving) para uso personal del creador a largo plazo una
   vez cumplido el plazo.

Ambos grants aparecen como UTXOs sintéticos con `height=0` y
`coinbase=false`, sujetos únicamente a la regla de timelock. Su
commitment (`SHA3-256` de la codificación canónica de la lista
completa) se incrusta en el `data` del coinbase del génesis, de modo
que cualquier alteración del archivo local de grants invalida la
cadena entera en Python y en Rust.

## 5. Seguridad de red

- **Doble gasto**: rechazado dentro de una misma transacción, dentro
  de un bloque, contra el mempool local y por los validadores de red.
  Los outpoints gastados quedan registrados para no revivir grants.
- **Consenso verificable**: todo bloque recibido por P2P se re-valida
  con las mismas reglas que la minería local (`accept_block` →
  `validate_block`), incluyendo PoW, DAA, merkle, firmas ML-DSA,
  direcciones, madurez, locks y emisión. El verificador Rust repite el
  proceso de forma independiente.
- **Sin reorgs en el MVP**: `accept_block` rechaza bloques en alturas
  ya conocidas con hash distinto. La reorganización de cadena es trabajo
  futuro.
- **Testnet explícito**: `PQCC_TESTNET=1` / `pqcc-check --testnet`
  desactiva el DAA de forma deliberada para pruebas; nunca se activa de
  forma silenciosa. El modo test no es compatible con mainnet: los
  `bits` constantes del testnet no validarían bajo la regla DAA.
- **P2P mínimo**: sincronización completa desde el bloque 0 (el genesis
  se descarga, no se crea localmente), handshake `VER`, descarga
  secuencial `GETBLOCKS`/`BLOCK`/`DONE`, broadcast de transacciones.
  Sin autenticación ni cifrado en el MVP; la seguridad proviene del
  consenso, no del transporte.

## 6. Implementación de referencia

- `pqcc/` — nodo, cadena, wallet y CLI en Python.
- `rust/src/main.rs` — `pqcc-check`, verificador de consenso
  independiente (~2.6 verificaciones ML-DSA/ms).
- `tests/` — suite de consenso y prueba de integración P2P entre dos
  nodos reales.
- `docs/GENESIS.md` — especificación del bloque génesis.

Parámetros de consenso documentados en `README.md`; guía de ejecución
en `PRUEBAS.md`.

## 7. Trabajo futuro

- Reorgs y selección de cadena por trabajo acumulado.
- inv/getdata, headers-first y relay de bloques entre todos los peers.
- Cifrado y autenticación de transporte (Noise/TLS).
- Compact blocks o filtros de transacciones para reducir ancho de banda.
- Algoritmos ML-DSA configurables por versión de red (44/65/87) con
  política de fork explícita.
- Estimación de tamaño de bloqueo y políticas de cuota de peso.
