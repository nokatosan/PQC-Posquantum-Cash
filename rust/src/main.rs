//! pqcc-check: validacion completa de la cadena pqcc en Rust.
//!
//! Replica EXACTAMENTE el formato de consenso de pqcc/codec.py:
//!   - txid   = SHA256d(txbody)
//!   - sighash= SHA256(txbody)
//!   - block_hash = SHA256d(header de 85 bytes)
//!   - PoW    = SHA256d(header) <= target_from_bits(bits)  (compact nBits)
//!   - firmas = ML-DSA-65 (FIPS 204), mensaje = sighash
//!   - direccion = SHA3-256(pubkey)
//!
//! Uso:
//!   pqcc-check <chain.bin> <grants.bin> [--subsidy N] [--halving N]
//!               [--max-money N] [--maturity N]
//!
//! chain.bin: registros {u32 len LE | block bytes}
//! grants.bin: registros fijos de 80 bytes {txid32 | addr32 | value u64 BE | lock u64 BE}

use ml_dsa::{
    EncodedVerifyingKey, KeyInit, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, Verifier,
    VerifyingKey,
};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::collections::HashMap;
use uint::construct_uint;
use std::fs;
use std::process::exit;
use std::time::Instant;

construct_uint! { struct U256(4); }
construct_uint! { struct U512(8); }

// ---------- parametros (deben coincidir con pqcc/chain.py) ----------

// Genesis oficial de mainnet, fijado en consenso (identico a
// MAINNET_GENESIS_HASH en pqcc/chain.py).
const MAINNET_GENESIS_HASH: [u8; 32] = [
    0x00, 0x00, 0x0b, 0x53, 0xc8, 0xef, 0xe6, 0xbf, 0xd3, 0x7a, 0xd5, 0x87,
    0x4c, 0xd7, 0xe5, 0xb5, 0x8b, 0x06, 0x8c, 0x87, 0xd8, 0x72, 0x92, 0xe8,
    0x5a, 0x77, 0x15, 0x09, 0x4f, 0x1a, 0x4d, 0xd2,
];

struct Params {
    subsidy: u64,
    halving_interval: u64,
    max_money: u64,
    maturity: u64,
    algo: String,          // "mldsa44" | "mldsa65" | "mldsa87"
    retarget_interval: u64,
    block_time: u64,
    genesis_work: u32,
    testnet: bool,         // PQCC_TESTNET: desactiva DAA (solo explicito)
    dev_genesis: bool,     // genesis autodeclarado (dev/test), no mainnet
}

// ---------- primitivas ----------

fn sha256d(data: &[u8]) -> [u8; 32] {
    let h1 = Sha256::digest(data);
    let h2 = Sha256::digest(h1);
    h2.into()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ---------- PoW por target (compact nBits, identico a codec.py) ----------

const U256_MAX: U256 = U256([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

fn target_from_bits(bits: u32) -> U256 {
    let size = (bits >> 24) as usize;
    let word = (bits & 0x007F_FFFF) as u64;
    if size <= 3 {
        return U256::from(word) >> (8 * (3 - size));
    }
    if size > 34 {
        return U256::zero();
    }
    U256::from(word) << (8 * (size - 3))
}

fn bits_from_target(target: U256) -> u32 {
    if target.is_zero() {
        return 0;
    }
    let target = if target > U256_MAX { U256_MAX } else { target };
    let mut be = [0u8; 32];
    target.to_big_endian(&mut be);
    // size = bytes significativos
    let mut size = 32usize;
    while size > 0 && be[32 - size] == 0 {
        size -= 1;
    }
    if size == 0 {
        return 0;
    }
    let word: u32 = if size <= 3 {
        // target cabe en `size` bytes bajos -> alinear a 3 bytes
        let mut buf = [0u8; 8];
        buf[8 - size..].copy_from_slice(&be[32 - size..]);
        let v = u64::from_be_bytes(buf) << (8 * (3 - size));
        (v & 0x007F_FFFF) as u32
    } else {
        // top 3 bytes SIGNIFICATIVOS = target >> 8*(size-3) (< 2^24)
        let w256 = target >> (8 * (size - 3));
        let mut wb = [0u8; 32];
        w256.to_big_endian(&mut wb);
        let mut w = u32::from_be_bytes([0, wb[29], wb[30], wb[31]]);
        if w & 0x0080_0000 != 0 {
            w >>= 8;
            size += 1;
        }
        w & 0x007F_FFFF
    };
    ((size as u32) << 24) | word
}

fn pow_ok(header: &[u8], bits: u32) -> bool {
    let h = sha256d(header);
    U256::from_big_endian(&h) <= target_from_bits(bits)
}

fn u256_as_u512(x: U256) -> U512 {
    let mut w = [0u64; 8];
    w[..4].copy_from_slice(&x.0);
    U512(w)
}

fn daa_bits(prev_bits: u32, t_old: u64, t_new: u64,
            retarget_interval: u64, block_time: u64) -> u32 {
    let target_timespan = retarget_interval * block_time;
    let old = target_from_bits(prev_bits);
    let actual = (t_new as i128 - t_old as i128)
        .clamp((target_timespan / 4) as i128, (target_timespan * 4) as i128);
    // new_target = old * actual / target_timespan  (U512 para no desbordar)
    let num = u256_as_u512(old) * U512::from(actual as u64);
    let new = num / U512::from(target_timespan);
    let capped = if new > u256_as_u512(U256_MAX) {
        u256_as_u512(U256_MAX)
    } else {
        new
    };
    let mut be = [0u8; 64];
    capped.to_big_endian(&mut be);
    let t256 = U256::from_big_endian(&be[32..]);
    bits_from_target(t256)
}

fn bits_canonical(bits: u32) -> bool {
    let t = target_from_bits(bits);
    t != U256::zero() && bits_from_target(t) == bits
}

fn required_bits(height: u64, blocks: &[Block], p: &Params) -> u32 {
    if height == 0 {
        // genesis autodeclarado: sus bits son los que mino, la cadena los
        // compromete via prev_hash y el DAA propaga desde ellos. Se
        // exige codificacion canonica + PoW (checks aparte en el loop).
        return blocks[0].bits;
    }
    let prev = &blocks[(height - 1) as usize];
    if p.testnet || height % p.retarget_interval != 0 {
        return prev.bits;
    }
    let t_old = blocks[(height - p.retarget_interval) as usize].timestamp;
    daa_bits(prev.bits, t_old, prev.timestamp, p.retarget_interval, p.block_time)
}

fn genesis_bits(work: u32) -> u32 {
    bits_from_target(U256_MAX >> work)
}

fn merkle_root(txids: &[[u8; 32]]) -> [u8; 32] {
    if txids.is_empty() {
        return [0u8; 32];
    }
    let mut layer: Vec<[u8; 32]> = txids.to_vec();
    while layer.len() > 1 {
        if layer.len() % 2 == 1 {
            let last = *layer.last().unwrap();
            layer.push(last);
        }
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(&pair[1]);
            next.push(sha256d(&buf));
        }
        layer = next;
    }
    layer[0]
}

// ---------- parser ----------

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8, String> {
        let v = *self.buf.get(self.pos).ok_or("eof")?;
        self.pos += 1;
        Ok(v)
    }
    fn u32(&mut self) -> Result<u32, String> {
        let v = u32::from_be_bytes(self.take(4)?.try_into().unwrap());
        Ok(v)
    }
    fn u64(&mut self) -> Result<u64, String> {
        let v = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
        Ok(v)
    }
    fn u16le(&mut self) -> Result<u16, String> {
        let v = u16::from_le_bytes(self.take(2)?.try_into().unwrap());
        Ok(v)
    }
    fn u32le(&mut self) -> Result<u32, String> {
        let v = u32::from_le_bytes(self.take(4)?.try_into().unwrap());
        Ok(v)
    }
    fn u64le(&mut self) -> Result<u64, String> {
        let v = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
        Ok(v)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let s = self.buf.get(self.pos..self.pos + n).ok_or("eof")?;
        self.pos += n;
        Ok(s)
    }
    fn varint(&mut self) -> Result<u64, String> {
        let b = self.u8()?;
        match b {
            0xFF => self.u64le(),
            0xFE => Ok(self.u32le()? as u64),
            0xFD => Ok(self.u16le()? as u64),
            n => Ok(n as u64),
        }
    }
}

#[derive(Clone)]
struct TxIn {
    txid: [u8; 32],
    vout: u32,
    pubkey: Vec<u8>,
    sig: Vec<u8>,
}

#[derive(Clone)]
struct TxOut {
    addr: [u8; 32],
    value: u64,
}

struct Tx {
    body: Vec<u8>,   // bytes canonicos (sin witness)
    data: Vec<u8>,   // campo data (p.ej. "height:N;grants:<hex>")
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
}

impl Tx {
    fn txid(&self) -> [u8; 32] {
        sha256d(&self.body)
    }
    fn sighash(&self) -> [u8; 32] {
        sha256(&self.body)
    }
    fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1
            && self.inputs[0].txid == [0u8; 32]
            && self.inputs[0].vout == 0xFFFF_FFFF
    }
}

fn parse_tx(c: &mut Cursor) -> Result<Tx, String> {
    let body_start = c.pos;
    let vin_count = c.varint()? as usize;
    if vin_count > 1_000_000 {
        return Err("vin_count absurdp".into());
    }
    let mut inputs = Vec::with_capacity(vin_count);
    for _ in 0..vin_count {
        let txid: [u8; 32] = c.take(32)?.try_into().unwrap();
        let vout = c.u32()?;
        inputs.push(TxIn { txid, vout, pubkey: vec![], sig: vec![] });
    }
    let vout_count = c.varint()? as usize;
    if vout_count > 1_000_000 {
        return Err("vout_count absurdo".into());
    }
    let mut outputs = Vec::with_capacity(vout_count);
    for _ in 0..vout_count {
        let addr: [u8; 32] = c.take(32)?.try_into().unwrap();
        let value = c.u64()?;
        outputs.push(TxOut { addr, value });
    }
    let data_len = c.varint()? as usize;
    let data = c.take(data_len)?.to_vec();
    let body_end = c.pos;
    // witness: una entrada por vin
    for inp in inputs.iter_mut() {
        let pk_len = c.u16le()? as usize;
        inp.pubkey = c.take(pk_len)?.to_vec();
        let sig_len = c.u32le()? as usize;
        inp.sig = c.take(sig_len)?.to_vec();
    }
    Ok(Tx {
        body: c.buf[body_start..body_end].to_vec(),
        data,
        inputs,
        outputs,
    })
}

struct Block {
    index: u32,
    timestamp: u64,
    prev_hash: [u8; 32],
    merkle_root: [u8; 32],
    bits: u32,
    header: Vec<u8>, // 88 bytes
    txs: Vec<Tx>,
}

fn parse_block(buf: &[u8]) -> Result<Block, String> {
    if buf.len() < 88 {
        return Err("bloque truncado".into());
    }
    let mut c = Cursor { buf, pos: 88 };
    let tx_count = c.varint()? as usize;
    let mut txs = Vec::with_capacity(tx_count.min(1_000_000));
    for _ in 0..tx_count {
        txs.push(parse_tx(&mut c)?);
    }
    Ok(Block {
        index: u32::from_be_bytes(buf[0..4].try_into().unwrap()),
        timestamp: u64::from_be_bytes(buf[4..12].try_into().unwrap()),
        prev_hash: buf[12..44].try_into().unwrap(),
        merkle_root: buf[44..76].try_into().unwrap(),
        bits: u32::from_be_bytes(buf[84..88].try_into().unwrap()),
        header: buf[..88].to_vec(),
        txs,
    })
}

// ---------- estado ----------

#[derive(Clone)]
struct Utxo {
    addr: [u8; 32],
    value: u64,
    height: u32,
    coinbase: bool,
    lock_until: u64,
}

type UtxoSet = HashMap<([u8; 32], u32), Utxo>;

fn subsidy_for(height: u64, p: &Params, supply: u64) -> u64 {
    let halvings = height / p.halving_interval;
    let scheduled = if halvings >= 63 {
        0
    } else {
        p.subsidy >> halvings
    };
    scheduled.min(p.max_money.saturating_sub(supply))
}

fn verify_sig<P: MlDsaParams>(pk: &[u8], msg: &[u8; 32], sig: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let vk = VerifyingKey::<P>::new(&enc);
    let Ok(signature) = Signature::<P>::try_from(sig) else {
        return false;
    };
    vk.verify(msg, &signature).is_ok()
}

fn verify_sig_algo(algo: &str, pk: &[u8], msg: &[u8; 32], sig: &[u8]) -> bool {
    match algo {
        "mldsa44" => verify_sig::<MlDsa44>(pk, msg, sig),
        "mldsa87" => verify_sig::<MlDsa87>(pk, msg, sig),
        _ => verify_sig::<MlDsa65>(pk, msg, sig),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("uso: pqcc-check <chain.bin> <grants.bin> [--subsidy N] [--halving N] [--max-money N] [--maturity N] [--algo mldsa44|mldsa65|mldsa87]");
        exit(2);
    }
    let mut p = Params {
        subsidy: 100,
        halving_interval: 157_680,
        max_money: 31_000_000,
        maturity: 100,
        algo: "mldsa65".to_string(),
        retarget_interval: 144,
        block_time: 600,
        genesis_work: 20,
        testnet: false,
        dev_genesis: false,
    };
    let mut i = 3;
    while i < args.len() {
        if args[i] == "--testnet" {
            p.testnet = true;
            i += 1;
            continue;
        }
        if args[i] == "--dev-genesis" {
            p.dev_genesis = true;
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--algo" => {
                if let Some(v) = args.get(i + 1) {
                    p.algo = v.clone();
                }
            }
            _ => {
                let val = args.get(i + 1).and_then(|s| s.parse::<u64>().ok());
                match args[i].as_str() {
                    "--subsidy" => p.subsidy = val.unwrap_or(p.subsidy),
                    "--halving" => p.halving_interval = val.unwrap_or(p.halving_interval),
                    "--max-money" => p.max_money = val.unwrap_or(p.max_money),
                    "--maturity" => p.maturity = val.unwrap_or(p.maturity),
                    "--retarget" => p.retarget_interval = val.unwrap_or(p.retarget_interval),
                    "--block-time" => p.block_time = val.unwrap_or(p.block_time),
                    "--genesis-work" => {
                        p.genesis_work = val.unwrap_or(p.genesis_work as u64) as u32
                    }
                    _ => {}
                }
            }
        }
        i += 2;
    }
    if !matches!(p.algo.as_str(), "mldsa44" | "mldsa65" | "mldsa87") {
        eprintln!("--algo invalido: {}", p.algo);
        exit(2);
    }

    let t0 = Instant::now();
    let chain_bytes = match fs::read(&args[1]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("no se pudo leer {}: {e}", args[1]);
            exit(2);
        }
    };
    let grants_bytes = fs::read(&args[2]).unwrap_or_default();

    // Cargar grants en el UTXO inicial
    let mut utxo: UtxoSet = HashMap::new();
    let mut supply: u64 = 0;
    for rec in grants_bytes.chunks_exact(80) {
        let txid: [u8; 32] = rec[0..32].try_into().unwrap();
        let addr: [u8; 32] = rec[32..64].try_into().unwrap();
        let value = u64::from_be_bytes(rec[64..72].try_into().unwrap());
        let lock = u64::from_be_bytes(rec[72..80].try_into().unwrap());
        utxo.insert(
            (txid, 0),
            Utxo { addr, value, height: 0, coinbase: false, lock_until: lock },
        );
        supply += value;
    }

    // Leer registros {u32 len | block}
    let mut blocks: Vec<Block> = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= chain_bytes.len() {
        let len = u32::from_le_bytes(chain_bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + len > chain_bytes.len() {
            eprintln!("registro de bloque truncado");
            exit(1);
        }
        match parse_block(&chain_bytes[pos..pos + len]) {
            Ok(b) => blocks.push(b),
            Err(e) => {
                eprintln!("bloque malformado en offset {pos}: {e}");
                exit(1);
            }
        }
        pos += len;
    }

    // 0) commitment de grants: SHA3-256(grants.bin) debe aparecer como
    // `grants:<hex>` en el data del coinbase del genesis. Asi nadie puede
    // alterar el archivo de grants sin romper el anclaje.
    if let Some(genesis) = blocks.first() {
        let mut h = Sha3_256::new();
        h.update(&grants_bytes);
        let digest: [u8; 32] = h.finalize().into();
        let expected = digest.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let data = String::from_utf8_lossy(&genesis.txs[0].data);
        let mut found: Option<&str> = None;
        for field in data.split(';') {
            if let Some(v) = field.strip_prefix("grants:") {
                found = Some(v);
            }
        }
        match found {
            Some(v) if v == expected => {}
            Some(v) => {
                eprintln!(
                    "genesis: commitment de grants no coincide \
                     (chain={v} grants.bin={expected})"
                );
                exit(1);
            }
            None => {
                eprintln!("genesis: falta `grants:<sha3-256>` en coinbase data");
                exit(1);
            }
        }
    } else {
        eprintln!("cadena vacia: no hay genesis");
        exit(1);
    }

    let mut prev_hash = [0u8; 32];
    let mut n_sigs = 0u64;
    let mut n_txs = 0u64;

    for (n, block) in blocks.iter().enumerate() {
        // 1) estructura basica
        if block.index as usize != n {
            eprintln!("bloque {n}: index incorrecto ({})", block.index);
            exit(1);
        }
        if block.txs.is_empty() || !block.txs[0].is_coinbase() {
            eprintln!("bloque {}: falta coinbase", block.index);
            exit(1);
        }
        if block.txs[1..].iter().any(|t| t.is_coinbase()) {
            eprintln!("bloque {}: coinbase duplicado", block.index);
            exit(1);
        }

        // 2) DAA + PoW: bits exigidos por consenso y target valido.
        // genesis (n==0): autodeclarado -> solo canonicalidad + PoW.
        if !bits_canonical(block.bits) {
            eprintln!("bloque {}: bits no canonico ({:#x})", block.index, block.bits);
            exit(1);
        }
        let expected_bits = required_bits(n as u64, &blocks, &p);
        if block.bits != expected_bits {
            eprintln!(
                "bloque {}: dificultad invalida (bits={:#x} requerido={:#x})",
                block.index, block.bits, expected_bits
            );
            exit(1);
        }
        if !pow_ok(&block.header, block.bits) {
            eprintln!("bloque {}: PoW insuficiente", block.index);
            exit(1);
        }

        // 3) encadenamiento
        if n == 0 {
            if block.prev_hash != [0u8; 32] {
                eprintln!("genesis: prev_hash no es cero");
                exit(1);
            }
            // mainnet: el bloque 0 debe ser EXACTAMENTE el oficial
            // fijado en codigo; en dev/test se acepta autodeclarado.
            if !p.dev_genesis && !p.testnet
                && sha256d(&block.header) != MAINNET_GENESIS_HASH
            {
                eprintln!(
                    "genesis: block_hash != MAINNET_GENESIS_HASH \
                     (usa --dev-genesis o --testnet para cadenas dev)"
                );
                exit(1);
            }
        } else if block.prev_hash != prev_hash {
            eprintln!("bloque {}: prev_hash incorrecto", block.index);
            exit(1);
        }

        // 4) merkle root
        let txids: Vec<[u8; 32]> = block.txs.iter().map(|t| t.txid()).collect();
        if merkle_root(&txids) != block.merkle_root {
            eprintln!("bloque {}: merkle_root incorrecto", block.index);
            exit(1);
        }

        // 5) transacciones
        let mut utxo_view = utxo.clone();
        let mut total_fees: u64 = 0;
        let height = block.index as u64;

        for (pos, tx) in block.txs.iter().enumerate() {
            n_txs += 1;
            let cb = tx.is_coinbase();
            let mut total_in: u64 = 0;
            let mut tx_spent: Vec<([u8; 32], u32)> = Vec::new();

            for inp in &tx.inputs {
                if cb {
                    continue;
                }
                let key = (inp.txid, inp.vout);
                // tx_spent cubre doble gasto intra-tx; la utxo_view ya no
                // contiene lo gastado por txs anteriores del mismo bloque.
                if tx_spent.contains(&key) {
                    eprintln!("bloque {} tx {}: doble gasto", block.index, pos);
                    exit(1);
                }
                tx_spent.push(key);
                let Some(u) = utxo_view.get(&key) else {
                    eprintln!(
                        "bloque {} tx {}: input inexistente {:x?}:{}",
                        block.index, pos, inp.txid, inp.vout
                    );
                    exit(1);
                };
                if u.lock_until > block.timestamp {
                    eprintln!("bloque {} tx {}: output bloqueado", block.index, pos);
                    exit(1);
                }
                if u.coinbase && height.saturating_sub(u.height as u64) < p.maturity {
                    eprintln!("bloque {} tx {}: coinbase inmaduro", block.index, pos);
                    exit(1);
                }
                // direccion = SHA3-256(pubkey)
                let addr: [u8; 32] = Sha3_256::digest(&inp.pubkey).into();
                if addr != u.addr {
                    eprintln!("bloque {} tx {}: pubkey no corresponde", block.index, pos);
                    exit(1);
                }
                if !verify_sig_algo(&p.algo, &inp.pubkey, &tx.sighash(), &inp.sig) {
                    eprintln!("bloque {} tx {}: firma invalida", block.index, pos);
                    exit(1);
                }
                n_sigs += 1;
                total_in += u.value;
            }

            let total_out: u64 = tx.outputs.iter().map(|o| o.value).sum();
            if !cb {
                if total_out > total_in {
                    eprintln!("bloque {} tx {}: outputs > inputs", block.index, pos);
                    exit(1);
                }
                total_fees += total_in - total_out;
                // consumir inputs en la vista
                for key in &tx_spent {
                    utxo_view.remove(key);
                }
            }
            // crear outputs en la vista (height = altura del bloque)
            let txid = tx.txid();
            let is_cb = cb;
            for (vout, o) in tx.outputs.iter().enumerate() {
                utxo_view.insert(
                    (txid, vout as u32),
                    Utxo {
                        addr: o.addr,
                        value: o.value,
                        height: block.index,
                        coinbase: is_cb,
                        lock_until: 0,
                    },
                );
            }
        }
        // 6) coinbase: subsidy + fees
        let cb_out: u64 = block.txs[0].outputs.iter().map(|o| o.value).sum();
        let subsidy = subsidy_for(height, &p, supply);
        if cb_out > subsidy.saturating_add(total_fees) {
            eprintln!(
                "bloque {}: coinbase {} > subsidy {} + fees {}",
                block.index, cb_out, subsidy, total_fees
            );
            exit(1);
        }
        // supply = suma del utxo: las txs normales conservan (in-out=fees
        // van al coinbase) y el coinbase crea cb_out. Neto por bloque:
        // cb_out - fees = subsidy (+ lo que el miner queme si cb_out < max).
        supply = (supply as i128 + cb_out as i128 - total_fees as i128)
            .max(0) as u64;
        // aplicar vista al estado real
        utxo = utxo_view;
        prev_hash = sha256d(&block.header);

        if n % 100 == 0 || n == blocks.len() - 1 {
            eprintln!(
                "  bloque {:>6} ok  txs={}  supply={}",
                block.index,
                block.txs.len(),
                supply
            );
        }
    }

    let elapsed = t0.elapsed();
    println!(
        "OK: {} bloques, {} txs, {} firmas verificadas, supply={} en {:?} ({:.1} firmas/ms)",
        blocks.len(),
        n_txs,
        n_sigs,
        supply,
        elapsed,
        n_sigs as f64 / elapsed.as_secs_f64().max(1e-9) / 1000.0
    );
}
