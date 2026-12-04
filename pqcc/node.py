"""CLI del nodo pqcc.

Uso:
  python -m pqcc keygen [--wallet wallet.json]
  python -m pqcc address [--wallet wallet.json]
  python -m pqcc balance [--wallet wallet.json]
  python -m pqcc utxos [--wallet wallet.json]
  python -m pqcc send --to ADDR --amount N [--fee N] [--wallet wallet.json]
  python -m pqcc mine --blocks N [--reward ADDR] [--difficulty BITS]
  python -m pqcc grant --to ADDR --amount N [--lock-seconds S]
  python -m pqcc info
  python -m pqcc dump [--out chain_dump.json]
  python -m pqcc verify [--rust PATH]   # validacion completa via Rust
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from . import codec
from .chain import (
    Blockchain,
    COINBASE_MATURITY,
    GENESIS_WORK,
    HALVING_INTERVAL,
    INITIAL_SUBSIDY,
    LOCK_SECONDS,
    MAX_MONEY,
    RETARGET_INTERVAL,
    TARGET_BLOCK_TIME,
    TESTNET,
    DEV_GENESIS,
    add_grant_pregenesis,
    build_tx,
    sign_tx,
)
from .codec import tx_id
from .crypto import ALGO_NAME, pubkey_from_address_ok
from .wallet import load_wallet, new_wallet


def cmd_keygen(args):
    w = new_wallet(args.wallet)
    print(f"wallet creada: {args.wallet}")
    print(f"direccion:     {w['address']}")


def cmd_address(args):
    print(load_wallet(args.wallet)["address"])


def cmd_balance(args):
    bc = Blockchain(args.datadir)
    w = load_wallet(args.wallet)
    spendable, locked = bc.balance(w["address"])
    print(f"disponible: {spendable}   bloqueado: {locked}   ({w['address']})")
    for u in bc.utxos_for(w["address"]):
        tag = ""
        if u.get("lock_until", 0) > time.time():
            tag = f"  BLOQUEADO hasta {u['lock_until']}"
        elif u.get("coinbase"):
            tag = "  (coinbase)"
        print(f"  {u['value']:>10}  {u['txid'][:16]}...:{u['vout']}{tag}")


def cmd_utxos(args):
    bc = Blockchain(args.datadir)
    try:
        w = load_wallet(args.wallet)
        items = bc.utxos_for(w["address"])
    except FileNotFoundError:
        items = [
            {"txid": k[0], "vout": k[1], **v}
            for k, v in bc.utxo.items()
        ]
    for u in items:
        print(f"{u['value']:>10}  {u['address']}  {u['txid']}:{u['vout']}")
    print(f"total: {len(items)} utxos")


def cmd_send(args):
    if not pubkey_from_address_ok(args.to):
        print("error: direccion destino invalida", file=sys.stderr)
        sys.exit(1)
    bc = Blockchain(args.datadir)
    w = load_wallet(args.wallet)
    address = w["address"]
    need = args.amount + args.fee

    # solo UTXOs gastables: sin lock activo ni coinbase inmaduro
    candidates = sorted(
        bc.spendable_utxos(address), key=lambda u: -u["value"]
    )
    selected, total = [], 0
    for u in candidates:
        selected.append(u)
        total += u["value"]
        if total >= need:
            break
    if total < need:
        print(f"error: fondos insuficientes ({total} < {need})", file=sys.stderr)
        sys.exit(1)

    outputs = [{"address": args.to, "value": args.amount}]
    change = total - need
    if change > 0:
        outputs.append({"address": address, "value": change})

    tx = build_tx(
        [{"txid": u["txid"], "vout": u["vout"]} for u in selected],
        outputs,
    )
    sign_tx(tx, bytes.fromhex(w["secret_key"]), bytes.fromhex(w["public_key"]))
    bc.add_to_mempool(tx)
    print(f"tx enviada al mempool: {tx_id(tx)}")
    print(f"  inputs: {len(selected)}  outputs: {len(outputs)}  fee: {args.fee}")


def cmd_mine(args):
    bc = Blockchain(args.datadir)
    reward_addr = args.reward or load_wallet(args.wallet)["address"]
    for _ in range(args.blocks):
        block = bc.mine(
            reward_addr,
            max_txs=args.max_txs,
        )
        n_sig = sum(
            1 for t in block["transactions"] for i in t["inputs"] if i["signature"]
        )
        size = len(codec.serialize_block(block))
        reward = sum(o["value"] for o in block["transactions"][0]["outputs"])
        print(
            f"bloque {block['index']:>5}  nonce={block['nonce']:>10}  "
            f"txs={len(block['transactions'])}  firmas={n_sig}  "
            f"reward={reward}  bits={block['bits']:#x}  wire={size}B"
        )


def cmd_grant(args):
    # Los grants solo existen pre-genesis: su commitment SHA3-256 se
    # incrusta en el coinbase del bloque 0. No se crea la cadena aqui.
    if (Path(args.datadir) / "pqcc_chain.bin").exists():
        print("error: la cadena ya existe (genesis minado). Los grants "
              "solo pueden definirse antes del genesis en un datadir nuevo.",
              file=sys.stderr)
        sys.exit(1)
    if not DEV_GENESIS:
        print("error: en mainnet el genesis (y sus grants) esta fijado en "
              "codigo; los grants solo aplican a cadenas de desarrollo "
              "(PQCC_DEV_GENESIS=1 o PQCC_TESTNET=1).", file=sys.stderr)
        sys.exit(1)
    try:
        g = add_grant_pregenesis(args.datadir, args.to, args.amount,
                                 args.lock_seconds)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    import datetime
    unlock = datetime.datetime.fromtimestamp(g["lock_until"]).isoformat()
    print(f"grant #{g['id']}: {g['value']} -> {g['address']}")
    print(f"  txid sintetico: {g['txid']}")
    print(f"  desbloqueo: {unlock}  (lock_until={g['lock_until']})")
    print("  NOTA: se anclara al genesis en el primer `mine`/`info`/etc.")


def cmd_info(args):
    bc = Blockchain(args.datadir)
    for k, v in bc.info().items():
        print(f"{k}: {v}")
    from .codec import block_hash
    print(f"ultimo hash: {block_hash(bc.chain[-1])}")
    print(f"tam chain.bin: {bc.chain_file.stat().st_size} bytes")


def cmd_dump(args):
    """Volcado JSON de la cadena. NO es formato de consenso."""
    bc = Blockchain(args.datadir)
    out = {
        "note": "DEBUG ONLY - el consenso usa codec.py (binario)",
        "chain": bc.chain,
        "utxo": {f"{k[0]}:{k[1]}": v for k, v in bc.utxo.items()},
        "grants": bc.grants,
    }
    Path(args.out).write_text(json.dumps(out, indent=2))
    print(f"dump escrito en {args.out} "
          f"({Path(args.out).stat().st_size} bytes, solo depuracion)")


def _parse_hostport(s: str):
    host, _, port = s.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError(f"host:puerto invalido: {s!r}")
    return host, int(port)


def cmd_node(args):
    """Nodo P2P persistente: escucha y sincroniza con seeds.

    Si se indica --connect y el datadir esta vacio, NO se crea un genesis
    local: el bloque 0 llega del seed (los genesis autodeclarados de dos
    nodos serian distintos)."""
    from .net import NetNode

    want_connect = bool(args.connect)
    bc = Blockchain(args.datadir, create_genesis=not want_connect)
    net = NetNode(bc)
    if args.listen:
        host, port = _parse_hostport(args.listen)
        actual = net.listen(host, port)
        print(f"[net] escuchando en {host}:{actual}")
    for seed in args.connect or []:
        try:
            net.seeds.append(_parse_hostport(seed))
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            sys.exit(1)
    if not args.listen and not net.seeds:
        print("error: indica --listen HOST:PUERTO y/o --connect SEED:PUERTO",
              file=sys.stderr)
        sys.exit(1)
    net.serve(sync_interval=args.sync_interval)


def cmd_sync(args):
    """Sincronizacion puntual desde un seed (una sola pasada)."""
    from .net import NetNode

    host, port = _parse_hostport(args.connect)
    # sin genesis local si la cadena esta vacia: el bloque 0 viene del seed
    bc = Blockchain(args.datadir, create_genesis=False)
    if bc.chain:
        print(f"cadena local: {len(bc.chain)} bloques (height "
              f"{len(bc.chain) - 1})")
    else:
        print("datadir vacio: se descargara el genesis del seed")
    net = NetNode(bc)
    got = net.sync_from(host, port, timeout=args.timeout)
    print(f"sync completo: +{got} bloques, height={len(bc.chain) - 1}")


def cmd_verify(args):
    """Validacion completa de la cadena con el binario Rust pqcc-check."""
    rust_bin = args.rust or str(
        Path(__file__).parent.parent / "rust" / "target" / "release"
        / ("pqcc-check.exe" if sys.platform == "win32" else "pqcc-check")
    )
    if not Path(rust_bin).exists():
        print(f"error: no existe {rust_bin}. Compila con "
              f"`cargo build --release` en rust/", file=sys.stderr)
        sys.exit(1)
    bc = Blockchain(args.datadir)
    # exportar grants en el formato canonico binario (80B/grant)
    grants_path = Path(args.datadir) / "pqcc_grants.bin"
    grants_path.write_bytes(codec.encode_grants(bc.grants))
    cmd = [
        rust_bin, str(bc.chain_file), str(grants_path),
        "--subsidy", str(INITIAL_SUBSIDY),
        "--halving", str(HALVING_INTERVAL),
        "--max-money", str(MAX_MONEY),
        "--maturity", str(COINBASE_MATURITY),
        "--retarget", str(RETARGET_INTERVAL),
        "--block-time", str(TARGET_BLOCK_TIME),
        "--genesis-work", str(GENESIS_WORK),
        "--algo", ALGO_NAME.replace("ml_dsa_", "mldsa"),
    ]
    if TESTNET:
        cmd.append("--testnet")
    if DEV_GENESIS:
        cmd.append("--dev-genesis")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    print(proc.stdout, end="")
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        sys.exit(proc.returncode)


def main():
    p = argparse.ArgumentParser(prog="pqcc")
    p.add_argument("--datadir", default=".", help="directorio de datos")
    sub = p.add_subparsers(dest="cmd", required=True)

    def wallet_arg(sp):
        sp.add_argument("--wallet", default="wallet.json")

    sp = sub.add_parser("keygen", help="genera una wallet PQ")
    wallet_arg(sp)
    sp.set_defaults(fn=cmd_keygen)

    sp = sub.add_parser("address", help="muestra la direccion de la wallet")
    wallet_arg(sp)
    sp.set_defaults(fn=cmd_address)

    sp = sub.add_parser("balance", help="saldo disponible/bloqueado")
    wallet_arg(sp)
    sp.set_defaults(fn=cmd_balance)

    sp = sub.add_parser("utxos", help="lista UTXOs")
    wallet_arg(sp)
    sp.set_defaults(fn=cmd_utxos)

    sp = sub.add_parser("send", help="crea y firma una transaccion")
    wallet_arg(sp)
    sp.add_argument("--to", required=True)
    sp.add_argument("--amount", type=int, required=True)
    sp.add_argument("--fee", type=int, default=0)
    sp.set_defaults(fn=cmd_send)

    sp = sub.add_parser("mine", help="mina bloques con las txs del mempool")
    wallet_arg(sp)
    sp.add_argument("--blocks", type=int, default=1)
    sp.add_argument("--reward", default=None, help="address de recompensa")
    sp.add_argument("--max-txs", type=int, default=100)
    sp.set_defaults(fn=cmd_mine)

    sp = sub.add_parser("grant", help="asignacion premine con bloqueo temporal")
    sp.add_argument("--to", required=True)
    sp.add_argument("--amount", type=int, required=True)
    sp.add_argument("--lock-seconds", type=int, default=LOCK_SECONDS,
                    help="segundos de bloqueo (default: 2 años)")
    sp.set_defaults(fn=cmd_grant)

    sp = sub.add_parser("info", help="estado de la cadena")
    sp.set_defaults(fn=cmd_info)

    sp = sub.add_parser("dump", help="volcado JSON de depuracion (no consenso)")
    sp.add_argument("--out", default="chain_dump.json")
    sp.set_defaults(fn=cmd_dump)

    sp = sub.add_parser("verify", help="validacion completa via Rust")
    sp.add_argument("--rust", default=None, help="ruta al binario pqcc-check")
    sp.set_defaults(fn=cmd_verify)

    sp = sub.add_parser("sync", help="sincroniza la cadena desde un seed")
    sp.add_argument("--connect", required=True,
                    help="seed como HOST:PUERTO")
    sp.add_argument("--timeout", type=float, default=60.0)
    sp.set_defaults(fn=cmd_sync)

    sp = sub.add_parser("node", help="nodo P2P persistente (seed/peer)")
    sp.add_argument("--listen", default=None,
                    help="HOST:PUERTO para aceptar peers")
    sp.add_argument("--connect", action="append", default=[],
                    help="seed HOST:PUERTO (repetible)")
    sp.add_argument("--sync-interval", type=float, default=30.0,
                    help="segundos entre sincronizaciones con seeds")
    sp.set_defaults(fn=cmd_node)

    args = p.parse_args()
    try:
        args.fn(args)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
