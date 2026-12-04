"""Capa P2P minima de PosQuantum Cash.

Transporte TCP con tramas autodelimitadas:

    u32le payload_len | u8 cmd | payload[payload_len]

Comandos:
    VER       0x01  payload: u64be height | tip_hash[32]   (handshake)
    GETBLOCKS 0x02  payload: u64be from_height           (pedir bloques)
    BLOCK     0x03  payload: serialize_block(block)      (un bloque)
    DONE      0x04  payload: u64be count                 (fin de la lista)
    TX        0x05  payload: serialize_tx(tx)            (mempool)

Modelo:
- Cada peer habla VER al conectar (ambos lados). Si el peer esta mas
  avanzado, el solicitante pide GETBLOCKS desde su altura y recibe la
  cadena completa; cada bloque se valida con `Blockchain.accept_block`
  (validacion de consenso identica a la local, incluye genesis).
- Un nodo en escucha responde GETBLOCKS con sus bloques.
- Las txs del mempool se propagan como TX a todos los peers
  conectados (broadcast simple; no hay inv/getdata ni relay multinodo
  en el MVP).

Seguridad minima: no hay autenticacion ni cifrado (MVP). La validez
la da el consenso: todo bloque/tx recibido se re-valida; un peer
malicioso solo puede hacer perder tiempo o enviar datos invalidos.
"""

import socket
import struct
import threading
import time

from . import codec
from .chain import Blockchain, is_coinbase

VER = 0x01
GETBLOCKS = 0x02
BLOCK = 0x03
DONE = 0x04
TX = 0x05

MAX_PAYLOAD = 64 * 1024 * 1024
SOCKET_TIMEOUT = 30.0


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("conexion cerrada por el peer")
        buf += chunk
    return buf


class Peer:
    """Una conexion TCP con un peer pqcc."""

    def __init__(self, sock: socket.socket, addr):
        self.sock = sock
        self.addr = addr
        self.lock = threading.Lock()
        self.height = -1
        self.tip = b""

    def send(self, cmd: int, payload: bytes):
        frame = struct.pack("<IB", len(payload), cmd) + payload
        with self.lock:
            self.sock.sendall(frame)

    def recv(self):
        """Devuelve (cmd, payload) o None si el peer cerro."""
        try:
            hdr = _recv_exact(self.sock, 5)
        except (ConnectionError, socket.timeout, OSError):
            return None
        (length,) = struct.unpack("<I", hdr[:4])
        cmd = hdr[4]
        if length > MAX_PAYLOAD:
            raise ConnectionError(f"payload excesivo: {length}")
        return cmd, _recv_exact(self.sock, length)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def ver_payload(bc) -> bytes:
    tip = codec.block_hash(bc.chain[-1]) if bc.chain else "00" * 32
    return struct.pack(">Q", max(0, len(bc.chain) - 1)) + bytes.fromhex(tip)


class NetNode:
    """Nodo P2P: escucha conexiones y sincroniza desde seeds.

    Uso tipico (ver `node` en node.py):
        net = NetNode(bc)
        net.listen("0.0.0.0", 8333)
        net.seeds.append(("seed.ejemplo", 8333))
        net.serve()   # o sync_once() en bucle
    """

    def __init__(self, bc):
        self.bc = bc
        self.peers = {}          # addr -> Peer
        self.peers_lock = threading.Lock()
        self.seeds = []          # [(host, port)]
        self._stop = threading.Event()
        self._listener = None
        self._threads = []
        self.stats = {"blocks_rx": 0, "txs_rx": 0, "blocks_tx": 0}

    # ---------- listener ----------

    def listen(self, host: str, port: int) -> int:
        """Abre el socket de escucha en un thread. Devuelve el puerto real."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(16)
        srv.settimeout(1.0)
        self._listener = srv
        t = threading.Thread(target=self._accept_loop, args=(srv,), daemon=True)
        t.start()
        self._threads.append(t)
        return srv.getsockname()[1]

    def _accept_loop(self, srv: socket.socket):
        while not self._stop.is_set():
            try:
                sock, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            sock.settimeout(SOCKET_TIMEOUT)
            peer = Peer(sock, addr)
            with self.peers_lock:
                old = self.peers.get(addr)
                if old:
                    old.close()
                self.peers[addr] = peer
            t = threading.Thread(
                target=self._conn_loop, args=(peer,), daemon=True
            )
            t.start()
            self._threads.append(t)

    # ---------- conexiones salientes / handshake ----------

    def connect_seed(self, host: str, port: int, timeout: float = 10.0):
        """Abre una conexion persistente a un seed y la registra como peer."""
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(SOCKET_TIMEOUT)
        addr = sock.getpeername()
        peer = Peer(sock, addr)
        self._handshake(peer)
        with self.peers_lock:
            self.peers[addr] = peer
        t = threading.Thread(target=self._conn_loop, args=(peer,), daemon=True)
        t.start()
        self._threads.append(t)
        return peer

    def _handshake(self, peer: Peer):
        peer.send(VER, ver_payload(self.bc))
        msg = peer.recv()
        if not msg or msg[0] != VER:
            raise ConnectionError(f"{peer.addr}: handshake invalido")
        peer.height, peer.tip = struct.unpack(">Q", msg[1][:8])[0], msg[1][8:40]

    # ---------- bucle de mensajes por conexion ----------

    def _conn_loop(self, peer: Peer):
        try:
            while not self._stop.is_set():
                msg = peer.recv()
                if msg is None:
                    break
                cmd, payload = msg
                try:
                    if cmd == VER:
                        peer.send(VER, ver_payload(self.bc))
                    elif cmd == GETBLOCKS:
                        self._serve_blocks(peer, payload)
                    elif cmd == BLOCK:
                        self._on_block(peer, payload)
                    elif cmd == TX:
                        self._on_tx(peer, payload)
                except (ValueError, ConnectionError, OSError) as e:
                    # datos invalidos del peer: se ignoran, no tumba el nodo
                    print(f"[net] {peer.addr}: {e}")
        finally:
            peer.close()
            with self.peers_lock:
                self.peers.pop(peer.addr, None)

    def _serve_blocks(self, peer: Peer, payload: bytes):
        (start,) = struct.unpack(">Q", payload[:8])
        start = int(start)
        count = 0
        for b in self.bc.chain[start:]:
            peer.send(BLOCK, codec.serialize_block(b))
            count += 1
        peer.send(DONE, struct.pack(">Q", count))
        self.stats["blocks_tx"] += count

    def _on_block(self, peer: Peer, payload: bytes):
        block, _ = codec.parse_block(payload)
        if self.bc.accept_block(block):
            self.stats["blocks_rx"] += 1
            # propagar el nuevo tip a los demas peers
            self.broadcast_block(block, exclude=peer)

    def _on_tx(self, peer: Peer, payload: bytes):
        tx, _ = codec.parse_tx(payload)
        txid = codec.tx_id(tx)
        if any(codec.tx_id(m) == txid for m in self.bc.mempool):
            return
        self.bc.add_to_mempool(tx)
        self.stats["txs_rx"] += 1
        self.broadcast_tx(tx, exclude=peer)

    # ---------- broadcast / sync ----------

    def broadcast_block(self, block: dict, exclude: Peer = None):
        payload = codec.serialize_block(block)
        with self.peers_lock:
            targets = [p for p in self.peers.values() if p is not exclude]
        for p in targets:
            try:
                p.send(BLOCK, payload)
            except OSError:
                pass

    def broadcast_tx(self, tx: dict, exclude: Peer = None):
        payload = codec.serialize_tx(tx)
        with self.peers_lock:
            targets = [p for p in self.peers.values() if p is not exclude]
        for p in targets:
            try:
                p.send(TX, payload)
            except OSError:
                pass

    def sync_from(self, host: str, port: int, timeout: float = 60.0) -> int:
        """Sincronizacion puntual: conecta, pide los bloques que faltan
        desde la punta local y los valida con accept_block.
        Devuelve cuantos bloques nuevos se incorporaron."""
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        peer = Peer(sock, (host, port))
        try:
            self._handshake(peer)
            peer_tip = bytes.fromhex("00" * 32)
            # altura del peer = peer.height; pedimos desde len(chain)
            start = len(self.bc.chain)
            if peer.height < start:
                peer.close()
                return 0
            peer.send(GETBLOCKS, struct.pack(">Q", start))
            got = 0
            while True:
                msg = peer.recv()
                if msg is None:
                    raise ConnectionError("sync: peer cerro antes de DONE")
                cmd, payload = msg
                if cmd == BLOCK:
                    block, _ = codec.parse_block(payload)
                    if self.bc.accept_block(block):
                        got += 1
                elif cmd == DONE:
                    break
                # otros comandos en medio de un sync se ignoran
            # sanity: si no hubo bloques nuevos pero las puntas difieren,
            # algo esta mal (p.ej. genesis distinto por grants)
            return got
        finally:
            peer.close()

    def sync_all(self) -> int:
        total = 0
        for host, port in list(self.seeds):
            try:
                total += self.sync_from(host, port)
            except (OSError, ConnectionError, ValueError) as e:
                print(f"[net] sync desde {host}:{port} fallo: {e}")
        return total

    # ---------- bucle principal ----------

    def _reload(self):
        """Recarga la cadena desde disco: si otro proceso mino bloques
        (`mine`), el seed debe servir la punta nueva. Si el datadir sigue
        vacio (nodo aun sin sincronizar) NO se crea genesis local."""
        had_chain = bool(self.bc.chain)
        try:
            self.bc = Blockchain(
                str(self.bc.datadir), create_genesis=had_chain
            )
        except Exception as e:
            # p.ej. grants.json alterado o chain.bin a medio escribir:
            # se conserva el estado en memoria y se reintenta luego
            print(f"[net] reload fallo (se conserva estado): {e}")

    def serve(self, sync_interval: float = 30.0):
        """Bucle del daemon: recarga la cadena, sincroniza con seeds."""
        print(f"[net] nodo escuchando; seeds={self.seeds}")
        try:
            while not self._stop.is_set():
                self._reload()
                self.sync_all()
                self._stop.wait(sync_interval)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self):
        self._stop.set()
        if self._listener:
            try:
                self._listener.close()
            except OSError:
                pass
        with self.peers_lock:
            for p in self.peers.values():
                p.close()
            self.peers.clear()
