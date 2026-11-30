"""Transport between UE and Network SSI Verifier.

Length-prefixed JSON frames over TCP (4-byte big-endian length, then
the UTF-8 JSON payload). The verifier side is a pre-forked server: the
listening socket is created once and inherited by `workers` OS processes,
each of which accepts connections and serves every session on its own
thread. Using processes rather than threads alone removes the single-GIL
ceiling observed with the previous single-process ZeroMQ ROUTER design.

Communication volume counts JSON payload bytes only (frame headers and
TCP/IP overhead excluded), as in the previous implementation.
"""
import json
import os
import signal
import socket
import struct
import threading

_HDR = struct.Struct(">I")
MAX_FRAME = 1 << 20


class FramedSocket:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.bytes_sent = 0
        self.bytes_recv = 0

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("connection closed by peer")
            buf += chunk
        return bytes(buf)

    def send(self, msg):
        data = json.dumps(msg).encode("utf-8")
        self.sock.sendall(_HDR.pack(len(data)) + data)
        self.bytes_sent += len(data)

    def recv(self):
        (n,) = _HDR.unpack(self._recv_exact(_HDR.size))
        if n > MAX_FRAME:
            raise ConnectionError("frame too large")
        data = self._recv_exact(n)
        self.bytes_recv += len(data)
        return json.loads(data.decode("utf-8"))

    def get_volume(self) -> int:
        return self.bytes_sent + self.bytes_recv

    def get_volume_kb(self) -> float:
        return self.get_volume() / 1024

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class UserSocket(FramedSocket):
    def __init__(self, verifier_ip: str, verifier_port: int, timeout: float = 30.0):
        super().__init__(socket.create_connection((verifier_ip, int(verifier_port)), timeout=timeout))


class PreforkServer:
    def __init__(self, port: int, workers: int = 1, backlog: int = 1024):
        self.workers = max(1, workers)
        self.lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind(("0.0.0.0", int(port)))
        self.lsock.listen(backlog)
        self.children = []

    def serve(self, handler, on_worker_start=None):
        """handler(FramedSocket, session_id) runs on its own thread per connection."""
        if self.workers == 1:
            self._worker_loop(0, handler, on_worker_start)
            return
        for k in range(self.workers):
            pid = os.fork()
            if pid == 0:
                try:
                    self._worker_loop(k, handler, on_worker_start)
                finally:
                    os._exit(0)
            self.children.append(pid)

        def _terminate(*_):
            for c in self.children:
                try:
                    os.kill(c, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            os._exit(0)

        signal.signal(signal.SIGTERM, _terminate)
        signal.signal(signal.SIGINT, _terminate)
        for _ in self.children:
            try:
                os.wait()
            except ChildProcessError:
                break

    def _worker_loop(self, k, handler, on_worker_start):
        if on_worker_start:
            on_worker_start(k)
        n = 0
        while True:
            conn, _ = self.lsock.accept()
            n += 1
            threading.Thread(target=handler, args=(FramedSocket(conn), f"w{k}-{n}"), daemon=True).start()
