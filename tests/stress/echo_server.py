# Servidor de eco (puerto 9000) y fuente de datos (puerto 9001), un hilo por conexión.
import socket, threading, sys, struct
def serve(port, handler, family=socket.AF_INET, addr='127.0.0.1'):
    l = socket.socket(family, socket.SOCK_STREAM)
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind((addr, port)); l.listen(4096)
    while True:
        c, _ = l.accept()
        threading.Thread(target=handler, args=(c,), daemon=True).start()
def echo(c):
    try:
        while True:
            b = c.recv(262144)
            if not b: break
            c.sendall(b)
    except OSError: pass
    finally: c.close()
CHUNK = b'x' * 262144
def source(c):
    # el cliente manda 8 bytes con la cantidad a enviar
    try:
        n = struct.unpack('!Q', c.recv(8))[0]
        mv = memoryview(CHUNK)
        while n > 0:
            k = min(n, len(CHUNK)); c.sendall(mv[:k]); n -= k
        c.shutdown(socket.SHUT_WR); c.recv(1)
    except OSError: pass
    finally: c.close()
threading.Thread(target=serve, args=(9001, source), daemon=True).start()
serve(9000, echo)
