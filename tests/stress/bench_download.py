# Descarga unidireccional de SIZE bytes desde el puerto 9001 (fuente), a través del proxy o directo.
import socket, struct, sys, time, os, json
sys.path.insert(0, os.path.dirname(__file__))
from s5 import handshake
size = int(sys.argv[1]); direct = len(sys.argv) > 2 and sys.argv[2] == 'direct'
if direct: s = socket.create_connection(('127.0.0.1', 9001))
else: s, rep = handshake(dst='127.0.0.1', dport=9001); assert rep == 0
t = time.time(); s.sendall(struct.pack('!Q', size)); got = 0
buf = bytearray(1 << 20)
while got < size:
    n = s.recv_into(buf)
    if n == 0: break
    got += n
dt = time.time() - t; s.close()
print(json.dumps({'bytes': got, 'secs': dt, 'MBps': got / dt / 1e6}))
