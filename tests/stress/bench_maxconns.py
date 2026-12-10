# Abre N clientes SOCKS5 a la vez, los deja abiertos, verifica eco en todos y consulta el management.
import socket, sys, os, time, json, threading
sys.path.insert(0, os.path.dirname(__file__))
from s5 import handshake
N = int(sys.argv[1]) if len(sys.argv) > 1 else 600
ok, fail, errs = [], 0, {}
t0 = time.time()
for i in range(N):
    try:
        s, rep = handshake(dst='127.0.0.1', dport=9000, timeout=5)
        if rep == 0: ok.append(s)
        else: fail += 1; errs['rep%d' % rep] = errs.get('rep%d' % rep, 0) + 1
    except Exception as e:
        fail += 1; k = type(e).__name__ + ':' + str(e)[:30]; errs[k] = errs.get(k, 0) + 1
t_open = time.time() - t0
# eco simultáneo: mandamos a todos y después leemos de todos
msg = b'hola-%d\n'
for i, s in enumerate(ok): s.sendall(msg % i)
echo_ok = 0
for i, s in enumerate(ok):
    exp = msg % i; b = b''
    while len(b) < len(exp):
        c = s.recv(64)
        if not c: break
        b += c
    echo_ok += (b == exp)
def mgmt():
    m = socket.create_connection(('127.0.0.1', 18080), timeout=5)
    f = m.makefile('rb')
    out = [f.readline().decode().strip()]
    m.sendall(b'AUTH admin secreto\r\nSTATS\r\nQUIT\r\n')
    for _ in range(3): out.append(f.readline().decode().strip())
    m.close(); return out
t = time.time(); out = mgmt(); t_m = time.time() - t
print(json.dumps({'intentos': N, 'aceptados': len(ok), 'rechazados': fail, 'errores': errs,
                  'eco_ok': echo_ok, 'seg_apertura': t_open, 'mgmt': out, 'mgmt_seg': t_m}, ensure_ascii=False))
for s in ok: s.close()
time.sleep(2)
print(json.dumps({'mgmt_despues': mgmt()}))
