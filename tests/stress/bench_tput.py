# Throughput de eco con N conexiones concurrentes, repartidas en P procesos.
import socket, selectors, time, sys, os, argparse, multiprocessing as mp, struct, json
sys.path.insert(0, os.path.dirname(__file__))
from s5 import handshake
ap = argparse.ArgumentParser()
ap.add_argument('-n', type=int, default=1); ap.add_argument('-p', type=int, default=1)
ap.add_argument('-d', type=float, default=8.0); ap.add_argument('-w', type=float, default=2.0)
ap.add_argument('--direct', action='store_true'); ap.add_argument('--window', type=int, default=262144)
a = ap.parse_args()
CH = b'y' * 65536
def worker(n, start_at, q):
    conns = []
    for i in range(n):
        if a.direct: s = socket.create_connection(('127.0.0.1', 9000))
        else:
            s, rep = handshake(dst='127.0.0.1', dport=9000)
            assert rep == 0
        s.setblocking(False); conns.append(s)
    sel = selectors.DefaultSelector()
    st = {}
    for s in conns:
        st[s] = [0, 0]  # sent, recv
        sel.register(s, selectors.EVENT_READ | selectors.EVENT_WRITE)
    while time.time() < start_at: time.sleep(0.01)
    t_meas0 = start_at + a.w; t_end = t_meas0 + a.d
    counted = 0; per = {s: 0 for s in conns}; snap = None
    while True:
        now = time.time()
        if now >= t_end: break
        if snap is None and now >= t_meas0:
            snap = {s: st[s][1] for s in conns}
        for key, ev in sel.select(0.1):
            s = key.fileobj; x = st[s]
            if ev & selectors.EVENT_READ:
                try:
                    b = s.recv(262144)
                    x[1] += len(b)
                except BlockingIOError: pass
            if ev & selectors.EVENT_WRITE and x[0] - x[1] < a.window:
                try: x[0] += s.send(CH)
                except BlockingIOError: pass
        # ajustar interés según ventana
            want = selectors.EVENT_READ | (selectors.EVENT_WRITE if x[0]-x[1] < a.window else 0)
            if key.events != want: sel.modify(s, want)
    per = [st[s][1] - snap[s] for s in conns]
    q.put(per)
    for s in conns: s.close()
if __name__ == '__main__':
    base, extra = divmod(a.n, a.p)
    q = mp.Queue(); ps = []
    start_at = time.time() + 1.0 + a.n * 0.004
    for i in range(a.p):
        k = base + (1 if i < extra else 0)
        if k == 0: continue
        p = mp.Process(target=worker, args=(k, start_at, q)); p.start(); ps.append(p)
    per = []
    for p in ps: per += q.get()
    for p in ps: p.join()
    tot = sum(per) / a.d / 1e6
    print(json.dumps({'n': a.n, 'procs': a.p, 'total_MBps': tot, 'per_conn_MBps': tot / a.n,
                      'min_conn_MBps': min(per)/a.d/1e6, 'max_conn_MBps': max(per)/a.d/1e6}))
