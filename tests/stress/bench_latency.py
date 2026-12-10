# Tiempo de establecimiento (connect + saludo + auth + request + respuesta) con N clientes que arrancan a la vez.
import asyncio, socket, struct, sys, time, json, statistics as S
async def one(fqdn):
    t = time.perf_counter()
    r, w = await asyncio.open_connection('127.0.0.1', 11080)
    w.write(b'\x05\x01\x02'); await r.readexactly(2)
    w.write(b'\x01\x04juan\x041234'); await r.readexactly(2)
    if fqdn: w.write(b'\x05\x01\x00\x03\x09localhost' + struct.pack('!H', 9000))
    else: w.write(b'\x05\x01\x00\x01' + socket.inet_aton('127.0.0.1') + struct.pack('!H', 9000))
    rep = await r.readexactly(10)
    dt = time.perf_counter() - t
    return dt, rep[1], (r, w)
async def main(n, fqdn):
    res = await asyncio.gather(*[one(fqdn) for _ in range(n)])
    ts = sorted(x[0] * 1000 for x in res)
    for _, _, (r, w) in res: w.close()
    return {'n': n, 'fqdn': fqdn, 'ok': sum(1 for x in res if x[1] == 0), 'p50_ms': S.median(ts),
            'p95_ms': ts[int(0.95 * (n - 1))], 'max_ms': ts[-1], 'mean_ms': S.mean(ts)}
n = int(sys.argv[1]); fqdn = len(sys.argv) > 2
print(json.dumps(asyncio.run(main(n, fqdn))))
