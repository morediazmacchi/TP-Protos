import socket, struct, time
def handshake(host='127.0.0.1', port=11080, user=b'juan', pw=b'1234', dst='127.0.0.1', dport=8000, pipelined=False, fqdn=False, timeout=None):
    s = socket.create_connection((host, port))
    if timeout: s.settimeout(timeout)
    hello = b'\x05\x01\x02'
    auth = b'\x01' + bytes([len(user)]) + user + bytes([len(pw)]) + pw
    if fqdn:
        req = b'\x05\x01\x00\x03' + bytes([len(dst)]) + dst.encode() + struct.pack('!H', dport)
    else:
        req = b'\x05\x01\x00\x01' + socket.inet_aton(dst) + struct.pack('!H', dport)
    def recvn(n):
        b = b''
        while len(b) < n:
            c = s.recv(n - len(b))
            if not c: raise ConnectionError('closed after %d bytes' % len(b))
            b += c
        return b
    if pipelined:
        s.sendall(hello + auth + req)
        r = recvn(2 + 2 + 10)
        return s, r[-9]
    s.sendall(hello); m = recvn(2)
    if m[1] != 2: raise ConnectionError('method %r' % m)
    s.sendall(auth); a = recvn(2)
    if a[1] != 0: raise ConnectionError('auth failed')
    s.sendall(req); r = recvn(10)
    return s, r[1]
