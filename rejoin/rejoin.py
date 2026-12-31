import hashlib, hmac, os, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LBL = b"PACT/v3"
DEPTH = 16


def H(*parts):
    h = hashlib.sha3_256()
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest()


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha3_256).digest()


def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha3_256).digest()
        out += t
        i += 1
    return out[:n]


def prg(node, bit):
    return H(b"ggm", bytes([bit]), node)


class PPRF:
    def __init__(self, root):
        self.nodes = {(): root}

    def eval(self, x):
        path = tuple((x >> (DEPTH - 1 - d)) & 1 for d in range(DEPTH))
        for d in range(DEPTH, -1, -1):
            pre = path[:d]
            if pre in self.nodes:
                v = self.nodes[pre]
                for b in path[d:]:
                    v = prg(v, b)
                return v
        return None

    def puncture(self, x):
        path = tuple((x >> (DEPTH - 1 - d)) & 1 for d in range(DEPTH))
        for d in range(DEPTH, -1, -1):
            pre = path[:d]
            if pre in self.nodes:
                v = self.nodes.pop(pre)
                for j in range(d, DEPTH):
                    b = path[j]
                    self.nodes[path[:j] + (1 - b,)] = prg(v, 1 - b)
                    v = prg(v, b)
                return True
        return False

    def state_bytes(self):
        return 32 * len(self.nodes)


def leaf_label(tk, b, i):
    return H(LBL + b"/leaf", tk, b.to_bytes(2, "big"), i.to_bytes(2, "big"))[:16]


def leaf_index(b, i):
    return (b << 8) | i


def early_key(k_leaf, tk, b, cls):
    return hkdf_expand(hkdf_extract(LBL + b"/0rtt", k_leaf + tk), b"class" + b.to_bytes(2, "big") + cls, 32)


def flight_nonce(k_early, epoch, cls, payload):
    return hkdf_expand(k_early, LBL + b"/0rtt-nonce" + H(epoch, cls, payload), 12)


class Issuer:
    def __init__(self, ms, t2, k_cookie):
        self.tk = hkdf_expand(ms, LBL + b"/tkt" + t2, 32)
        self.pprf = PPRF(os.urandom(32))
        self.k_cookie = k_cookie
        self.labels = {}
        self.consumed = set()
        self.cache = {}
        self.require_cookie = False

    def issue(self, b, n):
        out = []
        for i in range(n):
            x = leaf_index(b, i)
            lab = leaf_label(self.tk, b, i)
            self.labels[lab] = x
            out.append((lab, self.pprf.eval(x)[:16]))
        return out

    def cookie(self, route, epoch):
        return hmac.new(self.k_cookie, route + epoch, hashlib.sha3_256).digest()[:16]

    def accept(self, route, cookie, flight, epoch, now, window=2.0):
        if self.require_cookie and not hmac.compare_digest(cookie, self.cookie(route, epoch)):
            return "bad-cookie", None
        lab, cls, ct = flight[:16], flight[16:19], flight[19:]
        hit = self.cache.get(lab)
        if hit and hit[0] == flight and now - hit[1] <= window:
            return "dup-served", hit[2]
        if lab in self.consumed:
            return "replay-rejected", None
        x = self.labels.get(lab)
        if x is None:
            return "unknown", None
        k = self.pprf.eval(x)
        if k is None:
            return "punctured", None
        k = k[:16]
        b = x >> 8
        ke = early_key(k, self.tk, b, cls)
        if cls != b"tel":
            return "class-rejected", None
        try:
            pt = AESGCM(ke).decrypt(ct[:12], ct[12:], epoch + cls)
        except Exception:
            return "tag-fail", None
        self.consumed.add(lab)
        self.pprf.puncture(x)
        resp = H(b"ack", lab)
        self.cache[lab] = (flight, now, resp)
        return "accepted", pt

    def wipe_cache(self, now, window=2.0):
        self.cache = {k: v for k, v in self.cache.items() if now - v[1] <= window}


class Holder:
    def __init__(self, tk, tickets, b):
        self.tk, self.tickets, self.b = tk, list(tickets), b

    def flight(self, epoch, cls, payload):
        lab, k = self.tickets.pop(0)
        ke = early_key(k, self.tk, self.b, cls)
        nonce = flight_nonce(ke, epoch, cls, payload)
        return lab + cls + nonce + AESGCM(ke).encrypt(nonce, payload, epoch + cls)


def selftest():
    ms, t2 = os.urandom(32), os.urandom(32)
    srv = Issuer(ms, t2, os.urandom(32))
    tickets = srv.issue(0, 8)
    dr = Holder(srv.tk, tickets, 0)
    route, epoch = b"route-1", b"ep01"
    ck = srv.cookie(route, epoch)
    f1 = dr.flight(epoch, b"tel", b"telemetry-1")
    assert srv.accept(route, ck, f1, epoch, 0.0) == ("accepted", b"telemetry-1")
    assert srv.accept(route, ck, f1, epoch, 1.0)[0] == "dup-served"
    assert srv.accept(route, ck, f1, epoch, 5.0)[0] == "replay-rejected"
    srv.wipe_cache(10.0)
    srv.consumed.clear()
    assert srv.accept(route, ck, f1, epoch, 11.0)[0] == "punctured"
    srv.require_cookie = True
    assert srv.accept(route, b"\0" * 16, dr.flight(epoch, b"tel", b"x"), epoch, 12.0)[0] == "bad-cookie"
    srv.require_cookie = False
    fc = dr.flight(epoch, b"cmd", b"land-now")
    assert srv.accept(route, ck, fc, epoch, 13.0)[0] == "class-rejected"
    f3 = bytearray(dr.flight(epoch, b"tel", b"telemetry-3"))
    f3[-1] ^= 1
    assert srv.accept(route, ck, bytes(f3), epoch, 14.0)[0] == "tag-fail"
    ok = srv.accept(route, ck, dr.flight(epoch, b"tel", b"telemetry-4"), epoch, 15.0)
    assert ok == ("accepted", b"telemetry-4")
    labs = [t[0] for t in srv.issue(1, 8)]
    assert len(set(labs) | set(t[0] for t in tickets)) == 16
    return True


def bench(n=2000):
    srv = Issuer(os.urandom(32), os.urandom(32), os.urandom(32))
    tickets = srv.issue(0, 256)
    dr = Holder(srv.tk, tickets, 0)
    route, epoch = b"r", b"ep01"
    ck = srv.cookie(route, epoch)
    flights = [dr.flight(epoch, b"tel", os.urandom(48)) for _ in range(256)]
    ts, st = [], []
    for k, f in enumerate(flights):
        t = time.perf_counter()
        r = srv.accept(route, ck, f, epoch, float(k))
        ts.append((time.perf_counter() - t) * 1e6)
        st.append(srv.pprf.state_bytes())
        assert r[0] == "accepted"
    ts.sort()
    rep = []
    for k, f in enumerate(flights):
        t = time.perf_counter()
        r = srv.accept(route, ck, f, epoch, 1000.0 + k)
        rep.append((time.perf_counter() - t) * 1e6)
        assert r[0] == "replay-rejected"
    rep.sort()
    return dict(accept_us_median=ts[len(ts) // 2], accept_us_p90=ts[int(0.9 * len(ts))],
                replay_reject_us_median=rep[len(rep) // 2],
                pprf_state_bytes_max=max(st), pprf_state_bytes_after_256=st[-1],
                flight_bytes=len(flights[0]))


if __name__ == "__main__":
    import json
    print("selftest", selftest())
    print(json.dumps(bench(), indent=1))
