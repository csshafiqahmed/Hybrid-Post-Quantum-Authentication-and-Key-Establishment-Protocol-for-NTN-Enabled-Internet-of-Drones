import json, math, os, random, socket, struct, subprocess, sys, time
from multiprocessing import Pool

PROFILES = {
    "geo541": dict(rtt=0.541, up=27, down=127),
    "geo477": dict(rtt=0.477, up=27, down=127),
    "leo45": dict(rtt=0.045, up=12000, down=100000),
}

SCHEMES = {
    "pact": [(2344, "up"), (2400, "down"), (48, "up")],
    "pact_rejoin": [(80, "up")],
    "kemtls_pdk768": [(2336, "up"), (1152, "down"), (32, "up")],
    "kemtls_pdk768_mutual": [(6813, "up"), (2240, "down"), (32, "up")],
    "pqtls_mutual": [(1500, "up"), (9000, "down"), (2500, "up")],
    "slap_iod": [(84, "up"), (96, "down"), (84, "up")],
}

def sh(cmd):
    subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def netem(ns, dev, delay_ms, rate_kbit, loss, verb="replace"):
    sh(f"ip netns exec {ns} tc qdisc {verb} dev {dev} root netem delay {delay_ms}ms rate {rate_kbit}kbit loss {loss}% limit 100000")

def setup_pair(i, prof, loss):
    p = PROFILES[prof]
    d, m = f"d{i}", f"m{i}"
    subprocess.run(f"ip netns del {d}; ip netns del {m}", shell=True, stderr=subprocess.DEVNULL)
    sh(f"ip netns add {d} && ip netns add {m}")
    sh(f"ip link add vd{i} netns {d} type veth peer name vm{i} netns {m}")
    a, b = divmod(i, 250)
    sh(f"ip netns exec {d} ip addr add 10.{a}.{b}.1/30 dev vd{i}")
    sh(f"ip netns exec {m} ip addr add 10.{a}.{b}.2/30 dev vm{i}")
    for ns, dev in ((d, f"vd{i}"), (m, f"vm{i}")):
        sh(f"ip netns exec {ns} ip link set {dev} up && ip netns exec {ns} ip link set lo up")
    macd = subprocess.run(f"ip netns exec {d} cat /sys/class/net/vd{i}/address", shell=True, capture_output=True, text=True).stdout.strip()
    macm = subprocess.run(f"ip netns exec {m} cat /sys/class/net/vm{i}/address", shell=True, capture_output=True, text=True).stdout.strip()
    sh(f"ip netns exec {d} ip neigh replace 10.{a}.{b}.2 lladdr {macm} dev vd{i} nud permanent")
    sh(f"ip netns exec {m} ip neigh replace 10.{a}.{b}.1 lladdr {macd} dev vm{i} nud permanent")
    owd = p["rtt"] * 1000 / 2
    netem(d, f"vd{i}", owd, p["up"], loss)
    netem(m, f"vm{i}", owd, p["down"], loss)
    return f"10.{a}.{b}.2"

def enter(ns):
    fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    os.setns(fd, os.CLONE_NEWNET)
    os.close(fd)

def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError
        buf += chunk
    return bytes(buf)

def one_run(i, addr, scheme, port, outage=None, prof=None, loss=0.0, timeout=120.0):
    enter(f"m{i}")
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((addr, port))
    srv.listen(1)
    enter(f"d{i}")
    for attempt in range(20):
        try:
            cli = socket.create_connection((addr, port), timeout=timeout)
            break
        except OSError:
            time.sleep(1)
    else:
        raise
    conn, _ = srv.accept()
    for s in (cli, conn):
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(timeout)
    time.sleep(0.05)
    msgs = SCHEMES[scheme]
    import threading
    flag = {}
    if outage:
        start, dur = outage
        p = PROFILES[prof]
        owd = p["rtt"] * 1000 / 2

        def cut():
            time.sleep(start)
            netem(f"d{i}", f"vd{i}", owd, p["up"], 100)
            netem(f"m{i}", f"vm{i}", owd, p["down"], 100)
            time.sleep(dur)
            netem(f"d{i}", f"vd{i}", owd, p["up"], loss)
            netem(f"m{i}", f"vm{i}", owd, p["down"], loss)
            flag["restored"] = time.monotonic()
        th = threading.Thread(target=cut)
    t0 = time.monotonic()
    if outage:
        th.start()
    try:
        for n, direction in msgs:
            tx, rx = (cli, conn) if direction == "up" else (conn, cli)
            tx.sendall(struct.pack(">I", n) + os.urandom(n))
            ln = struct.unpack(">I", recv_exact(rx, 4))[0]
            recv_exact(rx, ln)
        t1 = time.monotonic()
        ok = True
    except Exception:
        t1, ok = time.monotonic(), False
    if outage:
        th.join()
    for s in (cli, conn, srv):
        s.close()
    res = dict(ms=(t1 - t0) * 1000, ok=ok)
    if outage:
        res["restored_ms"] = (flag["restored"] - t0) * 1000
    return res

def worker(job):
    i, prof, loss, scheme, runs, seed, outages = job
    rnd = random.Random(seed)
    addr = setup_pair(i, prof, loss)
    out = []
    for r in range(runs):
        outage = None
        if outages:
            dur, horizon = outages
            outage = (rnd.uniform(0, horizon), dur)
        res = one_run(i, addr, scheme, 20000 + r, outage, prof, loss)
        res.update(prof=prof, loss=loss, scheme=scheme, run=r)
        if outage:
            res.update(outage_s=outage[1], outage_start_s=outage[0])
        out.append(res)
    subprocess.run(f"ip netns del d{i}; ip netns del m{i}", shell=True)
    return out

if __name__ == "__main__":
    cfg = json.load(open(sys.argv[1]))
    done = {}
    if os.path.exists(sys.argv[2]):
        for line in open(sys.argv[2]):
            r = json.loads(line)
            key = (r["prof"], r["loss"], r["scheme"], r.get("outage_s"))
            done[key] = done.get(key, 0) + 1
    cfg["cells"] = [c for c in cfg["cells"] if done.get((c["prof"], c["loss"], c["scheme"], (c.get("outage") or [None])[0]), 0) < c["runs"]]
    print("cells to run", len(cfg["cells"]), flush=True)
    jobs = []
    k = 0
    for c in cfg["cells"]:
        per = c["runs"] // c["split"]
        for s in range(c["split"]):
            jobs.append((k, c["prof"], c["loss"], c["scheme"], per, 1000 * k + 7, c.get("outage")))
            k += 1
    with open(sys.argv[2], "a") as f, Pool(cfg["parallel"]) as pool:
        for res in pool.imap_unordered(worker, [(j[0] % 10000,) + j[1:] for j in jobs]):
            for r in res:
                f.write(json.dumps(r) + "\n")
            f.flush()
