import json, sys, collections

def p95(v):
    v = sorted(v)
    return v[int(0.95 * len(v))]

def med(v):
    v = sorted(v)
    n = len(v)
    return v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2

def stats(rs):
    ms = [r["ms"] for r in rs if r["ok"]]
    return dict(n=len(rs), fail=sum(not r["ok"] for r in rs), median=med(ms), mean=sum(ms) / len(ms), p95=p95(ms))

def loss(files):
    g = collections.defaultdict(list)
    for f in files:
        for l in open(f):
            r = json.loads(l)
            g[f'{r["prof"]}|{r["loss"]}|{r["scheme"]}'].append(r)
    return {k: stats(v) for k, v in g.items()}

def outage(files):
    g = collections.defaultdict(list)
    for f in files:
        for l in open(f):
            r = json.loads(l)
            g[f'{r["prof"]}|{r["scheme"]}|{r["outage_s"]:g}'].append(r)
    out = {}
    for k, v in g.items():
        s = stats(v)
        hit = [r for r in v if r["ms"] > r["restored_ms"]]
        s["hit"] = len(hit)
        s["after_restore_median"] = med([r["ms"] - r["restored_ms"] for r in hit]) if hit else None
        out[k] = s
    return out

if __name__ == "__main__":
    kind, dst, *src = sys.argv[1:]
    json.dump((loss if kind == "loss" else outage)(src), open(dst, "w"), indent=1)
